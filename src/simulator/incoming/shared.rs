//! Implements request behavior shared across OCPP dialects.

use super::super::types::StoredChargingProfile;
use super::super::{
  ChargingRateUnit, ConnectorStatus, Engine, OcppVersion, ResponseStatus,
  Result, Value, anyhow, required_i64_field,
};
use super::request::{AvailabilityRequest, ConnectorTarget};

impl Engine {
  /// Rejects a stop that cannot be queued without closing the connection.
  pub(super) fn request_remote_stop(
    &mut self,
    connector: Option<u16>,
  ) -> ResponseStatus {
    if self.post_boot_ocpp_requests_allowed()
      && let Some(connector) = connector
      && self.stop_transaction(connector, None, true, true).is_ok()
    {
      ResponseStatus::Accepted
    } else {
      ResponseStatus::Rejected
    }
  }

  /// Applies shared availability semantics after protocol-specific parsing.
  pub(in crate::simulator) fn apply_change_availability(
    &mut self,
    request: AvailabilityRequest,
  ) -> Result<ResponseStatus> {
    let Some(target_status) = request.target_status else {
      return Ok(ResponseStatus::Rejected);
    };
    let targets = match request.target {
      ConnectorTarget::All => self.connectors.keys().copied().collect(),
      ConnectorTarget::One(id) if self.connectors.contains_key(&id) => vec![id],
      _ => return Ok(ResponseStatus::Rejected),
    };

    let mut scheduled = false;
    let mut changed = Vec::new();
    for connector in targets {
      let has_active_tx = self
        .connectors
        .get(&connector)
        .and_then(|item| item.transaction.as_ref())
        .is_some();
      if has_active_tx {
        if target_status == ConnectorStatus::Unavailable {
          self.schedule_availability_status(connector, target_status)?;
          scheduled = true;
          continue;
        }
        self.connector_mut(connector)?.scheduled_availability = None;
        continue;
      }

      self.apply_availability_status(connector, target_status)?;
      changed.push(connector);
    }

    if matches!(request.target, ConnectorTarget::All) {
      self.controller_inoperative_scheduled = scheduled;
      if !scheduled
        && self.controller_status != ConnectorStatus::Faulted
        && self.controller_status != target_status
      {
        self.controller_status = target_status;
        if self.config.protocol == OcppVersion::V1_6 {
          self.enqueue_status_notification(0)?;
        }
      }
    }
    self.reconcile_reservations_v1_6(self.connected);
    for connector in changed {
      self.enqueue_status_notification(connector)?;
    }
    self.emit_snapshot();

    if scheduled {
      Ok(ResponseStatus::Scheduled)
    } else {
      Ok(ResponseStatus::Accepted)
    }
  }

  /// Applies shared reservation semantics for one connector or auto-pick.
  pub(in crate::simulator) fn reserve_connector(
    &mut self,
    requested_connector: u16,
    reservation_id: i64,
  ) -> Result<ResponseStatus> {
    if self.reservations.contains_key(&reservation_id)
      || (requested_connector != 0
        && !self.connectors.contains_key(&requested_connector))
    {
      return Ok(ResponseStatus::Rejected);
    }
    if self.config.protocol == OcppVersion::V1_6 {
      match self.controller_status {
        ConnectorStatus::Faulted => return Ok(ResponseStatus::Faulted),
        ConnectorStatus::Unavailable => return Ok(ResponseStatus::Unavailable),
        _ => {}
      }
    }
    let connector = if requested_connector == 0 {
      let mut chosen = None;
      for (connector_id, state) in &self.connectors {
        let is_reserved = self.connector_has_reservation(*connector_id)
          || self.remote_start_pending(*connector_id);
        let is_available = !matches!(
          state.status,
          ConnectorStatus::Unavailable | ConnectorStatus::Faulted
        );
        if state.transaction.is_none() && !is_reserved && is_available {
          chosen = Some(*connector_id);
          break;
        }
      }
      let Some(connector_id) = chosen else {
        return Ok(ResponseStatus::Occupied);
      };
      connector_id
    } else {
      requested_connector
    };

    if self.connector_has_reservation(connector)
      || self.remote_start_pending(connector)
    {
      return Ok(ResponseStatus::Occupied);
    }

    {
      let state = self.connector_mut(connector)?;
      if state.transaction.is_some() {
        return Ok(ResponseStatus::Occupied);
      }
      if state.status == ConnectorStatus::Faulted {
        return Ok(ResponseStatus::Faulted);
      }
      if state.status == ConnectorStatus::Unavailable {
        return Ok(ResponseStatus::Unavailable);
      }
      state.status = ConnectorStatus::Reserved;
    }

    self.reservations.insert(reservation_id, connector);
    self.enqueue_status_notification(connector)?;
    self.emit_snapshot();
    Ok(ResponseStatus::Accepted)
  }

  /// Applies shared reservation cancellation semantics.
  pub(in crate::simulator) fn cancel_reservation(
    &mut self,
    reservation_id: i64,
  ) -> Result<ResponseStatus> {
    let Some(connector) = self.reservations.remove(&reservation_id) else {
      return Ok(ResponseStatus::Rejected);
    };

    if self.release_reserved_status(connector) {
      self.enqueue_status_notification(connector)?;
    }
    self.emit_snapshot();
    Ok(ResponseStatus::Accepted)
  }

  /// Stores the current local auth list version using shared semantics.
  pub(in crate::simulator) fn apply_local_list_version(
    &mut self,
    list_version: i64,
  ) -> ResponseStatus {
    self.local_auth_list_version = list_version;
    ResponseStatus::Accepted
  }

  /// Applies a charging profile to one connector or to all connectors.
  pub(in crate::simulator) fn apply_set_charging_profile(
    &mut self,
    requested_connector: u16,
    profile: &Value,
  ) -> Result<ResponseStatus> {
    let targets: Vec<u16> = if requested_connector == 0 {
      self.connectors.keys().copied().collect()
    } else if self.connectors.contains_key(&requested_connector) {
      vec![requested_connector]
    } else {
      return Ok(ResponseStatus::Rejected);
    };

    let limit = Self::validated_profile_limit(profile)?;
    for target in targets {
      self.charging_profiles.insert(
        target,
        StoredChargingProfile {
          target: requested_connector,
          payload: profile.clone(),
        },
      );
      self.set_offered_limit(target, Some(limit))?;
      self.apply_charging_profile_state(target)?;
    }
    Ok(ResponseStatus::Accepted)
  }

  /// Applies an accepted remote-start charging profile.
  pub(in crate::simulator) fn apply_remote_start_charging_profile(
    &mut self,
    connector: u16,
    profile: Option<&Value>,
  ) -> Result<()> {
    let Some(profile) = profile else {
      return Ok(());
    };
    let status = self.apply_set_charging_profile(connector, profile)?;
    if status == ResponseStatus::Accepted {
      return Ok(());
    }
    Err(anyhow!(
      "Charging profile rejected on connector {} status={}",
      connector,
      status.as_str()
    ))
  }

  /// Validates a remote-start charging profile before transaction side effects.
  pub(in crate::simulator) fn validate_remote_start_charging_profile(
    profile: Option<&Value>,
  ) -> Result<()> {
    let Some(profile) = profile else {
      return Ok(());
    };
    Self::validated_profile_limit(profile).map(|_| ())
  }

  /// Validates profile filters, rate unit, and limit before changing state.
  fn validated_profile_limit(profile: &Value) -> Result<f64> {
    for field in ["chargingProfileId", "id", "stackLevel"] {
      if profile.get(field).is_some() {
        required_i64_field(profile, field)?;
      }
    }
    Self::profile_charging_rate_unit(profile)?;
    Self::extract_profile_limit(profile).ok_or_else(|| {
      anyhow!("charging profile must include a finite numeric limit.")
    })
  }

  /// Clears profiles matching the original installation scope and filters.
  pub(in crate::simulator) fn clear_charging_profiles_matching<F>(
    &mut self,
    target: Option<u16>,
    matches_profile: F,
  ) -> ResponseStatus
  where
    F: Fn(&Value) -> bool,
  {
    // Station profiles affect individual connectors, but only an omitted
    // target matches both station and connector profiles.
    let cleared: Vec<_> = self
      .charging_profiles
      .extract_if(.., |_, profile| {
        target.is_none_or(|id| id == profile.target)
          && matches_profile(&profile.payload)
      })
      .map(|(connector, _)| connector)
      .collect();

    if cleared.is_empty() {
      return ResponseStatus::Unknown;
    }

    for connector in cleared {
      let _ = self.set_offered_limit(connector, None);
      let _ = self.apply_charging_profile_state(connector);
    }
    ResponseStatus::Accepted
  }

  /// Returns the stored limit only when no unit conversion is necessary.
  pub(in crate::simulator) fn composite_schedule_limit(
    &self,
    connector: u16,
    requested_unit: Option<ChargingRateUnit>,
  ) -> Option<(f64, ChargingRateUnit)> {
    let limit = self.connectors.get(&connector)?.offered_limit?;
    let profile = self.charging_profiles.get(&connector)?;
    let unit = Self::profile_charging_rate_unit(&profile.payload).ok()?;
    if requested_unit.is_some_and(|requested| requested != unit) {
      return None;
    }
    Some((limit, unit))
  }

  /// Reads the first schedule's rate unit, defaulting to watts when omitted.
  fn profile_charging_rate_unit(profile: &Value) -> Result<ChargingRateUnit> {
    let schedule =
      profile.get("chargingSchedule").map_or(profile, |schedule| {
        schedule
          .as_array()
          .and_then(|items| items.first())
          .unwrap_or(schedule)
      });
    let Some(value) = schedule.get("chargingRateUnit") else {
      // Minimal non-strict profiles retain the historical watt default.
      return Ok(ChargingRateUnit::W);
    };
    value
      .as_str()
      .and_then(ChargingRateUnit::parse)
      .ok_or_else(|| anyhow!("chargingRateUnit must be A or W."))
  }

  /// Extracts the first charging limit value from supported profile shapes.
  pub(in crate::simulator) fn extract_profile_limit(
    profile: &Value,
  ) -> Option<f64> {
    let path = profile
      .get("chargingSchedule")
      .and_then(Value::as_object)
      .and_then(|value| value.get("chargingSchedulePeriod"))
      .and_then(Value::as_array)
      .and_then(|value| value.first())
      .and_then(|value| value.get("limit"));
    if let Some(limit) = path {
      return Self::extract_limit_value(limit);
    }

    let path = profile
      .get("chargingSchedule")
      .and_then(Value::as_array)
      .and_then(|value| value.first())
      .and_then(Value::as_object)
      .and_then(|value| value.get("chargingSchedulePeriod"))
      .and_then(Value::as_array)
      .and_then(|value| value.first())
      .and_then(|value| value.get("limit"));
    if let Some(limit) = path {
      return Self::extract_limit_value(limit);
    }

    let path = profile
      .get("chargingSchedulePeriod")
      .and_then(Value::as_array)
      .and_then(|value| value.first())
      .and_then(|value| value.get("limit"));
    if let Some(limit) = path {
      return Self::extract_limit_value(limit);
    }

    None
  }

  /// Parses a finite charging limit from a JSON number or numeric string.
  pub(in crate::simulator) fn extract_limit_value(
    value: &Value,
  ) -> Option<f64> {
    value
      .as_f64()
      .or_else(|| value.as_str()?.parse().ok())
      .filter(|limit| limit.is_finite())
  }
}
