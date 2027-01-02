//! Implements request behavior shared across OCPP dialects.

use super::super::connector::{AvailabilityScope, OperationalStatus};
use super::super::support::payload_integer;
use super::super::types::{ProfileScope, StoredChargingProfile};
use super::super::{
  ChargingRateUnit, ConnectorPhase, ConnectorState, ConnectorStatus, Engine,
  OcppVersion, PendingContext, ResponseStatus, Result, Value, anyhow,
};
use super::profile::{ProfileError, parse_profile};
use super::request::{AvailabilityRequest, ConnectorTarget};

impl Engine {
  /// Accepts an online stop for a matching transaction.
  pub(super) fn request_remote_stop(
    &mut self,
    connector: Option<u16>,
  ) -> ResponseStatus {
    if self.post_boot_ocpp_requests_allowed()
      && let Some(connector) = connector
      && !self.has_local_only_transaction(connector)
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
    let (targets, scope) = match request.target {
      ConnectorTarget::All => (
        1..=self.config.connectors,
        if self.config.protocol == OcppVersion::V1_6 {
          AvailabilityScope::All
        } else {
          AvailabilityScope::Station
        },
      ),
      ConnectorTarget::One(id, scope) if self.connectors.contains_key(&id) => {
        (id..=id, scope)
      }
      _ => return Ok(ResponseStatus::Rejected),
    };

    // G04 considers service across all EVSEs, including temporary outages.
    // Decide before changing even the first idle EVSE.
    let inoperative = target_status == OperationalStatus::Inoperative;
    let station = matches!(request.target, ConnectorTarget::All);
    let controller = station && scope == AvailabilityScope::All;
    let station_down = (scope == AvailabilityScope::Station).then(|| {
      self
        .connectors
        .iter()
        .all(|(&id, state)| self.service_status(id, state).out_of_service())
    });
    let active = self
      .connectors
      .range(targets.clone())
      .any(|(_, state)| state.transaction.is_some());
    // In 1.6 suspension preserves occupied phases. A station request
    // can schedule a change for an occupied sibling. Without a transaction
    // to schedule against, decline a change that cannot take effect.
    let full = self.status_backlog_full();
    let occupied = |state: &ConnectorState| {
      full
        && scope == AvailabilityScope::All
        && state.phase() != ConnectorPhase::Available
        && state.status() != ConnectorStatus::Reserved
    };
    if !active {
      let blocked = if inoperative {
        full
          && self
            .connectors
            .range(targets.clone())
            .any(|(_, state)| occupied(state) && !state.inoperative_at(scope))
      } else {
        self.connectors.range(targets.clone()).any(|(&id, state)| {
          (full || self.status_trigger_waiting(id))
            && station_down.unwrap_or_else(|| state.inoperative_at(scope))
        }) || (controller
          && (full || self.status_trigger_waiting(0))
          && self.controller.status().out_of_service())
      };
      if blocked {
        return Ok(ResponseStatus::Rejected);
      }
    }
    if station && (!controller || !inoperative) {
      self.station_availability = target_status;
    }
    let mut scheduled = false;
    let mut changed = Vec::new();
    for connector in targets {
      let previous = self.status_for_report(connector)?;
      // A station request can cover a busy sibling. Preserve its
      // response while the idle target finishes its earlier sample.
      let waiting =
        active && !inoperative && self.status_trigger_waiting(connector);
      self.update_service(connector, |state| {
        let down = station_down.unwrap_or_else(|| state.inoperative_at(scope));
        let defer = (state.transaction.is_some() || occupied(state))
          && down != inoperative;
        scheduled |= defer;
        state.request_availability(
          scope,
          target_status,
          defer || (waiting && state.transaction.is_none()),
        );
      })?;
      if self.status_for_report(connector)? != previous {
        changed.push(connector);
      }
      self.report_charging_change(connector, previous)?;
    }

    // A station-wide 2.x request never addresses the 1.6 main controller.
    if controller {
      let previous = self.controller.status();
      let defer = active && previous.out_of_service() != inoperative;
      scheduled |= defer;
      self.controller.admin.request(target_status, defer);
      if self.controller.status() != previous {
        self.enqueue_status_notification(0)?;
      }
    }
    self.reconcile_reservations(self.connected);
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
    if self.reservation_connector(reservation_id).is_some()
      || (requested_connector != 0
        && !self.connectors.contains_key(&requested_connector))
    {
      return Ok(ResponseStatus::Rejected);
    }
    if self.config.protocol == OcppVersion::V1_6 {
      match self.controller.status() {
        ConnectorStatus::Faulted => return Ok(ResponseStatus::Faulted),
        ConnectorStatus::Unavailable => return Ok(ResponseStatus::Unavailable),
        _ => {}
      }
    }
    let targets = if requested_connector == 0 {
      1..=self.config.connectors
    } else {
      requested_connector..=requested_connector
    };
    let mut refusal = None;
    for (&id, state) in self.connectors.range(targets) {
      // A connector can still be occupied after its transaction ends.
      let reason = match self.service_status(id, state) {
        ConnectorStatus::Faulted => ResponseStatus::Faulted,
        ConnectorStatus::Unavailable => ResponseStatus::Unavailable,
        ConnectorStatus::Available
          if state.transaction.is_none() && !self.remote_start_pending(id) =>
        {
          self.update_service(id, |state| state.reserve(reservation_id))?;
          self.enqueue_status_notification(id)?;
          self.emit_snapshot();
          return Ok(ResponseStatus::Accepted);
        }
        _ => ResponseStatus::Occupied,
      };
      // H01 reports a service outage only if it affects every target.
      refusal = Some(match refusal {
        Some(previous) if previous != reason => ResponseStatus::Occupied,
        _ => reason,
      });
    }
    Ok(refusal.unwrap_or(ResponseStatus::Rejected))
  }

  /// Applies shared reservation cancellation semantics.
  pub(in crate::simulator) fn cancel_reservation(
    &mut self,
    reservation_id: i64,
  ) -> Result<ResponseStatus> {
    let Some(connector) = self.reservation_connector(reservation_id) else {
      return Ok(ResponseStatus::Rejected);
    };

    if self.update_service(connector, ConnectorState::release_reservation)? {
      self.enqueue_reservation_release(connector)?;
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

  /// Applies a charging profile and returns the decision used in OCPP 1.6.
  pub(in crate::simulator) fn apply_set_charging_profile(
    &mut self,
    requested_connector: u16,
    profile: &Value,
  ) -> Result<ResponseStatus> {
    self
      .set_charging_profile_with_reason(requested_connector, profile)
      .map(|(status, _)| status)
  }

  /// Checks capabilities before installation and retains the 2.1 reason code.
  pub(super) fn set_charging_profile_with_reason(
    &mut self,
    connector: u16,
    profile: &Value,
  ) -> Result<(ResponseStatus, Option<&'static str>)> {
    match self.apply_supported_profile(connector, profile) {
      Ok(status) => Ok((status, None)),
      Err(ProfileError::Rejected(reason)) => {
        Ok((ResponseStatus::Rejected, Some(reason)))
      }
      Err(ProfileError::Malformed(error)) => Err(error),
    }
  }

  /// Applies a supported transaction profile or replaces a persistent limit.
  fn apply_supported_profile(
    &mut self,
    requested_connector: u16,
    profile: &Value,
  ) -> Result<ResponseStatus, ProfileError> {
    if requested_connector != 0
      && !self.connectors.contains_key(&requested_connector)
    {
      return Ok(ResponseStatus::Rejected);
    }

    let transaction_id = profile.get("transactionId");
    let purpose = profile.get("chargingProfilePurpose");
    let scope = match purpose.and_then(Value::as_str) {
      Some("TxProfile") => {
        let Some(tx) = self
          .connectors
          .get(&requested_connector)
          .and_then(|state| state.transaction.as_ref())
        else {
          return Ok(ResponseStatus::Rejected);
        };
        // A 1.6 CSMS may omit the ID. In 2.x it must identify this EVSE's
        // current transaction, even when schema validation is disabled.
        let matches = match self.config.protocol {
          OcppVersion::V1_6 => transaction_id.is_none_or(|id| {
            tx.v1_6_transaction_id
              .assigned()
              .is_some_and(|current| payload_integer(id) == Some(current))
          }),
          OcppVersion::V2_0_1 | OcppVersion::V2_1 => transaction_id
            .and_then(Value::as_str)
            .is_some_and(|id| tx.transaction_uid.eq_ignore_ascii_case(id)),
        };
        if !matches {
          return Ok(ResponseStatus::Rejected);
        }
        ProfileScope::Transaction
      }
      None if purpose.is_none() => ProfileScope::Default,
      Some("TxDefaultProfile") => ProfileScope::Default,
      Some(value)
        if value == self.config.protocol.station_maximum_purpose() =>
      {
        ProfileScope::StationMaximum
      }
      _ => return Ok(ResponseStatus::Rejected),
    };
    if (scope != ProfileScope::Transaction && transaction_id.is_some())
      || (scope == ProfileScope::StationMaximum && requested_connector != 0)
    {
      return Ok(ResponseStatus::Rejected);
    }
    let profile =
      parse_profile(self.config.protocol, requested_connector, profile, scope)?;
    if scope == ProfileScope::StationMaximum {
      if !self.maximum_is_compatible(&profile) {
        return Ok(ResponseStatus::Rejected);
      }
    } else if self.validate_connector_limit(&profile).is_err()
      || (scope == ProfileScope::Default
        && self.default_scope_conflicts(&profile))
    {
      return Ok(ResponseStatus::Rejected);
    }
    // Both versions can generate reports. Moving a 1.6 profile can
    // also resume a session on its old target.
    if self.status_backlog_full()
      || (self.config.protocol == OcppVersion::V1_6
        && self.unsent_status_triggers.keys().any(|&id| {
          id != 0
            && self.trigger_protected(id)
            && self.connectors[&id].transaction.is_some()
            && (requested_connector == 0
              || requested_connector == id
              || self.governing_profiles(id).any(profile.replacements()))
        }))
    {
      return Ok(ResponseStatus::Rejected);
    }
    self.supersede_pending_profile_v1_6(&profile);
    self.install_profile(profile);
    Ok(ResponseStatus::Accepted)
  }

  /// Resolves all profile fields before authorizing or starting a session.
  pub(in crate::simulator) fn remote_start_profile(
    &self,
    connector: u16,
    profile: Option<&Value>,
  ) -> Result<Option<StoredChargingProfile>> {
    let Some(profile) = profile else {
      return Ok(None);
    };
    if profile.get("transactionId").is_some()
      || profile
        .get("chargingProfilePurpose")
        .is_some_and(|purpose| purpose != "TxProfile")
    {
      return Err(anyhow!(
        "Remote starts require a TxProfile without a transactionId."
      ));
    }
    let profile = parse_profile(
      self.config.protocol,
      connector,
      profile,
      ProfileScope::Transaction,
    )
    .map_err(|error| match error {
      ProfileError::Malformed(error) => error,
      ProfileError::Rejected(reason) => {
        anyhow!("Charging profile rejected ({reason}).")
      }
    })?;
    // Only SetChargingProfile may evict another owner's installation.
    // A remote start can replace its own transaction's override, including
    // a retry after losing the response to the previous remote start.
    if let Some(id) = profile.id
      && self
        .station_max_profile
        .iter()
        .chain(self.connector_profiles(Some(connector)))
        .any(|stored| stored.id == Some(id))
    {
      return Err(anyhow!("Charging profile ID already in use."));
    }
    self.validate_connector_limit(&profile)?;
    Ok(Some(profile))
  }

  /// Checks a connector limit against its protocol and surviving station cap.
  fn validate_connector_limit(
    &self,
    profile: &StoredChargingProfile,
  ) -> Result<()> {
    if self
      .station_max_profile
      .as_ref()
      .is_some_and(|cap| !cap.allows(profile.id, profile.unit))
    {
      return Err(anyhow!(
        "Charging rate unit differs from the station maximum."
      ));
    }
    Ok(())
  }

  /// Checks every profile that can become active under the proposed cap.
  fn maximum_is_compatible(&self, maximum: &StoredChargingProfile) -> bool {
    self
      .connector_profiles(None)
      .all(|profile| maximum.allows(profile.id, profile.unit))
  }

  /// Includes hidden defaults and pending authorizations. Only the live
  /// override on the transaction being rebound can be excluded.
  fn connector_profiles(
    &self,
    replacing_tx: Option<u16>,
  ) -> impl Iterator<Item = &StoredChargingProfile> {
    self
      .default_profiles
      .values()
      .chain(
        self
          .connectors
          .iter()
          .filter(move |(id, _)| Some(**id) != replacing_tx)
          .filter_map(|(_, state)| state.transaction_profile()),
      )
      .chain(
        self
          .outstanding_calls()
          .filter_map(|call| match &call.context {
            PendingContext::RemoteStartAuthorizeV1_6 {
              charging_profile,
              ..
            } => charging_profile.as_ref(),
            _ => None,
          }),
      )
  }

  /// Checks overlapping station and EVSE defaults under K01.FR.52 and .53.
  fn default_scope_conflicts(&self, profile: &StoredChargingProfile) -> bool {
    self.config.protocol != OcppVersion::V1_6
      && self.default_profiles.values().any(|stored| {
        (stored.target == 0) != (profile.target == 0)
          && stored.stack_level == profile.stack_level
          && (profile.id.is_none() || stored.id != profile.id)
      })
  }

  /// Installs a validated profile after any required transaction is created.
  /// An older authorization completing here must leave newer requests alone.
  pub(in crate::simulator) fn install_profile(
    &mut self,
    profile: StoredChargingProfile,
  ) {
    let connector = profile.target;
    let scope = profile.scope;
    self.update_charging_limits(profile.replacements(), |station| {
      if let Some(id) = profile.id {
        station.remove_profiles_matching(|existing| existing.id == Some(id));
      }
      match scope {
        ProfileScope::StationMaximum => {
          station.station_max_profile = Some(profile);
        }
        ProfileScope::Default => {
          station.default_profiles.insert(connector, profile);
        }
        ProfileScope::Transaction => {
          let tx = station
            .connectors
            .get_mut(&connector)
            .and_then(|state| state.transaction.as_mut())
            .expect("validated transaction");
          tx.charging_profile = Some(profile);
        }
      }
    });
  }

  /// Clears matching station, default, and transaction profiles.
  pub(in crate::simulator) fn clear_charging_profiles_matching(
    &mut self,
    target: Option<u16>,
    matches_profile: impl Fn(&StoredChargingProfile) -> bool,
  ) -> ResponseStatus {
    let matches = |profile: &StoredChargingProfile| {
      target.is_none_or(|id| id == profile.target) && matches_profile(profile)
    };
    let cleared = self.update_charging_limits(matches, |station| {
      let pending = station.clear_pending_profiles_v1_6(matches);
      station.remove_profiles_matching(matches) || pending
    });
    if cleared {
      ResponseStatus::Accepted
    } else {
      ResponseStatus::Unknown
    }
  }

  /// Removes matching profiles from all scopes before recalculating limits.
  fn remove_profiles_matching(
    &mut self,
    matches: impl Fn(&StoredChargingProfile) -> bool,
  ) -> bool {
    let remove = |profile: &mut StoredChargingProfile| matches(profile);
    let mut cleared = self.station_max_profile.take_if(remove).is_some();
    let previous = self.default_profiles.len();
    self.default_profiles.retain(|_, profile| !matches(profile));
    cleared |= self.default_profiles.len() != previous;
    for state in self.connectors.values_mut() {
      let temporary = state
        .transaction
        .as_mut()
        .and_then(|tx| tx.charging_profile.take_if(remove));
      cleared |= temporary.is_some();
    }
    cleared
  }

  /// Reports active connector transitions after the entire change is applied.
  pub(in crate::simulator) fn update_charging_limits<T>(
    &mut self,
    touches: impl Fn(&StoredChargingProfile) -> bool,
    edit: impl FnOnce(&mut Self) -> T,
  ) -> T {
    // A local override can leave the phase out of sync with the schedule.
    // Reapply an edited governing profile even if its replacement has the
    // same limit. Edits to hidden defaults leave the active phase alone.
    let affected =
      |station: &Self, id| station.governing_profiles(id).any(&touches);
    let previous: Vec<_> = self
      .connectors
      .iter()
      .filter(|(_, state)| state.transaction.is_some())
      .map(|(&id, _)| {
        (id, self.connector_schedule_limit(id), affected(self, id))
      })
      .collect();
    let result = edit(self);
    let mut phase_changed = false;
    for (id, old, was_affected) in previous {
      if was_affected
        || affected(self, id)
        || self.connector_schedule_limit(id) != old
      {
        phase_changed |= self
          .apply_charging_profile_state(id)
          .expect("active connector is retained");
      }
    }
    // A disconnected profile switch publishes once all settings are applied.
    if phase_changed && self.connected {
      self.emit_snapshot();
    }
    result
  }

  /// Returns the profiles currently governing this connector's limit.
  fn governing_profiles(
    &self,
    connector: u16,
  ) -> impl Iterator<Item = &StoredChargingProfile> {
    self
      .station_max_profile
      .iter()
      .chain(self.connector_profile(connector))
  }

  /// Resolves a transaction override or the highest applicable default.
  pub(in crate::simulator) fn connector_profile(
    &self,
    connector: u16,
  ) -> Option<&StoredChargingProfile> {
    self
      .connectors
      .get(&connector)?
      .transaction_profile()
      .or_else(|| {
        // The connector-specific default wins a 1.6 tie. OCPP 2.x rejects
        // equal levels across scopes when installing distinct defaults.
        [0, connector]
          .into_iter()
          .filter_map(|id| self.default_profiles.get(&id))
          .max_by_key(|profile| profile.stack_level)
      })
  }

  /// Selects the grid or connector schedule in its native unit.
  pub(in crate::simulator) fn composite_schedule_limit(
    &self,
    connector: u16,
    requested_unit: Option<ChargingRateUnit>,
  ) -> Option<(f64, ChargingRateUnit)> {
    let (limit, unit) = if connector == 0 {
      self.grid_schedule_limit()?
    } else {
      self.connector_schedule_limit(connector)?
    };
    requested_unit
      .is_none_or(|requested| requested == unit)
      .then_some((limit, unit))
  }

  /// Sums the effective allocations, including defaults on idle connectors.
  fn grid_schedule_limit(&self) -> Option<(f64, ChargingRateUnit)> {
    let mut unit = None;
    let mut total = 0.0;
    let mut tenths = 0.0;
    for &id in self.connectors.keys() {
      let (limit, connector_unit) = self.connector_schedule_limit(id)?;
      // A nonpositive legacy limit suspends the EVSE. No energy is
      // exported to offset the allocation to another connector.
      let limit = limit.max(0.0);
      if unit
        .replace(connector_unit)
        .is_some_and(|old| old != connector_unit)
      {
        return None;
      }
      // Sum whole tenths exactly, including station shares in 2.1.
      // Preserve finer 2.1 limits that cannot round-trip through tenths.
      let scaled = whole_tenths(limit);
      if (scaled / 10.0).total_cmp(&limit).is_eq() {
        tenths += scaled;
      } else {
        total += limit;
      }
    }
    total += tenths / 10.0;
    if let Some(cap) = &self.station_max_profile {
      total = total.min(self.wire_charging_limit(cap));
    }
    Some((total, unit?))
  }

  /// Combines the connector limit with its reserved share of the maximum.
  fn connector_schedule_limit(
    &self,
    connector: u16,
  ) -> Option<(f64, ChargingRateUnit)> {
    if !self.connectors.contains_key(&connector) {
      return None;
    }
    self.capped_limit(self.connector_profile(connector), self.config.connectors)
  }

  /// Applies the station share to an installed or proposed connector limit.
  fn capped_limit(
    &self,
    profile: Option<&StoredChargingProfile>,
    connectors: u16,
  ) -> Option<(f64, ChargingRateUnit)> {
    let local =
      profile.map(|profile| (self.wire_charging_limit(profile), profile.unit));
    if let Some(cap) = &self.station_max_profile {
      let count = f64::from(connectors);
      // Divide in whole tenths so 0.3 split three ways yields 0.1.
      let share = (whole_tenths(cap.limit) / count).floor() / 10.0;
      Some((local.map_or(share, |(limit, _)| limit.min(share)), cap.unit))
    } else {
      local
    }
  }

  /// Predicts a charging report before installing a limit or resizing.
  fn limit_changes_charging(
    &self,
    state: &ConnectorState,
    limit: Option<(f64, ChargingRateUnit)>,
  ) -> bool {
    let mut proposed = state.clone();
    proposed.apply_limit(self.phase_for_limit(limit))
      && proposed.charging_change_target(state.status()).is_some()
  }

  /// A remote profile can replace only its own transaction's override.
  pub(super) fn replacement_changes_charging(
    &self,
    state: &ConnectorState,
    profile: &StoredChargingProfile,
  ) -> bool {
    let limit = self.capped_limit(Some(profile), self.config.connectors);
    self.limit_changes_charging(state, limit)
  }

  /// Checks the effect of redistributing a station maximum. Resizing
  /// reapplies only allocations that change, preserving local overrides.
  pub(in crate::simulator) fn resize_changes_charging(
    &self,
    count: u16,
  ) -> bool {
    self.station_max_profile.is_some()
      && self.connectors.iter().any(|(&id, state)| {
        if state.transaction.is_none() {
          return false;
        }
        let profile = self.connector_profile(id);
        let next = self.capped_limit(profile, count);
        next != self.capped_limit(profile, self.config.connectors)
          && self.limit_changes_charging(state, next)
      })
  }

  /// Rounds down to the active protocol's precision without changing the
  /// stored profile.
  fn wire_charging_limit(&self, profile: &StoredChargingProfile) -> f64 {
    if self.config.protocol == OcppVersion::V2_1 {
      // A retained negative legacy limit represents suspended charging.
      return profile.limit.max(0.0);
    }
    whole_tenths(profile.limit) / 10.0
  }
}

/// Floors a validated charging limit to whole tenths.
fn whole_tenths(limit: f64) -> f64 {
  let tenths = (limit * 10.0).floor();
  // Scaling can round up across a cutoff, e.g. the float just below 1.8.
  if tenths / 10.0 > limit {
    tenths - 1.0
  } else {
    tenths
  }
}
