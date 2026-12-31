//! Handles requests using OCPP 1.6 configuration and connector conventions.

use super::super::payloads::{
  ChargingSchedulePeriod, ChargingScheduleV1_6, ConfigurationKeyEntry,
  DataTransferResponse, GetCompositeScheduleV1_6Response,
  GetConfigurationV1_6Response, GetDiagnosticsV1_6Response, to_value,
};
use super::super::types::StoredChargingProfile;
use super::super::{
  ChargingRateUnit, ConfigurationKey, ConfigurationOrigin, Engine, LogLevel,
  PendingContext, ResponseStatus, Result, Value, anyhow, now_timestamp,
  required_integer_field, required_string_field,
};
use super::request::{
  AvailabilityRequest, CancelReservationRequest,
  ClearChargingProfileCriteriaV1_6, CompositeScheduleRequestV1_6,
  DataTransferRequestV1_6, ReserveNowRequestV1_6, SendLocalListRequestV1_6,
  SetChargingProfileRequestV1_6, UnlockConnectorRequestV1_6,
};
use crate::sensitive::redact_transfer_location;

impl Engine {
  /// Builds `GetConfiguration.conf` data for OCPP 1.6.
  pub(in crate::simulator) fn configuration_response_v1_6(
    &self,
    payload: &Value,
  ) -> GetConfigurationV1_6Response<'_> {
    let requested_keys: Option<Vec<String>> =
      payload.get("key").and_then(Value::as_array).map(|items| {
        items
          .iter()
          .filter_map(Value::as_str)
          .map(ToOwned::to_owned)
          .collect()
      });

    let mut configuration_key = Vec::new();
    let mut unknown_key = Vec::new();

    if let Some(keys) = requested_keys.filter(|keys| !keys.is_empty()) {
      for key in keys {
        if let Some(config_key) = ConfigurationKey::parse(&key)
          && let Some(entry) = self.configuration.get(&config_key)
        {
          configuration_key.push(ConfigurationKeyEntry {
            key: config_key.as_str(),
            readonly: entry.read_only,
            value: configuration_value(config_key, &entry.value),
          });
        } else {
          unknown_key.push(key);
        }
      }
      return GetConfigurationV1_6Response {
        configuration_key,
        unknown_key,
      };
    }

    for (key, entry) in &self.configuration {
      configuration_key.push(ConfigurationKeyEntry {
        key: key.as_str(),
        readonly: entry.read_only,
        value: configuration_value(*key, &entry.value),
      });
    }
    GetConfigurationV1_6Response {
      configuration_key,
      unknown_key,
    }
  }

  /// Applies `ChangeConfiguration.req` semantics for OCPP 1.6.
  pub(in crate::simulator) fn change_configuration_v1_6(
    &mut self,
    payload: &Value,
  ) -> Result<ResponseStatus> {
    let key = required_string_field(payload, "key")?;
    let value = required_string_field(payload, "value")?;
    let Some(configuration_key) = ConfigurationKey::parse(key) else {
      return Ok(ResponseStatus::NotSupported);
    };
    Ok(self.set_configuration_value(
      configuration_key,
      value,
      ConfigurationOrigin::Csms,
    ))
  }

  /// Applies `ChangeAvailability.req` for one or all connectors in OCPP 1.6.
  pub(in crate::simulator) fn change_availability_v1_6(
    &mut self,
    payload: &Value,
  ) -> Result<ResponseStatus> {
    self.apply_change_availability(AvailabilityRequest::parse_v1_6(payload)?)
  }

  /// Handles `DataTransfer.req` response logic for OCPP 1.6.
  pub(in crate::simulator) fn data_transfer_v1_6(
    payload: &Value,
  ) -> Result<Value> {
    let request = DataTransferRequestV1_6::parse(payload)?;
    let data = request.data.map(Value::String);
    Ok(to_value(&DataTransferResponse {
      status: ResponseStatus::Accepted.as_str(),
      data,
    }))
  }

  /// Handles `GetDiagnostics.req` by logging and returning a fake filename.
  pub(in crate::simulator) fn get_diagnostics_v1_6(
    &mut self,
    payload: &Value,
  ) -> Result<Value> {
    let location = payload
      .get("location")
      .and_then(Value::as_str)
      .ok_or_else(|| anyhow!("location is required."))?;
    self.log(
      LogLevel::Info,
      format!(
        "Received GetDiagnostics request for {}",
        redact_transfer_location(location)
      ),
    );
    if !self.supports_file_transfer_location(location)
      || !self.enqueue_upload_progress(None)
    {
      return Ok(to_value(&GetDiagnosticsV1_6Response { file_name: None }));
    }
    let filename = self.upload_filename("diagnostics-", ".log");
    Ok(to_value(&GetDiagnosticsV1_6Response {
      file_name: Some(&filename),
    }))
  }

  /// Handles `ReserveNow.req` and updates local reservation state.
  pub(in crate::simulator) fn reserve_now_v1_6(
    &mut self,
    payload: &Value,
  ) -> Result<ResponseStatus> {
    let request = ReserveNowRequestV1_6::parse(payload)?;
    self.reserve_connector(request.connector, request.reservation_id)
  }

  /// Handles `CancelReservation.req` and updates connector state.
  pub(in crate::simulator) fn cancel_reservation_v1_6(
    &mut self,
    payload: &Value,
  ) -> Result<ResponseStatus> {
    let request = CancelReservationRequest::parse_v1_6(payload)?;
    self.cancel_reservation(request.reservation_id)
  }

  /// Handles `UnlockConnector.req` with a transaction-state based response.
  pub(in crate::simulator) fn unlock_connector_v1_6(
    &self,
    payload: &Value,
  ) -> Result<ResponseStatus> {
    let request = UnlockConnectorRequestV1_6::parse(payload)?;
    let Some(state) = self.connectors.get(&request.connector) else {
      return Ok(ResponseStatus::NotSupported);
    };
    if state.transaction.is_some() {
      Ok(ResponseStatus::UnlockFailed)
    } else {
      Ok(ResponseStatus::Unlocked)
    }
  }

  /// Handles `SendLocalList.req` by storing the new local list version.
  pub(in crate::simulator) fn send_local_list_v1_6(
    &mut self,
    payload: &Value,
  ) -> Result<ResponseStatus> {
    let request = SendLocalListRequestV1_6::parse(payload)?;
    Ok(self.apply_local_list_version(request.list_version))
  }

  /// Handles `SetChargingProfile.req` and applies profile-derived limits.
  pub(in crate::simulator) fn set_charging_profile_v1_6(
    &mut self,
    payload: &Value,
  ) -> Result<ResponseStatus> {
    let request = SetChargingProfileRequestV1_6::parse(payload)?;
    self.apply_set_charging_profile(request.connector, &request.profile)
  }

  /// A new installation supersedes the same ID on earlier remote starts.
  pub(super) fn supersede_pending_profile_v1_6(
    &mut self,
    profile: &StoredChargingProfile,
  ) {
    if let Some(id) = profile.id {
      self.clear_pending_profiles_v1_6(|stored| stored.id == Some(id));
    }
  }

  /// Clears pending limits while keeping the authorization and connector hold.
  pub(super) fn clear_pending_profiles_v1_6(
    &mut self,
    matches: impl Fn(&StoredChargingProfile) -> bool,
  ) -> bool {
    if self.config.protocol != crate::OcppVersion::V1_6 {
      return false;
    }
    let calls = self.pending.iter_mut().map(|pending| &mut pending.call);
    let mut cleared = false;
    for call in calls.chain(&mut self.queue) {
      if let PendingContext::RemoteStartAuthorizeV1_6 {
        charging_profile, ..
      } = &mut call.context
        && charging_profile.as_ref().is_some_and(&matches)
      {
        *charging_profile = None;
        cleared = true;
      }
    }
    cleared
  }

  /// Handles `ClearChargingProfile.req` for matching connector/profile data.
  pub(in crate::simulator) fn clear_charging_profile_v1_6(
    &mut self,
    payload: &Value,
  ) -> Result<ResponseStatus> {
    // OCPP 1.6 errata 3.26 gives an explicit ID precedence over all filters.
    if payload.get("id").is_some() {
      let id = required_integer_field(payload, "id")?;
      return Ok(self.clear_charging_profiles_matching(None, |profile| {
        profile.id == Some(id)
      }));
    }

    let criteria = ClearChargingProfileCriteriaV1_6::parse(payload)?;
    Ok(
      self.clear_charging_profiles_matching(criteria.connector, |profile| {
        profile.matches_criteria(
          crate::OcppVersion::V1_6,
          criteria.purpose.as_deref(),
          criteria.stack_level,
        )
      }),
    )
  }

  /// Handles `GetCompositeSchedule.req` for OCPP 1.6.
  pub(in crate::simulator) fn get_composite_schedule_v1_6(
    &self,
    payload: &Value,
  ) -> Result<Value> {
    let request = CompositeScheduleRequestV1_6::parse(payload)?;
    let charging_rate_unit = request
      .charging_rate_unit
      .as_deref()
      .map(|value| {
        ChargingRateUnit::parse(value)
          .ok_or_else(|| anyhow!("chargingRateUnit must be A or W."))
      })
      .transpose()?;
    let Some((limit, charging_rate_unit)) =
      self.composite_schedule_limit(request.connector, charging_rate_unit)
    else {
      return Ok(to_value(&GetCompositeScheduleV1_6Response {
        status: ResponseStatus::Rejected.as_str(),
        connector_id: None,
        schedule_start: None,
        charging_schedule: None,
      }));
    };
    let timestamp = now_timestamp();

    Ok(to_value(&GetCompositeScheduleV1_6Response {
      status: ResponseStatus::Accepted.as_str(),
      connector_id: Some(request.connector),
      schedule_start: Some(&timestamp),
      charging_schedule: Some(ChargingScheduleV1_6 {
        duration: request.duration,
        charging_rate_unit: charging_rate_unit.as_str(),
        charging_schedule_period: vec![ChargingSchedulePeriod {
          start_period: 0,
          limit,
        }],
      }),
    }))
  }
}

/// Omits password values from configuration replies while retaining their keys.
fn configuration_value(key: ConfigurationKey, value: &str) -> Option<&str> {
  if matches!(
    key,
    ConfigurationKey::AuthorizationKey | ConfigurationKey::BasicAuthPassword
  ) {
    None
  } else {
    Some(value)
  }
}
