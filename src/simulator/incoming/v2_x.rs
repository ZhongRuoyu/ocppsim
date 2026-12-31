//! Handles OCPP 2.x requests, including device model variables.

use super::super::payloads::{
  ChargingSchedulePeriod, CompositeSchedule_V2_X, DataTransferResponse,
  GetCompositeSchedule_V2_X_Response, GetLog_V2_X_Response,
  GetVariables_V2_X_Response, SetVariables_V2_X_Response, StatusPayload,
  VariableResult_V2_X, to_value,
};
use super::super::{
  ChargingRateUnit, ConfigurationKey, ConfigurationOrigin, Engine, LogLevel,
  ResponseStatus, Result, Value, VariableAttributeType, anyhow, now_timestamp,
  required_integer_field,
};
use super::request::{
  AvailabilityRequest, CancelReservationRequest,
  ClearChargingProfileRequest_V2_X, CompositeScheduleRequest_V2_X,
  DataTransferRequest_V2_X, ReserveNowRequest_V2_X, SendLocalListRequest_V2_X,
  SetChargingProfileRequest_V2_X, UnlockConnectorRequest_V2_X,
  UpdateFirmwareRequest_V2_X, optional_string_field,
};
use crate::sensitive::redact_transfer_location;

impl Engine {
  /// Handles `ChangeAvailability.req` for OCPP 2.x.
  pub(in crate::simulator) fn change_availability_v2_x(
    &mut self,
    payload: &Value,
  ) -> Result<ResponseStatus> {
    self.apply_change_availability(AvailabilityRequest::parse_v2_x(payload)?)
  }

  /// Handles `DataTransfer.req` response logic for OCPP 2.x.
  pub(in crate::simulator) fn data_transfer_v2_x(
    payload: &Value,
  ) -> Result<Value> {
    let request = DataTransferRequest_V2_X::parse(payload)?;
    Ok(to_value(&DataTransferResponse {
      status: ResponseStatus::Accepted.as_str(),
      data: request.data,
    }))
  }

  /// Handles `GetLog.req` by logging and returning a synthetic filename.
  pub(in crate::simulator) fn get_log_v2_x(
    &mut self,
    payload: &Value,
  ) -> Result<Value> {
    let request_id = required_integer_field::<i32>(payload, "requestId")?;
    let location = payload
      .get("log")
      .and_then(Value::as_object)
      .and_then(|log| log.get("remoteLocation"))
      .and_then(Value::as_str)
      .ok_or_else(|| anyhow!("log.remoteLocation is required."))?;
    self.log(
      LogLevel::Info,
      format!(
        "Received GetLog request for {}",
        redact_transfer_location(location)
      ),
    );
    if !self.supports_file_transfer_location(location)
      || !self.enqueue_upload_progress(Some(request_id.into()))
    {
      return Ok(to_value(&GetLog_V2_X_Response {
        status: ResponseStatus::Rejected.as_str(),
        filename: None,
      }));
    }
    let filename = self.upload_filename("log-", ".txt");
    Ok(to_value(&GetLog_V2_X_Response {
      status: ResponseStatus::Accepted.as_str(),
      filename: Some(&filename),
    }))
  }

  /// Handles `GetVariables.req` for configuration-backed variables.
  pub(in crate::simulator) fn get_variables_v2_x(
    &self,
    payload: &Value,
  ) -> Result<Value> {
    let entries = payload
      .get("getVariableData")
      .and_then(Value::as_array)
      .ok_or_else(|| anyhow!("getVariableData is required."))?;
    if entries.is_empty() {
      return Err(anyhow!("getVariableData must not be empty."));
    }
    let mut results = Vec::with_capacity(entries.len());

    for entry in entries {
      let (key, mut result) = self.resolve_variable(entry)?;
      if let Some(key) = key {
        if key.is_sensitive() {
          result.attribute_status = ResponseStatus::Rejected.as_str();
        } else {
          result.attribute_value = Some(self.configuration[&key].value.clone());
        }
      }
      results.push(result);
    }

    Ok(to_value(&GetVariables_V2_X_Response {
      get_variable_result: results,
    }))
  }

  /// Handles `SetVariables.req` for writable configuration-backed variables.
  pub(in crate::simulator) fn set_variables_v2_x(
    &mut self,
    payload: &Value,
  ) -> Result<Value> {
    let entries = payload
      .get("setVariableData")
      .and_then(Value::as_array)
      .ok_or_else(|| anyhow!("setVariableData is required."))?;
    if entries.is_empty() {
      return Err(anyhow!("setVariableData must not be empty."));
    }
    // Validate every entry before applying writes that can restart transport
    // or heartbeat tasks. A malformed batch must leave configuration intact.
    let mut writes = Vec::with_capacity(entries.len());
    for entry in entries {
      let (key, result) = self.resolve_variable(entry)?;
      let value = entry
        .get("attributeValue")
        .and_then(Value::as_str)
        .ok_or_else(|| {
          anyhow!("setVariableData.attributeValue is required.")
        })?;
      writes.push((key, value, result));
    }
    let mut results = Vec::with_capacity(writes.len());
    for (key, value, mut result) in writes {
      if let Some(key) = key {
        result.attribute_status = self
          .set_configuration_value(key, value, ConfigurationOrigin::Csms)
          .as_str();
      }
      results.push(result);
    }

    Ok(to_value(&SetVariables_V2_X_Response {
      set_variable_result: results,
    }))
  }

  /// Handles `SendLocalList.req` by storing `versionNumber`.
  pub(in crate::simulator) fn send_local_list_v2_x(
    &mut self,
    payload: &Value,
  ) -> Result<ResponseStatus> {
    let request = SendLocalListRequest_V2_X::parse(payload)?;
    Ok(self.apply_local_list_version(request.version_number))
  }

  /// Handles `UnlockConnector.req` for OCPP 2.x connector addressing.
  pub(in crate::simulator) fn unlock_connector_v2_x(
    &self,
    payload: &Value,
  ) -> Result<ResponseStatus> {
    let request = UnlockConnectorRequest_V2_X::parse(payload)?;
    if request.connector_id != 1 {
      return Ok(ResponseStatus::UnknownConnector);
    }
    let Some(state) = self.connectors.get(&request.evse_id) else {
      return Ok(ResponseStatus::UnknownConnector);
    };
    if state.transaction.is_some() {
      Ok(ResponseStatus::OngoingAuthorizedTransaction)
    } else {
      Ok(ResponseStatus::Unlocked)
    }
  }

  /// Handles `UpdateFirmware.req`.
  pub(in crate::simulator) fn update_firmware_v2_x(
    &mut self,
    payload: &Value,
  ) -> Result<ResponseStatus> {
    let request = UpdateFirmwareRequest_V2_X::parse(payload)?;
    let firmware = &payload["firmware"];
    let location = firmware
      .get("location")
      .and_then(Value::as_str)
      .ok_or_else(|| anyhow!("firmware.location is required."))?;
    Ok(self.simulate_firmware_update(
      request.request_id,
      location,
      firmware.get("signingCertificate").and_then(Value::as_str),
      firmware.get("signature").and_then(Value::as_str),
    ))
  }

  /// Handles `ReserveNow.req` by translating to shared reservation logic.
  pub(in crate::simulator) fn reserve_now_v2_x(
    &mut self,
    payload: &Value,
  ) -> Result<ResponseStatus> {
    let request = ReserveNowRequest_V2_X::parse(payload)?;
    // Only an omitted EVSE requests automatic selection in OCPP 2.x.
    if request.connector == Some(0) {
      return Ok(ResponseStatus::Rejected);
    }
    self
      .reserve_connector(request.connector.unwrap_or(0), request.reservation_id)
  }

  /// Handles `CancelReservation.req` by translating to shared logic.
  pub(in crate::simulator) fn cancel_reservation_v2_x(
    &mut self,
    payload: &Value,
  ) -> Result<ResponseStatus> {
    let request = CancelReservationRequest::parse_v2_x(payload)?;
    self.cancel_reservation(request.reservation_id)
  }

  /// Rejects unsupported capabilities before applying profile-derived limits.
  pub(in crate::simulator) fn set_charging_profile_v2_x(
    &mut self,
    payload: &Value,
  ) -> Result<Value> {
    let request = SetChargingProfileRequest_V2_X::parse(payload)?;
    let (status, reason) = self
      .set_charging_profile_with_reason(request.connector, &request.profile)?;
    let mut response = to_value(&StatusPayload {
      status: status.as_str(),
    });
    if let Some(reason) = reason {
      response["statusInfo"] = serde_json::json!({"reasonCode": reason});
    }
    Ok(response)
  }

  /// Handles `ClearChargingProfile.req` for matching connector/profile data.
  pub(in crate::simulator) fn clear_charging_profile_v2_x(
    &mut self,
    payload: &Value,
  ) -> Result<ResponseStatus> {
    let request = ClearChargingProfileRequest_V2_X::parse(payload)?;
    let connector = request.criteria.as_ref().and_then(|item| item.connector);
    let profile_id = request.profile_id;
    let purpose = request
      .criteria
      .as_ref()
      .and_then(|item| item.purpose.as_deref());
    let stack_level =
      request.criteria.as_ref().and_then(|item| item.stack_level);

    let protocol = self.config.protocol;
    Ok(self.clear_charging_profiles_matching(connector, |profile| {
      profile_id.is_none_or(|value| profile.id == Some(value))
        && profile.matches_criteria(protocol, purpose, stack_level)
    }))
  }

  /// Handles `GetCompositeSchedule.req` for OCPP 2.x.
  pub(in crate::simulator) fn get_composite_schedule_v2_x(
    &self,
    payload: &Value,
  ) -> Result<Value> {
    let request = CompositeScheduleRequest_V2_X::parse(payload)?;
    let requested_unit = request
      .charging_rate_unit
      .as_deref()
      .map(|value| {
        ChargingRateUnit::parse(value)
          .ok_or_else(|| anyhow!("chargingRateUnit must be A or W."))
      })
      .transpose()?;
    let Some((limit, unit)) =
      self.composite_schedule_limit(request.connector, requested_unit)
    else {
      return Ok(to_value(&GetCompositeSchedule_V2_X_Response {
        status: ResponseStatus::Rejected.as_str(),
        schedule: None,
      }));
    };
    let timestamp = now_timestamp();

    Ok(to_value(&GetCompositeSchedule_V2_X_Response {
      status: ResponseStatus::Accepted.as_str(),
      schedule: Some(CompositeSchedule_V2_X {
        evse_id: request.connector,
        duration: request.duration,
        schedule_start: &timestamp,
        charging_rate_unit: unit.as_str(),
        charging_schedule_period: vec![ChargingSchedulePeriod {
          start_period: 0,
          limit,
        }],
      }),
    }))
  }

  /// Resolves a complete device model address for both reads and writes.
  /// Unsupported addresses get per-entry results. Malformed descriptors
  /// fail the request before any configuration change.
  fn resolve_variable(
    &self,
    entry: &Value,
  ) -> Result<(Option<ConfigurationKey>, VariableResult_V2_X)> {
    let component = default_instance_name(entry, "component")?;
    let variable = default_instance_name(entry, "variable")?;
    check_descriptor_fields(
      &entry["component"],
      &["name", "instance", "evse"],
    )?;
    check_descriptor_fields(&entry["variable"], &["name", "instance"])?;
    let attribute = optional_string_field(entry, "attributeType")?
      .as_deref()
      .map_or(
        Some(VariableAttributeType::Actual),
        VariableAttributeType::parse,
      )
      .ok_or_else(|| anyhow!("Invalid attributeType."))?;
    let communication_controller = self.config.protocol
      == crate::OcppVersion::V2_0_1
      && component
        .is_some_and(|name| name.eq_ignore_ascii_case("OCPPCommCtrlr"));
    let key = variable
      .and_then(ConfigurationKey::parse_variable_name)
      .filter(|key| match key {
        ConfigurationKey::OfflineThreshold => communication_controller,
        _ => !communication_controller,
      })
      .filter(|key| self.configuration.contains_key(key));
    let status = if entry["component"].get("evse").is_some()
      || !(communication_controller
        || component.is_some_and(is_supported_variable_component))
    {
      ResponseStatus::UnknownComponent
    } else if key.is_none() {
      ResponseStatus::UnknownVariable
    } else if matches!(
      attribute,
      VariableAttributeType::MinSet | VariableAttributeType::MaxSet
    ) {
      ResponseStatus::NotSupportedAttributeType
    } else {
      ResponseStatus::Accepted
    };
    let mut result = VariableResult_V2_X::from_entry(entry, status.as_str())?;
    if let Some(evse) = result.component.get_mut("evse") {
      check_descriptor_fields(evse, &["id", "connectorId"])?;
      // Echo protocol selectors in integer notation. Leave customData alone.
      for field in ["id", "connectorId"] {
        if field == "id" || evse.get(field).is_some() {
          let id = required_integer_field::<i32>(evse, field)?;
          evse[field] = u32::try_from(id)?.into();
        }
      }
    }
    Ok((key.filter(|_| status == ResponseStatus::Accepted), result))
  }
}

/// Checks the descriptor fields echoed in variable responses.
/// Only `customData` allows arbitrary vendor fields.
fn check_descriptor_fields(value: &Value, fields: &[&str]) -> Result<()> {
  let object = value
    .as_object()
    .ok_or_else(|| anyhow!("Expected a descriptor."))?;
  for (key, item) in object {
    if key == "customData" {
      if item["vendorId"]
        .as_str()
        .is_none_or(|id| id.chars().count() > 255)
      {
        return Err(anyhow!("Invalid descriptor customData.vendorId."));
      }
    } else if !fields.contains(&key.as_str()) {
      return Err(anyhow!("Unknown variable descriptor field."));
    }
  }
  Ok(())
}

/// Returns the component or variable name for the default instance.
/// An omitted or empty instance selects that default.
fn default_instance_name<'a>(
  entry: &'a Value,
  field: &str,
) -> Result<Option<&'a str>> {
  let descriptor = &entry[field];
  let name = descriptor["name"]
    .as_str()
    .ok_or_else(|| anyhow!("{field}.name is required."))?;
  let instance = optional_string_field(descriptor, "instance")?;
  // Both responses echo even unsupported addresses. Reject malformed
  // selectors before a valid sibling in the same batch can take effect.
  if name.chars().count() > 50
    || instance.as_ref().is_some_and(|id| id.chars().count() > 50)
  {
    return Err(anyhow!(
      "{field} name and instance must fit in 50 characters."
    ));
  }
  Ok(instance.is_none_or(|name| name.is_empty()).then_some(name))
}

/// Recognizes station and security controller component aliases.
fn is_supported_variable_component(component: &str) -> bool {
  ["ChargingStation", "SecurityCtrl", "SecurityCtrlr"]
    .iter()
    .any(|name| component.eq_ignore_ascii_case(name))
}
