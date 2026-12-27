//! Handles OCPP 2.x requests, including device model variables.

use super::super::payloads::{
  ChargingSchedulePeriod, CompositeSchedule_V2_X, DataTransferResponse,
  GetCompositeSchedule_V2_X_Response, GetLog_V2_X_Response,
  GetVariables_V2_X_Response, SetVariables_V2_X_Response, VariableResult_V2_X,
  to_value,
};
use super::super::support::payload_integer;
use super::super::{
  ChargingRateUnit, ConfigurationOrigin, Engine, LogLevel, ResponseStatus,
  Result, Value, VariableAttributeType, anyhow, normalize_identifier,
  now_timestamp,
};
use super::request::{
  AvailabilityRequest, CancelReservationRequest,
  ClearChargingProfileRequest_V2_X, CompositeScheduleRequest_V2_X,
  DataTransferRequest_V2_X, ReserveNowRequest_V2_X, SendLocalListRequest_V2_X,
  SetChargingProfileRequest_V2_X, UnlockConnectorRequest_V2_X,
  UpdateFirmwareRequest_V2_X,
};
use crate::sensitive::redact_url_secrets;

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
    let request_id = payload
      .get("requestId")
      .and_then(payload_integer)
      .ok_or_else(|| anyhow!("requestId is required."))?;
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
        redact_url_secrets(location)
      ),
    );
    if !self.supports_file_transfer_location(location) {
      return Ok(to_value(&GetLog_V2_X_Response {
        status: ResponseStatus::Rejected.as_str(),
        filename: None,
      }));
    }
    self.enqueue_log_status_notification(
      ResponseStatus::Uploading.as_str(),
      Some(request_id),
    );
    self.enqueue_log_status_notification(
      ResponseStatus::Uploaded.as_str(),
      Some(request_id),
    );
    let cp_id = self.config.cp_id.as_deref().unwrap_or("unknown");
    let filename = format!("log-{cp_id}.txt");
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
      results.push(self.get_variable_result_v2_x(entry)?);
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
    let entries = entries
      .iter()
      .map(SetVariableEntry::parse)
      .collect::<Result<Vec<_>>>()?;
    let results = entries
      .into_iter()
      .map(|entry| self.set_variable_result_v2_x(entry))
      .collect();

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
    let location = payload
      .get("firmware")
      .and_then(Value::as_object)
      .and_then(|item| item.get("location"))
      .and_then(Value::as_str)
      .ok_or_else(|| anyhow!("firmware.location is required."))?;
    let firmware = payload
      .get("firmware")
      .ok_or_else(|| anyhow!("firmware is required."))?;
    self.log(
      LogLevel::Info,
      format!(
        "Received UpdateFirmware request from {}",
        redact_url_secrets(location)
      ),
    );
    self.secure_update_firmware_v2_x(request.request_id, firmware)
  }

  /// Handles `ReserveNow.req` by translating to shared reservation logic.
  pub(in crate::simulator) fn reserve_now_v2_x(
    &mut self,
    payload: &Value,
  ) -> Result<ResponseStatus> {
    let request = ReserveNowRequest_V2_X::parse(payload)?;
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

  /// Handles `SetChargingProfile.req` and applies profile-derived limits.
  pub(in crate::simulator) fn set_charging_profile_v2_x(
    &mut self,
    payload: &Value,
  ) -> Result<ResponseStatus> {
    let request = SetChargingProfileRequest_V2_X::parse(payload)?;
    self.apply_set_charging_profile(request.connector, &request.profile)
  }

  /// Handles `ClearChargingProfile.req` for matching connector/profile data.
  pub(in crate::simulator) fn clear_charging_profile_v2_x(
    &mut self,
    payload: &Value,
  ) -> Result<ResponseStatus> {
    let request = ClearChargingProfileRequest_V2_X::parse(payload)?;
    let connector = request.criteria.as_ref().and_then(|item| item.connector);
    let Some(targets) = self.clear_profile_targets(connector) else {
      return Ok(ResponseStatus::Unknown);
    };
    let profile_id = request.profile_id;
    let purpose = request
      .criteria
      .as_ref()
      .and_then(|item| item.purpose.as_deref());
    let stack_level =
      request.criteria.as_ref().and_then(|item| item.stack_level);

    Ok(self.clear_charging_profiles_matching(targets, |profile| {
      profile_id.is_none_or(|value| {
        profile.get("id").and_then(payload_integer) == Some(value)
      }) && purpose.is_none_or(|value| {
        profile
          .get("chargingProfilePurpose")
          .and_then(Value::as_str)
          == Some(value)
      }) && stack_level.is_none_or(|value| {
        profile.get("stackLevel").and_then(payload_integer) == Some(value)
      })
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

  /// Reads one variable and rejects attempts to retrieve credentials.
  fn get_variable_result_v2_x(
    &self,
    entry: &Value,
  ) -> Result<VariableResult_V2_X> {
    let component = variable_component(entry)?;
    let variable = variable_name(entry)?;
    let attribute_type = variable_attribute_type(entry);
    let base = VariableResult_V2_X::from_entry(
      entry,
      ResponseStatus::UnknownVariable.as_str(),
    )?;

    if !is_supported_variable_component(component) {
      return Ok(VariableResult_V2_X {
        attribute_status: ResponseStatus::UnknownComponent.as_str(),
        ..base
      });
    }
    if !is_supported_variable_attribute(attribute_type) {
      return Ok(VariableResult_V2_X {
        attribute_status: ResponseStatus::NotSupportedAttributeType.as_str(),
        ..base
      });
    }
    if let Some((key, configuration)) = self.configuration_entry(variable) {
      if key == super::super::ConfigurationKey::BasicAuthPassword
        || key == super::super::ConfigurationKey::AuthorizationKey
      {
        return Ok(VariableResult_V2_X {
          attribute_status: ResponseStatus::Rejected.as_str(),
          ..base
        });
      }
      return Ok(VariableResult_V2_X {
        attribute_status: ResponseStatus::Accepted.as_str(),
        attribute_value: Some(configuration.value.clone()),
        ..base
      });
    }

    Ok(base)
  }

  /// Applies a supported variable write and returns the per-entry result.
  fn set_variable_result_v2_x(
    &mut self,
    entry: SetVariableEntry<'_>,
  ) -> VariableResult_V2_X {
    let SetVariableEntry {
      component,
      variable,
      attribute_type,
      attribute_value,
      result: base,
    } = entry;

    if !is_supported_variable_component(component) {
      return VariableResult_V2_X {
        attribute_status: ResponseStatus::UnknownComponent.as_str(),
        ..base
      };
    }
    if !is_supported_variable_attribute(attribute_type) {
      return VariableResult_V2_X {
        attribute_status: ResponseStatus::NotSupportedAttributeType.as_str(),
        ..base
      };
    }

    let Some(configuration_key) = self.configuration_key(variable) else {
      return base;
    };
    VariableResult_V2_X {
      attribute_status: self
        .set_configuration_value(
          configuration_key,
          attribute_value,
          ConfigurationOrigin::Csms,
        )
        .as_str(),
      ..base
    }
  }
}

/// Parsed device model write paired with its response metadata.
struct SetVariableEntry<'a> {
  /// Name of the component that owns the variable.
  component: &'a str,
  /// Name used to look up the corresponding OCPP key.
  variable: &'a str,
  /// Requested attribute, or `None` for an unknown token.
  attribute_type: Option<VariableAttributeType>,
  /// Text supplied for the configuration write.
  attribute_value: &'a str,
  /// Response template preserving the request's component and variable.
  result: VariableResult_V2_X,
}

impl<'a> SetVariableEntry<'a> {
  /// Extracts the requested write and prepares an unknown-variable result.
  fn parse(entry: &'a Value) -> Result<Self> {
    Ok(Self {
      component: variable_component(entry)?,
      variable: variable_name(entry)?,
      attribute_type: variable_attribute_type(entry),
      attribute_value: entry
        .get("attributeValue")
        .and_then(Value::as_str)
        .ok_or_else(|| {
          anyhow!("setVariableData.attributeValue is required.")
        })?,
      result: VariableResult_V2_X::from_entry(
        entry,
        ResponseStatus::UnknownVariable.as_str(),
      )?,
    })
  }
}

/// Borrows the required component name from a variable request.
fn variable_component(entry: &Value) -> Result<&str> {
  entry
    .get("component")
    .and_then(Value::as_object)
    .and_then(|component| component.get("name"))
    .and_then(Value::as_str)
    .ok_or_else(|| anyhow!("component.name is required."))
}

/// Borrows the required variable name from a device model entry.
fn variable_name(entry: &Value) -> Result<&str> {
  entry
    .get("variable")
    .and_then(Value::as_object)
    .and_then(|variable| variable.get("name"))
    .and_then(Value::as_str)
    .ok_or_else(|| anyhow!("variable.name is required."))
}

/// Parses a named attribute and defaults to `Actual` without a string token.
fn variable_attribute_type(entry: &Value) -> Option<VariableAttributeType> {
  entry.get("attributeType").and_then(Value::as_str).map_or(
    Some(VariableAttributeType::Actual),
    VariableAttributeType::parse,
  )
}

/// Recognizes station and security controller component aliases.
fn is_supported_variable_component(component: &str) -> bool {
  matches!(
    normalize_identifier(component).as_str(),
    "chargingstation" | "securityctrl" | "securityctrlr"
  )
}

/// Checks whether the request targets an actual or target value.
fn is_supported_variable_attribute(
  attribute_type: Option<VariableAttributeType>,
) -> bool {
  matches!(
    attribute_type,
    Some(VariableAttributeType::Actual | VariableAttributeType::Target)
  )
}
