//! Extracts typed fields from version-specific CSMS payloads.

#![allow(non_camel_case_types)]

use super::super::connector::{AvailabilityScope, OperationalStatus};
use super::super::support::payload_integer;
use super::super::{
  ChargingRateUnit, IdTokenType, OcppVersion, Result, Value, anyhow,
  normalize_identifier, optional_u16_field, required_integer_field,
  required_string_field, required_u16_field,
};

/// OCPP 1.6 remote start parameters retained for authorization and charging.
#[derive(Debug, Clone)]
pub(in crate::simulator) struct RemoteStartTransactionRequestV1_6 {
  /// Requested connector, if the CSMS selected one.
  pub connector: Option<u16>,
  /// ID tag to authorize for the new session.
  pub id_token: String,
  /// Optional profile to apply when the transaction starts.
  pub charging_profile: Option<Value>,
}

impl RemoteStartTransactionRequestV1_6 {
  /// Reads the ID tag and checks any supplied connector and profile.
  pub(in crate::simulator) fn parse(payload: &Value) -> Result<Self> {
    Ok(Self {
      connector: optional_u16_field(payload, "connectorId")?,
      id_token: required_string_field(payload, "idTag")?.to_string(),
      charging_profile: optional_object_field(payload, "chargingProfile")?,
    })
  }
}

/// OCPP 1.6 remote stop target.
#[derive(Debug, Clone, Copy)]
pub(in crate::simulator) struct RemoteStopTransactionRequestV1_6 {
  /// Numeric ID assigned by the CSMS at transaction start.
  pub transaction_id: i64,
}

impl RemoteStopTransactionRequestV1_6 {
  /// Requires an integer `transactionId` in the stop payload.
  pub(in crate::simulator) fn parse(payload: &Value) -> Result<Self> {
    Ok(Self {
      transaction_id: required_integer_field(payload, "transactionId")?,
    })
  }
}

/// OCPP 2.x remote start parameters and typed credential.
#[derive(Debug, Clone)]
pub(in crate::simulator) struct RequestStartTransactionRequest_V2_X {
  /// Requested EVSE mapped to a local connector, if specified.
  pub connector: Option<u16>,
  /// CSMS correlation ID carried into transaction events.
  pub remote_start_id: i64,
  /// Credential supplied in the nested token object.
  pub id_token: String,
  /// Token classification validated against the active dialect.
  pub id_token_type: String,
  /// Optional charging limits for the requested transaction.
  pub charging_profile: Option<Value>,
}

impl RequestStartTransactionRequest_V2_X {
  /// Validates the 2.0.1 token enum or the extensible 2.1 type string.
  pub(in crate::simulator) fn parse(
    payload: &Value,
    protocol: OcppVersion,
  ) -> Result<Self> {
    let id_token =
      required_nested_string_field(payload, "idToken", "idToken")?.to_string();
    let id_token_type =
      required_nested_string_field(payload, "idToken", "type")?;
    let valid_type = match protocol {
      OcppVersion::V2_0_1 => IdTokenType::parse(id_token_type)
        .is_some_and(|value| value.as_str() == id_token_type),
      // OCPP 2.1 replaces the fixed enum with an extensible string.
      OcppVersion::V2_1 => id_token_type.chars().count() <= 20,
      OcppVersion::V1_6 => false,
    };
    if !valid_type {
      return Err(anyhow!("idToken.type is invalid for this protocol."));
    }
    Ok(Self {
      connector: optional_u16_field(payload, "evseId")?,
      remote_start_id: required_integer_field::<i32>(payload, "remoteStartId")?
        .into(),
      id_token,
      id_token_type: id_token_type.to_string(),
      charging_profile: optional_object_field(payload, "chargingProfile")?,
    })
  }
}

/// OCPP 2.x remote stop target.
#[derive(Debug, Clone)]
pub(in crate::simulator) struct RequestStopTransactionRequest_V2_X {
  /// String ID assigned by the station at transaction start.
  pub transaction_id: String,
}

impl RequestStopTransactionRequest_V2_X {
  /// Extracts the required transaction identifier as text.
  pub(in crate::simulator) fn parse(payload: &Value) -> Result<Self> {
    Ok(Self {
      transaction_id: required_string_field(payload, "transactionId")?
        .to_string(),
    })
  }
}

/// Distinguishes station scope from an unmodeled EVSE or connector.
#[derive(Debug, Clone, Copy)]
pub(super) enum ConnectorTarget {
  /// The request addresses the entire station.
  All,
  /// One local connector, retaining the addressed administrative scope.
  One(u16, AvailabilityScope),
  /// The specified EVSE or physical connector cannot be addressed.
  Unsupported,
}

impl ConnectorTarget {
  /// Only an omitted EVSE selects every connector in OCPP 2.x.
  fn parse_evse(payload: &Value) -> Result<Self> {
    let Some(evse) = payload.get("evse") else {
      return Ok(Self::All);
    };
    let id = required_u16_field(evse, "id")?;
    let connector = optional_u16_field(evse, "connectorId")?;
    if id == 0 || connector.is_some_and(|id| id != 1) {
      return Ok(Self::Unsupported);
    }
    let scope = if connector.is_some() {
      AvailabilityScope::Connector
    } else {
      AvailabilityScope::Evse
    };
    Ok(Self::One(id, scope))
  }
}

/// Availability change normalized across protocol versions.
#[derive(Debug, Clone, Copy)]
pub(in crate::simulator) struct AvailabilityRequest {
  /// Scope of the requested change.
  pub(super) target: ConnectorTarget,
  /// Requested administrative state, or `None` for an unrecognized status.
  pub target_status: Option<OperationalStatus>,
}

impl AvailabilityRequest {
  /// Reads the 1.6 connector ID and translates the `type` field.
  pub(in crate::simulator) fn parse_v1_6(payload: &Value) -> Result<Self> {
    let requested = required_string_field(payload, "type")?;
    Ok(Self {
      target: match required_u16_field(payload, "connectorId")? {
        0 => ConnectorTarget::All,
        id => ConnectorTarget::One(id, AvailabilityScope::All),
      },
      target_status: parse_operational_status(requested),
    })
  }

  /// Reads the optional EVSE and translates `operationalStatus`.
  pub(in crate::simulator) fn parse_v2_x(payload: &Value) -> Result<Self> {
    let requested = required_string_field(payload, "operationalStatus")?;
    Ok(Self {
      target: ConnectorTarget::parse_evse(payload)?,
      target_status: parse_operational_status(requested),
    })
  }
}

/// OCPP 1.6 reservation target and lookup key.
#[derive(Debug, Clone, Copy)]
pub(in crate::simulator) struct ReserveNowRequestV1_6 {
  /// Requested connector ID, with zero allowing station selection.
  pub connector: u16,
  /// CSMS identifier used to cancel the reservation later.
  pub reservation_id: i64,
}

impl ReserveNowRequestV1_6 {
  /// Requires nonempty expiry and ID tag strings but discards both.
  /// The simulator does not enforce reservation expiry or ownership.
  pub(in crate::simulator) fn parse(payload: &Value) -> Result<Self> {
    let _ = required_string_field(payload, "expiryDate")?;
    let _ = required_string_field(payload, "idTag")?;
    Ok(Self {
      connector: required_u16_field(payload, "connectorId")?,
      reservation_id: required_integer_field(payload, "reservationId")?,
    })
  }
}

/// OCPP 2.x reservation target and lookup key.
#[derive(Debug, Clone, Copy)]
pub(in crate::simulator) struct ReserveNowRequest_V2_X {
  /// Requested EVSE, or `None` to let the station select one.
  pub connector: Option<u16>,
  /// Identifier supplied by the CSMS for this reservation.
  pub reservation_id: i64,
}

impl ReserveNowRequest_V2_X {
  /// Accepts either reservation ID spelling.
  /// Requires nonempty expiry and token strings but discards them.
  /// The simulator does not enforce reservation expiry or ownership.
  pub(in crate::simulator) fn parse(payload: &Value) -> Result<Self> {
    let _ = required_string_field(payload, "expiryDateTime")?;
    let _ = required_nested_string_field(payload, "idToken", "idToken")?;
    let _ = required_nested_string_field(payload, "idToken", "type")?;
    Ok(Self {
      connector: optional_u16_field(payload, "evseId")?,
      reservation_id: reservation_id_v2_x(payload, &["id", "reservationId"])
        .ok_or_else(|| anyhow!("id is required."))?,
    })
  }
}

/// Reservation cancellation shared by both protocol families.
#[derive(Debug, Clone, Copy)]
pub(in crate::simulator) struct CancelReservationRequest {
  /// Identifier of the reservation to release.
  pub reservation_id: i64,
}

impl CancelReservationRequest {
  /// Reads the required 1.6 `reservationId`.
  pub(in crate::simulator) fn parse_v1_6(payload: &Value) -> Result<Self> {
    Ok(Self {
      reservation_id: required_integer_field(payload, "reservationId")?,
    })
  }

  /// Reads `reservationId` with `id` as a fallback.
  pub(in crate::simulator) fn parse_v2_x(payload: &Value) -> Result<Self> {
    Ok(Self {
      reservation_id: reservation_id_v2_x(payload, &["reservationId", "id"])
        .ok_or_else(|| anyhow!("reservationId is required."))?,
    })
  }
}

/// Station-relative OCPP 1.6 unlock target.
#[derive(Debug, Clone, Copy)]
pub(in crate::simulator) struct UnlockConnectorRequestV1_6 {
  /// Connector whose cable lock should be released.
  pub connector: u16,
}

impl UnlockConnectorRequestV1_6 {
  /// Requires a connector ID in the simulator's numeric range.
  pub(in crate::simulator) fn parse(payload: &Value) -> Result<Self> {
    Ok(Self {
      connector: required_u16_field(payload, "connectorId")?,
    })
  }
}

/// OCPP 2.x unlock target with both levels of addressing.
#[derive(Debug, Clone, Copy)]
pub(in crate::simulator) struct UnlockConnectorRequest_V2_X {
  /// EVSE containing the requested connector.
  pub evse_id: u16,
  /// Connector number relative to that EVSE.
  pub connector_id: u16,
}

impl UnlockConnectorRequest_V2_X {
  /// Extracts the EVSE and connector IDs as separate unsigned values.
  pub(in crate::simulator) fn parse(payload: &Value) -> Result<Self> {
    Ok(Self {
      evse_id: required_u16_field(payload, "evseId")?,
      connector_id: required_u16_field(payload, "connectorId")?,
    })
  }
}

/// OCPP 1.6 local authorization list update metadata.
#[derive(Debug, Clone, Copy)]
pub(in crate::simulator) struct SendLocalListRequestV1_6 {
  /// Version to report after applying the update.
  pub list_version: i64,
}

impl SendLocalListRequestV1_6 {
  /// Reads `listVersion` and accepts any nonempty `updateType` string.
  /// In strict mode, the schema allows only `Full` or `Differential`.
  pub(in crate::simulator) fn parse(payload: &Value) -> Result<Self> {
    let _ = required_string_field(payload, "updateType")?;
    Ok(Self {
      list_version: required_integer_field(payload, "listVersion")?,
    })
  }
}

/// OCPP 2.x local authorization list update metadata.
#[derive(Debug, Clone, Copy)]
pub(in crate::simulator) struct SendLocalListRequest_V2_X {
  /// Version to report after applying the update.
  pub version_number: i64,
}

impl SendLocalListRequest_V2_X {
  /// Reads `versionNumber` and accepts any nonempty `updateType` string.
  /// In strict mode, the schema allows only `Full` or `Differential`.
  pub(in crate::simulator) fn parse(payload: &Value) -> Result<Self> {
    let _ = required_string_field(payload, "updateType")?;
    Ok(Self {
      version_number: required_integer_field::<i32>(payload, "versionNumber")?
        .into(),
    })
  }
}

/// OCPP 1.6 charging limits and their target.
#[derive(Debug, Clone)]
pub(in crate::simulator) struct SetChargingProfileRequestV1_6 {
  /// Connector ID, with zero selecting the whole charge point.
  pub connector: u16,
  /// Profile object retained for schedule parsing and subsequent filtering.
  pub profile: Value,
}

impl SetChargingProfileRequestV1_6 {
  /// Reads the connector and the required `csChargingProfiles` object.
  pub(in crate::simulator) fn parse(payload: &Value) -> Result<Self> {
    Ok(Self {
      connector: required_u16_field(payload, "connectorId")?,
      profile: required_object_field(payload, "csChargingProfiles")?,
    })
  }
}

/// OCPP 2.x charging limits and their target.
#[derive(Debug, Clone)]
pub(in crate::simulator) struct SetChargingProfileRequest_V2_X {
  /// EVSE ID, with zero selecting the whole station.
  pub connector: u16,
  /// Profile object retained for schedule parsing and subsequent filtering.
  pub profile: Value,
}

impl SetChargingProfileRequest_V2_X {
  /// Reads the EVSE and the required `chargingProfile` object.
  pub(in crate::simulator) fn parse(payload: &Value) -> Result<Self> {
    Ok(Self {
      connector: required_u16_field(payload, "evseId")?,
      profile: required_object_field(payload, "chargingProfile")?,
    })
  }
}

/// Optional top-level filters for removing OCPP 1.6 charging profiles.
#[derive(Debug, Clone)]
pub(in crate::simulator) struct ClearChargingProfileCriteriaV1_6 {
  /// Selects station profiles at zero or one connector at a positive ID.
  pub connector: Option<u16>,
  /// Required profile purpose, if supplied.
  pub purpose: Option<String>,
  /// Required profile priority, if supplied.
  pub stack_level: Option<i64>,
}

impl ClearChargingProfileCriteriaV1_6 {
  /// Checks the type of each supplied 1.6 profile filter.
  pub(in crate::simulator) fn parse(payload: &Value) -> Result<Self> {
    Ok(Self {
      connector: optional_u16_field(payload, "connectorId")?,
      purpose: optional_string_field(payload, "chargingProfilePurpose")?,
      stack_level: optional_integer_field(payload, "stackLevel")?,
    })
  }
}

/// Nested filters for removing OCPP 2.x charging profiles.
#[derive(Debug, Clone)]
pub(in crate::simulator) struct ClearChargingProfileCriteria_V2_X {
  /// Selects station profiles at zero or one EVSE at a positive ID.
  pub connector: Option<u16>,
  /// Required profile purpose, if supplied.
  pub purpose: Option<String>,
  /// Required profile priority, if supplied.
  pub stack_level: Option<i64>,
}

impl ClearChargingProfileCriteria_V2_X {
  /// Reads the optional filters within `chargingProfileCriteria`.
  fn parse(payload: &Value) -> Result<Self> {
    Ok(Self {
      connector: optional_u16_field(payload, "evseId")?,
      purpose: optional_string_field(payload, "chargingProfilePurpose")?,
      stack_level: optional_integer_field::<i32>(payload, "stackLevel")?
        .map(i64::from),
    })
  }
}

/// OCPP 2.x profile removal by identifier or nested criteria.
#[derive(Debug, Clone)]
pub(in crate::simulator) struct ClearChargingProfileRequest_V2_X {
  /// Identifier of a specific charging profile.
  pub profile_id: Option<i64>,
  /// Optional restrictions on the set of matching profiles.
  pub criteria: Option<ClearChargingProfileCriteria_V2_X>,
}

impl ClearChargingProfileRequest_V2_X {
  /// Selects by ID first, using nested criteria only when the ID is absent.
  pub(in crate::simulator) fn parse(payload: &Value) -> Result<Self> {
    // K10.FR.03 takes precedence over criteria matching in K10.FR.04.
    let profile_id =
      optional_integer_field::<i32>(payload, "chargingProfileId")?
        .map(i64::from);
    let criteria = if profile_id.is_some() {
      None
    } else {
      optional_object_field(payload, "chargingProfileCriteria")?
        .map(|value| ClearChargingProfileCriteria_V2_X::parse(&value))
        .transpose()?
    };
    Ok(Self {
      profile_id,
      criteria,
    })
  }
}

/// Vendor data from an incoming OCPP 1.6 transfer.
#[derive(Debug, Clone)]
pub(in crate::simulator) struct DataTransferRequestV1_6 {
  /// Optional text to echo in the transfer response.
  pub data: Option<String>,
}

impl DataTransferRequestV1_6 {
  /// Checks the vendor ID and requires any supplied data to be text.
  pub(in crate::simulator) fn parse(payload: &Value) -> Result<Self> {
    let _ = required_string_field(payload, "vendorId")?;
    Ok(Self {
      data: optional_string_field(payload, "data")?,
    })
  }
}

/// Vendor data from an incoming OCPP 2.x transfer.
#[derive(Debug, Clone)]
pub(in crate::simulator) struct DataTransferRequest_V2_X {
  /// Optional JSON value preserved for the response.
  pub data: Option<Value>,
}

impl DataTransferRequest_V2_X {
  /// Checks the vendor identifier and preserves the original JSON data type.
  pub(in crate::simulator) fn parse(payload: &Value) -> Result<Self> {
    let _ = required_string_field(payload, "vendorId")?;
    Ok(Self {
      data: payload.get("data").cloned(),
    })
  }
}

/// OCPP 1.6 query for the combined charging limits.
#[derive(Debug, Clone)]
pub(in crate::simulator) struct CompositeScheduleRequestV1_6 {
  /// Connector whose schedule the CSMS requested.
  pub connector: u16,
  /// Length of the requested schedule in seconds.
  pub duration: u64,
  /// Preferred rate unit, in amperes or watts.
  pub charging_rate_unit: Option<String>,
}

impl CompositeScheduleRequestV1_6 {
  /// Returns the offending unit token for a 1.6 property constraint error.
  pub(in crate::simulator) fn invalid_charging_rate_unit(
    payload: &Value,
  ) -> Result<Option<String>> {
    let Some(value) = optional_string_field(payload, "chargingRateUnit")?
    else {
      return Ok(None);
    };
    Ok(ChargingRateUnit::parse(&value).is_none().then_some(value))
  }

  /// Extracts the connector, time window, and optional rate unit.
  pub(in crate::simulator) fn parse(payload: &Value) -> Result<Self> {
    Ok(Self {
      connector: required_u16_field(payload, "connectorId")?,
      duration: u64::try_from(required_integer_field::<i64>(
        payload, "duration",
      )?)?,
      charging_rate_unit: optional_string_field(payload, "chargingRateUnit")?,
    })
  }
}

/// OCPP 2.x query for the combined charging limits.
#[derive(Debug, Clone)]
pub(in crate::simulator) struct CompositeScheduleRequest_V2_X {
  /// EVSE whose schedule the CSMS requested.
  pub connector: u16,
  /// Length of the requested schedule in seconds.
  pub duration: u64,
  /// Preferred rate unit, in amperes or watts.
  pub charging_rate_unit: Option<String>,
}

impl CompositeScheduleRequest_V2_X {
  /// Extracts the EVSE, time window, and optional rate unit.
  pub(in crate::simulator) fn parse(payload: &Value) -> Result<Self> {
    Ok(Self {
      connector: required_u16_field(payload, "evseId")?,
      duration: u64::try_from(required_integer_field::<i32>(
        payload, "duration",
      )?)?,
      charging_rate_unit: optional_string_field(payload, "chargingRateUnit")?,
    })
  }
}

/// Fields shared by standard and extended OCPP 1.6 triggers.
#[derive(Debug, Clone)]
pub(in crate::simulator) struct TriggerMessageRequestV1_6 {
  /// Wire name to resolve against the selected trigger vocabulary.
  pub requested_message: String,
  /// Optional connector for the triggered report.
  pub connector: Option<u16>,
}

impl TriggerMessageRequestV1_6 {
  /// Reads the requested message and optional top-level connector ID.
  pub(in crate::simulator) fn parse(payload: &Value) -> Result<Self> {
    Ok(Self {
      requested_message: required_string_field(payload, "requestedMessage")?
        .to_string(),
      connector: optional_u16_field(payload, "connectorId")?,
    })
  }
}

/// OCPP 2.x request to send a station message.
#[derive(Debug, Clone)]
pub(in crate::simulator) struct TriggerMessageRequest_V2_X {
  /// Wire name to check against the active protocol version.
  pub requested_message: String,
  /// Scope of a connector-specific report.
  pub(super) target: ConnectorTarget,
}

impl TriggerMessageRequest_V2_X {
  /// Reads the requested message and the nested EVSE ID when present.
  pub(in crate::simulator) fn parse(payload: &Value) -> Result<Self> {
    Ok(Self {
      requested_message: required_string_field(payload, "requestedMessage")?
        .to_string(),
      target: ConnectorTarget::parse_evse(payload)?,
    })
  }
}

/// Correlation data retained for an OCPP 2.x firmware update.
#[derive(Debug, Clone, Copy)]
pub(in crate::simulator) struct UpdateFirmwareRequest_V2_X {
  /// Identifier echoed in firmware status notifications.
  pub request_id: i64,
}

impl UpdateFirmwareRequest_V2_X {
  /// Checks location and retrieval time and extracts the update request ID.
  pub(in crate::simulator) fn parse(payload: &Value) -> Result<Self> {
    let _ = required_nested_string_field(payload, "firmware", "location")?;
    let _ =
      required_nested_string_field(payload, "firmware", "retrieveDateTime")?;
    Ok(Self {
      request_id: required_integer_field::<i32>(payload, "requestId")?.into(),
    })
  }
}

/// Maps operative and inoperative states independently of connector occupancy.
fn parse_operational_status(value: &str) -> Option<OperationalStatus> {
  let normalized = normalize_identifier(value);
  match normalized.as_str() {
    "operative" => Some(OperationalStatus::Operative),
    "inoperative" => Some(OperationalStatus::Inoperative),
    _ => None,
  }
}

/// Borrows a required nonempty string from a nested object.
fn required_nested_string_field<'a>(
  payload: &'a Value,
  object_field: &str,
  field: &str,
) -> Result<&'a str> {
  payload
    .get(object_field)
    .and_then(Value::as_object)
    .and_then(|object| object.get(field))
    .and_then(Value::as_str)
    .filter(|value| !value.is_empty())
    .ok_or_else(|| anyhow!("{object_field}.{field} is required."))
}

/// Reads the first present field without masking a malformed primary ID.
fn reservation_id_v2_x(payload: &Value, fields: &[&str]) -> Option<i64> {
  fields
    .iter()
    .find_map(|field| payload.get(field))
    .and_then(payload_integer::<i32>)
    .map(i64::from)
}

/// Copies an optional string and rejects present values of other types.
pub(super) fn optional_string_field(
  payload: &Value,
  field: &str,
) -> Result<Option<String>> {
  let Some(value) = payload.get(field) else {
    return Ok(None);
  };
  value
    .as_str()
    .map(|item| Some(item.to_string()))
    .ok_or_else(|| anyhow!("{field} must be a string."))
}

/// Reads an optional signed integer and rejects invalid representations.
pub(super) fn optional_integer_field<T: TryFrom<i128>>(
  payload: &Value,
  field: &str,
) -> Result<Option<T>> {
  let Some(value) = payload.get(field) else {
    return Ok(None);
  };
  payload_integer(value)
    .map(Some)
    .ok_or_else(|| anyhow!("{field} must be an integer."))
}

/// Copies a required object, distinguishing missing and mistyped fields.
fn required_object_field(payload: &Value, field: &str) -> Result<Value> {
  let Some(value) = payload.get(field) else {
    return Err(anyhow!("{field} is required."));
  };
  if !value.is_object() {
    return Err(anyhow!("{field} must be an object."));
  }
  Ok(value.clone())
}

/// Copies an optional object and rejects present non-object values.
fn optional_object_field(
  payload: &Value,
  field: &str,
) -> Result<Option<Value>> {
  let Some(value) = payload.get(field) else {
    return Ok(None);
  };
  if !value.is_object() {
    return Err(anyhow!("{field} must be an object."));
  }
  Ok(Some(value.clone()))
}
