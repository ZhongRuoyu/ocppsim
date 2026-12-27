//! Defines serialized OCPP requests, replies, and their nested fields.

#![allow(non_camel_case_types)]

use serde::Serialize;
use serde_json::{Number, Value};

use crate::metering::MeterReading;
use crate::ocpp::{MeterUnit, SecurityEventType};

/// Station identity nested in an OCPP 2.x boot notification.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ChargingStationInfo<'a> {
  /// Vendor name from the active profile.
  pub vendor_name: &'a str,
  /// Model identifier advertised to the CSMS.
  pub model: &'a str,
  /// Firmware revision running on the simulated station.
  pub firmware_version: &'a str,
}

/// OCPP 2.x authorization credential with its wire classification.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct IdTokenPayload<'a> {
  /// Token value supplied for the transaction or authorization.
  pub id_token: &'a str,
  /// Token category serialized under `type`.
  #[serde(rename = "type")]
  pub token_type: &'a str,
}

/// OCPP 1.6 meter sample with a string-encoded reading.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SampledValueV1_6<'a> {
  /// Decimal text of the measured value.
  pub value: String,
  /// Reason the reading was taken.
  pub context: &'a str,
  /// Wire name of the measured quantity.
  pub measurand: &'a str,
  /// Unit when representable by OCPP 1.6.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub unit: Option<&'a str>,
  /// Measurement point along the energy path.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub location: Option<&'a str>,
}

impl<'a> SampledValueV1_6<'a> {
  /// Encodes a stored reading using OCPP 1.6's string-valued sample format.
  pub(super) fn new(reading: &'a MeterReading, context: &'a str) -> Self {
    Self {
      value: reading.value.to_string(),
      context,
      measurand: reading.measurand.as_str(),
      // 1.6 omits unrepresentable and dimensionless units: Hz, RPM, and ratios.
      unit: MeterUnit::parse(&reading.unit).map(MeterUnit::as_str),
      location: reading
        .location
        .map(crate::ocpp::MeterValueLocation::as_str),
    }
  }
}

/// Nested unit description for an OCPP 2.x sample.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct UnitOfMeasure<'a> {
  /// Unit symbol associated with the numeric reading.
  pub unit: &'a str,
}

/// OCPP 2.x meter sample preserving the JSON number.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SampledValue_V2_X<'a> {
  /// Numeric reading with its original precision.
  pub value: &'a Number,
  /// Reason the reading was taken.
  pub context: &'a str,
  /// Wire name of the measured quantity.
  pub measurand: &'a str,
  /// Unit description omitted for unitless readings.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub unit_of_measure: Option<UnitOfMeasure<'a>>,
  /// Measurement point along the energy path.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub location: Option<&'a str>,
}

impl<'a> SampledValue_V2_X<'a> {
  /// Encodes a stored reading using OCPP 2.x's numeric sample format.
  pub(super) fn new(reading: &'a MeterReading, context: &'a str) -> Self {
    Self {
      value: &reading.value,
      context,
      measurand: reading.measurand.as_str(),
      unit_of_measure: (!reading.unit.is_empty()).then_some(UnitOfMeasure {
        unit: &reading.unit,
      }),
      location: reading
        .location
        .map(crate::ocpp::MeterValueLocation::as_str),
    }
  }
}

/// Group of readings collected at a single instant.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct MeterValueEntry<'a, T: Serialize> {
  /// Time shared by all samples in this entry.
  pub timestamp: &'a str,
  /// Samples encoded for the active OCPP dialect.
  pub sampled_value: Vec<T>,
}

/// Transaction identity and optional lifecycle details for OCPP 2.x.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct TransactionInfoPayload<'a> {
  /// Station-generated UUID shared by all events in the session.
  pub transaction_id: &'a str,
  /// Current charging state requested by a CSMS trigger.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub charging_state: Option<&'a str>,
  /// CSMS request ID for a remotely initiated transaction.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub remote_start_id: Option<i64>,
  /// Cause of termination when reporting a stop.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub stopped_reason: Option<&'a str>,
}

/// OCPP 2.x address for the connector involved in an event.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct EvsePayload {
  /// EVSE number mapped from the local connector ID.
  pub id: u16,
  /// Connector number within the EVSE, always one in this model.
  pub connector_id: u16,
}

/// One interval of constant charging capacity.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ChargingSchedulePeriod {
  /// Offset in seconds from the start of the schedule.
  pub start_period: i64,
  /// Maximum charging rate in the schedule's declared unit.
  pub limit: f64,
}

/// OCPP 1.6 registration with top-level identity fields.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct BootNotificationV1_6Request<'a> {
  /// Vendor name advertised at boot.
  pub charge_point_vendor: &'a str,
  /// Charge point model advertised at boot.
  pub charge_point_model: &'a str,
  /// Firmware revision advertised at boot.
  pub firmware_version: &'a str,
}

/// OCPP 2.x registration with a nested station identity.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct BootNotification_V2_X_Request<'a> {
  /// Reason for the registration attempt.
  pub reason: &'a str,
  /// Station attributes submitted for registration.
  pub charging_station: ChargingStationInfo<'a>,
}

/// OCPP 1.6 authorization request for an ID tag.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AuthorizeV1_6Request<'a> {
  /// Credential presented for authorization.
  pub id_tag: &'a str,
}

/// OCPP 2.x authorization request for a typed token.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Authorize_V2_X_Request<'a> {
  /// Credential and its token classification.
  pub id_token: IdTokenPayload<'a>,
}

/// Empty object sent to request the CSMS clock.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct HeartbeatRequest {}

/// Vendor-defined exchange shared across OCPP versions.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct DataTransferRequestPayload<'a> {
  /// Namespace identifying the vendor.
  pub vendor_id: &'a str,
  /// Optional vendor message name independent of the CALL ID.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub message_id: Option<&'a str>,
  /// Vendor payload in the active protocol's data format.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub data: Option<&'a Value>,
}

/// Single status field shared by notifications and replies.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct StatusPayload<'a> {
  /// Wire token for the corresponding action.
  pub status: &'a str,
}

/// Firmware progress with optional request correlation.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct FirmwareStatus_V2_X_Payload<'a> {
  /// Current step or failure of the simulated update.
  pub status: &'a str,
  /// Identifier of the originating update request.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub request_id: Option<i64>,
}

/// Progress notification for a simulated log transfer.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct LogStatusPayload<'a> {
  /// Current upload state.
  pub status: &'a str,
  /// Identifier supplied by the log request, if any.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub request_id: Option<i64>,
}

/// Notification for one retained security incident.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SecurityEventNotificationRequest<'a> {
  /// Protocol event name serialized under `type`.
  #[serde(rename = "type")]
  pub event_type: SecurityEventType,
  /// Time the incident was recorded.
  pub timestamp: &'a str,
  /// Optional technical details about the incident.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub tech_info: Option<&'a str>,
}

/// Request for a certificate signed by the CSMS.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SignCertificateRequest<'a> {
  /// Simulated certificate signing request text.
  pub csr: &'a str,
  /// Purpose of the requested certificate, when specified.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub certificate_type: Option<&'a str>,
  /// OCPP 2.1 identifier used to correlate the signed chain.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub request_id: Option<i64>,
}

/// OCPP 1.6 connector or charge point status report.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct StatusNotificationV1_6Request<'a> {
  /// Physical connector number, or zero for the charge point.
  pub connector_id: u16,
  /// OCPP 1.6 fault classification.
  pub error_code: &'a str,
  /// Connector state expressed in the 1.6 vocabulary.
  pub status: &'a str,
  /// Time the status was sampled.
  pub timestamp: &'a str,
}

/// OCPP 2.x availability report for one EVSE connector.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct StatusNotification_V2_X_Request<'a> {
  /// Time the status was sampled.
  pub timestamp: &'a str,
  /// Availability with active charging phases mapped to `Occupied`.
  pub connector_status: &'a str,
  /// Local connector number exposed as an EVSE ID.
  pub evse_id: u16,
  /// Connector within the EVSE, always one in this model.
  pub connector_id: u16,
}

/// OCPP 1.6 readings optionally linked to a transaction.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct MeterValuesV1_6Request<'a> {
  /// Connector supplying the readings.
  pub connector_id: u16,
  /// CSMS-assigned transaction ID when available.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub transaction_id: Option<i64>,
  /// Timestamped groups of string-valued samples.
  pub meter_value: Vec<MeterValueEntry<'a, SampledValueV1_6<'a>>>,
}

/// OCPP 2.x meter report addressed by EVSE.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct MeterValues_V2_X_Request<'a> {
  /// Local connector number exposed as an EVSE ID.
  pub evse_id: u16,
  /// Timestamped groups of numeric samples.
  pub meter_value: Vec<MeterValueEntry<'a, SampledValue_V2_X<'a>>>,
}

/// OCPP 1.6 start request awaiting a CSMS transaction ID.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct StartTransactionV1_6Request<'a> {
  /// Connector on which charging began.
  pub connector_id: u16,
  /// Credential used to start the session.
  pub id_tag: &'a str,
  /// Imported energy register in watt-hours at the start.
  pub meter_start: i64,
  /// Time the transaction started.
  pub timestamp: &'a str,
}

/// OCPP 1.6 closing readings for a transaction.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct StopTransactionV1_6Request<'a> {
  /// CSMS-assigned ID resolved before transmission.
  pub transaction_id: i64,
  /// Time the stop was requested.
  pub timestamp: &'a str,
  /// Imported energy register in watt-hours at the stop.
  pub meter_stop: i64,
  /// Credential associated with the session.
  pub id_tag: &'a str,
  /// OCPP 1.6 reason for ending the session.
  pub reason: &'a str,
}

/// OCPP 2.x transaction transition with associated meter samples.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct TransactionEvent_V2_X_Request<'a> {
  /// Start, update, or end of the session.
  pub event_type: &'a str,
  /// Time of the reported transition.
  pub timestamp: &'a str,
  /// Action or condition that caused this event.
  pub trigger_reason: &'a str,
  /// Event sequence within the transaction.
  pub seq_no: u64,
  /// Session identity and optional start or stop details.
  pub transaction_info: TransactionInfoPayload<'a>,
  /// EVSE and connector involved in the event.
  pub evse: EvsePayload,
  /// Readings captured for this transition.
  pub meter_value: Vec<MeterValueEntry<'a, SampledValue_V2_X<'a>>>,
  /// Credential included when the event calls for authorization.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub id_token: Option<IdTokenPayload<'a>>,
}

/// One OCPP 1.6 configuration entry returned to the CSMS.
#[derive(Serialize)]
pub(super) struct ConfigurationKeyEntry<'a> {
  /// OCPP configuration key name, preserving recognized aliases.
  pub key: &'a str,
  /// Whether the key disallows runtime changes.
  pub readonly: bool,
  /// Current text value, omitted for credentials.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub value: Option<&'a str>,
}

/// OCPP 1.6 configuration lookup result.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct GetConfigurationV1_6Response<'a> {
  /// Recognized keys and their readable values.
  pub configuration_key: Vec<ConfigurationKeyEntry<'a>>,
  /// Unrecognized names from the request.
  #[serde(skip_serializing_if = "Vec::is_empty")]
  pub unknown_key: Vec<String>,
}

/// OCPP 1.6 reply reporting the local authorization list revision.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ListVersionV1_6Response {
  /// Version of the last applied local list.
  pub list_version: i64,
}

/// OCPP 2.x reply reporting the local authorization list revision.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ListVersion_V2_X_Response {
  /// Version of the last applied local list.
  pub version_number: i64,
}

/// OCPP 1.6 response to a diagnostics upload request.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct GetDiagnosticsV1_6Response<'a> {
  /// Simulated upload file name, if available.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub file_name: Option<&'a str>,
}

/// Reply to a vendor-defined request.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct DataTransferResponse<'a> {
  /// Outcome of the vendor exchange.
  pub status: &'a str,
  /// Optional vendor data echoed to the caller.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub data: Option<Value>,
}

/// Status-only reply to a signed firmware request.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct StatusResponse<'a> {
  /// Outcome of the simulated update request.
  pub status: &'a str,
}

/// Log request result with an optional upload name.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct GetLog_V2_X_Response<'a> {
  /// Whether the station accepted the transfer.
  pub status: &'a str,
  /// Simulated name of the exported log.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub filename: Option<&'a str>,
}

/// Wire identifiers for a certificate in the simulated store.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CertificateHashDataPayload<'a> {
  /// Algorithm name reported for the issuer hashes.
  pub hash_algorithm: &'a str,
  /// Synthetic hash representing the issuer name.
  pub issuer_name_hash: &'a str,
  /// Synthetic hash representing the issuer key.
  pub issuer_key_hash: &'a str,
  /// Simulated certificate serial number in hexadecimal.
  pub serial_number: &'a str,
}

/// OCPP 2.x certificate identifier qualified by its role.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CertificateHashDataChainPayload<'a> {
  /// Purpose of the installed certificate.
  pub certificate_type: &'a str,
  /// Identifiers used to address this certificate.
  pub certificate_hash_data: CertificateHashDataPayload<'a>,
}

/// OCPP 1.6 inventory reply for a single certificate type.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct GetInstalledCertificateIdsV1_6Response<'a> {
  /// Whether any installed certificate matched.
  pub status: &'a str,
  /// Matching identifiers, omitted when the result is empty.
  #[serde(skip_serializing_if = "Vec::is_empty")]
  pub certificate_hash_data: Vec<CertificateHashDataPayload<'a>>,
}

/// OCPP 2.x inventory reply with typed certificate identifiers.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct GetInstalledCertificateIds_V2_X_Response<'a> {
  /// Whether any installed certificate matched.
  pub status: &'a str,
  /// Matching entries, omitted when the result is empty.
  #[serde(skip_serializing_if = "Vec::is_empty")]
  pub certificate_hash_data_chain: Vec<CertificateHashDataChainPayload<'a>>,
}

/// OCPP 2.x response to a batch of variable reads.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct GetVariables_V2_X_Response {
  /// Read outcomes in request order.
  pub get_variable_result: Vec<VariableResult_V2_X>,
}

/// OCPP 2.x response to a batch of variable writes.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SetVariables_V2_X_Response {
  /// Write outcomes in request order.
  pub set_variable_result: Vec<VariableResult_V2_X>,
}

/// Result for one device model attribute read or write.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct VariableResult_V2_X {
  /// Outcome for the requested attribute.
  pub attribute_status: &'static str,
  /// Component descriptor copied from the request.
  pub component: Value,
  /// Variable descriptor copied from the request.
  pub variable: Value,
  /// Requested attribute type, when explicitly provided.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub attribute_type: Option<Value>,
  /// Value returned for a successful read.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub attribute_value: Option<String>,
}

impl VariableResult_V2_X {
  /// Constructs a base result from a get/set variable entry.
  pub(super) fn from_entry(
    entry: &Value,
    status: &'static str,
  ) -> anyhow::Result<Self> {
    Ok(Self {
      attribute_status: status,
      component: entry
        .get("component")
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("component is required."))?,
      variable: entry
        .get("variable")
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("variable is required."))?,
      attribute_type: entry.get("attributeType").cloned(),
      attribute_value: None,
    })
  }
}

/// OCPP 1.6 composite schedule reply with top-level timing and target.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct GetCompositeScheduleV1_6Response<'a> {
  /// Whether the requested schedule is available.
  pub status: &'a str,
  /// Connector covered by the returned schedule.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub connector_id: Option<u16>,
  /// Time from which period offsets are measured.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub schedule_start: Option<&'a str>,
  /// Combined charging limits for an accepted query.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub charging_schedule: Option<ChargingScheduleV1_6<'a>>,
}

/// Time window and rate limits for an OCPP 1.6 schedule.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ChargingScheduleV1_6<'a> {
  /// Schedule duration in seconds.
  pub duration: u64,
  /// Unit of all limits, amperes or watts.
  pub charging_rate_unit: &'a str,
  /// Ordered changes in the maximum charging rate.
  pub charging_schedule_period: Vec<ChargingSchedulePeriod>,
}

/// OCPP 2.x composite schedule reply.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct GetCompositeSchedule_V2_X_Response<'a> {
  /// Whether the requested schedule is available.
  pub status: &'a str,
  /// Combined limits returned on acceptance.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub schedule: Option<CompositeSchedule_V2_X<'a>>,
}

/// OCPP 2.x schedule with the target and start time inside the schedule.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CompositeSchedule_V2_X<'a> {
  /// EVSE covered by these limits.
  pub evse_id: u16,
  /// Schedule duration in seconds.
  pub duration: u64,
  /// Time from which period offsets are measured.
  pub schedule_start: &'a str,
  /// Unit of all limits, amperes or watts.
  pub charging_rate_unit: &'a str,
  /// Ordered changes in the maximum charging rate.
  pub charging_schedule_period: Vec<ChargingSchedulePeriod>,
}

/// OCPP 2.x remote start reply that can identify an existing transaction.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct RequestStartTransactionResponse<'a> {
  /// Decision on the remote start request.
  pub status: &'a str,
  /// Station-generated ID when the request binds to an existing session.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub transaction_id: Option<&'a str>,
}

/// Converts a `Serialize` value to `serde_json::Value`.
///
/// Panics only on serialization bugs (not possible for simple data
/// types), so calling code can treat this as infallible.
pub(super) fn to_value<T: Serialize>(payload: &T) -> Value {
  serde_json::to_value(payload).expect("payload serialization")
}
