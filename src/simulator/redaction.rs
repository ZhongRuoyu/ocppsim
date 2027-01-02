//! Filters protocol payloads before logging or publishing them.

use serde_json::{Number, Value};

use crate::ocpp::{BootReason, OcppVersion, StopReason};
use crate::sensitive::{
  REDACTED_VALUE, redact_text_secrets, redact_transfer_location,
};

use super::{
  Direction, MessageKind, OcppFrame, build_call, build_call_error,
  build_call_result, build_call_result_error, json, normalize_identifier,
  parse_frame,
};

/// Parses a frame for tracing and omits the original text if parsing fails.
pub(in crate::simulator) fn sanitized_trace_frame_text(text: &str) -> String {
  parse_frame(text).map_or_else(
    |_| "OCPP frame omitted from trace.".to_string(),
    |frame| sanitized_trace_frame(&frame),
  )
}

/// Redacts individual frame fields before serializing the trace as JSON.
pub(in crate::simulator) fn sanitized_trace_frame(frame: &OcppFrame) -> String {
  match frame {
    OcppFrame::Call {
      message_id,
      action,
      payload,
    } => build_call(
      &redact_text_secrets(message_id),
      &redact_text_secrets(action),
      &redact_call_payload(action, payload),
    ),
    OcppFrame::CallResult {
      message_id,
      payload,
    } => build_call_result(
      &redact_text_secrets(message_id),
      &redact_sensitive_fields(payload),
    ),
    OcppFrame::CallError {
      message_id,
      code,
      description,
      details: Some(details),
    } => build_call_error(
      &redact_text_secrets(message_id),
      &redact_text_secrets(code),
      &redact_text_secrets(description),
      &redact_sensitive_fields(details),
    ),
    OcppFrame::CallResultError {
      message_id,
      code,
      description,
      details: Some(details),
    } => build_call_result_error(
      &redact_text_secrets(message_id),
      &redact_text_secrets(code),
      &redact_text_secrets(description),
      &redact_sensitive_fields(details),
    ),
    OcppFrame::CallError { details: None, .. }
    | OcppFrame::CallResultError { details: None, .. } => {
      "OCPP error with undecodable details omitted from trace.".to_string()
    }
    OcppFrame::Send {
      message_id,
      action,
      payload,
    } => json!([
      6,
      redact_text_secrets(message_id),
      redact_text_secrets(action),
      redact_call_payload(action, payload)
    ])
    .to_string(),
    OcppFrame::Unsupported {
      message_type,
      message_id,
    } => json!([message_type, message_id.as_deref().map(redact_text_secrets)])
      .to_string(),
  }
}

/// Formats redacted error details for trace logging.
pub(in crate::simulator) fn sanitized_trace_details(details: &Value) -> String {
  redact_sensitive_fields(details).to_string()
}

/// Applies action-specific redaction before formatting a request body.
pub(in crate::simulator) fn sanitized_trace_payload(
  action: &str,
  payload: &Value,
) -> String {
  redact_call_payload(action, payload).to_string()
}

/// Combines recursive field masking with rules for indirect credential values.
fn redact_call_payload(action: &str, payload: &Value) -> Value {
  let mut redacted = redact_sensitive_fields(payload);
  match action {
    "ChangeConfiguration" => redact_change_configuration(&mut redacted),
    "SetNetworkProfile" => redact_set_network_profile(&mut redacted),
    "SetVariables" => redact_set_variables(&mut redacted),
    _ => {}
  }
  redacted
}

/// Masks the value when the selected configuration key is sensitive.
fn redact_change_configuration(payload: &mut Value) {
  let Some(key) = payload.get("key").and_then(Value::as_str) else {
    return;
  };
  if is_secret_variable(key)
    && let Some(object) = payload.as_object_mut()
  {
    object.insert(
      "value".to_string(),
      Value::String(REDACTED_VALUE.to_string()),
    );
  }
}

/// Masks attribute values belonging to credential variables in a batch.
fn redact_set_variables(payload: &mut Value) {
  let Some(entries) = payload
    .get_mut("setVariableData")
    .and_then(Value::as_array_mut)
  else {
    return;
  };
  for entry in entries {
    let variable_name = entry
      .get("variable")
      .and_then(Value::as_object)
      .and_then(|variable| variable.get("name"))
      .and_then(Value::as_str);
    if variable_name.is_some_and(is_secret_variable)
      && let Some(object) = entry.as_object_mut()
    {
      object.insert(
        "attributeValue".to_string(),
        Value::String(REDACTED_VALUE.to_string()),
      );
    }
  }
}

/// Masks the VPN key nested within connection data.
fn redact_set_network_profile(payload: &mut Value) {
  let Some(vpn) = payload
    .get_mut("connectionData")
    .and_then(Value::as_object_mut)
    .and_then(|connection_data| connection_data.get_mut("vpn"))
    .and_then(Value::as_object_mut)
  else {
    return;
  };
  if vpn.contains_key("key") {
    vpn.insert("key".to_string(), Value::String(REDACTED_VALUE.to_string()));
  }
}

/// Copies a JSON tree while masking credentials, tokens, and secrets in URLs.
fn redact_sensitive_fields(value: &Value) -> Value {
  match value {
    Value::Object(object) => Value::Object(
      object
        .iter()
        .map(|(key, value)| {
          let redacted_value =
            if is_secret_variable(key) || is_token_field(key, value) {
              Value::String(REDACTED_VALUE.to_string())
            } else if matches!(key.as_str(), "location" | "remoteLocation")
              && !(key == "location"
                && value
                  .as_str()
                  .and_then(crate::ocpp::MeterValueLocation::parse)
                  .is_some())
            {
              // Meter readings use named locations. Transfer locations can
              // contain signed queries even in requests rejected by validation.
              Value::String(value.as_str().map_or_else(
                || REDACTED_VALUE.to_owned(),
                redact_transfer_location,
              ))
            } else {
              redact_sensitive_fields(value)
            };
          (redact_text_secrets(key), redacted_value)
        })
        .collect(),
    ),
    Value::Array(items) => {
      Value::Array(items.iter().map(redact_sensitive_fields).collect())
    }
    Value::String(text) => Value::String(redact_text_secrets(text)),
    _ => value.clone(),
  }
}

/// Recognizes password and key names after case and separator normalization.
fn is_secret_variable(value: &str) -> bool {
  matches!(
    normalize_identifier(value).as_str(),
    "apnpassword"
      | "authorizationkey"
      | "basicauthpassword"
      | "password"
      | "simpin"
  )
}

/// Identifies string credentials while allowing traversal of token objects.
fn is_token_field(key: &str, value: &Value) -> bool {
  matches!(
    normalize_identifier(key).as_str(),
    "additionalidtoken" | "groupidtoken" | "idtag" | "idtoken" | "parentidtag"
  ) && value.is_string()
}

/// Projects only typed assertion fields. Opaque vendor data, configuration
/// writes, certificates, tokens, and free-form error details are omitted.
pub(super) fn observed_payload(
  protocol: OcppVersion,
  direction: Direction,
  kind: MessageKind,
  action: &str,
  payload: &Value,
) -> Option<Value> {
  // Bound work and retained memory independently of the WebSocket limit.
  // Omit the whole projection on overflow so it cannot look complete.
  let mut budget = 256;
  if !payload.is_object() {
    return None;
  }
  let mut projected =
    project_object(protocol, payload, false, &mut budget).ok()?;
  // Replies share the action name. Only the station's request carries
  // the offline flag, and absence is distinct from an explicit false.
  if matches!(protocol, OcppVersion::V2_0_1 | OcppVersion::V2_1)
    && action == "TransactionEvent"
    && direction == Direction::Outgoing
    && kind == MessageKind::Call
    && let Some(offline) = payload["offline"].as_bool()
  {
    projected["offline"] = offline.into();
  }
  // Reason fields use different wire enums and paths across the three calls.
  let reason = match (protocol, action) {
    (OcppVersion::V1_6, "StopTransaction") => payload["reason"]
      .as_str()
      .and_then(StopReason::parse)
      .and_then(StopReason::as_v1_6),
    (OcppVersion::V2_0_1 | OcppVersion::V2_1, "BootNotification") => {
      payload["reason"]
        .as_str()
        .and_then(BootReason::parse)
        .map(BootReason::as_str)
    }
    (OcppVersion::V2_0_1 | OcppVersion::V2_1, "TransactionEvent") => payload
      .pointer("/transactionInfo/stoppedReason")
      .and_then(Value::as_str)
      .and_then(StopReason::parse)
      .and_then(|reason| reason.as_v2_x(protocol)),
    _ => None,
  };
  if let Some(reason) = reason {
    let field = if action == "TransactionEvent" {
      &mut projected["transactionInfo"]["stoppedReason"]
    } else {
      &mut projected["reason"]
    };
    *field = reason.into();
  }
  Some(projected)
}

/// Copies permitted nested fields within a shared traversal budget.
fn project_object(
  protocol: OcppVersion,
  value: &Value,
  sampled: bool,
  budget: &mut usize,
) -> Result<Value, ()> {
  let mut fields = serde_json::Map::new();
  if let Some(object) = value.as_object() {
    for (key, value) in object {
      *budget = budget.checked_sub(1).ok_or(())?;
      let projected = match key.as_str() {
        "idTagInfo" | "idTokenInfo" | "transactionInfo" | "evse"
        | "unitOfMeasure"
          if value.is_object() =>
        {
          Some(project_object(protocol, value, false, budget)?)
        }
        "meterValue" | "sampledValue" if value.is_array() => {
          let mut list = Vec::new();
          for item in value.as_array().expect("checked array") {
            *budget = budget.checked_sub(1).ok_or(())?;
            if item.is_object() {
              list.push(project_object(
                protocol,
                item,
                key == "sampledValue",
                budget,
              )?);
            }
          }
          Some(Value::Array(list))
        }
        "value" if !sampled => None,
        _ => project_scalar(protocol, key, value)?,
      };
      if let Some(projected) = projected {
        fields.insert(key.clone(), projected);
      }
    }
  }
  Ok(Value::Object(fields))
}

/// Maximum length of a projected number, including sign and exponent.
const MAX_NUMBER_BYTES: usize = 80;

/// Checks numeric size before copying any arbitrary-precision digits.
/// An oversized number invalidates the whole projection.
fn project_scalar(
  protocol: OcppVersion,
  key: &str,
  value: &Value,
) -> Result<Option<Value>, ()> {
  use std::io::Write;

  match (key, value) {
    (
      "connectorId" | "evseId" | "id" | "interval" | "seqNo" | "remoteStartId"
      | "transactionId" | "meterStart" | "meterStop" | "multiplier" | "value",
      Value::Number(number),
    ) => {
      // A host can enable arbitrary precision. Bound formatting before
      // cloning the number, without allocating a second copy of its digits.
      let mut buffer = [0; MAX_NUMBER_BYTES];
      write!(&mut buffer[..], "{number}").map_err(|_| ())?;
    }
    // OCPP 1.6 encodes sampled values as decimal strings.
    ("value", Value::String(text)) => {
      if text.len() > MAX_NUMBER_BYTES {
        return Err(());
      }
      if text.parse::<Number>().is_err() {
        return Ok(None);
      }
    }
    _ => return Ok(project_text(protocol, key, value)),
  }
  Ok(Some(value.clone()))
}

/// Retains bounded text matching a recognized protocol field.
fn project_text(
  protocol: OcppVersion,
  key: &str,
  value: &Value,
) -> Option<Value> {
  use crate::ocpp::{
    ConnectorStatus, Measurand, MeterUnit, MeterValueLocation, ReadingContext,
    ResponseStatus, TransactionTriggerReason,
  };
  let text = value.as_str()?;
  // All visible strings pass type-specific bounds or protocol value lists.
  if text.len() > 80 {
    return None;
  }
  let safe = match key {
    "status" | "connectorStatus" | "chargingState" => {
      ResponseStatus::parse(text).is_some()
        || ConnectorStatus::parse(text).is_some()
        || matches!(text, "EVConnected" | "Idle")
    }
    "eventType" => matches!(text, "Started" | "Updated" | "Ended"),
    "measurand" => Measurand::parse(text).is_some(),
    "context" => ReadingContext::parse(text).is_some(),
    "unit" => {
      MeterUnit::parse(text).is_some()
        || (protocol != OcppVersion::V1_6
          && !text.is_empty()
          && Measurand::ALL.iter().any(|&measurand| {
            crate::metering::default_unit(measurand) == text
              && measurand.is_supported(protocol)
          }))
    }
    "location" => MeterValueLocation::parse(text).is_some(),
    "triggerReason" => TransactionTriggerReason::parse(text).is_some(),
    "currentTime" | "timestamp" => {
      chrono::DateTime::parse_from_rfc3339(text).is_ok()
    }
    "transactionId" => {
      (protocol != OcppVersion::V1_6
        && text.len() == uuid::fmt::Hyphenated::LENGTH
        && uuid::Uuid::try_parse(text).is_ok_and(|id| {
          id.get_version() == Some(uuid::Version::Random)
            && id.get_variant() == uuid::Variant::RFC4122
        }))
        || text
          .strip_prefix("tx-")
          .is_some_and(|id| id.parse::<u64>().is_ok())
    }
    _ => false,
  };
  safe.then(|| value.clone())
}

#[cfg(test)]
mod tests {
  use super::*;

  /// Projects a CALL sent by the station.
  fn observed_call(
    protocol: OcppVersion,
    action: &str,
    payload: &Value,
  ) -> Option<Value> {
    observed_payload(
      protocol,
      Direction::Outgoing,
      MessageKind::Call,
      action,
      payload,
    )
  }

  #[test]
  fn offline_is_a_boolean_on_the_transaction_request_only() {
    use Direction::{Incoming, Outgoing};
    use MessageKind::{Call, CallResult};
    use OcppVersion::{V1_6, V2_0_1, V2_1};

    let action = "TransactionEvent";
    for version in [V2_0_1, V2_1] {
      for offline in [true, false] {
        let body = json!({
          "offline": offline,
          "transactionInfo": {"offline": true},
          "idToken": {"idToken": "private"}
        });
        assert_eq!(
          observed_call(version, action, &body),
          Some(json!({"offline": offline, "transactionInfo": {}}))
        );
      }
      for invalid in [json!("true"), json!(1), json!(null), json!({"id": 1})] {
        assert_eq!(
          observed_call(version, action, &json!({"offline": invalid})),
          Some(json!({}))
        );
      }
    }
    for (version, direction, kind, name) in [
      (V1_6, Outgoing, Call, action),
      (V2_0_1, Outgoing, Call, "MeterValues"),
      (V2_1, Incoming, Call, action),
      (V2_1, Incoming, CallResult, action),
      (V2_1, Outgoing, CallResult, action),
    ] {
      let body = json!({"offline": true});
      assert_eq!(
        observed_payload(version, direction, kind, name, &body),
        Some(json!({}))
      );
    }
  }

  #[test]
  fn oversized_numbers_omit_only_projections_that_would_copy_them() {
    let text = "1".repeat(MAX_NUMBER_BYTES + 1);
    let number = text.parse::<Number>().unwrap();
    let project =
      |body: Value| observed_call(OcppVersion::V2_1, "TransactionEvent", &body);
    for body in [
      json!({"seqNo": number}),
      json!({"seqNo": 2, "evse": {"id": number}}),
      json!({"transactionInfo": {"remoteStartId": number}}),
      json!({"meterValue": [{"sampledValue": [
        {"value": 1}, {"value": number}
      ]}]}),
    ] {
      // Without arbitrary precision the stored number has already been
      // shortened to a float, which fits in the projection.
      assert_eq!(
        project(body).is_some(),
        number.to_string().len() <= MAX_NUMBER_BYTES
      );
    }
    let v1 = json!({"meterValue": [{"sampledValue": [
      {"value": text}
    ]}]});
    assert_eq!(observed_call(OcppVersion::V1_6, "MeterValues", &v1), None);

    // Values outside sampledValue and opaque data are never projected.
    assert_eq!(
      project(json!({"seqNo": 2, "value": number, "data": number})),
      Some(json!({"seqNo": 2}))
    );
  }

  #[test]
  fn projected_reasons_use_the_wire_spelling_for_the_field() {
    use OcppVersion::{V1_6, V2_0_1, V2_1};

    for (protocol, action, reason, retained) in [
      (V2_0_1, "BootNotification", "PowerUp", true),
      (V2_0_1, "BootNotification", "EVDisconnected", false),
      (V1_6, "StopTransaction", "EVDisconnected", true),
      (V1_6, "StopTransaction", "ev-disconnected", false),
      (V1_6, "StopTransaction", "EnergyLimitReached", false),
      (V2_0_1, "TransactionEvent", "Local", true),
      (V2_0_1, "TransactionEvent", "local", false),
      (
        V2_0_1,
        "TransactionEvent",
        "ReqEnergyTransferRejected",
        false,
      ),
      (V2_1, "TransactionEvent", "ReqEnergyTransferRejected", true),
    ] {
      let (payload, path) = if action == "TransactionEvent" {
        (
          json!({"transactionInfo": {"stoppedReason": reason}}),
          "/transactionInfo/stoppedReason",
        )
      } else {
        (json!({"reason": reason}), "/reason")
      };
      let projected = observed_call(protocol, action, &payload).unwrap();
      assert_eq!(
        projected.pointer(path).and_then(Value::as_str),
        retained.then_some(reason),
        "{protocol:?} {action} {reason}"
      );
    }
  }

  #[test]
  fn observed_transaction_ids_keep_wire_formats_and_omit_free_text() {
    let uuid = uuid::Uuid::new_v4();
    assert!(
      project_text(
        OcppVersion::V1_6,
        "transactionId",
        &json!(uuid.to_string())
      )
      .is_none()
    );
    for (text, visible) in [
      (uuid.to_string(), true),
      ("tx-1".to_owned(), true),
      (uuid.simple().to_string(), false),
      (uuid::Uuid::nil().to_string(), false),
      ("private transaction reference".to_owned(), false),
    ] {
      let value = json!(text);
      assert_eq!(
        project_text(OcppVersion::V2_1, "transactionId", &value),
        visible.then_some(value)
      );
    }
  }

  #[test]
  fn public_observations_keep_assertion_fields_and_withhold_secrets() {
    let payload = json!({
      "idTag": "token-secret",
      "idToken": {"idToken": "nested-secret"},
      "configurationKey": [{"key": "BasicAuthPassword", "value": "12345678"}],
      "key": "AuthorizationKey", "value": "12345678901234567890123456789012",
      "certificate": "-----BEGIN CERTIFICATE-----secret",
      "location": "https://user:secret@example.com/file?token=secret",
      "customData": {"vendorId": "anything", "value": 12345},
      "data": {"value": 12345},
      "status": "Accepted", "connectorId": 1,
      "meterValue": [{"sampledValue": [{"value": "12000", "unit": "Wh"}]}],
      "idTokenInfo": {"status": "Blocked", "idToken": "nested-secret"},
    });
    assert_eq!(
      observed_call(OcppVersion::V1_6, "MeterValues", &payload),
      Some(json!({
        "status": "Accepted", "connectorId": 1,
        "meterValue": [{"sampledValue": [{"value": "12000", "unit": "Wh"}]}],
        "idTokenInfo": {"status": "Blocked"},
      }))
    );
    let oversized = json!({"meterValue": vec![json!({}); 300]});
    assert!(
      observed_call(OcppVersion::V1_6, "MeterValues", &oversized).is_none()
    );
  }
}
