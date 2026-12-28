//! Provides configuration defaults and shared protocol helpers.

use std::collections::BTreeMap;

use anyhow::{Result, anyhow, bail};
use chrono::{SecondsFormat, Utc};
use http::HeaderMap;
use http::header::{
  SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_EXTENSIONS, SEC_WEBSOCKET_PROTOCOL,
  UPGRADE,
};
use serde_json::Value;

use crate::ocpp::{ConfigurationKey, OcppVersion, ResponseStatus, StopReason};
use crate::sensitive::REDACTED_VALUE;

use super::{
  ConfigurationEntry, ConfigurationOrigin, ErrorKind, OperationError,
  SecurityState, SimulatorConfig,
};

/// Display value substituted for sensitive configuration entries.
pub(in crate::simulator) const REDACTED_SENSITIVE_VALUE: &str = REDACTED_VALUE;

/// Checks the protocol scope of a key in the simulator's configuration map.
pub(in crate::simulator) fn configuration_key_in_scope(
  key: ConfigurationKey,
  protocol: OcppVersion,
) -> bool {
  key != ConfigurationKey::OfflineThreshold || protocol == OcppVersion::V2_0_1
}

/// Builds the baseline OCPP configuration key map exposed by the simulator.
pub(in crate::simulator) fn default_configuration_entries(
  config: &SimulatorConfig,
) -> BTreeMap<ConfigurationKey, ConfigurationEntry> {
  let mut entries = core_configuration_entries(config);
  entries.extend(security_configuration_entries(config));
  entries.retain(|key, _| configuration_key_in_scope(*key, config.protocol));
  for (key, entry) in &mut entries {
    if let Some(value) = config.ocpp_configs.get(&key.canonical()) {
      if !key.is_sensitive() {
        entry.value.clone_from(value);
      }
      entry.origin = ConfigurationOrigin::Profile;
    }
  }
  entries
}

/// Validates loaded OCPP values before startup or a connection-profile switch.
pub(in crate::simulator) fn validate_profile_configuration(
  config: &SimulatorConfig,
) -> Result<()> {
  let entries = default_configuration_entries(config);
  for (key, value) in &config.ocpp_configs {
    let entry = entries
      .get(key)
      .ok_or_else(|| anyhow!("Unsupported OCPP config: {}.", key.as_str()))?;
    // These settings also configure native startup state, even when OCPP
    // exposes their resulting values as read-only.
    if entry.read_only
      && !matches!(
        key,
        ConfigurationKey::NumberOfConnectors
          | ConfigurationKey::SecurityProfile
      )
    {
      bail!("OCPP config {} is read-only.", key.as_str());
    }
    super::workflow::validate_configuration_value(config.protocol, *key, value)
      .map_err(|error| {
        anyhow!("Invalid OCPP config {}: {error}", key.as_str())
      })?;
  }
  Ok(())
}

/// Builds the initial authorization, heartbeat, and connector settings.
fn core_configuration_entries(
  config: &SimulatorConfig,
) -> BTreeMap<ConfigurationKey, ConfigurationEntry> {
  let heartbeat_interval = config.heartbeat_seconds.unwrap_or(30).to_string();
  BTreeMap::from([
    (
      ConfigurationKey::AllowOfflineTxForUnknownId,
      ConfigurationEntry {
        value: "false".to_string(),
        read_only: false,
        origin: ConfigurationOrigin::Default,
      },
    ),
    (
      ConfigurationKey::AuthorizeRemoteTxRequests,
      ConfigurationEntry {
        value: "true".to_string(),
        read_only: false,
        origin: ConfigurationOrigin::Default,
      },
    ),
    (
      ConfigurationKey::HeartbeatInterval,
      ConfigurationEntry {
        value: heartbeat_interval,
        read_only: false,
        origin: if config.heartbeat_seconds.is_some() {
          ConfigurationOrigin::Local
        } else {
          ConfigurationOrigin::Default
        },
      },
    ),
    (
      ConfigurationKey::MeterValueSampleInterval,
      ConfigurationEntry {
        value: "60".to_string(),
        read_only: false,
        origin: ConfigurationOrigin::Default,
      },
    ),
    (
      ConfigurationKey::NumberOfConnectors,
      ConfigurationEntry {
        value: config.connectors.to_string(),
        read_only: true,
        origin: ConfigurationOrigin::Local,
      },
    ),
    (
      ConfigurationKey::OfflineThreshold,
      ConfigurationEntry {
        value: "300".to_string(),
        read_only: false,
        origin: ConfigurationOrigin::Default,
      },
    ),
    (
      ConfigurationKey::SupportedFeatureProfiles,
      ConfigurationEntry {
        value: "Core,FirmwareManagement,LocalAuthListManagement,\
SmartCharging,RemoteTrigger,Reservation,Security"
          .to_string(),
        read_only: true,
        origin: ConfigurationOrigin::Default,
      },
    ),
    (
      ConfigurationKey::WebSocketPingInterval,
      ConfigurationEntry {
        value: "0".to_string(),
        read_only: false,
        origin: ConfigurationOrigin::Default,
      },
    ),
  ])
}

/// Builds security policy, certificate, and transport configuration entries.
fn security_configuration_entries(
  config: &SimulatorConfig,
) -> BTreeMap<ConfigurationKey, ConfigurationEntry> {
  let mut entries = BTreeMap::from([
    (
      ConfigurationKey::AdditionalRootCertificateCheck,
      ConfigurationEntry {
        value: "false".to_string(),
        read_only: true,
        origin: ConfigurationOrigin::Default,
      },
    ),
    (
      ConfigurationKey::AllowSecurityProfileDowngrade,
      ConfigurationEntry {
        value: "false".to_string(),
        read_only: false,
        origin: ConfigurationOrigin::Default,
      },
    ),
    (
      ConfigurationKey::CertificateSignedMaxChainSize,
      ConfigurationEntry {
        value: "10000".to_string(),
        read_only: true,
        origin: ConfigurationOrigin::Default,
      },
    ),
    (
      ConfigurationKey::CertificateStoreMaxLength,
      ConfigurationEntry {
        value: SecurityState::DEFAULT_ROOT_CAPACITY.to_string(),
        read_only: true,
        origin: ConfigurationOrigin::Default,
      },
    ),
    (
      ConfigurationKey::CertSigningRepeatTimes,
      ConfigurationEntry {
        value: "3".to_string(),
        read_only: false,
        origin: ConfigurationOrigin::Default,
      },
    ),
    (
      ConfigurationKey::CertSigningWaitMinimum,
      ConfigurationEntry {
        value: "60".to_string(),
        read_only: false,
        origin: ConfigurationOrigin::Default,
      },
    ),
    (
      ConfigurationKey::CpoName,
      ConfigurationEntry {
        value: config.vendor.clone(),
        read_only: false,
        origin: ConfigurationOrigin::Local,
      },
    ),
    (
      ConfigurationKey::MaxCertificateChainSize,
      ConfigurationEntry {
        value: "10000".to_string(),
        read_only: true,
        origin: ConfigurationOrigin::Default,
      },
    ),
    (
      ConfigurationKey::OrganizationName,
      ConfigurationEntry {
        value: config.vendor.clone(),
        read_only: false,
        origin: ConfigurationOrigin::Local,
      },
    ),
    (
      ConfigurationKey::SupportedFileTransferProtocols,
      ConfigurationEntry {
        value: "HTTP,HTTPS".to_string(),
        read_only: false,
        origin: ConfigurationOrigin::Default,
      },
    ),
  ]);
  entries.extend(security_transport_configuration_entries(config));
  entries
}

/// Tracks the profile and credential origins without copying passwords.
fn security_transport_configuration_entries(
  config: &SimulatorConfig,
) -> BTreeMap<ConfigurationKey, ConfigurationEntry> {
  let password_origin = if config.basic_auth_password.is_some() {
    ConfigurationOrigin::Local
  } else {
    ConfigurationOrigin::Default
  };
  BTreeMap::from([
    (
      ConfigurationKey::AuthorizationKey,
      ConfigurationEntry {
        value: String::new(),
        read_only: false,
        origin: password_origin,
      },
    ),
    (
      ConfigurationKey::BasicAuthPassword,
      ConfigurationEntry {
        value: String::new(),
        read_only: false,
        origin: password_origin,
      },
    ),
    (
      ConfigurationKey::SecurityProfile,
      ConfigurationEntry {
        value: config.security_profile.unwrap_or(0).to_string(),
        read_only: config.protocol != OcppVersion::V1_6,
        origin: if config.security_profile.is_some() {
          ConfigurationOrigin::Local
        } else {
          ConfigurationOrigin::Default
        },
      },
    ),
  ])
}

/// Returns a UTC RFC3339 timestamp string for outbound OCPP payloads.
pub(in crate::simulator) fn now_timestamp() -> String {
  Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Extracts authorize response status from version-specific payload shapes.
pub(in crate::simulator) fn authorize_status(
  protocol: OcppVersion,
  payload: &Value,
) -> String {
  match protocol {
    OcppVersion::V1_6 => payload
      .get("idTagInfo")
      .and_then(Value::as_object)
      .and_then(|object| object.get("status"))
      .and_then(Value::as_str)
      .unwrap_or(ResponseStatus::Unknown.as_str())
      .to_string(),
    OcppVersion::V2_0_1 | OcppVersion::V2_1 => payload
      .get("idTokenInfo")
      .and_then(Value::as_object)
      .and_then(|object| object.get("status"))
      .and_then(Value::as_str)
      .unwrap_or(ResponseStatus::Unknown.as_str())
      .to_string(),
  }
}

/// Maps local stop reason text to an OCPP 1.6 stop reason value.
pub(in crate::simulator) fn map_stop_reason_v1_6(
  reason: Option<&str>,
  remote_stop: bool,
) -> StopReason {
  if remote_stop {
    return StopReason::Remote;
  }
  reason
    .and_then(StopReason::parse_user_input)
    .filter(|item| item.as_v1_6().is_some())
    .unwrap_or(StopReason::Local)
}

/// Maps local stop reason text to an OCPP 2.x stop reason value.
pub(in crate::simulator) fn map_stop_reason_v2_x(
  protocol: OcppVersion,
  reason: Option<&str>,
  remote_stop: bool,
) -> StopReason {
  if remote_stop {
    return StopReason::Remote;
  }
  reason
    .and_then(StopReason::parse_user_input)
    .filter(|item| item.as_v2_x(protocol).is_some())
    .unwrap_or(StopReason::Local)
}

/// Checks the server's complete selection after Tungstenite's handshake.
pub(in crate::simulator) fn validate_websocket_response(
  expected: &str,
  headers: &HeaderMap,
) -> Result<(), OperationError> {
  // Tungstenite verifies the first Upgrade and Sec-WebSocket-Accept
  // values. We offered only WebSocket, with no extensions (RFC 6455 4.1).
  if headers.get_all(UPGRADE).iter().count() != 1
    || headers.get_all(SEC_WEBSOCKET_ACCEPT).iter().count() != 1
    || headers.contains_key(SEC_WEBSOCKET_EXTENSIONS)
  {
    return Err(OperationError::new(
      ErrorKind::Protocol,
      "CSMS returned an invalid WebSocket upgrade response.",
    ));
  }

  if headers
    .get_all(SEC_WEBSOCKET_PROTOCOL)
    .iter()
    .eq([expected])
  {
    return Ok(());
  }
  Err(OperationError::new(
    ErrorKind::Protocol,
    format!(
      "CSMS did not negotiate required WebSocket subprotocol `{expected}`."
    ),
  ))
}

/// Reads a required non-empty string field from an inbound request payload.
pub(in crate::simulator) fn required_string_field<'a>(
  payload: &'a Value,
  field: &str,
) -> Result<&'a str> {
  payload
    .get(field)
    .and_then(Value::as_str)
    .filter(|value| !value.is_empty())
    .ok_or_else(|| anyhow!("{field} is required."))
}

/// Reads an integral JSON number within the requested type's bounds.
///
/// Draft 6 permits decimal and exponent notation for integers. Use the
/// stored decimal digits so arbitrary-precision fractions cannot round to
/// a valid identifier and casts cannot saturate out-of-range values.
pub(in crate::simulator) fn payload_integer<T: TryFrom<i128>>(
  value: &Value,
) -> Option<T> {
  let number = value.as_number()?;
  if let Some(integer) = number.as_i128() {
    return T::try_from(integer).ok();
  }
  let (significant, power) = integer_parts(number.as_str())?;
  let scale = 10_i128.checked_pow(u32::try_from(power).ok()?)?;
  let integer = significant.parse::<i128>().ok()?.checked_mul(scale)?;
  T::try_from(integer).ok()
}

/// Caps oversized positive whole intervals without rounding fractions.
pub(in crate::simulator) fn boot_interval_seconds(
  value: &Value,
) -> Option<u64> {
  payload_integer(value).or_else(|| {
    let text = value.as_number()?.as_str();
    (!text.starts_with('-') && integer_parts(text).is_some())
      .then_some(u64::MAX)
  })
}

/// Splits a whole JSON decimal into its signed digits and power of ten.
fn integer_parts(text: &str) -> Option<(String, u64)> {
  let (coefficient, exponent) =
    text.split_once(['e', 'E']).unwrap_or((text, "0"));
  let fraction = coefficient.split_once('.').map_or(0, |(_, f)| f.len());
  let mut digits = coefficient.replace('.', "");
  let significant = digits.trim_end_matches('0');
  if matches!(significant, "" | "-") {
    return Some(("0".into(), 0));
  }
  let zeros = digits.len() - significant.len();
  let power = exponent
    .parse::<i64>()
    .ok()?
    .checked_sub(i64::try_from(fraction).ok()?)?
    .checked_add(i64::try_from(zeros).ok()?)?;
  digits.truncate(significant.len());
  Some((digits, u64::try_from(power).ok()?))
}

/// Reads a required integer field from an inbound request payload.
pub(in crate::simulator) fn required_i64_field(
  payload: &Value,
  field: &str,
) -> Result<i64> {
  payload
    .get(field)
    .and_then(payload_integer)
    .ok_or_else(|| anyhow!("{field} is required."))
}

/// Reads a required connector-like `u16` field from a request payload.
pub(in crate::simulator) fn required_u16_field(
  payload: &Value,
  field: &str,
) -> Result<u16> {
  optional_u16_field(payload, field)?.ok_or_else(|| {
    anyhow!("{field} is required and must be an unsigned integer.")
  })
}

/// Reads a required unsigned integer field from an inbound request payload.
pub(in crate::simulator) fn required_u64_field(
  payload: &Value,
  field: &str,
) -> Result<u64> {
  payload
    .get(field)
    .and_then(payload_integer)
    .ok_or_else(|| anyhow!("{field} is required and must be unsigned."))
}

/// Reads an optional connector-like `u16` field from a request payload.
pub(in crate::simulator) fn optional_u16_field(
  payload: &Value,
  field: &str,
) -> Result<Option<u16>> {
  let Some(value) = payload.get(field) else {
    return Ok(None);
  };
  let raw = payload_integer::<u64>(value)
    .ok_or_else(|| anyhow!("{field} must be an unsigned integer."))?;
  let parsed = u16::try_from(raw).map_err(|_| {
    anyhow!("{field} is outside the supported connector range.")
  })?;
  Ok(Some(parsed))
}
