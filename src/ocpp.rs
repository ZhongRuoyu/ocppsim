use serde_json::{Value, json};

const OCPP_V1_6_AUTHORIZATION_KEY_MIN_LENGTH: usize = 32;
const OCPP_V1_6_AUTHORIZATION_KEY_MAX_LENGTH: usize = 40;
const OCPP_V2_X_BASIC_AUTH_PASSWORD_MIN_LENGTH: usize = 16;
const OCPP_V2_0_1_BASIC_AUTH_PASSWORD_MAX_LENGTH: usize = 40;
const OCPP_V2_1_BASIC_AUTH_PASSWORD_MAX_LENGTH: usize = 64;
const OCPP_MESSAGE_ID_MAX_CHARS: usize = 36;
const OCPP_V1_6_BOOT_VENDOR_MAX_CHARS: usize = 20;
const OCPP_V1_6_BOOT_MODEL_MAX_CHARS: usize = 20;
const OCPP_V2_X_BOOT_VENDOR_MAX_CHARS: usize = 50;
const OCPP_V2_X_BOOT_MODEL_MAX_CHARS: usize = 20;
const OCPP_BOOT_FIRMWARE_MAX_CHARS: usize = 50;
const OCPP_V1_6_ID_TOKEN_MAX_CHARS: usize = 20;
const OCPP_V2_0_1_ID_TOKEN_MAX_CHARS: usize = 36;
const OCPP_V2_1_ID_TOKEN_MAX_CHARS: usize = 255;
const OCPP_DATA_TRANSFER_VENDOR_ID_MAX_CHARS: usize = 255;
const OCPP_DATA_TRANSFER_MESSAGE_ID_MAX_CHARS: usize = 50;

/// Largest heartbeat interval supported by OCPP's signed 32-bit interval field.
pub const MAX_HEARTBEAT_INTERVAL_SECONDS: u64 = 2_147_483_647;

/// Validates a positive heartbeat interval before configuring a timer.
pub fn validate_heartbeat_interval(seconds: u64) -> Result<(), String> {
  if (1..=MAX_HEARTBEAT_INTERVAL_SECONDS).contains(&seconds) {
    Ok(())
  } else {
    Err(format!(
      "Heartbeat interval must be between 1 and \
      {MAX_HEARTBEAT_INTERVAL_SECONDS} seconds."
    ))
  }
}

/// Normalizes a comma-separated list of file-transfer protocol names.
pub fn parse_file_transfer_protocols(value: &str) -> Vec<String> {
  value
    .split(',')
    .map(str::trim)
    .filter(|item| !item.is_empty())
    .map(str::to_ascii_uppercase)
    .collect()
}

/// Returns the human-readable Basic Auth password requirement for a protocol.
pub fn basic_auth_password_requirement(protocol: OcppVersion) -> &'static str {
  match protocol {
    OcppVersion::V1_6 => {
      "32 to 40 ASCII hexadecimal characters in complete byte pairs"
    }
    OcppVersion::V2_0_1 => "16 to 40 OCPP passwordString characters",
    OcppVersion::V2_1 => "16 to 64 UTF-8 passwordString characters",
  }
}

/// Returns whether a Basic Auth password fits the active OCPP protocol.
pub fn is_valid_basic_auth_password(
  protocol: OcppVersion,
  value: &str,
) -> bool {
  match protocol {
    OcppVersion::V1_6 => is_valid_v1_6_authorization_key(value),
    OcppVersion::V2_0_1 => is_valid_v2_0_1_basic_auth_password(value),
    OcppVersion::V2_1 => has_char_length(
      value,
      OCPP_V2_X_BASIC_AUTH_PASSWORD_MIN_LENGTH,
      OCPP_V2_1_BASIC_AUTH_PASSWORD_MAX_LENGTH,
    ),
  }
}

/// Validates configured `BootNotification` identity fields against schemas.
pub fn validate_boot_notification_fields(
  protocol: OcppVersion,
  vendor: &str,
  model: &str,
  firmware: &str,
) -> Result<(), String> {
  let (vendor_field, vendor_max, model_field, model_max) = match protocol {
    OcppVersion::V1_6 => (
      "chargePointVendor",
      OCPP_V1_6_BOOT_VENDOR_MAX_CHARS,
      "chargePointModel",
      OCPP_V1_6_BOOT_MODEL_MAX_CHARS,
    ),
    OcppVersion::V2_0_1 | OcppVersion::V2_1 => (
      "chargingStation.vendorName",
      OCPP_V2_X_BOOT_VENDOR_MAX_CHARS,
      "chargingStation.model",
      OCPP_V2_X_BOOT_MODEL_MAX_CHARS,
    ),
  };
  validate_max_chars(vendor_field, vendor, vendor_max)?;
  validate_max_chars(model_field, model, model_max)?;
  validate_max_chars("firmwareVersion", firmware, OCPP_BOOT_FIRMWARE_MAX_CHARS)
}

/// Validates an authorization token before emitting it in outbound requests.
pub fn validate_outbound_id_token(
  protocol: OcppVersion,
  value: &str,
) -> Result<(), String> {
  let (field, max) = match protocol {
    OcppVersion::V1_6 => ("idTag", OCPP_V1_6_ID_TOKEN_MAX_CHARS),
    OcppVersion::V2_0_1 => ("idToken.idToken", OCPP_V2_0_1_ID_TOKEN_MAX_CHARS),
    OcppVersion::V2_1 => ("idToken.idToken", OCPP_V2_1_ID_TOKEN_MAX_CHARS),
  };
  validate_max_chars(field, value, max)
}

/// Validates charge-point-initiated `DataTransfer` fields.
pub fn validate_data_transfer_fields(
  vendor_id: &str,
  message_id: Option<&str>,
) -> Result<(), String> {
  validate_max_chars(
    "vendorId",
    vendor_id,
    OCPP_DATA_TRANSFER_VENDOR_ID_MAX_CHARS,
  )?;
  if let Some(message_id) = message_id {
    validate_max_chars(
      "messageId",
      message_id,
      OCPP_DATA_TRANSFER_MESSAGE_ID_MAX_CHARS,
    )?;
  }
  Ok(())
}

fn is_valid_v1_6_authorization_key(value: &str) -> bool {
  let bytes = value.as_bytes();
  (OCPP_V1_6_AUTHORIZATION_KEY_MIN_LENGTH
    ..=OCPP_V1_6_AUTHORIZATION_KEY_MAX_LENGTH)
    .contains(&bytes.len())
    && bytes.len().is_multiple_of(2)
    && bytes.iter().all(u8::is_ascii_hexdigit)
}

fn is_valid_v2_0_1_basic_auth_password(value: &str) -> bool {
  has_char_length(
    value,
    OCPP_V2_X_BASIC_AUTH_PASSWORD_MIN_LENGTH,
    OCPP_V2_0_1_BASIC_AUTH_PASSWORD_MAX_LENGTH,
  ) && value.chars().all(is_v2_0_1_password_string_char)
}

fn has_char_length(value: &str, min: usize, max: usize) -> bool {
  (min..=max).contains(&value.chars().count())
}

fn validate_max_chars(
  field: &str,
  value: &str,
  max: usize,
) -> Result<(), String> {
  let actual = value.chars().count();
  if actual > max {
    return Err(format!(
      "{field} must be at most {max} characters, got {actual}."
    ));
  }
  Ok(())
}

fn is_v2_0_1_password_string_char(character: char) -> bool {
  character.is_ascii_alphanumeric()
    || matches!(
      character,
      '*' | '-' | '_' | '=' | ':' | '+' | '|' | '@' | '.'
    )
}

/// OCPP dialects supported within the simulator's documented protocol subset.
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OcppVersion {
  /// OCPP 1.6 JSON framing with separate transaction start and stop messages.
  V1_6,
  /// OCPP 2.0.1 framing and the implemented `TransactionEvent` workflows.
  V2_0_1,
  /// OCPP 2.1 framing, including its additional message and measurand tokens.
  V2_1,
}

impl OcppVersion {
  /// Returns the standards label used in human-facing output.
  #[must_use]
  pub fn label(self) -> &'static str {
    match self {
      Self::V1_6 => "1.6",
      Self::V2_0_1 => "2.0.1",
      Self::V2_1 => "2.1",
    }
  }

  /// Returns the WebSocket subprotocol token for the selected version.
  #[must_use]
  pub fn subprotocol(self) -> &'static str {
    match self {
      Self::V1_6 => "ocpp1.6",
      Self::V2_0_1 => "ocpp2.0.1",
      Self::V2_1 => "ocpp2.1",
    }
  }
}

#[cfg(any(feature = "terminal", test))]
pub const OCPP_V1_6_SUPPORTED_ACTIONS: &[&str] = &[
  "Authorize",
  "BootNotification",
  "CancelReservation",
  "CertificateSigned",
  "ChangeAvailability",
  "ChangeConfiguration",
  "ClearCache",
  "ClearChargingProfile",
  "DataTransfer",
  "DeleteCertificate",
  "DiagnosticsStatusNotification",
  "ExtendedTriggerMessage",
  "FirmwareStatusNotification",
  "GetCompositeSchedule",
  "GetConfiguration",
  "GetDiagnostics",
  "GetInstalledCertificateIds",
  "GetLocalListVersion",
  "GetLog",
  "Heartbeat",
  "InstallCertificate",
  "LogStatusNotification",
  "MeterValues",
  "RemoteStartTransaction",
  "RemoteStopTransaction",
  "ReserveNow",
  "Reset",
  "SecurityEventNotification",
  "SendLocalList",
  "SetChargingProfile",
  "SignCertificate",
  "SignedFirmwareStatusNotification",
  "SignedUpdateFirmware",
  "StartTransaction",
  "StatusNotification",
  "StopTransaction",
  "TriggerMessage",
  "UnlockConnector",
  "UpdateFirmware",
];

#[cfg(any(feature = "terminal", test))]
pub const OCPP_V2_X_COMMON_SUPPORTED_ACTIONS: &[&str] = &[
  "Authorize",
  "BootNotification",
  "CancelReservation",
  "CertificateSigned",
  "ChangeAvailability",
  "ClearCache",
  "ClearChargingProfile",
  "DataTransfer",
  "DeleteCertificate",
  "FirmwareStatusNotification",
  "GetCompositeSchedule",
  "GetInstalledCertificateIds",
  "GetLocalListVersion",
  "GetLog",
  "GetVariables",
  "Heartbeat",
  "InstallCertificate",
  "LogStatusNotification",
  "MeterValues",
  "RequestStartTransaction",
  "RequestStopTransaction",
  "ReserveNow",
  "Reset",
  "SecurityEventNotification",
  "SendLocalList",
  "SetChargingProfile",
  "SetVariables",
  "SignCertificate",
  "StatusNotification",
  "TransactionEvent",
  "TriggerMessage",
  "UnlockConnector",
  "UpdateFirmware",
];

pub const OCPP_V2_0_1_UNSUPPORTED_ACTIONS: &[&str] = &[
  "ClearDisplayMessage",
  "ClearVariableMonitoring",
  "ClearedChargingLimit",
  "CostUpdated",
  "CustomerInformation",
  "Get15118EVCertificate",
  "GetBaseReport",
  "GetCertificateStatus",
  "GetChargingProfiles",
  "GetDisplayMessages",
  "GetMonitoringReport",
  "GetReport",
  "GetTransactionStatus",
  "NotifyChargingLimit",
  "NotifyCustomerInformation",
  "NotifyDisplayMessages",
  "NotifyEVChargingNeeds",
  "NotifyEVChargingSchedule",
  "NotifyEvent",
  "NotifyMonitoringReport",
  "NotifyReport",
  "PublishFirmware",
  "PublishFirmwareStatusNotification",
  "ReportChargingProfiles",
  "ReservationStatusUpdate",
  "SetDisplayMessage",
  "SetMonitoringBase",
  "SetMonitoringLevel",
  "SetNetworkProfile",
  "SetVariableMonitoring",
  "UnpublishFirmware",
];

pub const OCPP_V2_1_UNSUPPORTED_ACTIONS: &[&str] = &[
  "AFRRSignal",
  "AdjustPeriodicEventStream",
  "BatterySwap",
  "ChangeTransactionTariff",
  "ClearDERControl",
  "ClearTariffs",
  "ClosePeriodicEventStream",
  "GetCertificateChainStatus",
  "GetDERControl",
  "GetPeriodicEventStream",
  "GetTariffs",
  "NotifyAllowedEnergyTransfer",
  "NotifyDERAlarm",
  "NotifyDERStartStop",
  "NotifyPeriodicEventStream",
  "NotifyPriorityCharging",
  "NotifySettlement",
  "NotifyWebPaymentStarted",
  "OpenPeriodicEventStream",
  "PullDynamicScheduleUpdate",
  "ReportDERControl",
  "RequestBatterySwap",
  "SetDERControl",
  "SetDefaultTariff",
  "UpdateDynamicSchedule",
  "UsePriorityCharging",
  "VatNumberValidation",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OcppMessageTypeId {
  Call,
  CallResult,
  CallError,
  CallResultError,
  Send,
}

impl OcppMessageTypeId {
  /// Parses a numeric OCPP `MessageTypeId` into a typed enum.
  pub fn from_i64(value: i64) -> Option<Self> {
    match value {
      2 => Some(Self::Call),
      3 => Some(Self::CallResult),
      4 => Some(Self::CallError),
      5 => Some(Self::CallResultError),
      6 => Some(Self::Send),
      _ => None,
    }
  }

  /// Returns the integer encoding for this OCPP `MessageTypeId`.
  pub fn value(self) -> i64 {
    match self {
      Self::Call => 2,
      Self::CallResult => 3,
      Self::CallError => 4,
      Self::CallResultError => 5,
      Self::Send => 6,
    }
  }
}

macro_rules! wire_enum {
  (
    $(#[$enum_attr:meta])*
    $vis:vis enum $name:ident {
      $(
        $(#[$variant_attr:meta])*
        $variant:ident => $wire:tt,
      )+
    }
  ) => {
    // Exhaustive wire enums intentionally include tokens that this simulator
    // does not currently emit.
    #[allow(dead_code)]
    $(#[$enum_attr])*
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    $vis enum $name {
      $(
        $(#[$variant_attr])*
        $variant,
      )+
    }

    #[allow(dead_code)]
    impl $name {
      /// All recognized tokens, in declaration order.
      ///
      /// Membership does not establish support in a particular OCPP version.
      pub const ALL: &'static [Self] = &[
        $(
          Self::$variant,
        )+
      ];

      /// Returns the canonical OCPP spelling.
      #[must_use]
      pub const fn as_str(self) -> &'static str {
        match self {
          $(
            Self::$variant => wire_enum!(@unwrap $wire),
          )+
        }
      }

      /// Parses an exact, case-sensitive OCPP spelling.
      ///
      /// Returns `None` for unrecognized tokens.
      /// Parsing does not check whether the selected protocol accepts the value.
      #[must_use]
      pub fn parse(value: &str) -> Option<Self> {
        match value {
          $(
            wire_enum!(@unwrap $wire) => Some(Self::$variant),
          )+
          _ => None,
        }
      }
    }
  };

  (@unwrap { $lit:literal }) => { $lit };
  (@unwrap $lit:literal) => { $lit };
}

/// Recognized OCPP configuration keys and aliases.
///
/// [`crate::Snapshot::configuration`] lists the keys supported by an instance
/// and whether each is writable.
/// Variant descriptions give the standard meanings.
/// Explicit simulator notes identify implemented effects or values that are
/// only stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum ConfigurationKey {
  /// Permission for offline starts with unknown tokens.
  /// The simulator stores this flag without changing offline authorization.
  AllowOfflineTxForUnknownId,
  /// Additional CSMS-root installation checks, reported as a capability.
  /// The simulator does not perform cryptographic certificate-chain checks.
  AdditionalRootCertificateCheck,
  /// Whether successful authorizations may populate an authorization cache.
  AuthorizationCacheEnabled,
  /// Write-only Basic Auth secret.
  /// OCPP 1.6 expects hexadecimal key bytes.
  /// Updating a connected instance requests a security reconnect.
  AuthorizationKey,
  /// Whether an OCPP 1.6 remote start first sends an `Authorize` request.
  AuthorizeRemoteTxRequests,
  /// OCPP 2.x name for the secret shared with [`Self::AuthorizationKey`].
  BasicAuthPassword,
  /// Number of indicator-light repetitions used to identify a charge point.
  BlinkRepeat,
  /// Compatibility alias for [`Self::MaxCertificateChainSize`].
  CertificateSignedMaxChainSize,
  /// Maximum number of certificate entries retained in the simulated store.
  CertificateStoreMaxLength,
  /// Clock-aligned metering interval, in seconds.
  /// The standard uses zero to disable clock-aligned sampling.
  ClockAlignedDataInterval,
  /// Seconds allowed for a vehicle to connect after authorization.
  ConnectionTimeOut,
  /// Comma-separated connector-to-phase-rotation assignments.
  ConnectorPhaseRotation,
  /// Maximum number of entries in the connector phase-rotation list.
  ConnectorPhaseRotationMaxLength,
  /// Security organization name, initially derived from the configured vendor.
  CpoName,
  /// Certificate-signing retry count.
  /// The simulator stores it without scheduling automatic retries.
  CertSigningRepeatTimes,
  /// Minimum certificate-signing retry delay, in seconds.
  /// The simulator stores it without scheduling automatic retries.
  CertSigningWaitMinimum,
  /// Maximum number of keys allowed in one `GetConfiguration` request.
  GetConfigurationMaxKeys,
  /// Positive periodic-heartbeat interval in seconds.
  /// A simulator configuration write restarts an active timer.
  /// A paused timer remains paused.
  HeartbeatInterval,
  /// Indicator-light brightness as a percentage of maximum intensity.
  LightIntensity,
  /// Whether cached or locally listed tokens may authorize an offline start.
  LocalAuthorizeOffline,
  /// Whether local authorization may start charging before a CSMS response.
  LocalPreAuthorize,
  /// Maximum additional energy, in Wh, permitted after token invalidation.
  MaxEnergyOnInvalidId,
  /// Comma-separated measurands requested for clock-aligned samples.
  MeterValuesAlignedData,
  /// Maximum number of entries in the clock-aligned measurand list.
  MeterValuesAlignedDataMaxLength,
  /// Comma-separated measurands requested for periodic samples.
  MeterValuesSampledData,
  /// Maximum number of entries in the periodic-sample measurand list.
  MeterValuesSampledDataMaxLength,
  /// Periodic metering interval in seconds.
  /// The simulator stores it without starting a sampling timer.
  MeterValueSampleInterval,
  /// Seconds a connector status must persist before it is reported.
  MinimumStatusDuration,
  /// Physical connector count, excluding connector zero.
  /// Derived from simulator startup settings and read-only at runtime.
  NumberOfConnectors,
  /// Number of retries allowed after a failed reset attempt.
  ResetRetries,
  /// Whether unplugging the vehicle should end its transaction.
  StopTransactionOnEvSideDisconnect,
  /// Whether a token rejection should stop its active transaction.
  StopTransactionOnInvalidId,
  /// Clock-aligned measurands to attach to transaction-stop data.
  StopTxnAlignedData,
  /// Maximum number of clock-aligned transaction-stop measurands.
  StopTxnAlignedDataMaxLength,
  /// Periodic measurands to attach to transaction-stop data.
  StopTxnSampledData,
  /// Maximum number of periodic transaction-stop measurands.
  StopTxnSampledDataMaxLength,
  /// Comma-separated feature families advertised by the charge point.
  SupportedFeatureProfiles,
  /// Maximum number of entries in the advertised feature-family list.
  SupportedFeatureProfilesMaxLength,
  /// Maximum send attempts for transaction-related messages.
  TransactionMessageAttempts,
  /// Delay between transaction-message retries, in seconds.
  TransactionMessageRetryInterval,
  /// Whether removing the vehicle-side plug should release the cable lock.
  UnlockConnectorOnEvSideDisconnect,
  /// WebSocket ping interval in seconds.
  /// The simulator stores it without starting a ping timer.
  WebSocketPingInterval,
  /// Whether the local authorization list may participate in authorization.
  LocalAuthListEnabled,
  /// Maximum number of entries retained in the local authorization list.
  LocalAuthListMaxLength,
  /// Maximum entries accepted in one local-authorization-list update.
  SendLocalListMaxLength,
  /// Whether reservations may target connector zero instead of one connector.
  ReserveConnectorZeroSupported,
  /// Selected transport security: 0 unspecified, 1 Basic Auth over WebSocket,
  /// 2 Basic Auth over TLS, or 3 mutual TLS.
  /// Read-only for OCPP 2.x writes.
  SecurityProfile,
  /// Highest supported charging-profile stack level.
  ChargeProfileMaxStackLevel,
  /// Comma-separated charging-schedule units, such as `A` and `W`.
  ChargingScheduleAllowedChargingRateUnit,
  /// Maximum number of periods in one charging schedule.
  ChargingScheduleMaxPeriods,
  /// Whether charging can switch between three-phase and single-phase use.
  ConnectorSwitch3to1PhaseSupported,
  /// Maximum number of charging profiles retained at once.
  MaxChargingProfilesInstalled,
  /// Read-only limit on the size of a received certificate-chain string.
  MaxCertificateChainSize,
  /// Alias for the security organization name stored under [`Self::CpoName`].
  OrganizationName,
  /// Allowed URI schemes for simulated file transfers.
  /// Applies to firmware, diagnostics, and security-log workflows.
  SupportedFileTransferProtocols,
  /// Permission flag for security-profile downgrades.
  /// The simulator continues to reject OCPP 1.6 downgrades.
  AllowSecurityProfileDowngrade,
}

impl ConfigurationKey {
  /// Returns whether the key uses text rather than a boolean or numeric value.
  /// Comma-separated configuration lists count as text.
  #[must_use]
  pub const fn is_string(self) -> bool {
    matches!(
      self,
      Self::AuthorizationKey
        | Self::BasicAuthPassword
        | Self::ConnectorPhaseRotation
        | Self::CpoName
        | Self::MeterValuesAlignedData
        | Self::MeterValuesSampledData
        | Self::StopTxnAlignedData
        | Self::StopTxnSampledData
        | Self::SupportedFeatureProfiles
        | Self::ChargingScheduleAllowedChargingRateUnit
        | Self::OrganizationName
        | Self::SupportedFileTransferProtocols
    )
  }

  /// Returns the shared storage key for configuration aliases.
  #[must_use]
  pub const fn canonical(self) -> Self {
    match self {
      Self::BasicAuthPassword => Self::AuthorizationKey,
      Self::OrganizationName => Self::CpoName,
      Self::CertificateSignedMaxChainSize => Self::MaxCertificateChainSize,
      _ => self,
    }
  }

  /// Returns known finite choices, or an empty slice when none are enumerated.
  ///
  /// File-transfer protocol choices describe individual list members.
  /// Numeric bounds, read-only rules, and protocol checks still apply when
  /// no choices are listed.
  #[must_use]
  pub const fn value_options(self) -> &'static [&'static str] {
    match self {
      Self::AllowOfflineTxForUnknownId
      | Self::AuthorizeRemoteTxRequests
      | Self::AllowSecurityProfileDowngrade
      | Self::AdditionalRootCertificateCheck => &["false", "true"],
      Self::SecurityProfile => &["0", "1", "2", "3"],
      Self::SupportedFileTransferProtocols => &["HTTP", "HTTPS", "FTP", "FTPS"],
      _ => &[],
    }
  }

  /// Returns whether this key contains a password that must not be displayed.
  #[must_use]
  pub const fn is_sensitive(self) -> bool {
    matches!(self, Self::AuthorizationKey | Self::BasicAuthPassword)
  }

  /// OCPP 1.6 key catalog, including security-extension names.
  /// This includes keys the simulator does not implement or expose.
  #[allow(dead_code)]
  pub const V1_6_STANDARD: &'static [Self] = &[
    Self::AllowOfflineTxForUnknownId,
    Self::AdditionalRootCertificateCheck,
    Self::AuthorizationCacheEnabled,
    Self::AuthorizationKey,
    Self::AuthorizeRemoteTxRequests,
    Self::BlinkRepeat,
    Self::ClockAlignedDataInterval,
    Self::ConnectionTimeOut,
    Self::ConnectorPhaseRotation,
    Self::ConnectorPhaseRotationMaxLength,
    Self::GetConfigurationMaxKeys,
    Self::HeartbeatInterval,
    Self::LightIntensity,
    Self::LocalAuthorizeOffline,
    Self::LocalPreAuthorize,
    Self::MaxEnergyOnInvalidId,
    Self::MeterValuesAlignedData,
    Self::MeterValuesAlignedDataMaxLength,
    Self::MeterValuesSampledData,
    Self::MeterValuesSampledDataMaxLength,
    Self::MeterValueSampleInterval,
    Self::MinimumStatusDuration,
    Self::NumberOfConnectors,
    Self::ResetRetries,
    Self::StopTransactionOnEvSideDisconnect,
    Self::StopTransactionOnInvalidId,
    Self::StopTxnAlignedData,
    Self::StopTxnAlignedDataMaxLength,
    Self::StopTxnSampledData,
    Self::StopTxnSampledDataMaxLength,
    Self::SupportedFeatureProfiles,
    Self::SupportedFeatureProfilesMaxLength,
    Self::TransactionMessageAttempts,
    Self::TransactionMessageRetryInterval,
    Self::UnlockConnectorOnEvSideDisconnect,
    Self::WebSocketPingInterval,
    Self::LocalAuthListEnabled,
    Self::LocalAuthListMaxLength,
    Self::SendLocalListMaxLength,
    Self::ReserveConnectorZeroSupported,
    Self::SecurityProfile,
    Self::ChargeProfileMaxStackLevel,
    Self::ChargingScheduleAllowedChargingRateUnit,
    Self::ChargingScheduleMaxPeriods,
    Self::ConnectorSwitch3to1PhaseSupported,
    Self::MaxChargingProfilesInstalled,
  ];

  /// Returns this key's OCPP spelling, preserving alias names.
  /// Use [`Self::canonical`] to obtain the shared storage key first.
  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::AllowOfflineTxForUnknownId => "AllowOfflineTxForUnknownId",
      Self::AdditionalRootCertificateCheck => "AdditionalRootCertificateCheck",
      Self::AuthorizationCacheEnabled => "AuthorizationCacheEnabled",
      Self::AuthorizationKey => "AuthorizationKey",
      Self::AuthorizeRemoteTxRequests => "AuthorizeRemoteTxRequests",
      Self::BasicAuthPassword => "BasicAuthPassword",
      Self::BlinkRepeat => "BlinkRepeat",
      Self::CertificateSignedMaxChainSize => "CertificateSignedMaxChainSize",
      Self::CertificateStoreMaxLength => "CertificateStoreMaxLength",
      Self::ClockAlignedDataInterval => "ClockAlignedDataInterval",
      Self::ConnectionTimeOut => "ConnectionTimeOut",
      Self::ConnectorPhaseRotation => "ConnectorPhaseRotation",
      Self::ConnectorPhaseRotationMaxLength => {
        "ConnectorPhaseRotationMaxLength"
      }
      Self::CpoName => "CpoName",
      Self::CertSigningRepeatTimes => "CertSigningRepeatTimes",
      Self::CertSigningWaitMinimum => "CertSigningWaitMinimum",
      Self::GetConfigurationMaxKeys => "GetConfigurationMaxKeys",
      Self::HeartbeatInterval => "HeartbeatInterval",
      Self::LightIntensity => "LightIntensity",
      Self::LocalAuthorizeOffline => "LocalAuthorizeOffline",
      Self::LocalPreAuthorize => "LocalPreAuthorize",
      Self::MaxEnergyOnInvalidId => "MaxEnergyOnInvalidId",
      Self::MeterValuesAlignedData => "MeterValuesAlignedData",
      Self::MeterValuesAlignedDataMaxLength => {
        "MeterValuesAlignedDataMaxLength"
      }
      Self::MeterValuesSampledData => "MeterValuesSampledData",
      Self::MeterValuesSampledDataMaxLength => {
        "MeterValuesSampledDataMaxLength"
      }
      Self::MeterValueSampleInterval => "MeterValueSampleInterval",
      Self::MinimumStatusDuration => "MinimumStatusDuration",
      Self::NumberOfConnectors => "NumberOfConnectors",
      Self::ResetRetries => "ResetRetries",
      Self::StopTransactionOnEvSideDisconnect => {
        "StopTransactionOnEVSideDisconnect"
      }
      Self::StopTransactionOnInvalidId => "StopTransactionOnInvalidId",
      Self::StopTxnAlignedData => "StopTxnAlignedData",
      Self::StopTxnAlignedDataMaxLength => "StopTxnAlignedDataMaxLength",
      Self::StopTxnSampledData => "StopTxnSampledData",
      Self::StopTxnSampledDataMaxLength => "StopTxnSampledDataMaxLength",
      Self::SupportedFeatureProfiles => "SupportedFeatureProfiles",
      Self::SupportedFeatureProfilesMaxLength => {
        "SupportedFeatureProfilesMaxLength"
      }
      Self::TransactionMessageAttempts => "TransactionMessageAttempts",
      Self::TransactionMessageRetryInterval => {
        "TransactionMessageRetryInterval"
      }
      Self::UnlockConnectorOnEvSideDisconnect => {
        "UnlockConnectorOnEVSideDisconnect"
      }
      Self::WebSocketPingInterval => "WebSocketPingInterval",
      Self::LocalAuthListEnabled => "LocalAuthListEnabled",
      Self::LocalAuthListMaxLength => "LocalAuthListMaxLength",
      Self::SendLocalListMaxLength => "SendLocalListMaxLength",
      Self::ReserveConnectorZeroSupported => "ReserveConnectorZeroSupported",
      Self::SecurityProfile => "SecurityProfile",
      Self::ChargeProfileMaxStackLevel => "ChargeProfileMaxStackLevel",
      Self::ChargingScheduleAllowedChargingRateUnit => {
        "ChargingScheduleAllowedChargingRateUnit"
      }
      Self::ChargingScheduleMaxPeriods => "ChargingScheduleMaxPeriods",
      Self::ConnectorSwitch3to1PhaseSupported => {
        "ConnectorSwitch3to1PhaseSupported"
      }
      Self::MaxChargingProfilesInstalled => "MaxChargingProfilesInstalled",
      Self::MaxCertificateChainSize => "MaxCertificateChainSize",
      Self::OrganizationName => "OrganizationName",
      Self::SupportedFileTransferProtocols => "SupportedFileTransferProtocols",
      Self::AllowSecurityProfileDowngrade => "AllowSecurityProfileDowngrade",
    }
  }

  /// Parses a key while ignoring ASCII case and non-alphanumeric characters.
  ///
  /// Returns `None` for unknown names and preserves recognized aliases as
  /// distinct variants.
  /// Check [`crate::Snapshot::configuration`] for support on an instance.
  #[must_use]
  pub fn parse(value: &str) -> Option<Self> {
    match normalize_wire_identifier(value).as_str() {
      "allowofflinetxforunknownid" => Some(Self::AllowOfflineTxForUnknownId),
      "additionalrootcertificatecheck" => {
        Some(Self::AdditionalRootCertificateCheck)
      }
      "authorizationcacheenabled" => Some(Self::AuthorizationCacheEnabled),
      "authorizationkey" => Some(Self::AuthorizationKey),
      "authorizeremotetxrequests" | "authorizationremotetxrequests" => {
        Some(Self::AuthorizeRemoteTxRequests)
      }
      "basicauthpassword" => Some(Self::BasicAuthPassword),
      "blinkrepeat" => Some(Self::BlinkRepeat),
      "certificatesignedmaxchainsize" => {
        Some(Self::CertificateSignedMaxChainSize)
      }
      "certificatestoremaxlength" => Some(Self::CertificateStoreMaxLength),
      "clockaligneddatainterval" => Some(Self::ClockAlignedDataInterval),
      "connectiontimeout" => Some(Self::ConnectionTimeOut),
      "connectorphaserotation" => Some(Self::ConnectorPhaseRotation),
      "connectorphaserotationmaxlength" => {
        Some(Self::ConnectorPhaseRotationMaxLength)
      }
      "cponame" => Some(Self::CpoName),
      "certsigningrepeattimes" => Some(Self::CertSigningRepeatTimes),
      "certsigningwaitminimum" => Some(Self::CertSigningWaitMinimum),
      "getconfigurationmaxkeys" => Some(Self::GetConfigurationMaxKeys),
      "heartbeatinterval" => Some(Self::HeartbeatInterval),
      "lightintensity" => Some(Self::LightIntensity),
      "localauthorizeoffline" => Some(Self::LocalAuthorizeOffline),
      "localpreauthorize" => Some(Self::LocalPreAuthorize),
      "maxenergyoninvalidid" => Some(Self::MaxEnergyOnInvalidId),
      "metervaluesaligneddata" => Some(Self::MeterValuesAlignedData),
      "metervaluesaligneddatamaxlength" => {
        Some(Self::MeterValuesAlignedDataMaxLength)
      }
      "metervaluessampleddata" => Some(Self::MeterValuesSampledData),
      "metervaluessampleddatamaxlength" => {
        Some(Self::MeterValuesSampledDataMaxLength)
      }
      "metervaluesampleinterval" => Some(Self::MeterValueSampleInterval),
      "minimumstatusduration" => Some(Self::MinimumStatusDuration),
      "numberofconnectors" => Some(Self::NumberOfConnectors),
      "resetretries" => Some(Self::ResetRetries),
      "stoptransactiononevsidedisconnect" => {
        Some(Self::StopTransactionOnEvSideDisconnect)
      }
      "stoptransactiononinvalidid" => Some(Self::StopTransactionOnInvalidId),
      "stoptxnaligneddata" => Some(Self::StopTxnAlignedData),
      "stoptxnaligneddatamaxlength" => Some(Self::StopTxnAlignedDataMaxLength),
      "stoptxnsampleddata" => Some(Self::StopTxnSampledData),
      "stoptxnsampleddatamaxlength" => Some(Self::StopTxnSampledDataMaxLength),
      "supportedfeatureprofiles" => Some(Self::SupportedFeatureProfiles),
      "supportedfeatureprofilesmaxlength" => {
        Some(Self::SupportedFeatureProfilesMaxLength)
      }
      "transactionmessageattempts" => Some(Self::TransactionMessageAttempts),
      "transactionmessageretryinterval" => {
        Some(Self::TransactionMessageRetryInterval)
      }
      "unlockconnectoronevsidedisconnect" => {
        Some(Self::UnlockConnectorOnEvSideDisconnect)
      }
      "websocketpinginterval" => Some(Self::WebSocketPingInterval),
      "localauthlistenabled" => Some(Self::LocalAuthListEnabled),
      "localauthlistmaxlength" => Some(Self::LocalAuthListMaxLength),
      "sendlocallistmaxlength" => Some(Self::SendLocalListMaxLength),
      "reserveconnectorzerosupported" => {
        Some(Self::ReserveConnectorZeroSupported)
      }
      "securityprofile" => Some(Self::SecurityProfile),
      "chargeprofilemaxstacklevel" => Some(Self::ChargeProfileMaxStackLevel),
      "chargingscheduleallowedchargingrateunit" => {
        Some(Self::ChargingScheduleAllowedChargingRateUnit)
      }
      "chargingschedulemaxperiods" => Some(Self::ChargingScheduleMaxPeriods),
      "connectorswitch3to1phasesupported" => {
        Some(Self::ConnectorSwitch3to1PhaseSupported)
      }
      "maxchargingprofilesinstalled" => {
        Some(Self::MaxChargingProfilesInstalled)
      }
      "maxcertificatechainsize" => Some(Self::MaxCertificateChainSize),
      "organizationname" => Some(Self::OrganizationName),
      "supportedfiletransferprotocols" => {
        Some(Self::SupportedFileTransferProtocols)
      }
      "allowsecurityprofiledowngrade" => {
        Some(Self::AllowSecurityProfileDowngrade)
      }
      _ => None,
    }
  }
}

wire_enum! {
  /// Connector status values carried by OCPP `StatusNotification` messages.
  ///
  /// The version-specific accessors check wire-token membership. They do not
  /// apply the simulator's mapping from detailed charging states to the
  /// broader OCPP 2.x `Occupied` status.
  #[non_exhaustive]
  pub enum ConnectorStatus {
    /// Ready to accept a vehicle for a new charging session.
    Available => "Available",
    /// A session is being prepared but energy transfer has not begun (1.6).
    Preparing => "Preparing",
    /// Energy is being transferred to the vehicle (1.6).
    Charging => "Charging",
    /// Energy transfer is paused by the charging equipment (1.6).
    SuspendedEvse => "SuspendedEVSE",
    /// The vehicle is not accepting energy while the station offers it (1.6).
    SuspendedEv => "SuspendedEV",
    /// Charging has ended but the connector is not yet available again (1.6).
    Finishing => "Finishing",
    /// Held for an existing reservation.
    Reserved => "Reserved",
    /// Administratively unavailable for charging.
    Unavailable => "Unavailable",
    /// Unavailable because of a reported fault.
    Faulted => "Faulted",
    /// In use by a vehicle (OCPP 2.x).
    /// Includes preparation, charging, and finishing.
    Occupied => "Occupied",
  }
}

impl ConnectorStatus {
  /// OCPP 1.6 `StatusNotification.status` values.
  pub const V1_6: &'static [Self] = &[
    Self::Available,
    Self::Preparing,
    Self::Charging,
    Self::SuspendedEvse,
    Self::SuspendedEv,
    Self::Finishing,
    Self::Reserved,
    Self::Unavailable,
    Self::Faulted,
  ];

  /// OCPP 2.0.1 and 2.1 `StatusNotification.connectorStatus` values.
  pub const V2_X: &'static [Self] = &[
    Self::Available,
    Self::Occupied,
    Self::Reserved,
    Self::Unavailable,
    Self::Faulted,
  ];

  /// Returns this value when it is valid for OCPP 1.6 status payloads.
  #[must_use]
  pub fn as_v1_6(self) -> Option<&'static str> {
    match self {
      Self::Available
      | Self::Preparing
      | Self::Charging
      | Self::SuspendedEvse
      | Self::SuspendedEv
      | Self::Finishing
      | Self::Reserved
      | Self::Unavailable
      | Self::Faulted => Some(self.as_str()),
      Self::Occupied => None,
    }
  }

  /// Returns this value when it is valid for OCPP 2.x status payloads.
  #[must_use]
  pub fn as_v2_x(self) -> Option<&'static str> {
    match self {
      Self::Available
      | Self::Occupied
      | Self::Reserved
      | Self::Unavailable
      | Self::Faulted => Some(self.as_str()),
      Self::Preparing
      | Self::Charging
      | Self::SuspendedEvse
      | Self::SuspendedEv
      | Self::Finishing => None,
    }
  }
}

wire_enum! {
  pub enum BootReason {
    ApplicationReset => "ApplicationReset",
    FirmwareUpdate => "FirmwareUpdate",
    LocalReset => "LocalReset",
    PowerUp => "PowerUp",
    RemoteReset => "RemoteReset",
    ScheduledReset => "ScheduledReset",
    Triggered => "Triggered",
    Unknown => "Unknown",
    Watchdog => "Watchdog",
  }
}

wire_enum! {
  pub enum IdTokenType {
    Central => "Central",
    EMaid => "eMAID",
    Iso14443 => "ISO14443",
    Iso15693 => "ISO15693",
    KeyCode => "KeyCode",
    Local => "Local",
    MacAddress => "MacAddress",
    NoAuthorization => "NoAuthorization",
  }
}

wire_enum! {
  /// Reasons for ending a transaction across the supported OCPP versions.
  ///
  /// [`stop_transaction`](crate::SimulatorHandle::stop_transaction) accepts
  /// an optional reason and checks it against the selected protocol.
  #[non_exhaustive]
  pub enum StopReason {
    /// Authorization was withdrawn or the token was rejected.
    DeAuthorized => "DeAuthorized",
    /// An emergency-stop action ended energy transfer.
    EmergencyStop => "EmergencyStop",
    /// An energy target or limit was reached.
    EnergyLimitReached => "EnergyLimitReached",
    /// The vehicle-side cable connection was removed.
    EvDisconnected => "EVDisconnected",
    /// A ground-fault condition was reported.
    GroundFault => "GroundFault",
    /// A hard reset interrupted the transaction (OCPP 1.6).
    HardReset => "HardReset",
    /// An immediate reset interrupted the transaction (OCPP 2.x).
    ImmediateReset => "ImmediateReset",
    /// A local user or local control action requested the stop.
    Local => "Local",
    /// Locally managed charging credit was exhausted.
    LocalOutOfCredit => "LocalOutOfCredit",
    /// A master pass authorized the stop.
    MasterPass => "MasterPass",
    /// A cause outside the other named categories ended the transaction.
    Other => "Other",
    /// A current limit was exceeded and reported as a fault.
    OvercurrentFault => "OvercurrentFault",
    /// The station lost its power supply.
    PowerLoss => "PowerLoss",
    /// An unacceptable supply-quality condition was reported.
    PowerQuality => "PowerQuality",
    /// The station restarted while the transaction was active.
    Reboot => "Reboot",
    /// The central system requested the stop.
    Remote => "Remote",
    /// The requested energy transfer was rejected (OCPP 2.1).
    ReqEnergyTransferRejected => "ReqEnergyTransferRejected",
    /// The vehicle reached a state-of-charge limit.
    SocLimitReached => "SOCLimitReached",
    /// A soft reset ended the transaction (OCPP 1.6).
    SoftReset => "SoftReset",
    /// The vehicle requested a stop without being unplugged.
    StoppedByEv => "StoppedByEV",
    /// A charging-duration limit was reached.
    TimeLimitReached => "TimeLimitReached",
    /// A timeout ended the transaction.
    Timeout => "Timeout",
    /// An unlock command ended the transaction (OCPP 1.6).
    UnlockCommand => "UnlockCommand",
  }
}

impl StopReason {
  /// OCPP 1.6 `StopTransaction.reason` values.
  pub const V1_6: &'static [Self] = &[
    Self::EmergencyStop,
    Self::EvDisconnected,
    Self::HardReset,
    Self::Local,
    Self::Other,
    Self::PowerLoss,
    Self::Reboot,
    Self::Remote,
    Self::SoftReset,
    Self::UnlockCommand,
    Self::DeAuthorized,
  ];

  /// OCPP 2.0.1 `TransactionEvent.transactionInfo.stoppedReason` values.
  pub const V2_0_1: &'static [Self] = &[
    Self::DeAuthorized,
    Self::EmergencyStop,
    Self::EnergyLimitReached,
    Self::EvDisconnected,
    Self::GroundFault,
    Self::ImmediateReset,
    Self::Local,
    Self::LocalOutOfCredit,
    Self::MasterPass,
    Self::Other,
    Self::OvercurrentFault,
    Self::PowerLoss,
    Self::PowerQuality,
    Self::Reboot,
    Self::Remote,
    Self::SocLimitReached,
    Self::StoppedByEv,
    Self::TimeLimitReached,
    Self::Timeout,
  ];

  /// OCPP 2.1 `TransactionEvent.transactionInfo.stoppedReason` values.
  pub const V2_1: &'static [Self] = &[
    Self::DeAuthorized,
    Self::EmergencyStop,
    Self::EnergyLimitReached,
    Self::EvDisconnected,
    Self::GroundFault,
    Self::ImmediateReset,
    Self::MasterPass,
    Self::Local,
    Self::LocalOutOfCredit,
    Self::Other,
    Self::OvercurrentFault,
    Self::PowerLoss,
    Self::PowerQuality,
    Self::Reboot,
    Self::Remote,
    Self::SocLimitReached,
    Self::StoppedByEv,
    Self::TimeLimitReached,
    Self::Timeout,
    Self::ReqEnergyTransferRejected,
  ];

  /// Returns this reason when OCPP 1.6 supports it.
  #[must_use]
  pub fn as_v1_6(self) -> Option<&'static str> {
    match self {
      Self::DeAuthorized
      | Self::EmergencyStop
      | Self::EvDisconnected
      | Self::HardReset
      | Self::Local
      | Self::Other
      | Self::PowerLoss
      | Self::Reboot
      | Self::Remote
      | Self::SoftReset
      | Self::UnlockCommand => Some(self.as_str()),
      Self::EnergyLimitReached
      | Self::GroundFault
      | Self::ImmediateReset
      | Self::LocalOutOfCredit
      | Self::MasterPass
      | Self::OvercurrentFault
      | Self::PowerQuality
      | Self::ReqEnergyTransferRejected
      | Self::SocLimitReached
      | Self::StoppedByEv
      | Self::TimeLimitReached
      | Self::Timeout => None,
    }
  }

  /// Returns this reason when the selected OCPP 2.x version supports it.
  ///
  /// Pass a 2.x version: the argument distinguishes additions in OCPP 2.1.
  /// This method does not map OCPP 1.6 reset or unlock reasons to 2.x reasons.
  #[must_use]
  pub fn as_v2_x(self, version: OcppVersion) -> Option<&'static str> {
    match self {
      Self::DeAuthorized
      | Self::EmergencyStop
      | Self::EnergyLimitReached
      | Self::EvDisconnected
      | Self::GroundFault
      | Self::ImmediateReset
      | Self::Local
      | Self::LocalOutOfCredit
      | Self::MasterPass
      | Self::Other
      | Self::OvercurrentFault
      | Self::PowerLoss
      | Self::PowerQuality
      | Self::Reboot
      | Self::Remote
      | Self::SocLimitReached
      | Self::StoppedByEv
      | Self::TimeLimitReached
      | Self::Timeout => Some(self.as_str()),
      Self::ReqEnergyTransferRejected if version == OcppVersion::V2_1 => {
        Some(self.as_str())
      }
      Self::ReqEnergyTransferRejected
      | Self::HardReset
      | Self::SoftReset
      | Self::UnlockCommand => None,
    }
  }

  /// Parses a reason ignoring ASCII case and non-alphanumeric characters.
  ///
  /// Also accepts `deauthorised`.
  /// Returns `None` for an unknown reason.
  /// Recognition does not establish support in a particular protocol.
  #[must_use]
  pub fn parse_user_input(value: &str) -> Option<Self> {
    if let Some(reason) = Self::parse(value) {
      return Some(reason);
    }

    match normalize_wire_identifier(value).as_str() {
      "deauthorized" | "deauthorised" => Some(Self::DeAuthorized),
      "emergencystop" => Some(Self::EmergencyStop),
      "energylimitreached" => Some(Self::EnergyLimitReached),
      "evdisconnected" => Some(Self::EvDisconnected),
      "groundfault" => Some(Self::GroundFault),
      "hardreset" => Some(Self::HardReset),
      "immediatereset" => Some(Self::ImmediateReset),
      "local" => Some(Self::Local),
      "localoutofcredit" => Some(Self::LocalOutOfCredit),
      "masterpass" => Some(Self::MasterPass),
      "other" => Some(Self::Other),
      "overcurrentfault" => Some(Self::OvercurrentFault),
      "powerloss" => Some(Self::PowerLoss),
      "powerquality" => Some(Self::PowerQuality),
      "reboot" => Some(Self::Reboot),
      "remote" => Some(Self::Remote),
      "reqenergytransferrejected" => Some(Self::ReqEnergyTransferRejected),
      "soclimitreached" => Some(Self::SocLimitReached),
      "softreset" => Some(Self::SoftReset),
      "stoppedbyev" => Some(Self::StoppedByEv),
      "timelimitreached" => Some(Self::TimeLimitReached),
      "timeout" => Some(Self::Timeout),
      "unlockcommand" => Some(Self::UnlockCommand),
      _ => None,
    }
  }
}

wire_enum! {
  pub enum TransactionTriggerReason {
    AbnormalCondition => "AbnormalCondition",
    Authorized => "Authorized",
    CablePluggedIn => "CablePluggedIn",
    ChargingRateChanged => "ChargingRateChanged",
    ChargingStateChanged => "ChargingStateChanged",
    CostLimitReached => "CostLimitReached",
    Deauthorized => "Deauthorized",
    EnergyLimitReached => "EnergyLimitReached",
    EvCommunicationLost => "EVCommunicationLost",
    EvConnectTimeout => "EVConnectTimeout",
    EvDeparted => "EVDeparted",
    EvDetected => "EVDetected",
    LimitSet => "LimitSet",
    MeterValueClock => "MeterValueClock",
    MeterValuePeriodic => "MeterValuePeriodic",
    OperationModeChanged => "OperationModeChanged",
    RemoteStart => "RemoteStart",
    RemoteStop => "RemoteStop",
    ResetCommand => "ResetCommand",
    RunningCost => "RunningCost",
    SignedDataReceived => "SignedDataReceived",
    SocLimitReached => "SoCLimitReached",
    StopAuthorized => "StopAuthorized",
    TariffChanged => "TariffChanged",
    TariffNotAccepted => "TariffNotAccepted",
    TimeLimitReached => "TimeLimitReached",
    Trigger => "Trigger",
    TxResumed => "TxResumed",
    UnlockCommand => "UnlockCommand",
  }
}

wire_enum! {
  pub enum ReadingContext {
    InterruptionBegin => "Interruption.Begin",
    InterruptionEnd => "Interruption.End",
    SampleClock => "Sample.Clock",
    SamplePeriodic => "Sample.Periodic",
    TransactionBegin => "Transaction.Begin",
    TransactionEnd => "Transaction.End",
    Trigger => "Trigger",
    Other => "Other",
  }
}

wire_enum! {
  pub enum SampledValueFormat {
    Raw => "Raw",
    SignedData => "SignedData",
  }
}

wire_enum! {
  /// Quantity represented by one stored or transmitted meter reading.
  ///
  /// Units below are the canonical units used by [`crate::MeterReading`].
  /// Supply each reading independently, including energy registers, limits,
  /// and power measurements.
  /// Check [`Self::is_supported`] before using a quantity with a protocol.
  #[non_exhaustive]
  pub enum Measurand {
    /// Measured current flowing back toward the supply, in amperes.
    CurrentExport => "Current.Export",
    /// Offered current for export, in amperes (OCPP 2.1).
    CurrentExportOffered => "Current.Export.Offered",
    /// Reported minimum current for export, in amperes (OCPP 2.1).
    CurrentExportMinimum => "Current.Export.Minimum",
    /// Measured charging current drawn from the supply, in amperes.
    CurrentImport => "Current.Import",
    /// Offered current for import, in amperes (OCPP 2.1).
    /// Stored independently from `CurrentOffered`.
    CurrentImportOffered => "Current.Import.Offered",
    /// Reported minimum current for import, in amperes (OCPP 2.1).
    CurrentImportMinimum => "Current.Import.Minimum",
    /// Charging-current offer to the vehicle, in amperes.
    CurrentOffered => "Current.Offered",
    /// Vehicle display's current charge level, from 0 through 100 percent.
    DisplayPresentSoc => "Display.PresentSOC",
    /// Vehicle display's minimum charge level, from 0 through 100 percent.
    DisplayMinimumSoc => "Display.MinimumSOC",
    /// Vehicle display's target charge level, from 0 through 100 percent.
    DisplayTargetSoc => "Display.TargetSOC",
    /// Vehicle display's maximum charge level, from 0 through 100 percent.
    DisplayMaximumSoc => "Display.MaximumSOC",
    /// Displayed seconds remaining until the minimum charge level is reached.
    DisplayRemainingTimeToMinimumSoc => "Display.RemainingTimeToMinimumSOC",
    /// Displayed seconds remaining until the target charge level is reached.
    DisplayRemainingTimeToTargetSoc => "Display.RemainingTimeToTargetSOC",
    /// Displayed seconds remaining until the maximum charge level is reached.
    DisplayRemainingTimeToMaximumSoc => "Display.RemainingTimeToMaximumSOC",
    /// Vehicle display flag: 1 when charging is complete, 0 otherwise.
    DisplayChargingComplete => "Display.ChargingComplete",
    /// Battery energy capacity shown for the vehicle, in watt-hours.
    DisplayBatteryEnergyCapacity => "Display.BatteryEnergyCapacity",
    /// Vehicle display flag: 1 for a hot charging inlet, 0 otherwise.
    DisplayInletHot => "Display.InletHot",
    /// Active energy exported during a measurement interval, in watt-hours.
    EnergyActiveExportInterval => "Energy.Active.Export.Interval",
    /// Cumulative active energy exported, in watt-hours.
    EnergyActiveExportRegister => "Energy.Active.Export.Register",
    /// Active energy imported during a measurement interval, in watt-hours.
    EnergyActiveImportInterval => "Energy.Active.Import.Interval",
    /// Cumulative imported active energy, stored as signed whole watt-hours.
    /// This register supplies OCPP 1.6 transaction boundary readings.
    EnergyActiveImportRegister => "Energy.Active.Import.Register",
    /// Imported active energy lost in the charging cable, in watt-hours.
    /// A configured reading resets to zero at transaction start (OCPP 2.1).
    EnergyActiveImportCableLoss => "Energy.Active.Import.CableLoss",
    /// Cumulative imported active energy from local generation, in watt-hours.
    EnergyActiveImportLocalGenerationRegister => {
      "Energy.Active.Import.LocalGeneration.Register"
    },
    /// Signed net active-energy reading, in watt-hours.
    EnergyActiveNet => "Energy.Active.Net",
    /// Active-energy setpoint for a measurement interval, in Wh (OCPP 2.1).
    EnergyActiveSetpointInterval => "Energy.Active.Setpoint.Interval",
    /// Cumulative apparent energy exported, in volt-ampere-hours.
    EnergyApparentExport => "Energy.Apparent.Export",
    /// Cumulative apparent energy imported, in volt-ampere-hours.
    EnergyApparentImport => "Energy.Apparent.Import",
    /// Signed net apparent-energy reading, in volt-ampere-hours.
    EnergyApparentNet => "Energy.Apparent.Net",
    /// Reactive energy exported during a measurement interval, in varh.
    EnergyReactiveExportInterval => "Energy.Reactive.Export.Interval",
    /// Cumulative reactive energy exported, in varh.
    EnergyReactiveExportRegister => "Energy.Reactive.Export.Register",
    /// Reactive energy imported during a measurement interval, in varh.
    EnergyReactiveImportInterval => "Energy.Reactive.Import.Interval",
    /// Cumulative reactive energy imported, in varh.
    EnergyReactiveImportRegister => "Energy.Reactive.Import.Register",
    /// Signed net reactive-energy reading, in varh.
    EnergyReactiveNet => "Energy.Reactive.Net",
    /// Energy requested to reach the vehicle's target charge level, in Wh.
    EnergyRequestTarget => "EnergyRequest.Target",
    /// Energy to the vehicle's minimum allowed charge level, in watt-hours.
    EnergyRequestMinimum => "EnergyRequest.Minimum",
    /// Energy needed to reach the vehicle's maximum charge level, in Wh.
    EnergyRequestMaximum => "EnergyRequest.Maximum",
    /// Energy delta to the lower bidirectional-cycling charge boundary, in Wh.
    /// Positive when the vehicle's charge level is below that boundary.
    EnergyRequestMinimumV2X => "EnergyRequest.Minimum.V2X",
    /// Energy delta to the upper bidirectional-cycling charge boundary, in Wh.
    /// Negative when the vehicle's charge level is above that boundary.
    EnergyRequestMaximumV2X => "EnergyRequest.Maximum.V2X",
    /// Energy requested to reach the bulk-charge target, in watt-hours.
    EnergyRequestBulk => "EnergyRequest.Bulk",
    /// AC supply frequency, in hertz.
    /// The default measurement location is the station inlet.
    Frequency => "Frequency",
    /// Measured active power flowing back toward the supply, in watts.
    PowerActiveExport => "Power.Active.Export",
    /// Measured active power drawn for charging, in watts.
    PowerActiveImport => "Power.Active.Import",
    /// Reported active-power setpoint, in watts (OCPP 2.1).
    PowerActiveSetpoint => "Power.Active.Setpoint",
    /// Reported residual active power, in watts (OCPP 2.1).
    /// The simulator stores this value without calculating a residual.
    PowerActiveResidual => "Power.Active.Residual",
    /// Reported minimum power for export, in watts (OCPP 2.1).
    PowerExportMinimum => "Power.Export.Minimum",
    /// Offered power for export, in watts (OCPP 2.1).
    PowerExportOffered => "Power.Export.Offered",
    /// Unitless power-factor ratio, from -1 through 1.
    PowerFactor => "Power.Factor",
    /// Offered power for import, in watts (OCPP 2.1).
    /// Stored independently from `PowerOffered`.
    PowerImportOffered => "Power.Import.Offered",
    /// Reported minimum power for import, in watts (OCPP 2.1).
    PowerImportMinimum => "Power.Import.Minimum",
    /// Charging-power offer to the vehicle, in watts.
    PowerOffered => "Power.Offered",
    /// Measured reactive power exported, in volt-amperes reactive.
    PowerReactiveExport => "Power.Reactive.Export",
    /// Measured reactive power imported, in volt-amperes reactive.
    PowerReactiveImport => "Power.Reactive.Import",
    /// Vehicle battery state of charge, from 0 through 100 percent.
    Soc => "SoC",
    /// Station-body temperature, in degrees Celsius (OCPP 1.6 only).
    Temperature => "Temperature",
    /// Measured voltage, in volts.
    Voltage => "Voltage",
    /// Reported minimum voltage, in volts (OCPP 2.1).
    VoltageMinimum => "Voltage.Minimum",
    /// Reported maximum voltage, in volts (OCPP 2.1).
    VoltageMaximum => "Voltage.Maximum",
    /// Station fan speed, in revolutions per minute (OCPP 1.6 only).
    Rpm => "RPM",
  }
}

impl Measurand {
  /// Parses an OCPP measurand spelling while ignoring ASCII case.
  ///
  /// Separators and whitespace are not normalized.
  /// Returns `None` for unknown names, and does not check protocol support or
  /// reading-value constraints.
  #[must_use]
  pub fn parse_case_insensitive(value: &str) -> Option<Self> {
    Self::ALL
      .iter()
      .copied()
      .find(|measurand| measurand.as_str().eq_ignore_ascii_case(value))
  }

  const V1_6: &'static [Self] = &[
    Self::EnergyActiveExportRegister,
    Self::EnergyActiveImportRegister,
    Self::EnergyReactiveExportRegister,
    Self::EnergyReactiveImportRegister,
    Self::EnergyActiveExportInterval,
    Self::EnergyActiveImportInterval,
    Self::EnergyReactiveExportInterval,
    Self::EnergyReactiveImportInterval,
    Self::PowerActiveExport,
    Self::PowerActiveImport,
    Self::PowerOffered,
    Self::PowerReactiveExport,
    Self::PowerReactiveImport,
    Self::PowerFactor,
    Self::CurrentImport,
    Self::CurrentExport,
    Self::CurrentOffered,
    Self::Voltage,
    Self::Frequency,
    Self::Temperature,
    Self::Soc,
    Self::Rpm,
  ];

  const V2_0_1: &'static [Self] = &[
    Self::CurrentExport,
    Self::CurrentImport,
    Self::CurrentOffered,
    Self::EnergyActiveExportRegister,
    Self::EnergyActiveImportRegister,
    Self::EnergyReactiveExportRegister,
    Self::EnergyReactiveImportRegister,
    Self::EnergyActiveExportInterval,
    Self::EnergyActiveImportInterval,
    Self::EnergyActiveNet,
    Self::EnergyReactiveExportInterval,
    Self::EnergyReactiveImportInterval,
    Self::EnergyReactiveNet,
    Self::EnergyApparentNet,
    Self::EnergyApparentImport,
    Self::EnergyApparentExport,
    Self::Frequency,
    Self::PowerActiveExport,
    Self::PowerActiveImport,
    Self::PowerFactor,
    Self::PowerOffered,
    Self::PowerReactiveExport,
    Self::PowerReactiveImport,
    Self::Soc,
    Self::Voltage,
  ];

  /// Returns whether the measurand is defined by the selected OCPP version.
  /// This checks the schema's name set, not the validity of a numeric reading.
  #[must_use]
  pub fn is_supported(self, protocol: OcppVersion) -> bool {
    match protocol {
      OcppVersion::V1_6 => Self::V1_6.contains(&self),
      OcppVersion::V2_0_1 => Self::V2_0_1.contains(&self),
      OcppVersion::V2_1 => !matches!(self, Self::Temperature | Self::Rpm),
    }
  }
}

wire_enum! {
  pub enum MeterValuePhase {
    L1 => "L1",
    L2 => "L2",
    L3 => "L3",
    N => "N",
    L1N => "L1-N",
    L2N => "L2-N",
    L3N => "L3-N",
    L1L2 => "L1-L2",
    L2L3 => "L2-L3",
    L3L1 => "L3-L1",
  }
}

wire_enum! {
  /// Position of a sampled value relative to the station and vehicle.
  ///
  /// OCPP treats an omitted location as `Outlet`.
  /// [`crate::MeterReading`] assigns explicit locations for vehicle data and
  /// station diagnostics.
  #[non_exhaustive]
  pub enum MeterValueLocation {
    /// Inside the station enclosure, such as its temperature or fan speed.
    Body => "Body",
    /// On the cable between the station and the vehicle.
    Cable => "Cable",
    /// At the vehicle, such as its battery state of charge.
    Ev => "EV",
    /// At the station's power-supply input.
    Inlet => "Inlet",
    /// At the station's output toward the vehicle.
    /// Used when the OCPP location field is omitted.
    Outlet => "Outlet",
    /// On the supply side upstream of the station inlet (OCPP 2.1 only).
    Upstream => "Upstream",
  }
}

wire_enum! {
  pub enum MeterUnit {
    Wh => "Wh",
    KWh => "kWh",
    Varh => "varh",
    Kvarh => "kvarh",
    W => "W",
    KW => "kW",
    Va => "VA",
    Kva => "kVA",
    Var => "var",
    Kvar => "kvar",
    A => "A",
    V => "V",
    K => "K",
    Celcius => "Celcius",
    Celsius => "Celsius",
    Fahrenheit => "Fahrenheit",
    Percent => "Percent",
  }
}

wire_enum! {
  pub enum ChargingRateUnit {
    A => "A",
    W => "W",
  }
}

wire_enum! {
  /// Standard security events from the OCPP 1.6 and 2.x specifications.
  ///
  /// Version-specific names remain distinct so queued events retain the name
  /// selected when they were recorded, including across protocol changes.
  pub enum SecurityEventType {
    FirmwareUpdated => "FirmwareUpdated",
    FailedToAuthenticationAtCentralSystem => {
      "FailedToAuthenticationAtCentralSystem"
    },
    CentralSystemFailedToAuthentication => "CentralSystemFailedToAuthentication",
    FailedToAuthenticationAtCsms => "FailedToAuthenticationAtCsms",
    CsmsFailedToAuthentication => "CsmsFailedToAuthentication",
    SettingSystemTime => "SettingSystemTime",
    StartupOfTheDevice => "StartupOfTheDevice",
    ResetOrReboot => "ResetOrReboot",
    SecurityLogWasCleared => "SecurityLogWasCleared",
    ReconfigurationOfSecurityParameters => "ReconfigurationOfSecurityParameters",
    MemoryExhaustion => "MemoryExhaustion",
    InvalidMessages => "InvalidMessages",
    AttemptedReplayAttacks => "AttemptedReplayAttacks",
    TamperDetectionActivated => "TamperDetectionActivated",
    InvalidFirmwareSignature => "InvalidFirmwareSignature",
    InvalidFirmwareSigningCertificate => "InvalidFirmwareSigningCertificate",
    InvalidCentralSystemCertificate => "InvalidCentralSystemCertificate",
    InvalidChargePointCertificate => "InvalidChargePointCertificate",
    InvalidCsmsCertificate => "InvalidCsmsCertificate",
    InvalidChargingStationCertificate => "InvalidChargingStationCertificate",
    DiscardedRenewedClientCertificate => "DiscardedRenewedClientCertificate",
    InvalidTlsVersion => "InvalidTLSVersion",
    InvalidTlsCipherSuite => "InvalidTLSCipherSuite",
    MaintenanceLoginAccepted => "MaintenanceLoginAccepted",
    MaintenanceLoginFailed => "MaintenanceLoginFailed",
  }
}

impl serde::Serialize for SecurityEventType {
  fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
  where
    S: serde::Serializer,
  {
    serializer.serialize_str(self.as_str())
  }
}

wire_enum! {
  pub enum StatusNotificationErrorCode {
    ConnectorLockFailure => "ConnectorLockFailure",
    EvCommunicationError => "EVCommunicationError",
    GroundFailure => "GroundFailure",
    HighTemperature => "HighTemperature",
    InternalError => "InternalError",
    LocalListConflict => "LocalListConflict",
    NoError => "NoError",
    OtherError => "OtherError",
    OverCurrentFailure => "OverCurrentFailure",
    PowerMeterFailure => "PowerMeterFailure",
    PowerSwitchFailure => "PowerSwitchFailure",
    ReaderFailure => "ReaderFailure",
    ResetFailure => "ResetFailure",
    UnderVoltage => "UnderVoltage",
    OverVoltage => "OverVoltage",
    WeakSignal => "WeakSignal",
  }
}

wire_enum! {
  pub enum VariableAttributeType {
    Actual => "Actual",
    Target => "Target",
    MinSet => "MinSet",
    MaxSet => "MaxSet",
  }
}

wire_enum! {
  pub enum OcppErrorCode {
    NotImplemented => "NotImplemented",
    NotSupported => "NotSupported",
    InternalError => "InternalError",
    ProtocolError => "ProtocolError",
    SecurityError => "SecurityError",
    FormationViolation => "FormationViolation",
    FormatViolation => "FormatViolation",
    PropertyConstraintViolation => "PropertyConstraintViolation",
    OccurrenceConstraintViolation => "OccurrenceConstraintViolation",
    TypeConstraintViolation => "TypeConstraintViolation",
    GenericError => "GenericError",
    MessageTypeNotSupported => "MessageTypeNotSupported",
    RpcFrameworkError => "RpcFrameworkError",
  }
}

impl OcppErrorCode {
  pub const fn format_violation_for(protocol: OcppVersion) -> Self {
    match protocol {
      OcppVersion::V1_6 => Self::FormationViolation,
      OcppVersion::V2_0_1 | OcppVersion::V2_1 => Self::FormatViolation,
    }
  }
}

wire_enum! {
  pub enum OutgoingAction {
    Authorize => "Authorize",
    BootNotification => "BootNotification",
    DataTransfer => "DataTransfer",
    DiagnosticsStatusNotification => "DiagnosticsStatusNotification",
    FirmwareStatusNotification => "FirmwareStatusNotification",
    Heartbeat => "Heartbeat",
    LogStatusNotification => "LogStatusNotification",
    MeterValues => "MeterValues",
    SecurityEventNotification => "SecurityEventNotification",
    SignCertificate => "SignCertificate",
    SignedFirmwareStatusNotification => "SignedFirmwareStatusNotification",
    StartTransaction => "StartTransaction",
    StatusNotification => "StatusNotification",
    StopTransaction => "StopTransaction",
    TransactionEvent => "TransactionEvent",
  }
}

wire_enum! {
  pub enum CertificateType {
    CentralSystemRootCertificate => "CentralSystemRootCertificate",
    CSMSRootCertificate => "CSMSRootCertificate",
    ChargePointCertificate => "ChargePointCertificate",
    ChargingStationCertificate => "ChargingStationCertificate",
    ManufacturerRootCertificate => "ManufacturerRootCertificate",
    MORootCertificate => "MORootCertificate",
    V2GCertificate => "V2GCertificate",
    V2GCertificateChain => "V2GCertificateChain",
    V2GRootCertificate => "V2GRootCertificate",
  }
}

impl CertificateType {
  pub const fn is_central_system_root(self) -> bool {
    matches!(
      self,
      Self::CentralSystemRootCertificate | Self::CSMSRootCertificate
    )
  }
}

fn normalize_wire_identifier(value: &str) -> String {
  value
    .chars()
    .filter(char::is_ascii_alphanumeric)
    .map(|ch| ch.to_ascii_lowercase())
    .collect()
}

// Preserve explicit protocol version formatting for type names.
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncomingAction_V1_6 {
  CancelReservation,
  CertificateSigned,
  ChangeAvailability,
  ChangeConfiguration,
  ClearCache,
  ClearChargingProfile,
  DataTransfer,
  DeleteCertificate,
  ExtendedTriggerMessage,
  GetCompositeSchedule,
  GetConfiguration,
  GetDiagnostics,
  GetInstalledCertificateIds,
  GetLocalListVersion,
  GetLog,
  RemoteStartTransaction,
  RemoteStopTransaction,
  ReserveNow,
  Reset,
  InstallCertificate,
  SendLocalList,
  SetChargingProfile,
  SignedUpdateFirmware,
  TriggerMessage,
  UnlockConnector,
  UpdateFirmware,
}

impl IncomingAction_V1_6 {
  /// Parses an incoming OCPP 1.6 action name.
  pub fn parse(value: &str) -> Option<Self> {
    match value {
      "CancelReservation" => Some(Self::CancelReservation),
      "CertificateSigned" => Some(Self::CertificateSigned),
      "ChangeAvailability" => Some(Self::ChangeAvailability),
      "ChangeConfiguration" => Some(Self::ChangeConfiguration),
      "ClearCache" => Some(Self::ClearCache),
      "ClearChargingProfile" => Some(Self::ClearChargingProfile),
      "DataTransfer" => Some(Self::DataTransfer),
      "DeleteCertificate" => Some(Self::DeleteCertificate),
      "ExtendedTriggerMessage" => Some(Self::ExtendedTriggerMessage),
      "GetCompositeSchedule" => Some(Self::GetCompositeSchedule),
      "GetConfiguration" => Some(Self::GetConfiguration),
      "GetDiagnostics" => Some(Self::GetDiagnostics),
      "GetInstalledCertificateIds" => Some(Self::GetInstalledCertificateIds),
      "GetLocalListVersion" => Some(Self::GetLocalListVersion),
      "GetLog" => Some(Self::GetLog),
      "InstallCertificate" => Some(Self::InstallCertificate),
      "RemoteStartTransaction" => Some(Self::RemoteStartTransaction),
      "RemoteStopTransaction" => Some(Self::RemoteStopTransaction),
      "ReserveNow" => Some(Self::ReserveNow),
      "Reset" => Some(Self::Reset),
      "SendLocalList" => Some(Self::SendLocalList),
      "SetChargingProfile" => Some(Self::SetChargingProfile),
      "SignedUpdateFirmware" => Some(Self::SignedUpdateFirmware),
      "TriggerMessage" => Some(Self::TriggerMessage),
      "UnlockConnector" => Some(Self::UnlockConnector),
      "UpdateFirmware" => Some(Self::UpdateFirmware),
      _ => None,
    }
  }

  /// Returns true when an OCPP 1.6 action belongs to a known extension that
  /// is intentionally out of scope for the base-schema implementation.
  pub fn is_known_unsupported(_value: &str) -> bool {
    false
  }
}

// Preserve explicit protocol version formatting for type names.
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncomingAction_V2_X {
  CancelReservation,
  CertificateSigned,
  ChangeAvailability,
  ClearCache,
  ClearChargingProfile,
  DataTransfer,
  DeleteCertificate,
  GetCompositeSchedule,
  GetInstalledCertificateIds,
  GetLocalListVersion,
  GetLog,
  GetVariables,
  InstallCertificate,
  RequestStartTransaction,
  RequestStopTransaction,
  ReserveNow,
  Reset,
  SendLocalList,
  SetChargingProfile,
  SetVariables,
  TriggerMessage,
  UnlockConnector,
  UpdateFirmware,
}

impl IncomingAction_V2_X {
  /// Parses an incoming OCPP 2.x action name.
  pub fn parse(value: &str) -> Option<Self> {
    match value {
      "CancelReservation" => Some(Self::CancelReservation),
      "CertificateSigned" => Some(Self::CertificateSigned),
      "ChangeAvailability" => Some(Self::ChangeAvailability),
      "ClearCache" => Some(Self::ClearCache),
      "ClearChargingProfile" => Some(Self::ClearChargingProfile),
      "DataTransfer" => Some(Self::DataTransfer),
      "DeleteCertificate" => Some(Self::DeleteCertificate),
      "GetCompositeSchedule" => Some(Self::GetCompositeSchedule),
      "GetInstalledCertificateIds" => Some(Self::GetInstalledCertificateIds),
      "GetLocalListVersion" => Some(Self::GetLocalListVersion),
      "GetLog" => Some(Self::GetLog),
      "GetVariables" => Some(Self::GetVariables),
      "InstallCertificate" => Some(Self::InstallCertificate),
      "RequestStartTransaction" => Some(Self::RequestStartTransaction),
      "RequestStopTransaction" => Some(Self::RequestStopTransaction),
      "ReserveNow" => Some(Self::ReserveNow),
      "Reset" => Some(Self::Reset),
      "SendLocalList" => Some(Self::SendLocalList),
      "SetChargingProfile" => Some(Self::SetChargingProfile),
      "SetVariables" => Some(Self::SetVariables),
      "TriggerMessage" => Some(Self::TriggerMessage),
      "UnlockConnector" => Some(Self::UnlockConnector),
      "UpdateFirmware" => Some(Self::UpdateFirmware),
      _ => None,
    }
  }

  /// Returns true when an OCPP 2.x action is known but intentionally out of
  /// scope for the simulator's current 1.6-derived feature subset.
  pub fn is_known_unsupported(value: &str, version: OcppVersion) -> bool {
    match version {
      OcppVersion::V1_6 => false,
      OcppVersion::V2_0_1 => OCPP_V2_0_1_UNSUPPORTED_ACTIONS.contains(&value),
      OcppVersion::V2_1 => {
        OCPP_V2_0_1_UNSUPPORTED_ACTIONS.contains(&value)
          || OCPP_V2_1_UNSUPPORTED_ACTIONS.contains(&value)
      }
    }
  }
}

// Preserve explicit protocol version formatting for type names.
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerMessage_V1_6 {
  BootNotification,
  DiagnosticsStatusNotification,
  FirmwareStatusNotification,
  Heartbeat,
  MeterValues,
  StatusNotification,
}

impl TriggerMessage_V1_6 {
  /// Parses standard OCPP 1.6 `TriggerMessage` request variants.
  pub fn parse(value: &str) -> Option<Self> {
    match value {
      "BootNotification" => Some(Self::BootNotification),
      "DiagnosticsStatusNotification" => {
        Some(Self::DiagnosticsStatusNotification)
      }
      "FirmwareStatusNotification" => Some(Self::FirmwareStatusNotification),
      "Heartbeat" => Some(Self::Heartbeat),
      "MeterValues" => Some(Self::MeterValues),
      "StatusNotification" => Some(Self::StatusNotification),
      _ => None,
    }
  }
}

// Preserve explicit protocol version formatting for type names.
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtendedTriggerMessage_V1_6 {
  BootNotification,
  FirmwareStatusNotification,
  Heartbeat,
  LogStatusNotification,
  MeterValues,
  SignChargePointCertificate,
  StatusNotification,
}

impl ExtendedTriggerMessage_V1_6 {
  /// Parses OCPP 1.6 security `ExtendedTriggerMessage` request variants.
  pub fn parse(value: &str) -> Option<Self> {
    match value {
      "BootNotification" => Some(Self::BootNotification),
      "FirmwareStatusNotification" => Some(Self::FirmwareStatusNotification),
      "Heartbeat" => Some(Self::Heartbeat),
      "LogStatusNotification" => Some(Self::LogStatusNotification),
      "MeterValues" => Some(Self::MeterValues),
      "SignChargePointCertificate" => Some(Self::SignChargePointCertificate),
      "StatusNotification" => Some(Self::StatusNotification),
      _ => None,
    }
  }
}

// Preserve explicit protocol version formatting for type names.
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerMessage_V2_X {
  BootNotification,
  FirmwareStatusNotification,
  Heartbeat,
  LogStatusNotification,
  MeterValues,
  PublishFirmwareStatusNotification,
  SignCombinedCertificate,
  SignChargingStationCertificate,
  SignV2G20Certificate,
  SignV2GCertificate,
  StatusNotification,
  TransactionEvent,
  CustomTrigger,
}

impl TriggerMessage_V2_X {
  /// Parses OCPP 2.x `TriggerMessage` request variants.
  pub fn parse(value: &str, version: OcppVersion) -> Option<Self> {
    match value {
      "BootNotification" => Some(Self::BootNotification),
      "FirmwareStatusNotification" => Some(Self::FirmwareStatusNotification),
      "Heartbeat" => Some(Self::Heartbeat),
      "LogStatusNotification" => Some(Self::LogStatusNotification),
      "MeterValues" => Some(Self::MeterValues),
      "PublishFirmwareStatusNotification" => {
        Some(Self::PublishFirmwareStatusNotification)
      }
      "SignCombinedCertificate" => Some(Self::SignCombinedCertificate),
      "SignChargingStationCertificate" => {
        Some(Self::SignChargingStationCertificate)
      }
      "SignV2G20Certificate" if version == OcppVersion::V2_1 => {
        Some(Self::SignV2G20Certificate)
      }
      "SignV2GCertificate" => Some(Self::SignV2GCertificate),
      "StatusNotification" => Some(Self::StatusNotification),
      "TransactionEvent" => Some(Self::TransactionEvent),
      "CustomTrigger" if version == OcppVersion::V2_1 => {
        Some(Self::CustomTrigger)
      }
      _ => None,
    }
  }
}

wire_enum! {
  /// A CSMS decision that declines or defers a submitted operation.
  ///
  /// Returned by [`crate::OperationError::rejection_status`].
  #[non_exhaustive]
  pub enum RejectionStatus {
    /// The authorization token is blocked.
    Blocked => "Blocked",
    /// The token already has an ongoing transaction.
    ConcurrentTx => "ConcurrentTx",
    /// The authorization token has expired.
    Expired => "Expired",
    /// The authorization token is invalid.
    Invalid => "Invalid",
    /// The token has insufficient credit.
    NoCredit => "NoCredit",
    /// The token cannot be used with this type of EVSE.
    NotAllowedTypeEvse => "NotAllowedTypeEVSE",
    /// The token cannot be used at this location.
    NotAtThisLocation => "NotAtThisLocation",
    /// The token cannot be used at this time.
    NotAtThisTime => "NotAtThisTime",
    /// Boot registration was deferred.
    Pending => "Pending",
    /// The CSMS rejected boot registration or the vendor request.
    Rejected => "Rejected",
    /// The CSMS does not recognize the authorization token.
    Unknown => "Unknown",
    /// The CSMS does not recognize the vendor's message ID.
    UnknownMessageId => "UnknownMessageId",
    /// The CSMS does not recognize the vendor ID.
    UnknownVendorId => "UnknownVendorId",
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseStatus {
  Accepted,
  AcceptedCanceled,
  Available,
  BadMessage,
  Blocked,
  Canceled,
  CertChainError,
  CertificateExpired,
  CertificateRevoked,
  Charging,
  ChecksumVerified,
  ConcurrentTx,
  ConditionNotSupported,
  ContractCancelled,
  Crl,
  Downloaded,
  DownloadFailed,
  Downloading,
  DownloadOngoing,
  DownloadPaused,
  DownloadScheduled,
  Duplicate,
  DuplicateTariffId,
  EmptyResultSet,
  Expired,
  Failed,
  Faulted,
  Finishing,
  Good,
  Idle,
  Inoperative,
  InstallationFailed,
  Installed,
  Installing,
  InstallRebooting,
  InstallScheduled,
  InstallVerificationFailed,
  Invalid,
  InvalidCertificate,
  InvalidChecksum,
  InvalidSignature,
  LanguageNotSupported,
  NoCertificateAvailable,
  NoChargingProfile,
  NoCredit,
  NoCurrencyChange,
  NoFirmware,
  NoProfile,
  NoProfiles,
  NotAllowedTypeEVSE,
  NoTariff,
  NotAtThisLocation,
  NotAtThisTime,
  NotFound,
  NotImplemented,
  NoTransaction,
  NotReady,
  NotSupported,
  NotSupportedAttributeType,
  NotSupportedMessageFormat,
  NotSupportedOperation,
  NotSupportedPriority,
  NotSupportedState,
  Occupied,
  Ocsp,
  OngoingAuthorizedTransaction,
  Operative,
  Pending,
  PermissionDenied,
  Preconditioning,
  Preparing,
  Processing,
  Published,
  PublishFailed,
  Ready,
  RebootRequired,
  Rejected,
  Removed,
  Reserved,
  Revoked,
  RevokedCertificate,
  Scheduled,
  Settled,
  SignatureError,
  SignatureVerified,
  SuspendedEV,
  SuspendedEVSE,
  TooManyElements,
  TxNotFound,
  Unavailable,
  Unknown,
  UnknownComponent,
  UnknownConnector,
  UnknownMessageId,
  UnknownTransaction,
  UnknownVariable,
  UnknownVendorId,
  Unlocked,
  UnlockFailed,
  Unpublished,
  Unsupported,
  UnsupportedMonitorType,
  Uploaded,
  UploadFailed,
  UploadFailure,
  Uploading,
  VersionMismatch,
  WriteOnly,
}

macro_rules! response_status_map {
  ($callback:ident, $value:expr) => {
    $callback! {
      $value;
      Accepted => "Accepted",
      AcceptedCanceled => "AcceptedCanceled",
      Available => "Available",
      BadMessage => "BadMessage",
      Blocked => "Blocked",
      Canceled => "Canceled",
      CertChainError => "CertChainError",
      CertificateExpired => "CertificateExpired",
      CertificateRevoked => "CertificateRevoked",
      Charging => "Charging",
      ChecksumVerified => "ChecksumVerified",
      ConcurrentTx => "ConcurrentTx",
      ConditionNotSupported => "ConditionNotSupported",
      ContractCancelled => "ContractCancelled",
      Crl => "CRL",
      Downloaded => "Downloaded",
      DownloadFailed => "DownloadFailed",
      Downloading => "Downloading",
      DownloadOngoing => "DownloadOngoing",
      DownloadPaused => "DownloadPaused",
      DownloadScheduled => "DownloadScheduled",
      Duplicate => "Duplicate",
      DuplicateTariffId => "DuplicateTariffId",
      EmptyResultSet => "EmptyResultSet",
      Expired => "Expired",
      Failed => "Failed",
      Faulted => "Faulted",
      Finishing => "Finishing",
      Good => "Good",
      Idle => "Idle",
      Inoperative => "Inoperative",
      InstallationFailed => "InstallationFailed",
      Installed => "Installed",
      Installing => "Installing",
      InstallRebooting => "InstallRebooting",
      InstallScheduled => "InstallScheduled",
      InstallVerificationFailed => "InstallVerificationFailed",
      Invalid => "Invalid",
      InvalidCertificate => "InvalidCertificate",
      InvalidChecksum => "InvalidChecksum",
      InvalidSignature => "InvalidSignature",
      LanguageNotSupported => "LanguageNotSupported",
      NoCertificateAvailable => "NoCertificateAvailable",
      NoChargingProfile => "NoChargingProfile",
      NoCredit => "NoCredit",
      NoCurrencyChange => "NoCurrencyChange",
      NoFirmware => "NoFirmware",
      NoProfile => "NoProfile",
      NoProfiles => "NoProfiles",
      NotAllowedTypeEVSE => "NotAllowedTypeEVSE",
      NoTariff => "NoTariff",
      NotAtThisLocation => "NotAtThisLocation",
      NotAtThisTime => "NotAtThisTime",
      NotFound => "NotFound",
      NotImplemented => "NotImplemented",
      NoTransaction => "NoTransaction",
      NotReady => "NotReady",
      NotSupported => "NotSupported",
      NotSupportedAttributeType => "NotSupportedAttributeType",
      NotSupportedMessageFormat => "NotSupportedMessageFormat",
      NotSupportedOperation => "NotSupportedOperation",
      NotSupportedPriority => "NotSupportedPriority",
      NotSupportedState => "NotSupportedState",
      Occupied => "Occupied",
      Ocsp => "OCSP",
      OngoingAuthorizedTransaction => "OngoingAuthorizedTransaction",
      Operative => "Operative",
      Pending => "Pending",
      PermissionDenied => "PermissionDenied",
      Preconditioning => "Preconditioning",
      Preparing => "Preparing",
      Processing => "Processing",
      Published => "Published",
      PublishFailed => "PublishFailed",
      Ready => "Ready",
      RebootRequired => "RebootRequired",
      Rejected => "Rejected",
      Removed => "Removed",
      Reserved => "Reserved",
      Revoked => "Revoked",
      RevokedCertificate => "RevokedCertificate",
      Scheduled => "Scheduled",
      Settled => "Settled",
      SignatureError => "SignatureError",
      SignatureVerified => "SignatureVerified",
      SuspendedEV => "SuspendedEV",
      SuspendedEVSE => "SuspendedEVSE",
      TooManyElements => "TooManyElements",
      TxNotFound => "TxNotFound",
      Unavailable => "Unavailable",
      Unknown => "Unknown",
      UnknownComponent => "UnknownComponent",
      UnknownConnector => "UnknownConnector",
      UnknownMessageId => "UnknownMessageId",
      UnknownTransaction => "UnknownTransaction",
      UnknownVariable => "UnknownVariable",
      UnknownVendorId => "UnknownVendorId",
      Unlocked => "Unlocked",
      UnlockFailed => "UnlockFailed",
      Unpublished => "Unpublished",
      Unsupported => "Unsupported",
      UnsupportedMonitorType => "UnsupportedMonitorType",
      Uploaded => "Uploaded",
      UploadFailed => "UploadFailed",
      UploadFailure => "UploadFailure",
      Uploading => "Uploading",
      VersionMismatch => "VersionMismatch",
      WriteOnly => "WriteOnly",
    }
  };
}

macro_rules! response_status_as_str_impl {
  ($value:expr; $($variant:ident => $token:literal,)*) => {
    match $value {
      $(ResponseStatus::$variant => $token,)*
    }
  };
}

macro_rules! response_status_parse_impl {
  ($value:expr; $($variant:ident => $token:literal,)*) => {
    match $value {
      $($token => Some(ResponseStatus::$variant),)*
      _ => None,
    }
  };
}

impl ResponseStatus {
  /// Returns the wire-format status token used in OCPP payloads.
  pub fn as_str(self) -> &'static str {
    response_status_map!(response_status_as_str_impl, self)
  }

  /// Parses a wire-format status token into the internal enum.
  pub fn parse(value: &str) -> Option<Self> {
    response_status_map!(response_status_parse_impl, value)
  }
}

#[derive(Debug, Clone)]
pub enum OcppFrame {
  Call {
    message_id: String,
    action: String,
    payload: Value,
  },
  CallResult {
    message_id: String,
    payload: Value,
  },
  CallError {
    message_id: String,
    code: String,
    description: String,
    details: Value,
  },
  CallResultError {
    message_id: String,
    code: String,
    description: String,
    details: Value,
  },
  Send {
    message_id: String,
    action: String,
    payload: Value,
  },
  Unsupported {
    message_type: i64,
    message_id: Option<String>,
  },
}

/// Parses raw JSON text into a typed OCPP frame.
///
/// Expected input is an OCPP-J array frame. The function validates shape and
/// basic field types. A null CALLRESULT payload is retained for validation.
pub fn parse_frame(text: &str) -> Result<OcppFrame, String> {
  let value: Value =
    serde_json::from_str(text).map_err(|err| format!("Invalid JSON: {err}"))?;
  let array = value
    .as_array()
    .ok_or_else(|| "OCPP frame must be a JSON array.".to_string())?;
  if array.len() < 2 {
    return Err("OCPP frame is too short.".to_string());
  }

  let message_type = array[0]
    .as_i64()
    .ok_or_else(|| "MessageTypeId must be an integer.".to_string())?;
  let message_id = array[1].as_str().map(validate_message_id).transpose()?;

  match OcppMessageTypeId::from_i64(message_type) {
    Some(OcppMessageTypeId::Call | OcppMessageTypeId::Send) => {
      if array.len() != 4 {
        return Err(format!(
          "CALL/SEND frame must have 4 items, got {}.",
          array.len()
        ));
      }
      let parsed_id =
        message_id.ok_or_else(|| "MessageId must be a string.".to_string())?;
      let action = array[2]
        .as_str()
        .ok_or_else(|| "Action must be a string.".to_string())?
        .to_string();
      let payload = parse_payload_object(&array[3])?;
      if OcppMessageTypeId::from_i64(message_type)
        == Some(OcppMessageTypeId::Call)
      {
        Ok(OcppFrame::Call {
          message_id: parsed_id,
          action,
          payload,
        })
      } else {
        Ok(OcppFrame::Send {
          message_id: parsed_id,
          action,
          payload,
        })
      }
    }
    Some(OcppMessageTypeId::CallResult) => {
      if array.len() != 3 {
        return Err(format!(
          "CALLRESULT frame must have 3 items, got {}.",
          array.len()
        ));
      }
      let parsed_id =
        message_id.ok_or_else(|| "MessageId must be a string.".to_string())?;
      let payload = parse_nullable_object(&array[2])?;
      Ok(OcppFrame::CallResult {
        message_id: parsed_id,
        payload,
      })
    }
    Some(OcppMessageTypeId::CallError | OcppMessageTypeId::CallResultError) => {
      if array.len() != 5 {
        return Err(format!(
          "CALLERROR frame must have 5 items, got {}.",
          array.len()
        ));
      }
      let parsed_id =
        message_id.ok_or_else(|| "MessageId must be a string.".to_string())?;
      let code = array[2]
        .as_str()
        .ok_or_else(|| "ErrorCode must be a string.".to_string())?
        .to_string();
      let description = array[3]
        .as_str()
        .ok_or_else(|| "ErrorDescription must be a string.".to_string())?
        .to_string();
      let details = parse_payload_object(&array[4])?;
      if OcppMessageTypeId::from_i64(message_type)
        == Some(OcppMessageTypeId::CallError)
      {
        Ok(OcppFrame::CallError {
          message_id: parsed_id,
          code,
          description,
          details,
        })
      } else {
        Ok(OcppFrame::CallResultError {
          message_id: parsed_id,
          code,
          description,
          details,
        })
      }
    }
    None => Ok(OcppFrame::Unsupported {
      message_type,
      message_id,
    }),
  }
}

/// Builds a CALL frame string (`[2, messageId, action, payload]`).
pub fn build_call(message_id: &str, action: &str, payload: &Value) -> String {
  json!([OcppMessageTypeId::Call.value(), message_id, action, payload])
    .to_string()
}

/// Builds a CALLRESULT frame string (`[3, messageId, payload]`).
pub fn build_call_result(message_id: &str, payload: &Value) -> String {
  json!([OcppMessageTypeId::CallResult.value(), message_id, payload])
    .to_string()
}

/// Builds a CALLERROR frame string (`[4, messageId, code, desc, details]`).
pub fn build_call_error(
  message_id: &str,
  code: &str,
  description: &str,
  details: &Value,
) -> String {
  json!([
    OcppMessageTypeId::CallError.value(),
    message_id,
    code,
    description,
    details
  ])
  .to_string()
}

/// Builds a CALLRESULTERROR frame string (`[5, messageId, code, desc, details]`).
pub fn build_call_result_error(
  message_id: &str,
  code: &str,
  description: &str,
  details: &Value,
) -> String {
  json!([
    OcppMessageTypeId::CallResultError.value(),
    message_id,
    code,
    description,
    details
  ])
  .to_string()
}

/// Accepts a legacy null as an empty request payload or error details.
fn parse_payload_object(value: &Value) -> Result<Value, String> {
  if value.is_null() {
    return Ok(json!({}));
  }
  parse_nullable_object(value)
}

/// Keeps a null response intact so its schema can reject it.
fn parse_nullable_object(value: &Value) -> Result<Value, String> {
  match value {
    Value::Object(_) | Value::Null => Ok(value.clone()),
    _ => Err("Payload must be a JSON object.".to_string()),
  }
}

fn validate_message_id(value: &str) -> Result<String, String> {
  if value.chars().count() > OCPP_MESSAGE_ID_MAX_CHARS {
    return Err(format!(
      "MessageId must be at most {OCPP_MESSAGE_ID_MAX_CHARS} characters."
    ));
  }
  Ok(value.to_string())
}

#[cfg(test)]
mod tests {
  use std::collections::BTreeSet;

  use serde_json::{Value, json};

  use crate::embedded_schemas::EmbeddedSchemaType;

  use super::{
    BootReason, ChargingRateUnit, ConnectorStatus, IdTokenType, Measurand,
    MeterUnit, MeterValueLocation, MeterValuePhase,
    OCPP_V1_6_SUPPORTED_ACTIONS, OCPP_V2_0_1_UNSUPPORTED_ACTIONS,
    OCPP_V2_1_UNSUPPORTED_ACTIONS, OCPP_V2_X_COMMON_SUPPORTED_ACTIONS,
    OcppFrame, OcppVersion, ReadingContext, RejectionStatus, ResponseStatus,
    SampledValueFormat, StatusNotificationErrorCode, StopReason,
    TransactionTriggerReason, VariableAttributeType, build_call, parse_frame,
  };

  #[test]
  /// Verifies OCPP 1.6 base schema actions are all in the supported manifest.
  fn v1_6_manifest_covers_base_schema_actions() {
    let schema_actions = request_schema_actions(OcppVersion::V1_6);
    let supported = set_from_slice(OCPP_V1_6_SUPPORTED_ACTIONS);

    assert_eq!(schema_actions, supported);
  }

  #[test]
  /// Verifies OCPP 2.0.1 actions are explicitly supported or unsupported.
  fn v2_0_1_manifest_covers_schema_actions() {
    let schema_actions = request_schema_actions(OcppVersion::V2_0_1);
    let manifest = set_from_slices(&[
      OCPP_V2_X_COMMON_SUPPORTED_ACTIONS,
      OCPP_V2_0_1_UNSUPPORTED_ACTIONS,
    ]);

    assert_eq!(schema_actions, manifest);
  }

  #[test]
  /// Verifies OCPP 2.1 actions are explicitly supported or unsupported.
  fn v2_1_manifest_covers_schema_actions() {
    let schema_actions = request_schema_actions(OcppVersion::V2_1);
    let manifest = set_from_slices(&[
      OCPP_V2_X_COMMON_SUPPORTED_ACTIONS,
      OCPP_V2_0_1_UNSUPPORTED_ACTIONS,
      OCPP_V2_1_UNSUPPORTED_ACTIONS,
    ]);

    assert_eq!(schema_actions, manifest);
  }

  #[test]
  /// Verifies OCPP 1.6 security whitepaper actions are in the supported list.
  fn v1_6_security_extension_actions_are_supported() {
    for action in [
      "CertificateSigned",
      "DeleteCertificate",
      "ExtendedTriggerMessage",
      "GetInstalledCertificateIds",
      "GetLog",
      "InstallCertificate",
      "LogStatusNotification",
      "SecurityEventNotification",
      "SignCertificate",
      "SignedFirmwareStatusNotification",
      "SignedUpdateFirmware",
    ] {
      assert!(OCPP_V1_6_SUPPORTED_ACTIONS.contains(&action));
    }
  }

  #[test]
  /// Verifies all schema status tokens are recognized by `ResponseStatus`.
  fn response_status_covers_schema_status_enums() {
    let mut statuses = BTreeSet::new();
    for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1]
    {
      for schema_type in
        [EmbeddedSchemaType::Request, EmbeddedSchemaType::Response]
      {
        for schema in crate::embedded_schemas::schemas(protocol, schema_type) {
          let value: Value = serde_json::from_str(schema.text)
            .unwrap_or_else(|error| panic!("{}: {error}", schema.file_name));
          collect_status_enum_tokens(&value, &mut Vec::new(), &mut statuses);
        }
      }
    }

    for status in statuses {
      let parsed = ResponseStatus::parse(&status)
        .unwrap_or_else(|| panic!("missing ResponseStatus for {status}"));
      assert_eq!(parsed.as_str(), status);
    }
  }

  #[test]
  fn rejection_status_covers_decisions_on_command_receipts() {
    let mut statuses = BTreeSet::new();
    for action in ["BootNotification", "DataTransfer"] {
      statuses.extend(enum_tokens_at_path(
        &format!("schemas/1.6/{action}Response.json"),
        &["properties", "status", "enum"],
      ));
    }
    for action in ["Authorize", "StartTransaction"] {
      statuses.extend(enum_tokens_at_path(
        &format!("schemas/1.6/{action}Response.json"),
        &["properties", "idTagInfo", "properties", "status", "enum"],
      ));
    }
    for version in ["2.0.1", "2.1"] {
      for (action, definition) in [
        ("Authorize", "AuthorizationStatusEnumType"),
        ("BootNotification", "RegistrationStatusEnumType"),
        ("DataTransfer", "DataTransferStatusEnumType"),
        ("TransactionEvent", "AuthorizationStatusEnumType"),
      ] {
        statuses.extend(definition_enum_tokens(
          &format!("schemas/{version}/{action}Response.json"),
          definition,
        ));
      }
    }
    statuses.remove("Accepted");
    assert_wire_enum_tokens(
      statuses,
      RejectionStatus::parse,
      RejectionStatus::as_str,
    );
  }

  #[test]
  /// Verifies all schema stop reason tokens are represented by `StopReason`.
  fn stop_reason_covers_schema_reason_enums() {
    let mut reasons = BTreeSet::new();
    reasons.extend(enum_tokens_at_path(
      "schemas/1.6/StopTransaction.json",
      &["properties", "reason", "enum"],
    ));
    reasons.extend(definition_enum_tokens(
      "schemas/2.0.1/TransactionEventRequest.json",
      "ReasonEnumType",
    ));
    reasons.extend(definition_enum_tokens(
      "schemas/2.1/TransactionEventRequest.json",
      "ReasonEnumType",
    ));

    assert_wire_enum_tokens(reasons, StopReason::parse, StopReason::as_str);
  }

  #[test]
  /// Verifies all schema connector status tokens are typed.
  fn connector_status_covers_status_notification_schema_enums() {
    let mut statuses = BTreeSet::new();
    statuses.extend(enum_tokens_at_path(
      "schemas/1.6/StatusNotification.json",
      &["properties", "status", "enum"],
    ));
    statuses.extend(definition_enum_tokens(
      "schemas/2.0.1/StatusNotificationRequest.json",
      "ConnectorStatusEnumType",
    ));
    statuses.extend(definition_enum_tokens(
      "schemas/2.1/StatusNotificationRequest.json",
      "ConnectorStatusEnumType",
    ));

    assert_wire_enum_tokens(
      statuses,
      ConnectorStatus::parse,
      ConnectorStatus::as_str,
    );
  }

  #[test]
  /// Verifies all schema transaction trigger tokens are typed.
  fn transaction_trigger_reason_covers_schema_enums() {
    let mut triggers = BTreeSet::new();
    triggers.extend(definition_enum_tokens(
      "schemas/2.0.1/TransactionEventRequest.json",
      "TriggerReasonEnumType",
    ));
    triggers.extend(definition_enum_tokens(
      "schemas/2.1/TransactionEventRequest.json",
      "TriggerReasonEnumType",
    ));

    assert_wire_enum_tokens(
      triggers,
      TransactionTriggerReason::parse,
      TransactionTriggerReason::as_str,
    );
  }

  #[test]
  fn measurand_support_matches_each_protocol_schema() {
    for (protocol, schema) in [
      (OcppVersion::V1_6, "schemas/1.6/MeterValues.json"),
      (OcppVersion::V2_0_1, "schemas/2.0.1/MeterValuesRequest.json"),
      (OcppVersion::V2_1, "schemas/2.1/MeterValuesRequest.json"),
    ] {
      let tokens = if protocol == OcppVersion::V1_6 {
        enum_tokens_at_path(schema, &meter_sampled_value_path("measurand"))
      } else {
        definition_enum_tokens(schema, "MeasurandEnumType")
      };
      for measurand in Measurand::ALL {
        assert_eq!(
          measurand.is_supported(protocol),
          tokens.contains(measurand.as_str()),
          "{} in OCPP {}",
          measurand.as_str(),
          protocol.label(),
        );
      }
    }
  }

  #[test]
  /// Verifies meter value enum tokens from all embedded schemas are typed.
  fn meter_value_enums_cover_schema_tokens() {
    let mut contexts = BTreeSet::new();
    contexts.extend(enum_tokens_at_path(
      "schemas/1.6/MeterValues.json",
      &meter_sampled_value_path("context"),
    ));
    contexts.extend(definition_enum_tokens(
      "schemas/2.0.1/MeterValuesRequest.json",
      "ReadingContextEnumType",
    ));
    contexts.extend(definition_enum_tokens(
      "schemas/2.1/MeterValuesRequest.json",
      "ReadingContextEnumType",
    ));
    assert_wire_enum_tokens(
      contexts,
      ReadingContext::parse,
      ReadingContext::as_str,
    );

    let mut measurands = BTreeSet::new();
    measurands.extend(enum_tokens_at_path(
      "schemas/1.6/MeterValues.json",
      &meter_sampled_value_path("measurand"),
    ));
    measurands.extend(definition_enum_tokens(
      "schemas/2.0.1/MeterValuesRequest.json",
      "MeasurandEnumType",
    ));
    measurands.extend(definition_enum_tokens(
      "schemas/2.1/MeterValuesRequest.json",
      "MeasurandEnumType",
    ));
    assert_wire_enum_tokens(measurands, Measurand::parse, Measurand::as_str);

    let mut phases = BTreeSet::new();
    phases.extend(enum_tokens_at_path(
      "schemas/1.6/MeterValues.json",
      &meter_sampled_value_path("phase"),
    ));
    phases.extend(definition_enum_tokens(
      "schemas/2.0.1/MeterValuesRequest.json",
      "PhaseEnumType",
    ));
    phases.extend(definition_enum_tokens(
      "schemas/2.1/MeterValuesRequest.json",
      "PhaseEnumType",
    ));
    assert_wire_enum_tokens(
      phases,
      MeterValuePhase::parse,
      MeterValuePhase::as_str,
    );

    let mut locations = BTreeSet::new();
    locations.extend(enum_tokens_at_path(
      "schemas/1.6/MeterValues.json",
      &meter_sampled_value_path("location"),
    ));
    locations.extend(definition_enum_tokens(
      "schemas/2.0.1/MeterValuesRequest.json",
      "LocationEnumType",
    ));
    locations.extend(definition_enum_tokens(
      "schemas/2.1/MeterValuesRequest.json",
      "LocationEnumType",
    ));
    assert_wire_enum_tokens(
      locations,
      MeterValueLocation::parse,
      MeterValueLocation::as_str,
    );

    let formats = enum_tokens_at_path(
      "schemas/1.6/MeterValues.json",
      &meter_sampled_value_path("format"),
    );
    assert_wire_enum_tokens(
      formats,
      SampledValueFormat::parse,
      SampledValueFormat::as_str,
    );

    let units = enum_tokens_at_path(
      "schemas/1.6/MeterValues.json",
      &meter_sampled_value_path("unit"),
    );
    assert_wire_enum_tokens(units, MeterUnit::parse, MeterUnit::as_str);
  }

  #[test]
  /// Verifies common OCPP scalar tokens are typed from schemas.
  fn scalar_enums_cover_schema_tokens() {
    let mut boot_reasons = BTreeSet::new();
    boot_reasons.extend(definition_enum_tokens(
      "schemas/2.0.1/BootNotificationRequest.json",
      "BootReasonEnumType",
    ));
    boot_reasons.extend(definition_enum_tokens(
      "schemas/2.1/BootNotificationRequest.json",
      "BootReasonEnumType",
    ));
    assert_wire_enum_tokens(
      boot_reasons,
      BootReason::parse,
      BootReason::as_str,
    );

    let mut id_token_types = BTreeSet::new();
    id_token_types.extend(definition_enum_tokens(
      "schemas/2.0.1/AuthorizeRequest.json",
      "IdTokenEnumType",
    ));
    assert_wire_enum_tokens(
      id_token_types,
      IdTokenType::parse,
      IdTokenType::as_str,
    );

    let mut attribute_types = BTreeSet::new();
    attribute_types.extend(definition_enum_tokens(
      "schemas/2.0.1/GetVariablesRequest.json",
      "AttributeEnumType",
    ));
    attribute_types.extend(definition_enum_tokens(
      "schemas/2.1/GetVariablesRequest.json",
      "AttributeEnumType",
    ));
    assert_wire_enum_tokens(
      attribute_types,
      VariableAttributeType::parse,
      VariableAttributeType::as_str,
    );

    let mut charging_rate_units = BTreeSet::new();
    charging_rate_units.extend(enum_tokens_at_path(
      "schemas/1.6/GetCompositeScheduleResponse.json",
      &[
        "properties",
        "chargingSchedule",
        "properties",
        "chargingRateUnit",
        "enum",
      ],
    ));
    charging_rate_units.extend(definition_enum_tokens(
      "schemas/2.0.1/GetCompositeScheduleResponse.json",
      "ChargingRateUnitEnumType",
    ));
    charging_rate_units.extend(definition_enum_tokens(
      "schemas/2.1/GetCompositeScheduleResponse.json",
      "ChargingRateUnitEnumType",
    ));
    assert_wire_enum_tokens(
      charging_rate_units,
      ChargingRateUnit::parse,
      ChargingRateUnit::as_str,
    );
  }

  #[test]
  /// Verifies OCPP 1.6 `StatusNotification` error codes are typed.
  fn v1_6_status_error_codes_cover_schema_tokens() {
    let error_codes = enum_tokens_at_path(
      "schemas/1.6/StatusNotification.json",
      &["properties", "errorCode", "enum"],
    );
    assert_wire_enum_tokens(
      error_codes,
      StatusNotificationErrorCode::parse,
      StatusNotificationErrorCode::as_str,
    );
  }

  #[test]
  /// Verifies OCPP-J CALL builders round-trip through frame parsing.
  fn call_builder_round_trips_through_parser() {
    let text = build_call("m1", "Heartbeat", &json!({}));
    let frame = parse_frame(&text).expect("parse built call");

    let OcppFrame::Call {
      message_id,
      action,
      payload,
    } = frame
    else {
      panic!("expected CALL frame");
    };
    assert_eq!(message_id, "m1");
    assert_eq!(action, "Heartbeat");
    assert_eq!(payload, json!({}));
  }

  #[test]
  /// Preserves the response payload type for strict and tracked exchanges.
  fn parser_preserves_null_response_payloads() {
    let frame = parse_frame(r#"[3,"m1",null]"#).expect("parse call result");

    let OcppFrame::CallResult { payload, .. } = frame else {
      panic!("expected CALLRESULT frame");
    };
    assert_eq!(payload, Value::Null);
  }

  #[test]
  /// Verifies malformed OCPP-J frames fail before dispatch.
  fn parser_rejects_invalid_frame_shapes() {
    assert!(parse_frame(r#"{"messageTypeId":2}"#).is_err());
    assert!(parse_frame(r#"[2,"m1","Heartbeat"]"#).is_err());
    assert!(parse_frame(r#"[3,"m1",[]]"#).is_err());
    assert!(parse_frame(r#"[4,"m1","Error",{},{}]"#).is_err());
  }

  #[test]
  /// Verifies OCPP-J wrapper limits are enforced before dispatch.
  fn parser_rejects_oversized_message_id() {
    let oversized = "m".repeat(37);
    let frame = format!(r#"[2,"{oversized}","Heartbeat",{{}}]"#);

    let error = parse_frame(&frame).expect_err("oversized ID should fail");

    assert!(error.contains("MessageId must be at most 36 characters"));
  }

  fn request_schema_actions(protocol: OcppVersion) -> BTreeSet<String> {
    crate::embedded_schemas::incoming_request_schemas(protocol)
      .iter()
      .map(|schema| schema.action.to_string())
      .collect()
  }

  fn set_from_slice(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|item| (*item).to_string()).collect()
  }

  fn set_from_slices(slices: &[&[&str]]) -> BTreeSet<String> {
    slices
      .iter()
      .flat_map(|items| items.iter().copied())
      .map(ToOwned::to_owned)
      .collect()
  }

  fn schema_value(relative_schema: &str) -> Value {
    let schema_text = crate::embedded_schemas::schema_text(relative_schema)
      .unwrap_or_else(|| panic!("missing embedded schema {relative_schema}"));
    serde_json::from_str(schema_text)
      .unwrap_or_else(|error| panic!("{relative_schema}: {error}"))
  }

  fn definition_enum_tokens(
    relative_schema: &str,
    definition_name: &str,
  ) -> BTreeSet<String> {
    enum_tokens_at_path(
      relative_schema,
      &["definitions", definition_name, "enum"],
    )
  }

  fn enum_tokens_at_path(
    relative_schema: &str,
    path: &[&str],
  ) -> BTreeSet<String> {
    let schema = schema_value(relative_schema);
    let mut value = &schema;
    for part in path {
      value = value.get(*part).unwrap_or_else(|| {
        panic!("missing schema path {relative_schema}: {}", path.join("."))
      });
    }
    value
      .as_array()
      .unwrap_or_else(|| {
        panic!("schema path is not an enum array: {}", path.join("."))
      })
      .iter()
      .map(|item| {
        item
          .as_str()
          .unwrap_or_else(|| panic!("enum token is not a string: {item}"))
          .to_string()
      })
      .collect()
  }

  fn meter_sampled_value_path(field: &str) -> Vec<&str> {
    vec![
      "properties",
      "meterValue",
      "items",
      "properties",
      "sampledValue",
      "items",
      "properties",
      field,
      "enum",
    ]
  }

  fn assert_wire_enum_tokens<T>(
    tokens: BTreeSet<String>,
    parse: fn(&str) -> Option<T>,
    as_str: fn(T) -> &'static str,
  ) where
    T: Copy,
  {
    for token in tokens {
      let parsed = parse(&token)
        .unwrap_or_else(|| panic!("missing protocol enum variant for {token}"));
      assert_eq!(as_str(parsed), token);
    }
  }

  fn collect_status_enum_tokens(
    value: &Value,
    path: &mut Vec<String>,
    statuses: &mut BTreeSet<String>,
  ) {
    match value {
      Value::Object(map) => {
        if path
          .iter()
          .any(|part| part.to_lowercase().contains("status"))
          && let Some(Value::Array(items)) = map.get("enum")
        {
          statuses
            .extend(items.iter().filter_map(Value::as_str).map(str::to_string));
        }
        for (key, child) in map {
          path.push(key.clone());
          collect_status_enum_tokens(child, path, statuses);
          path.pop();
        }
      }
      Value::Array(items) => {
        for child in items {
          collect_status_enum_tokens(child, path, statuses);
        }
      }
      _ => {}
    }
  }
}
