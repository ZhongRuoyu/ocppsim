use crate::simulator::operation::{OperationId, PendingOperation, Submission};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Result, anyhow};

use serde_json::Value;
use tokio::sync::mpsc::UnboundedSender;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::config::ResolvedConfig;
use crate::metering::{MeterReadings, MeterUpdate};
use crate::ocpp::{
  ConfigurationKey, ConnectorStatus as OcppConnectorStatus, Measurand,
  OcppVersion, SecurityEventType, StopReason, TransactionTriggerReason,
  parse_file_transfer_protocols,
};

#[derive(Debug, Clone)]
pub(super) struct SimulatorConfig {
  pub ocpp_configs: BTreeMap<ConfigurationKey, String>,
  pub config_warnings: Vec<String>,
  pub profile: Option<String>,
  pub ws_url: Option<String>,
  pub cp_id: Option<String>,
  pub protocol: OcppVersion,
  pub connectors: u16,
  pub vendor: String,
  pub model: String,
  pub firmware: String,
  pub append_cp_id: bool,
  pub trace_frames: bool,
  pub strict: bool,
  pub request_timeout: Duration,
  pub heartbeat_seconds: Option<u64>,
  pub outbound_queue_limit: usize,
  pub security_event_limit: usize,
  pub security_profile: Option<u8>,
  pub basic_auth_password: Option<String>,
  pub ca_cert_path: Option<PathBuf>,
  pub client_cert_path: Option<PathBuf>,
  pub client_key_path: Option<PathBuf>,
}

impl SimulatorConfig {
  /// Builds the final WebSocket URL, appending charge point ID when enabled.
  pub(super) fn connection_url(&self) -> Result<url::Url> {
    let ws_url = self
      .ws_url
      .as_deref()
      .ok_or_else(|| anyhow!("No WebSocket URL configured."))?;
    let cp_id = self
      .cp_id
      .as_deref()
      .ok_or_else(|| anyhow!("No charge point ID configured."))?;
    connection_url(ws_url, cp_id, self.append_cp_id)
  }

  /// Converts shared resolved configuration into validated engine settings.
  pub(super) fn from_configuration(
    args: ResolvedConfig,
    profile: Option<String>,
  ) -> Result<Self> {
    let config = Self {
      ocpp_configs: args.ocpp_configs,
      config_warnings: args.config_warnings,
      profile,
      ws_url: args.ws_url,
      cp_id: args.cp_id,
      protocol: args.protocol,
      connectors: args.connectors,
      vendor: args.vendor,
      model: args.model,
      firmware: args.firmware,
      append_cp_id: args.append_cp_id,
      trace_frames: args.trace_frames,
      strict: args.strict,
      request_timeout: Duration::from_secs(args.request_timeout_seconds.max(5)),
      heartbeat_seconds: args.heartbeat_seconds,
      outbound_queue_limit: args.outbound_queue_limit,
      security_event_limit: args.security_event_limit,
      security_profile: args.security_profile,
      basic_auth_password: args.basic_auth_password,
      ca_cert_path: args.ca_cert_path,
      client_cert_path: args.client_cert_path,
      client_key_path: args.client_key_path,
    };
    super::support::validate_profile_configuration(&config)?;
    Ok(config)
  }

  /// Checks a configured target and TLS prerequisites without reading files.
  pub(super) fn validate_connection(&self) -> Result<()> {
    super::security::validate_configured_connection(self)
  }
}

#[derive(Debug, Clone)]
pub(super) struct SimulatorConnectionConfig {
  pub ocpp_configs: BTreeMap<ConfigurationKey, String>,
  pub config_warnings: Vec<String>,
  pub profile: Option<String>,
  pub ws_url: String,
  pub cp_id: String,
  pub append_cp_id: bool,
  pub connectors: u16,
  pub protocol: OcppVersion,
  pub vendor: String,
  pub model: String,
  pub firmware: String,
  pub trace_frames: bool,
  pub strict: bool,
  pub request_timeout: Duration,
  pub heartbeat_seconds: Option<u64>,
  pub outbound_queue_limit: usize,
  pub security_event_limit: usize,
  pub security_profile: Option<u8>,
  pub basic_auth_password: Option<String>,
  pub ca_cert_path: Option<PathBuf>,
  pub client_cert_path: Option<PathBuf>,
  pub client_key_path: Option<PathBuf>,
}

impl SimulatorConnectionConfig {
  /// Checks the wire identity under which a transaction can continue.
  pub(super) fn same_transaction_target(
    &self,
    current: &SimulatorConfig,
  ) -> bool {
    current.protocol == self.protocol
      && current.cp_id.as_deref() == Some(self.cp_id.as_str())
      && current.connection_url().is_ok_and(|current_url| {
        connection_url(&self.ws_url, &self.cp_id, self.append_cp_id)
          .is_ok_and(|url| url == current_url)
      })
  }

  /// Extracts a connection profile when both target fields are set.
  pub(super) fn from_config(config: SimulatorConfig) -> Option<Self> {
    let (Some(ws_url), Some(cp_id)) = (config.ws_url, config.cp_id) else {
      return None;
    };
    Some(Self {
      ocpp_configs: config.ocpp_configs,
      config_warnings: config.config_warnings,
      profile: config.profile,
      ws_url,
      cp_id,
      append_cp_id: config.append_cp_id,
      connectors: config.connectors,
      protocol: config.protocol,
      vendor: config.vendor,
      model: config.model,
      firmware: config.firmware,
      trace_frames: config.trace_frames,
      strict: config.strict,
      request_timeout: config.request_timeout,
      heartbeat_seconds: config.heartbeat_seconds,
      outbound_queue_limit: config.outbound_queue_limit,
      security_event_limit: config.security_event_limit,
      security_profile: config.security_profile,
      basic_auth_password: config.basic_auth_password,
      ca_cert_path: config.ca_cert_path,
      client_cert_path: config.client_cert_path,
      client_key_path: config.client_key_path,
    })
  }
}

fn connection_url(ws_url: &str, cp_id: &str, append: bool) -> Result<url::Url> {
  let mut url = url::Url::parse(ws_url)?;
  if append {
    let mut segments = url
      .path_segments_mut()
      .map_err(|()| anyhow!("WebSocket URL cannot be a base URL."))?;
    segments.pop_if_empty().push(cp_id);
  }
  Ok(url)
}

/// Ordered diagnostics emitted at the engine's existing reporting milestones.
// Only the terminal and the engine tests read these diagnostic payloads.
#[cfg_attr(not(feature = "terminal"), expect(dead_code))]
#[derive(Debug, Clone)]
pub(crate) enum Diagnostic {
  Log { level: LogLevel, message: String },
  RuntimeState(WorkState),
  Snapshot(std::sync::Arc<super::events::Snapshot>),
}

impl Diagnostic {
  /// Applies the same redaction to engine and transport diagnostics.
  pub(super) fn log(level: LogLevel, message: &str) -> Self {
    Self::Log {
      level,
      message: crate::sensitive::sanitize_log_text(message),
    }
  }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum LogLevel {
  Info,
  Warn,
  Error,
  Tx,
  Rx,
}

/// Work relevant to a status display, without cloning connector readings.
// Headless instances use the shared engine with a closed diagnostic receiver.
#[cfg_attr(not(feature = "terminal"), expect(dead_code))]
#[derive(Debug, Clone)]
pub(crate) struct WorkState {
  pub connected: bool,
  pub queue_depth: usize,
  pub pending: Option<super::events::PendingRequest>,
  pub active_transactions: usize,
  pub pending_reconnect: bool,
}

/// Charge-point actions shared by the terminal and embedded callers.
/// The engine validates status and configuration arguments in queue order.
#[derive(Debug, Clone)]
pub(crate) enum Command {
  Connect(Option<ConnectionTarget>),
  Disconnect,
  #[cfg(any(feature = "terminal", test))]
  Status,
  #[cfg(any(feature = "terminal", test))]
  GetConfiguration {
    key: Option<String>,
  },
  SetConfiguration {
    key: String,
    value: String,
  },
  Boot,
  Authorize {
    id_token: String,
  },
  DataTransfer {
    vendor_id: String,
    message_id: Option<String>,
    data: Option<Value>,
  },
  StartTransaction {
    connector: u16,
    id_token: String,
    require_online: bool,
  },
  StopTransaction {
    connector: u16,
    expected_local_id: Option<u64>,
    reason: Option<StopReason>,
    require_online: bool,
  },
  #[cfg(any(feature = "terminal", test))]
  GetMeasurands {
    connector: Option<u16>,
    measurand: Option<Measurand>,
  },
  #[cfg(any(feature = "terminal", test))]
  GetMeterValue {
    connector: Option<u16>,
    measurand: Measurand,
  },
  UpdateMeterValue {
    connector: u16,
    update: MeterUpdate,
  },
  SendMeterValue {
    connector: u16,
    measurand: Measurand,
    update: Option<MeterUpdate>,
  },
  Heartbeat,
  StartHeartbeat {
    seconds: u64,
  },
  StopHeartbeat,
  SetConnectorStatus {
    connector: u16,
    status: String,
  },
}

/// A connection profile carried by a command without exposing engine settings.
#[derive(Debug, Clone)]
pub(crate) struct ConnectionTarget(Box<SimulatorConnectionConfig>);

impl TryFrom<super::SimulatorSettings> for ConnectionTarget {
  type Error = super::OperationError;

  fn try_from(settings: super::SimulatorSettings) -> Result<Self, Self::Error> {
    let config = settings.connection_config().ok_or_else(|| {
      super::OperationError::new(
        super::ErrorKind::InvalidInput,
        "Missing connection target.",
      )
    })?;
    Ok(Self(Box::new(config)))
  }
}

impl From<ConnectionTarget> for SimulatorConnectionConfig {
  fn from(target: ConnectionTarget) -> Self {
    *target.0
  }
}

/// Private queue messages keep receipts and runtime controls inside the engine.
#[derive(Debug)]
pub(super) enum EngineMessage {
  Command(Command, Option<Submission>),
  HeartbeatTick,
  Shutdown,
}

impl From<Command> for EngineMessage {
  fn from(command: Command) -> Self {
    Self::Command(command, None)
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::simulator) enum ConnectorStatus {
  Available,
  Preparing,
  Charging,
  SuspendedEvse,
  SuspendedEv,
  Finishing,
  Reserved,
  Unavailable,
  Faulted,
  Occupied,
}

impl ConnectorStatus {
  /// Returns the canonical internal display name for the connector status.
  pub(in crate::simulator) fn display(self) -> &'static str {
    self.as_status().as_str()
  }

  pub(in crate::simulator) fn as_status(self) -> OcppConnectorStatus {
    match self {
      Self::Available => OcppConnectorStatus::Available,
      Self::Preparing => OcppConnectorStatus::Preparing,
      Self::Charging => OcppConnectorStatus::Charging,
      Self::SuspendedEvse => OcppConnectorStatus::SuspendedEvse,
      Self::SuspendedEv => OcppConnectorStatus::SuspendedEv,
      Self::Finishing => OcppConnectorStatus::Finishing,
      Self::Reserved => OcppConnectorStatus::Reserved,
      Self::Unavailable => OcppConnectorStatus::Unavailable,
      Self::Faulted => OcppConnectorStatus::Faulted,
      Self::Occupied => OcppConnectorStatus::Occupied,
    }
  }

  /// Maps connector status to an OCPP 1.6 `StatusNotification.status` value.
  pub(in crate::simulator) fn as_v1_6(self) -> OcppConnectorStatus {
    match self {
      Self::Available => OcppConnectorStatus::Available,
      Self::Preparing => OcppConnectorStatus::Preparing,
      Self::Charging | Self::Occupied => OcppConnectorStatus::Charging,
      Self::SuspendedEvse => OcppConnectorStatus::SuspendedEvse,
      Self::SuspendedEv => OcppConnectorStatus::SuspendedEv,
      Self::Finishing => OcppConnectorStatus::Finishing,
      Self::Reserved => OcppConnectorStatus::Reserved,
      Self::Unavailable => OcppConnectorStatus::Unavailable,
      Self::Faulted => OcppConnectorStatus::Faulted,
    }
  }

  /// Maps connector status to an OCPP 2.x connector status value.
  pub(in crate::simulator) fn as_v2_x(self) -> OcppConnectorStatus {
    match self {
      Self::Available => OcppConnectorStatus::Available,
      Self::Reserved => OcppConnectorStatus::Reserved,
      Self::Unavailable => OcppConnectorStatus::Unavailable,
      Self::Faulted => OcppConnectorStatus::Faulted,
      Self::Occupied
      | Self::Preparing
      | Self::Charging
      | Self::SuspendedEvse
      | Self::SuspendedEv
      | Self::Finishing => OcppConnectorStatus::Occupied,
    }
  }

  /// Parses user or payload status text into a normalized enum value.
  pub(in crate::simulator) fn parse(input: &str) -> Option<Self> {
    let normalized = normalize_identifier(input);

    match normalized.as_str() {
      "available" => Some(Self::Available),
      "preparing" => Some(Self::Preparing),
      "charging" => Some(Self::Charging),
      "suspendedevse" => Some(Self::SuspendedEvse),
      "suspendedev" => Some(Self::SuspendedEv),
      "finishing" => Some(Self::Finishing),
      "reserved" => Some(Self::Reserved),
      "unavailable" => Some(Self::Unavailable),
      "faulted" => Some(Self::Faulted),
      "occupied" => Some(Self::Occupied),
      _ => None,
    }
  }
}

#[derive(Debug, Clone)]
pub(in crate::simulator) struct ConnectorState {
  pub(in crate::simulator) status: ConnectorStatus,
  pub(in crate::simulator) meter_values: MeterReadings,
  pub(in crate::simulator) offered_limit: Option<f64>,
  pub(in crate::simulator) scheduled_availability: Option<ConnectorStatus>,
  pub(in crate::simulator) transaction: Option<TransactionState>,
}

#[derive(Debug, Clone)]
pub(in crate::simulator) struct TransactionState {
  // An online start can reach the CSMS even if its response is lost.
  pub(in crate::simulator) started_online: bool,
  pub(in crate::simulator) start_protocol: OcppVersion,
  pub(in crate::simulator) local_id: u64,
  pub(in crate::simulator) transaction_uid: String,
  pub(in crate::simulator) id_token: String,
  pub(in crate::simulator) id_token_type: String,
  pub(in crate::simulator) authorization_accepted: bool,
  pub(in crate::simulator) deauthorized: bool,
  pub(in crate::simulator) v1_6_transaction_id: Option<i64>,
  pub(in crate::simulator) remote_start_id: Option<i64>,
  // Last sequence reserved at enqueue and highest sequence possibly delivered.
  pub(in crate::simulator) seq_no: u64,
  pub(in crate::simulator) highest_attempted_seq_no: u64,
}

#[derive(Debug, Clone)]
pub(in crate::simulator) struct QueuedCall {
  // Follow-up calls retain their origin without retaining the receipt.
  pub(in crate::simulator) operation_id: Option<OperationId>,
  pub(in crate::simulator) operation: Option<PendingOperation>,
  pub(in crate::simulator) action: String,
  pub(in crate::simulator) payload: Value,
  pub(in crate::simulator) context: PendingContext,
  pub(in crate::simulator) triggered_by_csms: bool,
}

#[derive(Debug, Clone)]
pub(in crate::simulator) struct PendingCall {
  pub(in crate::simulator) message_id: String,
  pub(in crate::simulator) sent_at: Instant,
  pub(in crate::simulator) call: QueuedCall,
}

impl PendingCall {
  /// An automatic boot reports its outcome through registration state even
  /// when no caller is waiting on a receipt.
  pub(in crate::simulator) fn has_observable_outcome(&self) -> bool {
    self.call.operation.is_some()
      || matches!(self.call.context, PendingContext::Boot)
  }
}

#[derive(Debug, Clone)]
pub(in crate::simulator) enum PendingContext {
  Boot,
  Heartbeat,
  DataTransfer,
  DiagnosticsStatusNotification,
  FirmwareStatusNotification,
  LogStatusNotification,
  SecurityEventNotification {
    event_id: u64,
  },
  SignCertificate,
  SignedFirmwareStatusNotification,
  Authorize {
    id_token: String,
  },
  RemoteStartAuthorizeV1_6 {
    connector: u16,
    id_token: String,
    charging_profile: Option<Value>,
  },
  StatusNotification {
    connector: u16,
  },
  StartTxV1_6 {
    connector: u16,
    local_tx_id: u64,
  },
  StopTxV1_6 {
    connector: u16,
    local_tx_id: u64,
    previous_status: ConnectorStatus,
  },
  MeterValues {
    connector: u16,
    // The OCPP 1.6 start that will supply this sample's transaction ID.
    pending_start: Option<u64>,
  },
  TxEvent {
    connector: u16,
    local_tx_id: u64,
    event_type: TxEventType,
    seq_no: u64,
    // An unsent end can undo its transition to Finishing on disconnect.
    previous_status: ConnectorStatus,
  },
}

/// Boot registration state for the configured target.
///
/// After connecting, observe [`crate::EventKind::RegistrationChanged`] or
/// inspect [`crate::Snapshot::registration`] before issuing commands that
/// require registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BootRegistrationStatus {
  /// The central system accepted registration and permits normal OCPP traffic.
  Accepted,
  /// A boot request was queued and its outcome is pending.
  AwaitingResponse,
  /// The central system deferred registration.
  Pending,
  /// The central system explicitly rejected registration.
  Rejected,
  /// The boot exchange timed out, returned a protocol error, or yielded no
  /// usable registration decision.
  /// The simulator schedules a retry.
  Failed,
}

#[derive(Debug, Clone)]
pub(in crate::simulator) struct SecurityState {
  pub(in crate::simulator) security_profile: Option<u8>,
  pub(in crate::simulator) basic_auth_password: Option<String>,
  pub(in crate::simulator) additional_root_certificate_check: bool,
  pub(in crate::simulator) certificate_store_max_length: usize,
  pub(in crate::simulator) certificate_signed_max_chain_size: usize,
  pub(in crate::simulator) cpo_name: String,
  /// Whether the organization name still follows the local vendor default.
  pub(in crate::simulator) cpo_name_is_derived: bool,
  pub(in crate::simulator) supported_file_transfer_protocols: Vec<String>,
  pub(in crate::simulator) certificates: Vec<InstalledCertificate>,
  pub(in crate::simulator) events: Vec<SecurityEvent>,
  pub(in crate::simulator) next_event_id: u64,
  pub(in crate::simulator) next_signing_request_id: i64,
  pub(in crate::simulator) pending_signing_request_ids: Vec<i64>,
  pub(in crate::simulator) pending_reconnect: Option<SecurityReconnectPlan>,
}

impl SecurityState {
  pub(in crate::simulator) fn new(
    config: &SimulatorConfig,
    configuration: &BTreeMap<ConfigurationKey, ConfigurationEntry>,
  ) -> Self {
    Self {
      security_profile: config.security_profile,
      basic_auth_password: config.basic_auth_password.clone(),
      additional_root_certificate_check: false,
      certificate_store_max_length: 10,
      certificate_signed_max_chain_size: 10_000,
      cpo_name: configuration[&ConfigurationKey::CpoName].value.clone(),
      cpo_name_is_derived: !config
        .ocpp_configs
        .contains_key(&ConfigurationKey::CpoName),
      supported_file_transfer_protocols: parse_file_transfer_protocols(
        &configuration[&ConfigurationKey::SupportedFileTransferProtocols].value,
      ),
      certificates: Vec::new(),
      events: Vec::new(),
      next_event_id: 1,
      next_signing_request_id: 1,
      pending_signing_request_ids: Vec::new(),
      pending_reconnect: None,
    }
  }
}

#[derive(Debug, Clone, Copy)]
pub(in crate::simulator) struct SecurityReconnectPlan {
  pub(in crate::simulator) fallback_security_profile: SecurityProfileFallback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::simulator) enum SecurityProfileFallback {
  None,
  Restore {
    profile: Option<u8>,
    origin: ConfigurationOrigin,
  },
}

#[derive(Debug, Clone)]
pub(in crate::simulator) struct InstalledCertificate {
  pub(in crate::simulator) certificate_type: String,
  pub(in crate::simulator) hash: CertificateHashData,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::simulator) struct CertificateHashData {
  pub(in crate::simulator) hash_algorithm: String,
  pub(in crate::simulator) issuer_name_hash: String,
  pub(in crate::simulator) issuer_key_hash: String,
  pub(in crate::simulator) serial_number: String,
}

#[derive(Debug, Clone)]
pub(in crate::simulator) struct SecurityEvent {
  pub(in crate::simulator) id: u64,
  pub(in crate::simulator) event_type: SecurityEventType,
  pub(in crate::simulator) timestamp: String,
  pub(in crate::simulator) tech_info: Option<String>,
  pub(in crate::simulator) notification_state: SecurityEventNotificationState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::simulator) enum SecurityEventNotificationState {
  Pending,
  Queued,
  Sent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::simulator) enum TxEventType {
  Started,
  Updated,
  Ended,
}

impl TxEventType {
  pub(in crate::simulator) fn as_str(self) -> &'static str {
    match self {
      Self::Started => "Started",
      Self::Updated => "Updated",
      Self::Ended => "Ended",
    }
  }

  // Kept for schema coverage and future inbound transaction event parsing.
  #[allow(dead_code)]
  pub(in crate::simulator) fn parse(value: &str) -> Option<Self> {
    match value {
      "Started" => Some(Self::Started),
      "Updated" => Some(Self::Updated),
      "Ended" => Some(Self::Ended),
      _ => None,
    }
  }
}

#[derive(Debug, Clone)]
pub(in crate::simulator) struct TransactionEventRequest {
  pub(in crate::simulator) connector: u16,
  pub(in crate::simulator) local_tx_id: u64,
  pub(in crate::simulator) event_type: TxEventType,
  pub(in crate::simulator) trigger_reason: TransactionTriggerReason,
  pub(in crate::simulator) id_token: Option<String>,
  pub(in crate::simulator) remote_start_id: Option<i64>,
  pub(in crate::simulator) stopped_reason: Option<StopReason>,
}

#[derive(Debug)]
pub(in crate::simulator) struct HeartbeatTask {
  pub(in crate::simulator) seconds: u64,
  pub(in crate::simulator) handle: JoinHandle<()>,
}

impl Drop for HeartbeatTask {
  fn drop(&mut self) {
    // Dropping a JoinHandle alone detaches the ticker. Cancel it when an
    // aborted simulator task drops its remaining state during shutdown.
    self.handle.abort();
  }
}

/// Identifies the source of a configuration entry's current value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigurationOrigin {
  /// A built-in simulator default.
  Default,
  /// A native simulator setting, derived value, or local configuration write.
  Local,
  /// A value from a TOML `configs` table or
  /// [`crate::SimulatorSettingsBuilder::configuration`].
  Profile,
  /// A value supplied by the CSMS, including a boot response interval.
  Csms,
}

impl ConfigurationOrigin {
  /// Returns the origin label used by local configuration queries.
  pub(in crate::simulator) const fn label(self) -> &'static str {
    match self {
      Self::Default => "default",
      Self::Local => "local",
      Self::Profile => "profile",
      Self::Csms => "csms",
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::simulator) struct ConfigurationEntry {
  pub(in crate::simulator) value: String,
  pub(in crate::simulator) read_only: bool,
  pub(in crate::simulator) origin: ConfigurationOrigin,
}

/// Mutable protocol state confined to one simulator task.
pub(in crate::simulator) struct Engine {
  pub(in crate::simulator) dispatch: Option<super::workflow::Dispatch>,
  pub(in crate::simulator) response_origin: Option<OperationId>,
  pub(super) interrupt_write:
    Option<tokio::sync::watch::Receiver<Option<OperationId>>>,
  // A write can observe the disconnect before its command reaches the engine.
  pub(super) disconnect_interrupted_write: bool,
  pub(in crate::simulator) config: SimulatorConfig,
  pub(in crate::simulator) diagnostics: UnboundedSender<Diagnostic>,
  pub(in crate::simulator) self_cmd_tx: UnboundedSender<EngineMessage>,
  pub(in crate::simulator) incoming_request_validators:
    BTreeMap<String, jsonschema::Validator>,
  pub(in crate::simulator) incoming_response_validators:
    BTreeMap<String, jsonschema::Validator>,
  pub(in crate::simulator) incoming_message_ids: BTreeSet<String>,
  pub(in crate::simulator) connectors: BTreeMap<u16, ConnectorState>,
  pub(in crate::simulator) configuration:
    BTreeMap<ConfigurationKey, ConfigurationEntry>,
  pub(in crate::simulator) reservations: BTreeMap<i64, u16>,
  pub(in crate::simulator) charging_profiles: BTreeMap<u16, Value>,
  pub(in crate::simulator) security: SecurityState,
  pub(in crate::simulator) local_auth_list_version: i64,
  pub(in crate::simulator) queue: VecDeque<QueuedCall>,
  pub(in crate::simulator) pending: Option<PendingCall>,
  pub(in crate::simulator) next_message_id: u64,
  pub(in crate::simulator) next_tx_id: u64,
  pub(in crate::simulator) last_boot_notification_payload: Option<Value>,
  pub(in crate::simulator) heartbeat: Option<HeartbeatTask>,
  pub(in crate::simulator) connected: bool,
  pub(in crate::simulator) boot_registration_status: BootRegistrationStatus,
  pub(in crate::simulator) boot_retry_after: Option<Instant>,
  pub(super) snapshot_changes: super::observation::SnapshotChanges,
  // Pending calls drop before the final lifecycle event is published.
  pub(in crate::simulator) observations:
    Option<crate::simulator::events::Publisher>,
}

/// Normalizes free-form identifier text for case-insensitive matching.
///
/// Strips non-alphanumeric characters and lowercases the remainder.
pub(in crate::simulator) fn normalize_identifier(text: &str) -> String {
  text
    .chars()
    .filter(char::is_ascii_alphanumeric)
    .map(|ch| ch.to_ascii_lowercase())
    .collect()
}
