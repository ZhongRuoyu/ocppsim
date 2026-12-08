use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};

use serde_json::Value;
use tokio::sync::mpsc::UnboundedSender;
use tokio::task::JoinHandle;

use crate::args::ResolvedCliArgs;
use crate::metering::{MeterReading, MeterReadings, MeterUpdate};
use crate::ocpp::{
  ConfigurationKey, ConnectorStatus as OcppConnectorStatus, Measurand,
  OcppVersion, SecurityEventType, StopReason, TransactionTriggerReason,
  parse_file_transfer_protocols,
};

#[derive(Debug, Clone)]
pub struct SimulatorConfig {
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

  /// Converts resolved arguments and validates OCPP values before applying them.
  pub fn from_resolved(args: &ResolvedCliArgs) -> Result<Self> {
    let config = Self {
      ocpp_configs: args.ocpp_configs.clone(),
      config_warnings: args.config_warnings.clone(),
      profile: args.profile.clone(),
      ws_url: args.ws_url.clone(),
      cp_id: args.cp_id.clone(),
      protocol: args.protocol,
      connectors: args.connectors,
      vendor: args.vendor.clone(),
      model: args.model.clone(),
      firmware: args.firmware.clone(),
      append_cp_id: args.append_cp_id,
      trace_frames: args.trace_frames,
      strict: args.strict,
      request_timeout: Duration::from_secs(args.request_timeout_seconds.max(5)),
      heartbeat_seconds: args.heartbeat_seconds,
      outbound_queue_limit: args.outbound_queue_limit,
      security_event_limit: args.security_event_limit,
      security_profile: args.security_profile,
      basic_auth_password: args.basic_auth_password.clone(),
      ca_cert_path: args.ca_cert_path.clone(),
      client_cert_path: args.client_cert_path.clone(),
      client_key_path: args.client_key_path.clone(),
    };
    super::support::validate_profile_configuration(&config).map_err(
      |error| {
        let path = args.config_path.as_deref().map_or_else(
          || "configuration".to_string(),
          |path| path.display().to_string(),
        );
        anyhow::anyhow!("Invalid OCPP configs in {path}: {error}")
      },
    )?;
    Ok(config)
  }
}

#[derive(Debug, Clone)]
pub struct SimulatorConnectionConfig {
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

  /// Converts resolved arguments into a connection target.
  ///
  /// Rejects invalid OCPP values before a profile can change runtime state.
  /// Returns `Ok(None)` when a WebSocket URL or charge point ID is absent.
  pub fn from_resolved(args: &ResolvedCliArgs) -> Result<Option<Self>> {
    SimulatorConfig::from_resolved(args)?;
    let (Some(ws_url), Some(cp_id)) = (args.ws_url.clone(), args.cp_id.clone())
    else {
      return Ok(None);
    };
    Ok(Some(Self {
      ocpp_configs: args.ocpp_configs.clone(),
      config_warnings: args.config_warnings.clone(),
      profile: args.profile.clone(),
      ws_url,
      cp_id,
      append_cp_id: args.append_cp_id,
      connectors: args.connectors,
      protocol: args.protocol,
      vendor: args.vendor.clone(),
      model: args.model.clone(),
      firmware: args.firmware.clone(),
      trace_frames: args.trace_frames,
      strict: args.strict,
      request_timeout: Duration::from_secs(args.request_timeout_seconds.max(5)),
      heartbeat_seconds: args.heartbeat_seconds,
      outbound_queue_limit: args.outbound_queue_limit,
      security_event_limit: args.security_event_limit,
      security_profile: args.security_profile,
      basic_auth_password: args.basic_auth_password.clone(),
      ca_cert_path: args.ca_cert_path.clone(),
      client_cert_path: args.client_cert_path.clone(),
      client_key_path: args.client_key_path.clone(),
    }))
  }
}

#[derive(Debug, Clone, Copy)]
pub enum UiLogLevel {
  Info,
  Warn,
  Error,
  Tx,
  Rx,
}

impl UiLogLevel {
  /// Returns a short log-level label used in text output.
  pub fn label(self) -> &'static str {
    match self {
      Self::Info => "INFO",
      Self::Warn => "WARN",
      Self::Error => "ERROR",
      Self::Tx => "TX",
      Self::Rx => "RX",
    }
  }
}

#[derive(Debug, Clone)]
pub enum UiEvent {
  Log { level: UiLogLevel, message: String },
  RuntimeState(SimulatorRuntimeState),
  Snapshot(SimulatorSnapshot),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SimulatorRuntimeState {
  pub connected: bool,
  pub queue_depth: usize,
  pub pending_action: Option<String>,
  pub active_transactions: usize,
  pub pending_reconnect: bool,
}

#[derive(Debug, Clone)]
pub struct SimulatorSnapshot {
  pub configuration: Vec<ConfigurationSnapshot>,
  pub profile: Option<String>,
  pub cp_id: Option<String>,
  pub protocol: OcppVersion,
  pub connection_url: String,
  pub connected: bool,
  pub heartbeat_seconds: Option<u64>,
  pub queue_depth: usize,
  pub pending_action: Option<String>,
  pub connectors: Vec<ConnectorSnapshot>,
}

/// Configuration metadata for completion without exposing stored values.
#[derive(Debug, Clone, Copy)]
pub struct ConfigurationSnapshot {
  pub key: ConfigurationKey,
  pub read_only: bool,
}

#[derive(Debug, Clone)]
pub struct ConnectorSnapshot {
  pub id: u16,
  pub status: String,
  pub meter_wh: i64,
  pub meter_values: Vec<MeterReading>,
  pub transaction: Option<String>,
}

#[derive(Debug, Clone)]
pub enum SimulatorCommand {
  Connect {
    config: Option<Box<SimulatorConnectionConfig>>,
  },
  Disconnect,
  Status,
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
    data: Option<String>,
  },
  StartTransaction {
    connector: u16,
    id_token: String,
  },
  StopTransaction {
    connector: u16,
    reason: Option<String>,
  },
  GetMeasurands {
    connector: Option<u16>,
    measurand: Option<Measurand>,
  },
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
  HeartbeatTick,
  Shutdown,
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
    match self {
      Self::Available => "Available",
      Self::Preparing => "Preparing",
      Self::Charging => "Charging",
      Self::SuspendedEvse => "SuspendedEVSE",
      Self::SuspendedEv => "SuspendedEV",
      Self::Finishing => "Finishing",
      Self::Reserved => "Reserved",
      Self::Unavailable => "Unavailable",
      Self::Faulted => "Faulted",
      Self::Occupied => "Occupied",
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::simulator) enum BootRegistrationStatus {
  Accepted,
  AwaitingResponse,
  Pending,
  Rejected,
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
pub(in crate::simulator) enum ConfigurationOrigin {
  /// A built-in simulator default.
  Default,
  /// A value from local simulator settings or an interactive configuration write.
  Local,
  /// An explicit value from a global or charge-point TOML configs table.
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

pub(in crate::simulator) struct Simulator {
  pub(super) interrupt_write: Option<tokio::sync::watch::Receiver<u64>>,
  pub(super) handled_disconnects: u64,
  pub(in crate::simulator) config: SimulatorConfig,
  pub(in crate::simulator) ui_tx: UnboundedSender<UiEvent>,
  pub(in crate::simulator) self_cmd_tx: UnboundedSender<SimulatorCommand>,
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
