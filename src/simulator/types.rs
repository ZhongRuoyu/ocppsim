//! Holds engine state and messages exchanged with the frontends.

use crate::simulator::operation::{OperationId, PendingOperation, Submission};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Result, anyhow};

use serde_json::Value;
use tokio::sync::mpsc::UnboundedSender;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::connector::{
  ConnectorChange, ConnectorState, OperationalStatus, Service,
};
use crate::config::ResolvedConfig;
use crate::metering::{MeterReading, MeterUpdate};
use crate::ocpp::{
  CertificateType, ChargingRateUnit, ConfigurationKey, ConnectorStatus,
  Measurand, OcppVersion, SecurityEventType, StopReason,
  TransactionTriggerReason, parse_file_transfer_protocols,
};

/// Engine settings for a charge point that may start without a target.
#[derive(Debug, Clone)]
pub(super) struct SimulatorConfig {
  /// OCPP keys that remain in effect after applying native settings.
  pub ocpp_configs: BTreeMap<ConfigurationKey, String>,
  /// Conflicts resolved in favor of native settings.
  pub config_warnings: Vec<String>,
  /// Name of the selected TOML profile, if any.
  pub profile: Option<String>,
  /// CSMS WebSocket URL before appending the charge point ID.
  pub ws_url: Option<String>,
  /// Charge point identity used when connecting to the CSMS.
  pub cp_id: Option<String>,
  /// OCPP version used for negotiation and message encoding.
  pub protocol: OcppVersion,
  /// Number of physical connectors, excluding connector zero.
  pub connectors: u16,
  /// Vendor name advertised at boot.
  pub vendor: String,
  /// Charge point model advertised at boot.
  pub model: String,
  /// Firmware version advertised at boot.
  pub firmware: String,
  /// Whether to append the identity as a URL path segment.
  pub append_cp_id: bool,
  /// Whether to include redacted OCPP frames in diagnostics.
  pub trace_frames: bool,
  /// Whether to check incoming CALLs and matching CALLRESULTs against
  /// available schemas.
  /// Boot responses and replies to tracked operations are always validated.
  pub strict: bool,
  /// Timeout for connection, writes, and OCPP replies.
  pub request_timeout: Duration,
  /// Interval in seconds between automatic heartbeats.
  pub heartbeat_seconds: Option<u64>,
  /// Maximum ordinary queued calls, or zero for no limit.
  /// A boot retry can use one extra slot.
  pub outbound_queue_limit: usize,
  /// Maximum retained security events, with zero allowing unlimited events.
  pub security_event_limit: usize,
  /// OCPP profile governing transport and authentication.
  pub security_profile: Option<u8>,
  /// Credential for HTTP Basic authentication.
  pub basic_auth_password: Option<String>,
  /// Path to the CA certificates used to verify the CSMS.
  pub ca_cert_path: Option<PathBuf>,
  /// Path to the client certificate chain for mutual TLS.
  pub client_cert_path: Option<PathBuf>,
  /// Path to the private key for the client certificate.
  pub client_key_path: Option<PathBuf>,
}

impl SimulatorConfig {
  /// Identifies the station within one registration scope. Triggered and
  /// automatic boots carry the same identity even when their reasons differ.
  pub(super) fn boot_identity(&self) -> [&str; 3] {
    [&self.vendor, &self.model, &self.firmware]
  }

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

/// Settings for a connection attempt with both a URL and an identity.
#[derive(Debug, Clone)]
pub(super) struct SimulatorConnectionConfig {
  /// OCPP keys that remain in effect after applying native settings.
  pub ocpp_configs: BTreeMap<ConfigurationKey, String>,
  /// Conflicts resolved in favor of native settings.
  pub config_warnings: Vec<String>,
  /// Name of the selected TOML profile, if any.
  pub profile: Option<String>,
  /// CSMS WebSocket URL before appending the charge point ID.
  pub ws_url: String,
  /// Charge point identity used when connecting to the CSMS.
  pub cp_id: String,
  /// Whether to append the identity as a URL path segment.
  pub append_cp_id: bool,
  /// Number of physical connectors, excluding connector zero.
  pub connectors: u16,
  /// OCPP version used for negotiation and message encoding.
  pub protocol: OcppVersion,
  /// Vendor name advertised at boot.
  pub vendor: String,
  /// Charge point model advertised at boot.
  pub model: String,
  /// Firmware version advertised at boot.
  pub firmware: String,
  /// Whether to include redacted OCPP frames in diagnostics.
  pub trace_frames: bool,
  /// [Strict schema validation](SimulatorConfig::strict) for this connection.
  pub strict: bool,
  /// Timeout for connection, writes, and OCPP replies.
  pub request_timeout: Duration,
  /// Interval in seconds between automatic heartbeats.
  pub heartbeat_seconds: Option<u64>,
  /// Maximum ordinary queued calls, or zero for no limit.
  /// A boot retry can use one extra slot.
  pub outbound_queue_limit: usize,
  /// Maximum retained security events, with zero allowing unlimited events.
  pub security_event_limit: usize,
  /// OCPP profile governing transport and authentication.
  pub security_profile: Option<u8>,
  /// Credential for HTTP Basic authentication.
  pub basic_auth_password: Option<String>,
  /// Path to the CA certificates used to verify the CSMS.
  pub ca_cert_path: Option<PathBuf>,
  /// Path to the client certificate chain for mutual TLS.
  pub client_cert_path: Option<PathBuf>,
  /// Path to the private key for the client certificate.
  pub client_key_path: Option<PathBuf>,
}

impl SimulatorConnectionConfig {
  /// Matches the configured endpoint or a previous URL for the same station.
  pub(super) fn matches_target(
    &self,
    current: &SimulatorConfig,
    previous: Option<&url::Url>,
  ) -> bool {
    current.protocol == self.protocol
      && current.cp_id.as_deref() == Some(self.cp_id.as_str())
      && connection_url(&self.ws_url, &self.cp_id, self.append_cp_id).is_ok_and(
        |url| {
          previous == Some(&url)
            || current.connection_url().is_ok_and(|active| url == active)
        },
      )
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

/// Parses the target and optionally adds the ID as one encoded path segment.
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
#[cfg_attr(not(any(feature = "terminal", test)), expect(dead_code))]
#[derive(Debug, Clone)]
pub(crate) enum Diagnostic {
  /// A sanitized diagnostic line.
  Log {
    /// Severity or traffic direction for display.
    level: LogLevel,
    /// Text with recognized URL secrets masked and control characters escaped.
    /// Free-form error descriptions may still contain sensitive data.
    message: String,
  },
  /// Compact progress update for the terminal status line.
  RuntimeState(WorkState),
  /// Full state with the same work summary used by compact updates.
  Snapshot(std::sync::Arc<super::events::Snapshot>, WorkState),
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

/// Severity or wire direction attached to a diagnostic.
#[derive(Debug, Clone, Copy)]
pub(crate) enum LogLevel {
  /// Routine simulator activity.
  Info,
  /// Recoverable issue or skipped action.
  Warn,
  /// Failure while handling a command or connection.
  Error,
  /// Traffic sent to the CSMS.
  Tx,
  /// Traffic received from the CSMS.
  Rx,
}

/// Work relevant to a status display, without cloning connector readings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct WorkState {
  /// Whether the WebSocket session is established.
  pub connected: bool,
  /// Number of outbound calls waiting to be sent.
  pub queue_depth: usize,
  /// Transaction calls still waiting for recovery.
  pub retained_calls: usize,
  /// Captured reports and live status requests waiting for admission.
  pub deferred_statuses: usize,
  /// Distinguishes a replacement from unchanged work at the same depth.
  pub deferred_revision: u64,
  /// Request currently awaiting a CSMS reply.
  pub pending: Option<super::events::PendingRequest>,
  /// Number of connectors with a transaction.
  pub active_transactions: usize,
  /// Whether a security change requires a new connection.
  pub pending_reconnect: bool,
}

/// Charge-point actions shared by the terminal and embedded callers.
/// The engine validates status and configuration arguments in queue order.
#[derive(Debug, Clone)]
pub(crate) enum Command {
  /// Connect using a supplied profile or the current target.
  Connect(Option<ConnectionTarget>),
  /// Close the session or cancel an ongoing connection attempt.
  Disconnect,
  /// Publish a full diagnostic snapshot.
  #[cfg(any(feature = "terminal", test))]
  Status,
  /// Display one or all local configuration entries.
  #[cfg(any(feature = "terminal", test))]
  GetConfiguration {
    /// Key name, or `None` to include every entry.
    key: Option<String>,
  },
  /// Change a locally writable configuration entry.
  SetConfiguration {
    /// OCPP key name to resolve in the engine.
    key: String,
    /// Text to validate for the selected key.
    value: String,
    /// Transport requirement for changes to either password alias.
    policy: PasswordPolicy,
  },
  /// Submit a boot registration request.
  Boot,
  /// Ask the CSMS to authorize a credential.
  Authorize {
    /// Credential to encode for the active protocol.
    id_token: String,
  },
  /// Send a vendor-defined request.
  DataTransfer {
    /// Vendor namespace for the exchange.
    vendor_id: String,
    /// Optional message name in the vendor's namespace.
    message_id: Option<String>,
    /// Optional vendor data omitted from shared events.
    data: Option<Value>,
  },
  /// Begin a local or online charging transaction.
  StartTransaction {
    /// Physical connector on which to start.
    connector: u16,
    /// Credential associated with the new transaction.
    id_token: String,
    /// Whether to reject the start without a registered session.
    require_online: bool,
  },
  /// End an active charging transaction.
  StopTransaction {
    /// Connector whose transaction should end.
    connector: u16,
    /// Reject the stop if this local transaction has been replaced.
    expected_local_id: Option<u64>,
    /// Optional cause to report to the CSMS.
    reason: Option<StopReason>,
    /// Whether to reject the stop without a registered session.
    require_online: bool,
  },
  /// Display stored readings with optional filters.
  #[cfg(any(feature = "terminal", test))]
  GetMeasurands {
    /// Limit output to this connector when supplied.
    connector: Option<u16>,
    /// Limit output to this quantity when supplied.
    measurand: Option<Measurand>,
  },
  /// Display one quantity across the selected connectors.
  #[cfg(any(feature = "terminal", test))]
  GetMeterValue {
    /// Connector to inspect, or `None` for all connectors.
    connector: Option<u16>,
    /// Quantity to read from each meter.
    measurand: Measurand,
  },
  /// Change a stored sample without sending it.
  UpdateMeterValue {
    /// Connector whose meter to update.
    connector: u16,
    /// Replacement sample or adjustment to the current value.
    update: MeterUpdate,
  },
  /// Report a reading, optionally changing it first.
  SendMeterValue {
    /// Connector supplying the reading.
    connector: u16,
    /// Quantity to include in the outgoing report.
    measurand: Measurand,
    /// Local change to apply before capturing the sample.
    update: Option<MeterUpdate>,
  },
  /// Request a single heartbeat exchange.
  Heartbeat,
  /// Enable or replace the periodic heartbeat timer.
  StartHeartbeat {
    /// Interval between ticks in seconds.
    seconds: u64,
  },
  /// Cancel the periodic heartbeat timer.
  StopHeartbeat,
  /// Applies a typed operator action to a connector.
  ChangeConnector {
    /// Target physical connector or the 1.6 main controller.
    connector: u16,
    /// Local state to update.
    change: ConnectorChange,
  },
  /// Parses a terminal status in command order.
  #[cfg(feature = "terminal")]
  SetConnectorStatus {
    /// Physical connector to change.
    connector: u16,
    /// Status name parsed when the command reaches the engine.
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
  /// Frontend command and optional receipt awaiting engine acceptance.
  Command(Command, Option<Submission>),
  /// Periodic request to send a heartbeat if the connection is idle.
  HeartbeatTick,
  /// Stop the event loop and release engine resources.
  Shutdown,
}

impl From<Command> for EngineMessage {
  fn from(command: Command) -> Self {
    Self::Command(command, None)
  }
}

impl ConnectorStatus {
  /// Identifies a condition that prevents service.
  pub(in crate::simulator) fn out_of_service(self) -> bool {
    matches!(self, Self::Faulted | Self::Unavailable)
  }

  /// Converts the local status to its protocol-specific wire equivalent.
  pub(in crate::simulator) fn wire_status(self, protocol: OcppVersion) -> Self {
    match (protocol, self) {
      (OcppVersion::V1_6, Self::Occupied) => Self::Charging,
      (OcppVersion::V1_6, status) => status,
      (
        _,
        Self::Preparing
        | Self::Charging
        | Self::SuspendedEvse
        | Self::SuspendedEv
        | Self::Finishing,
      ) => Self::Occupied,
      (_, status) => status,
    }
  }

  /// Accepts the terminal's case and punctuation variants.
  #[cfg(any(feature = "terminal", test))]
  pub(in crate::simulator) fn parse_local(input: &str) -> Option<Self> {
    let normalized = normalize_identifier(input);
    Self::ALL
      .iter()
      .copied()
      .find(|status| status.as_str().eq_ignore_ascii_case(&normalized))
  }
}

/// Selects the lifetime and installation target of a validated profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::simulator) enum ProfileScope {
  /// Caps the combined allocation to all connectors.
  StationMaximum,
  /// Replaces the default on the selected connectors.
  Default,
  /// Expires with the active transaction on the selected connector.
  Transaction,
}

/// Validated charging limit and metadata for matching clear requests.
#[derive(Debug, Clone, PartialEq)]
pub(in crate::simulator) struct StoredChargingProfile {
  /// Zero for the whole station, otherwise the selected connector or EVSE.
  pub(in crate::simulator) target: u16,
  /// Protocol-specific profile ID, normalized when the profile is installed.
  pub(in crate::simulator) id: Option<i64>,
  /// First supported limit in the profile's own rate unit.
  pub(in crate::simulator) limit: f64,
  /// Rate unit used by the composite schedule.
  pub(in crate::simulator) unit: ChargingRateUnit,
  /// Effective purpose, independent of the installing dialect's spelling.
  pub(in crate::simulator) scope: ProfileScope,
  /// Effective priority, including zero for an omitted permissive level.
  pub(in crate::simulator) stack_level: i64,
}

impl StoredChargingProfile {
  /// Matches the previous installation at this scope and any other
  /// owner of the same station-wide profile ID.
  pub(in crate::simulator) fn replacements(
    &self,
  ) -> impl Fn(&Self) -> bool + use<> {
    let (target, scope, id) = (self.target, self.scope, self.id);
    move |stored| {
      (id.is_some() && stored.id == id)
        || (stored.target == target && stored.scope == scope)
    }
  }

  /// Checks the optional purpose and stack level of a clear request.
  pub(in crate::simulator) fn matches_criteria(
    &self,
    protocol: OcppVersion,
    purpose: Option<&str>,
    stack_level: Option<i64>,
  ) -> bool {
    // Profiles survive a protocol switch. Match the current dialect's name.
    let wire_purpose = match self.scope {
      ProfileScope::StationMaximum => protocol.station_maximum_purpose(),
      ProfileScope::Default => "TxDefaultProfile",
      ProfileScope::Transaction => "TxProfile",
    };
    purpose.is_none_or(|value| value == wire_purpose)
      && stack_level.is_none_or(|level| self.stack_level == level)
  }

  /// Checks whether another profile can coexist with this station maximum.
  pub(in crate::simulator) fn allows(
    &self,
    id: Option<i64>,
    unit: ChargingRateUnit,
  ) -> bool {
    self.unit == unit || (id.is_some() && self.id == id)
  }
}

/// Tracks delivery independently of what the connector reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StopState {
  /// No stop is outstanding.
  Idle,
  /// An accepted 1.6 stop will enter Finishing at submission so an
  /// earlier live status request can observe the settled phase first.
  Queued,
  /// At least one stop is queued or awaiting a response.
  Pending,
  /// The CSMS may already have ended this session.
  Uncertain,
}

/// Tracks whether an OCPP 1.6 start can still supply a transaction ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TransactionIdV1_6 {
  /// No start was submitted or the connection was lost before the reply.
  Unavailable,
  /// The start is queued or awaiting a response.
  Pending,
  /// The CSMS supplied the ID in its start response.
  Assigned(i64),
}

impl TransactionIdV1_6 {
  /// Returns the ID only after the CSMS has assigned it.
  pub(super) fn assigned(self) -> Option<i64> {
    match self {
      Self::Assigned(id) => Some(id),
      Self::Unavailable | Self::Pending => None,
    }
  }
}

/// Describes the decision on the current transaction credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Authorization {
  /// No accepted response for this credential yet.
  Pending,
  /// The CSMS accepted the current credential.
  Accepted,
  /// The CSMS denied the transaction. A retry cannot authorize it again.
  Denied,
}

/// Captures the state and measurements of an OCPP 2.x transaction together.
#[derive(Debug, Clone)]
pub(super) struct TransactionSample {
  /// Time shared by the event and its meter values.
  pub(super) timestamp: String,
  /// Charging state at the time of sampling.
  pub(super) charging_state: &'static str,
  /// Readings supported by the negotiated protocol.
  pub(super) readings: Vec<MeterReading>,
}

/// An occurrence captured independently of when it can be reported.
#[derive(Debug, Clone)]
pub(super) struct ChargingChange {
  /// Specific physical cause, even if the charging state did not change.
  pub(super) reason: TransactionTriggerReason,
  /// Original timestamp, state and meter readings.
  pub(super) sample: TransactionSample,
  /// Operation that caused the change, independent of the stop receipt.
  pub(super) operation_id: Option<OperationId>,
  /// Whether the report has waited through an outage.
  pub(super) offline: bool,
}

/// Identities and delivery progress of a single charging session.
#[derive(Debug, Clone)]
pub(in crate::simulator) struct TransactionState {
  /// Transaction-specific limit that expires with this session.
  pub(in crate::simulator) charging_profile: Option<StoredChargingProfile>,
  /// Whether the station was connected when the transaction began.
  /// An online start can reach the CSMS even if its response is lost.
  pub(in crate::simulator) started_online: bool,
  /// Protocol used to interpret identifiers and subsequent events.
  pub(in crate::simulator) start_protocol: OcppVersion,
  /// Stop delivery and rollback state, independent of explicit statuses.
  pub(in crate::simulator) stop: StopState,
  /// Provisional wire change to report when the start is resolved.
  pub(super) start_status: Option<PendingStatus>,
  /// Reversible change awaiting confirmation of the stop.
  pub(super) stop_status: Option<PendingStatus>,
  /// Sample captured for a queued end and any earlier waiting triggers.
  pub(super) end_sample: Option<TransactionSample>,
  /// Changes after a reversible end, numbered only if the session reopens.
  pub(super) provisional_changes: Vec<ChargingChange>,
  /// Most recent charging state generated for the ongoing transaction.
  /// A failed end resumes from this sample regardless of delivery order.
  pub(super) latest_charging_state: Option<&'static str>,
  /// Transaction number allocated within this simulator instance.
  pub(in crate::simulator) local_id: u64,
  /// Station-generated UUID used on OCPP 2.x requests.
  pub(in crate::simulator) transaction_uid: String,
  /// Current transaction credential.
  /// An OCPP 2.x remote start can replace it on an existing session.
  pub(in crate::simulator) id_token: String,
  /// OCPP 2.x token classification.
  pub(in crate::simulator) id_token_type: String,
  /// Distinguishes replacements even when a remote start ID is reused.
  pub(in crate::simulator) credential_generation: u64,
  /// Generation of the last credential whose write began.
  pub(in crate::simulator) attempted_credential_generation: Option<u64>,
  /// Authorization of the current credential.
  pub(super) authorization: Authorization,
  /// Availability of the numeric ID assigned by the OCPP 1.6 CSMS.
  pub(super) v1_6_transaction_id: TransactionIdV1_6,
  /// CSMS identifier linking an OCPP 2.x remote start to this session.
  pub(in crate::simulator) remote_start_id: Option<i64>,
  /// Last generated sample. Priority only affects delivery order.
  pub(in crate::simulator) seq_no: u64,
  /// Live samples still owed before an end can be submitted.
  pub(super) pending_triggers: u64,
}

/// Identifies a captured transition or a trigger sampled just before writing.
#[derive(Debug, Clone, Copy)]
pub(super) enum ChargingReport {
  /// Does not update the charging history of an ongoing transaction.
  None,
  /// Captures the initial state or a change at its occurrence.
  Scheduled,
  /// Receives the live sample when the request is prepared for writing.
  Trigger(Option<&'static str>),
}

impl TransactionState {
  /// Assigns a number when a sample is captured. An end closes the
  /// sampling interval for all outstanding triggers. Its number remains
  /// provisional until submission, since a local stop can be withdrawn.
  pub(super) fn capture_sequence(&mut self, event: TxEventType) -> u64 {
    if event == TxEventType::Ended {
      return self.seq_no + self.pending_triggers + 1;
    }
    self.seq_no += 1;
    self.seq_no
  }

  /// Commits a live sample once the transport accepts it or an offline
  /// stop freezes it. A refused write can still be sampled again.
  pub(super) fn finalize_trigger(&mut self, state: &'static str) {
    self.pending_triggers -= 1;
    self.seq_no += 1;
    self.latest_charging_state = Some(state);
  }

  /// Counts provisional reports charged to ordinary admission.
  pub(super) fn pending_status_count(&self) -> usize {
    self.provisional_changes.len()
      + usize::from(self.start_status.is_some())
      + usize::from(self.stop_status.as_ref().is_some_and(|s| !s.reserved))
  }

  /// Checks whether the current remote start still needs its first write.
  pub(in crate::simulator) fn remote_start_queued(&self) -> bool {
    self.remote_start_id.is_some()
      && self.attempted_credential_generation
        != Some(self.credential_generation)
  }
}

/// Outgoing request awaiting a wire ID and transmission.
#[derive(Debug, Clone)]
pub(in crate::simulator) struct QueuedCall {
  /// ID retained by follow-up calls even after the receipt resolves.
  pub(in crate::simulator) operation_id: Option<OperationId>,
  /// Receipt to resolve from this exchange, if any.
  pub(in crate::simulator) operation: Option<PendingOperation>,
  /// OCPP action name used in the CALL envelope.
  pub(in crate::simulator) action: String,
  /// Serialized request body, or null for a reading sampled at write time.
  pub(in crate::simulator) payload: Value,
  /// State needed to process the response or unwind the call.
  pub(in crate::simulator) context: PendingContext,
  /// Whether the CSMS explicitly requested this message.
  pub(in crate::simulator) triggered_by_csms: bool,
  /// An accepted remote stop or mandatory end survives disconnection.
  pub(in crate::simulator) committed_stop: bool,
}

/// Keeps one replay order while indexing dependencies of live sessions.
/// Positions are absolute until the next disconnect, so restoring a prefix
/// leaves every other session's positions valid.
#[derive(Debug, Default)]
pub(super) struct RetainedCalls {
  /// Owns each report or reserved status position in replay order.
  calls: VecDeque<QueuedCall>,
  /// Number of positions already restored since the last rebuild.
  first: usize,
  /// Maps a connector and local transaction ID to its remaining positions.
  sessions: BTreeMap<(u16, u64), VecDeque<usize>>,
  /// Transitions charged to the status budget until readmission.
  pub(super) charging_changes: usize,
  /// Transaction calls, excluding placeholders for deferred statuses.
  pub(super) transaction_calls: usize,
}

// Only expose read access. Mutations must maintain the session index.
impl std::ops::Deref for RetainedCalls {
  type Target = VecDeque<QueuedCall>;

  fn deref(&self) -> &Self::Target {
    &self.calls
  }
}

impl RetainedCalls {
  /// Indexes a call without counting a deferred status twice.
  fn record(&mut self, position: usize, context: &PendingContext) {
    if let Some(target) = context.transaction_target() {
      self.sessions.entry(target).or_default().push_back(position);
    }
    self.charging_changes += usize::from(context.is_charging_change());
    self.transaction_calls += usize::from(!matches!(
      context,
      PendingContext::StatusNotification { .. }
    ));
  }

  /// Rebuilds the index once after bulk rollback or cancellation.
  pub(super) fn replace(&mut self, calls: VecDeque<QueuedCall>) {
    *self = Self::default();
    for (position, call) in calls.iter().enumerate() {
      self.record(position, &call.context);
    }
    self.calls = calls;
  }

  /// Releases the queue for a single bulk rollback.
  pub(super) fn into_calls(self) -> VecDeque<QueuedCall> {
    self.calls
  }

  /// Appends an event at its original point in the offline history.
  pub(super) fn push_back(&mut self, call: QueuedCall) {
    self.record(self.first + self.calls.len(), &call.context);
    self.calls.push_back(call);
  }

  /// Transfers the next retained position to the outbound queue.
  pub(super) fn pop_front(&mut self) -> Option<QueuedCall> {
    let call = self.calls.pop_front()?;
    if let Some(target) = call.context.transaction_target() {
      let positions = self.sessions.get_mut(&target).expect("indexed session");
      let position = positions.pop_front();
      debug_assert_eq!(position, Some(self.first));
      if positions.is_empty() {
        self.sessions.remove(&target);
      }
    }
    self.first += 1;
    self.charging_changes -= usize::from(call.context.is_charging_change());
    self.transaction_calls -= usize::from(!matches!(
      call.context,
      PendingContext::StatusNotification { .. }
    ));
    Some(call)
  }

  /// Returns current queue offsets for just the requested session.
  pub(super) fn positions(
    &self,
    target: (u16, u64),
  ) -> impl DoubleEndedIterator<Item = usize> {
    self
      .sessions
      .get(&target)
      .into_iter()
      .flatten()
      .map(|p| p - self.first)
  }

  /// Freezes a completed session in place without moving other calls.
  pub(super) fn freeze(
    &mut self,
    target: (u16, u64),
    mut finish: impl FnMut(&mut QueuedCall),
  ) {
    if let Some(positions) = self.sessions.remove(&target) {
      for position in positions {
        let call = &mut self.calls[position - self.first];
        finish(call);
        debug_assert!(call.context.transaction_target().is_none());
      }
    }
  }

  /// Removes dependencies only if a canceled session still owns calls.
  pub(super) fn discard(&mut self, target: (u16, u64)) {
    if self.sessions.contains_key(&target) {
      let mut calls = std::mem::take(&mut self.calls);
      calls.retain(|call| call.context.transaction_target() != Some(target));
      self.replace(calls);
    }
  }
}

/// The single submitted CALL being flushed or awaiting a reply.
#[derive(Debug, Clone)]
pub(in crate::simulator) struct PendingCall {
  /// Wire identifier used to match incoming responses.
  pub(in crate::simulator) message_id: String,
  /// Monotonic timestamp used to detect response timeouts.
  pub(in crate::simulator) sent_at: Instant,
  /// Original request and its completion context.
  pub(in crate::simulator) call: QueuedCall,
}

impl PendingCall {
  /// Requires a usable reply for receipts, registration and transaction
  /// completion, including stops initiated by the CSMS or the simulator.
  pub(in crate::simulator) fn requires_response_validation(&self) -> bool {
    self.call.operation.is_some()
      || matches!(
        self.call.context,
        PendingContext::Boot
          | PendingContext::CompletedTxEvent {
            event_type: TxEventType::Ended,
            ..
          }
      )
      || self.call.context.stop_target().is_some()
  }
}

/// Action-specific state retained until a queued or pending call is resolved.
#[derive(Debug, Clone)]
pub(in crate::simulator) enum PendingContext {
  /// Registration attempt whose response controls ordinary traffic.
  Boot,
  /// Heartbeat exchange with the CSMS.
  Heartbeat,
  /// Vendor exchange whose reply data is omitted from shared events.
  /// Terminal frame traces can include both request and reply data.
  DataTransfer,
  /// OCPP 1.6 diagnostics upload progress report.
  DiagnosticsStatusNotification,
  /// Firmware update progress report.
  FirmwareStatusNotification,
  /// Log upload progress report.
  LogStatusNotification,
  /// Notification tied to a retained security event.
  SecurityEventNotification {
    /// Local event to acknowledge or retry.
    event_id: u64,
  },
  /// Request to sign a simulated certificate.
  SignCertificate {
    /// OCPP 2.1 correlation ID and requested certificate purpose.
    request: Option<(i64, &'static str)>,
  },
  /// OCPP 1.6 signed firmware progress report.
  SignedFirmwareStatusNotification,
  /// Authorization requested independently of a remote start.
  Authorize {
    /// Credential associated with this authorization attempt.
    id_token: String,
  },
  /// Authorization required before completing a 1.6 remote start.
  RemoteStartAuthorizeV1_6 {
    /// Connector selected for the requested session.
    connector: u16,
    /// ID tag to use if the CSMS accepts authorization.
    id_token: String,
    /// Optional limits to apply after authorization.
    charging_profile: Option<StoredChargingProfile>,
  },
  /// A live snapshot whose payload and acknowledgment must use one sample.
  TriggeredStatus {
    /// Physical connector or OCPP 1.6 controller to sample.
    connector: u16,
    /// Position of this target relative to captured reports.
    order: u64,
  },
  /// Captured connector report, including a sampled trigger.
  StatusNotification {
    /// Connector whose status was reported.
    connector: u16,
    /// Original sample, including the timestamp of an unsent release.
    report: StatusReport,
    /// Distinguishes a replaceable baseline from a change or request.
    source: StatusSource,
  },
  /// OCPP 1.6 start awaiting a CSMS transaction ID.
  StartTxV1_6 {
    /// Connector on which the session started.
    connector: u16,
    /// Local session to associate with the returned ID.
    local_tx_id: u64,
  },
  /// OCPP 1.6 request to end a transaction.
  StopTxV1_6 {
    /// Connector awaiting confirmation of the stop.
    connector: u16,
    /// Session to finish if it is still current.
    local_tx_id: u64,
  },
  /// Connector report sampled independently of any transaction start.
  TriggeredMeterValues {
    /// Connector supplying the current readings.
    connector: u16,
  },
  /// Captured meter samples that may depend on an earlier transaction start.
  MeterValues {
    /// Connector supplying the samples.
    connector: u16,
    /// OCPP 1.6 session that owned this sample, even after start confirmation.
    local_tx_id: Option<u64>,
  },
  /// A frozen OCPP 2.x event whose session ended locally. Responses
  /// cannot change a newer session on the same connector.
  CompletedTxEvent {
    /// EVSE that must still exist on the original target.
    connector: u16,
    /// Identifies the final event for response validation.
    event_type: TxEventType,
    /// Keeps automatic transitions charged to the status budget.
    charging_change: bool,
  },
  /// OCPP 2.x transaction event awaiting completion.
  TxEvent {
    /// Connector owning the transaction.
    connector: u16,
    /// Local session to which the response applies.
    local_tx_id: u64,
    /// Lifecycle transition reported by the call.
    event_type: TxEventType,
    /// Identifies the credential sent with this event, if any.
    credential_generation: Option<u64>,
    /// Identifies when the charging state in this event was sampled.
    charging: ChargingReport,
  },
}

impl PendingContext {
  /// Identifies automatic reports charged to the status budget.
  pub(super) fn is_charging_change(&self) -> bool {
    matches!(
      self,
      Self::TxEvent {
        event_type: TxEventType::Updated,
        charging: ChargingReport::Scheduled,
        ..
      } | Self::CompletedTxEvent {
        charging_change: true,
        ..
      }
    )
  }

  /// Identifies the session that owns a retained transaction call.
  pub(super) fn transaction_target(&self) -> Option<(u16, u64)> {
    match *self {
      Self::MeterValues {
        connector,
        local_tx_id: Some(local_tx_id),
      }
      | Self::StopTxV1_6 {
        connector,
        local_tx_id,
      }
      | Self::TxEvent {
        connector,
        local_tx_id,
        ..
      } => Some((connector, local_tx_id)),
      _ => None,
    }
  }

  /// Identifies the session targeted by a stop in either wire format.
  pub(in crate::simulator) fn stop_target(&self) -> Option<(u16, u64)> {
    match *self {
      Self::StopTxV1_6 { .. }
      | Self::TxEvent {
        event_type: TxEventType::Ended,
        ..
      } => self.transaction_target(),
      _ => None,
    }
  }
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

/// Controls where a local Basic Auth password change may take effect.
///
/// The engine checks the configured security profile when it processes
/// the write, including while disconnected. The policy applies to this
/// change only. It does not select a profile or change the connection URL.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum PasswordPolicy {
  /// Requires profile 2 or 3, both of which require TLS.
  #[default]
  RequireTls,
  /// Permits a change under any profile, including profile 1, which
  /// sends Basic Auth credentials over an unencrypted WebSocket.
  AllowPlaintext,
}

/// Live credentials, certificate inventory, and security notification backlog.
#[derive(Debug, Clone)]
pub(in crate::simulator) struct SecurityState {
  /// OCPP profile governing transport and authentication.
  pub(in crate::simulator) security_profile: Option<u8>,
  /// Credential for HTTP Basic authentication.
  pub(in crate::simulator) basic_auth_password: Option<String>,
  /// Whether root replacement retains the previous CSMS certificate.
  pub(in crate::simulator) additional_root_certificate_check: bool,
  /// Maximum number of root CA certificates, including any fallback.
  pub(in crate::simulator) certificate_store_max_length: usize,
  /// Maximum accepted signed certificate chain size in bytes.
  pub(in crate::simulator) certificate_signed_max_chain_size: usize,
  /// Operator organization name exposed through configuration.
  pub(in crate::simulator) cpo_name: String,
  /// Whether the organization name still follows the local vendor default.
  pub(in crate::simulator) cpo_name_is_derived: bool,
  /// Allowed URL schemes for log and firmware transfers.
  pub(in crate::simulator) supported_file_transfer_protocols: Vec<String>,
  /// Simulated trust anchors in installation order.
  pub(in crate::simulator) roots: Vec<InstalledRoot>,
  /// Root associated with the current simulated TLS connection.
  pub(in crate::simulator) active_csms_root: Option<CertificateHashData>,
  /// Current client and V2G chains, keyed by canonical signing purpose.
  pub(in crate::simulator) signed_certificates:
    BTreeMap<CertificateType, CertificateHashData>,
  /// Retained events in recording order.
  pub(in crate::simulator) events: Vec<SecurityEvent>,
  /// Whether a notification had to wait for outbound queue capacity.
  pub(in crate::simulator) notifications_deferred: bool,
  /// Local identifier to assign to the next security event.
  pub(in crate::simulator) next_event_id: u64,
  /// Next OCPP 2.1 certificate signing correlation ID.
  pub(in crate::simulator) next_signing_request_id: i64,
  /// Accepted OCPP 2.1 signing requests awaiting their signed chain.
  pub(in crate::simulator) signing_requests: BTreeMap<i64, &'static str>,
  /// Reconnect scheduled after a change to security settings.
  pub(in crate::simulator) pending_reconnect: Option<SecurityReconnectPlan>,
}

impl SecurityState {
  /// Reports whether the configured profile requires a TLS transport.
  pub(super) fn requires_tls(&self) -> bool {
    matches!(self.security_profile, Some(2 | 3))
  }

  /// Advertises the same root capacity that the simulator enforces.
  pub(in crate::simulator) const DEFAULT_ROOT_CAPACITY: usize = 10;

  /// Seeds live security settings from the profile and resolved OCPP keys.
  pub(in crate::simulator) fn new(
    config: &SimulatorConfig,
    configuration: &BTreeMap<ConfigurationKey, ConfigurationEntry>,
  ) -> Self {
    Self {
      security_profile: config.security_profile,
      basic_auth_password: config.basic_auth_password.clone(),
      additional_root_certificate_check: false,
      certificate_store_max_length: Self::DEFAULT_ROOT_CAPACITY,
      certificate_signed_max_chain_size: 10_000,
      cpo_name: configuration[&ConfigurationKey::CpoName].value.clone(),
      cpo_name_is_derived: !config
        .ocpp_configs
        .contains_key(&ConfigurationKey::CpoName),
      supported_file_transfer_protocols: parse_file_transfer_protocols(
        &configuration[&ConfigurationKey::SupportedFileTransferProtocols].value,
      ),
      roots: Vec::new(),
      active_csms_root: None,
      signed_certificates: BTreeMap::new(),
      events: Vec::new(),
      notifications_deferred: false,
      next_event_id: 1,
      next_signing_request_id: 1,
      signing_requests: BTreeMap::new(),
      pending_reconnect: None,
    }
  }
}

/// Deferred reconnect after applying new security settings.
#[derive(Debug, Clone)]
pub(in crate::simulator) struct SecurityReconnectPlan {
  /// Recovery policy if the new connection fails.
  pub(in crate::simulator) fallback_security_profile: SecurityProfileFallback,
}

/// How to handle a failed connection after a security change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::simulator) enum SecurityProfileFallback {
  /// Keep the newly configured profile.
  None,
  /// Reinstate the previous security profile and configuration source.
  Restore {
    /// Profile in effect before the change.
    profile: Option<u8>,
    /// Configured URL before switching transports, including explicit ports.
    ws_url: Option<String>,
    /// Exact value and source previously exposed by configuration queries.
    entry: ConfigurationEntry,
  },
}

/// Simulated root certificate and its lookup identifiers.
#[derive(Debug, Clone)]
pub(in crate::simulator) struct InstalledRoot {
  /// Canonical root category, independent of the current protocol.
  pub(in crate::simulator) certificate_type: CertificateType,
  /// Synthetic identifiers used for listing and deletion.
  pub(in crate::simulator) hash: CertificateHashData,
}

/// OCPP certificate identifiers used for matching store entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::simulator) struct CertificateHashData {
  /// Algorithm label reported with the simulated hashes.
  pub(in crate::simulator) hash_algorithm: String,
  /// Synthetic hash representing the issuer's distinguished name.
  pub(in crate::simulator) issuer_name_hash: String,
  /// Synthetic hash representing the issuer's public key.
  pub(in crate::simulator) issuer_key_hash: String,
  /// Hexadecimal serial number used to distinguish certificates.
  pub(in crate::simulator) serial_number: String,
}

/// Retained security incident and its reporting progress.
#[derive(Debug, Clone)]
pub(in crate::simulator) struct SecurityEvent {
  /// Local ID used to track notification delivery.
  pub(in crate::simulator) id: u64,
  /// Protocol category of the incident.
  pub(in crate::simulator) event_type: SecurityEventType,
  /// Time of occurrence in OCPP wire format.
  pub(in crate::simulator) timestamp: String,
  /// Optional technical detail for the CSMS.
  pub(in crate::simulator) tech_info: Option<String>,
  /// Delivery progress independent of event retention.
  pub(in crate::simulator) notification_state: SecurityEventNotificationState,
}

/// Progress of an incident's notification to the CSMS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::simulator) enum SecurityEventNotificationState {
  /// Awaiting an opportunity to enqueue the notification.
  Pending,
  /// Queued or in flight and awaiting a response.
  Queued,
  /// A previous attempt failed. Wait for unrelated traffic or reconnect.
  AwaitingRetry,
  /// Acknowledged by a successful call result.
  Sent,
}

/// Phase reported by an OCPP 2.x transaction event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::simulator) enum TxEventType {
  /// First event for a new session.
  Started,
  /// Change or sample during the session.
  Updated,
  /// Final event closing the session.
  Ended,
}

impl TxEventType {
  /// Returns the exact `eventType` spelling for the wire.
  pub(in crate::simulator) fn as_str(self) -> &'static str {
    match self {
      Self::Started => "Started",
      Self::Updated => "Updated",
      Self::Ended => "Ended",
    }
  }

  /// Parses an OCPP 2.x transaction lifecycle token.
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

/// Inputs used to build an OCPP 2.x transaction event.
#[derive(Debug, Clone)]
pub(in crate::simulator) struct TransactionEventRequest {
  /// Connector mapped to the event's EVSE.
  pub(in crate::simulator) connector: u16,
  /// Local session that must still own the connector.
  pub(in crate::simulator) local_tx_id: u64,
  /// Lifecycle phase to report.
  pub(in crate::simulator) event_type: TxEventType,
  /// Cause of the reported transition.
  pub(in crate::simulator) trigger_reason: TransactionTriggerReason,
  /// Credential to include when the event requires one.
  pub(in crate::simulator) id_token: Option<String>,
  /// Cause of termination for an end event.
  pub(in crate::simulator) stopped_reason: Option<StopReason>,
}

impl TransactionEventRequest {
  /// Identifies stops that establish the absence of a vehicle, even if
  /// the last physical sample still showed one connected.
  pub(super) fn ends_disconnected(&self) -> bool {
    matches!(
      self.stopped_reason,
      Some(StopReason::EvDisconnected | StopReason::Timeout)
    )
  }

  /// Distinguishes automatic updates from ends with the same cause.
  pub(super) fn is_charging_change(&self) -> bool {
    self.event_type == TxEventType::Updated
      && matches!(
        self.trigger_reason,
        TransactionTriggerReason::AbnormalCondition
          | TransactionTriggerReason::ChargingStateChanged
          | TransactionTriggerReason::CablePluggedIn
          | TransactionTriggerReason::EvCommunicationLost
      )
  }
}

/// Periodic heartbeat ticker canceled when its owner is dropped.
#[derive(Debug)]
pub(in crate::simulator) struct HeartbeatTask {
  /// Configured delay between ticks.
  pub(in crate::simulator) seconds: u64,
  /// Task sending ticks to the engine command queue.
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

/// One resolved OCPP key with mutability and source metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::simulator) struct ConfigurationEntry {
  /// Text representation exposed through configuration queries.
  pub(in crate::simulator) value: String,
  /// Whether runtime writes are prohibited.
  pub(in crate::simulator) read_only: bool,
  /// Source of the current value.
  pub(in crate::simulator) origin: ConfigurationOrigin,
}

/// Identifies which reports a fresh registration can replace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::simulator) enum StatusSource {
  /// A change that must keep its occurrence time and place in history.
  Transition,
  /// An OCPP 2.x cancellation notice that survives until its first write.
  Release,
  /// A follow-up that a newer state can replace even after admission.
  ReleaseCorrection,
  /// An independent boot or reconnect sample.
  Refresh,
  /// An OCPP 2.0.1 offline change that becomes fixed at admission.
  OfflineRefresh,
  /// A separate observation, such as a stop with unchanged occupancy.
  Snapshot,
}

impl StatusSource {
  /// Identifies current-state reports that a new baseline can replace.
  pub(super) fn is_refresh(self) -> bool {
    matches!(
      self,
      Self::Refresh | Self::OfflineRefresh | Self::ReleaseCorrection
    )
  }

  /// Preserves an admitted offline change across subsequent registrations.
  pub(super) fn admitted(self) -> Self {
    match self {
      Self::OfflineRefresh => Self::Transition,
      source => source,
    }
  }
}

/// Captures one status change or independent observation.
#[derive(Debug, Clone)]
pub(in crate::simulator) struct StatusReport {
  /// Orders events even when their wall-clock timestamps are identical.
  pub(in crate::simulator) sequence: u64,
  /// Time for which the status is reported.
  pub(in crate::simulator) timestamp: String,
  /// Local status before conversion to the active wire protocol.
  pub(in crate::simulator) status: ConnectorStatus,
  /// Wire value without a temporary service restriction.
  pub(super) underlying: ConnectorStatus,
  /// Sequence of the start this particular sample depends on, if any.
  pub(super) sampled_start: Option<u64>,
  /// Original cancellation for a release or its immediate correction.
  /// Resampling changes the order but preserves this identity.
  pub(super) release_origin: Option<u64>,
}

/// Keeps the original report across transaction and admission delays.
#[derive(Debug, Clone)]
pub(super) struct DeferredStatus {
  /// Physical connector or the OCPP 1.6 controller.
  pub(super) connector: u16,
  /// State and occurrence time captured before later changes.
  pub(super) report: StatusReport,
  /// Reason for sending the report.
  pub(super) source: StatusSource,
  /// Causal operation, independent of its receipt.
  pub(super) origin: Option<OperationId>,
}

/// A transaction indication and the first phase to replace it. A
/// matching wire value establishes the original occurrence. A different
/// value ends that occurrence even if the phase later changes back.
#[derive(Debug, Clone)]
pub(super) struct PendingStatus {
  /// Original report, including the operation that caused it.
  pub(super) change: DeferredStatus,
  /// Uses the transaction's remote stop slot until the reply.
  pub(super) reserved: bool,
  /// Occurrence to restore if the transaction request is never written.
  pub(super) previous: Option<StatusReport>,
  /// First wire value to replace the transaction-controlled phase.
  pub(super) replaced_by: Option<ConnectorStatus>,
  /// A possible write sampled this start and has not been superseded.
  pub(super) exposed: bool,
  /// Establishing this start would settle an older correction.
  pub(super) matched_correction: bool,
}

impl PendingStatus {
  /// Holds a change until the transaction response settles it.
  pub(super) fn new(
    change: DeferredStatus,
    previous: Option<StatusReport>,
  ) -> Self {
    Self {
      change,
      reserved: false,
      previous,
      replaced_by: None,
      exposed: false,
      matched_correction: false,
    }
  }

  /// Only a direct rollback restores the displaced occurrence. A later
  /// change, even to the same wire status, has its own place in history.
  pub(super) fn take_displaced(
    &mut self,
    latest: Option<u64>,
  ) -> Option<(u64, StatusReport)> {
    let sequence = self.change.report.sequence;
    if latest != Some(sequence) {
      return None;
    }
    Some((sequence, self.previous.take()?))
  }

  /// Keeps an independently established change, or an indication that
  /// the transaction still imposes without an intervening replacement.
  pub(super) fn after_failure(
    self,
    protocol: OcppVersion,
    still_effective: bool,
  ) -> Option<DeferredStatus> {
    let established = self.replaced_by.map_or(still_effective, |wire| {
      wire == self.change.report.status.wire_status(protocol)
    });
    established.then_some(self.change)
  }
}

/// Identifies why the CSMS still needs confirmation of the actual state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StatusCorrection {
  /// A stale report or a masked service change requires its own correction.
  Independent,
  /// A temporary outage reached the transport and can be masked by
  /// another restriction until service resumes.
  TemporaryOutage,
  /// Only the cancellation that announced Available needs correction.
  Release(u64),
}

/// Delivery evidence for one target, independent of its local history.
#[derive(Debug, Default)]
pub(super) struct StatusDelivery {
  /// Most recent value that may have reached the CSMS.
  pub(super) last_written: Option<ConnectorStatus>,
  /// Whether this wire value is known to have been acknowledged.
  pub(super) confirmed: bool,
  /// Latest occurrence acknowledged since the last full baseline.
  pub(super) acknowledged: Option<u64>,
  /// First occurrence eligible to cover a baseline or outstanding change.
  pub(super) required_from: Option<u64>,
  /// Latest OCPP 2.0.1 offline change still awaiting confirmation.
  pub(super) offline_from: Option<u64>,
  /// Latest cancellation notice that has not reached the transport.
  pub(super) unsent_release: Option<u64>,
  /// Survives replacement of the report scheduled to correct the status.
  pub(super) correction: Option<StatusCorrection>,
}

/// Tracks live requests across queue slots and waits for earlier reports.
#[derive(Debug, Default)]
pub(super) struct StatusTriggers {
  /// Requests still waiting for a write on this connector.
  pub(super) count: usize,
  /// Progress of the next sample, shared by requests for the same target.
  pub(super) progress: TriggerProgress,
}

/// Holds yielded samples in occurrence order. A queued stop selects its
/// own target directly so a sample cannot rejoin the queue behind it.
#[derive(Debug, Default)]
pub(super) struct WaitingStatusTriggers {
  /// Counts candidates examined during selection in scheduler tests.
  #[cfg(test)]
  pub(super) candidates: usize,
  /// Counts queued calls inspected when matching a transaction end.
  #[cfg(test)]
  pub(super) stop_candidates: std::cell::Cell<usize>,
  /// Waiting occurrences per target, including requests returned by boot.
  targets: BTreeMap<u16, BTreeSet<u64>>,
  /// Earliest occurrence per target until a stop claims its next sample.
  first: BTreeSet<(u64, u16)>,
  /// Multiple local OCPP 1.6 stops can address the same connector.
  stops: BTreeMap<u16, usize>,
  /// Total slots still owned by waiting requests.
  len: usize,
}

impl WaitingStatusTriggers {
  /// Counts all waiting requests, including repeated requests for a target.
  pub(super) fn len(&self) -> usize {
    self.len
  }

  /// Tracks a stop without moving samples that are already ahead of it.
  pub(super) fn queue_stop(&mut self, id: u16) {
    *self.stops.entry(id).or_default() += 1;
  }

  /// Checks for a queued stop before matching the exact transaction.
  pub(super) fn has_stop(&self, id: u16) -> bool {
    self.stops.contains_key(&id)
  }

  /// Restores ordinary selection even if the stop was withdrawn or its
  /// sample was still blocked by an earlier transaction occurrence.
  pub(super) fn remove_stop(&mut self, id: u16) {
    let count = self.stops.get_mut(&id).expect("queued stop");
    *count -= 1;
    if *count == 0 {
      self.stops.remove(&id);
    }
    self.resume(id);
  }

  /// Restores the earliest remaining request when either side of the
  /// dependency has been served, even if more stops are already queued.
  pub(super) fn resume(&mut self, id: u16) {
    if let Some(&order) = self.targets.get(&id).and_then(BTreeSet::first) {
      self.first.insert((order, id));
    }
  }

  /// Returns the next waiting request in global order.
  pub(super) fn front(&self) -> Option<&(u64, u16)> {
    self.first.first()
  }

  /// Keeps a yielded sample indexed for its stop instead of putting it
  /// behind the stop in the outbound queue. Other targets can still enter.
  pub(super) fn reserve_for_stop(&mut self, id: u16, order: u64) -> bool {
    if !self.has_stop(id) {
      return false;
    }
    #[cfg(test)]
    {
      self.candidates += 1;
    }
    self.first.remove(&(order, id))
  }

  /// Restores the original order at boot or records a new yield.
  pub(super) fn insert(&mut self, order: u64, id: u16) {
    let target = self.targets.entry(id).or_default();
    let previous = target.first().copied();
    assert!(target.insert(order), "duplicate waiting trigger");
    self.len += 1;
    if previous.is_none_or(|old| order < old) {
      if let Some(old) = previous {
        self.first.remove(&(old, id));
      }
      self.first.insert((order, id));
    }
  }

  /// Takes a target's earliest request and advances its global position.
  pub(super) fn take_for(&mut self, id: u16) -> Option<u64> {
    #[cfg(test)]
    {
      self.candidates += 1;
    }
    let target = self.targets.get_mut(&id)?;
    let order = target.pop_first().expect("nonempty waiting target");
    self.first.remove(&(order, id));
    self.len -= 1;
    if let Some(&next) = target.first() {
      self.first.insert((next, id));
    } else {
      self.targets.remove(&id);
    }
    Some(order)
  }

  /// Drops targets removed by a connector configuration change.
  pub(super) fn retain_connectors(&mut self, count: u16) {
    self.targets.retain(|&id, _| id <= count);
    self.first.retain(|&(_, id)| id <= count);
    self.len = self.targets.values().map(BTreeSet::len).sum();
  }

  /// Reports whether all waiting requests have left the scheduler.
  #[cfg(test)]
  pub(super) fn is_empty(&self) -> bool {
    self.targets.is_empty()
  }

  /// Checks the global index and visits every target's waiting requests.
  #[cfg(test)]
  pub(super) fn checked_orders(
    &self,
    station: &Engine,
  ) -> impl Iterator<Item = (u64, u16)> {
    let mut stops = BTreeMap::new();
    for call in &station.queue {
      if let Some((id, _)) = call.context.stop_target() {
        *stops.entry(id).or_insert(0) += 1;
      }
    }
    assert_eq!(self.stops, stops);
    for (&id, orders) in &self.targets {
      let head = (*orders.first().unwrap(), id);
      assert!(
        self.first.contains(&head)
          || (stops.contains_key(&id) && station.status_trigger_waiting(id))
      );
    }
    for &(order, id) in &self.first {
      assert_eq!(self.targets[&id].first(), Some(&order));
    }
    assert_eq!(
      self.len,
      self.targets.values().map(BTreeSet::len).sum::<usize>()
    );
    self
      .targets
      .iter()
      .flat_map(|(&id, orders)| orders.iter().map(move |&order| (order, id)))
  }
}

/// Only a new report overtaking a waiting sample warrants backpressure.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) enum TriggerProgress {
  /// No sample has had to give way to earlier work.
  #[default]
  Queued,
  /// Order assigned when this target first yielded.
  Yielded(u64),
  /// Hold new work until one current sample reaches the transport.
  Protected,
  /// A released connector must also wait before reopening for bookings.
  Releasing,
}

/// Records what the last queue search established about a retry.
#[derive(Default)]
pub(super) enum RetryOrder {
  /// The queue needs to be checked before a report can pass a retry.
  #[default]
  Unknown,
  /// An unresolved change prevents the retry from yielding its turn.
  Blocked {
    /// Owner of the provisional change.
    connector: u16,
    /// Occurrence that must settle before the next report.
    sequence: u64,
  },
  /// Deferred reports before the next queued or provisional occurrence
  /// can pass the retry in order.
  DeferredBefore(u64),
  /// No captured report remains behind the retry. Admissions from the
  /// same deferred prefix can append until the writer returns to it.
  Draining {
    /// Stop at the first unresolved occurrence or just after the outcome.
    limit: u64,
    /// Calls already checked, excluding reports moved ahead of the retry.
    checked: usize,
  },
}

impl RetryOrder {
  /// Only reports through the retry's own outcome can pass it.
  pub(super) fn draining(checked: usize, barrier: u64, outcome: u64) -> Self {
    Self::Draining {
      limit: barrier.min(outcome.saturating_add(1)),
      checked,
    }
  }

  /// Rechecks the queue if an earlier occurrence changes ownership.
  pub(super) fn reconsider(&mut self, sequence: u64) {
    let limit = match *self {
      Self::Unknown => return,
      Self::Blocked { sequence, .. } => sequence,
      Self::DeferredBefore(limit) | Self::Draining { limit, .. } => limit,
    };
    if sequence < limit {
      *self = Self::Unknown;
    }
  }
}

/// Tracks registration and capacity independently during a repeat boot.
#[derive(Default)]
pub(super) struct StationService {
  /// Only an accepted boot establishes service for this identity.
  pub(super) established_identity: Option<[String; 3]>,
  /// Suspends new service until there is room to report its restoration.
  pub(super) suspended: bool,
  /// Last trigger target that would change on restoration, if still valid.
  pub(super) recovery_blocker: Option<u16>,
}

/// Mutable protocol state confined to one simulator task.
pub(in crate::simulator) struct Engine {
  /// Receipt and local outcome tracked during command dispatch.
  pub(in crate::simulator) dispatch: Option<super::workflow::Dispatch>,
  /// Operation ID inherited by calls queued while processing a reply.
  pub(in crate::simulator) response_origin: Option<OperationId>,
  /// Disconnect notifications that can wake a blocked socket write.
  pub(super) interrupt_write:
    Option<tokio::sync::watch::Receiver<Option<OperationId>>>,
  /// Whether a write observed a disconnect before its command arrived.
  pub(super) disconnect_interrupted_write: bool,
  /// Active profile and engine settings.
  pub(in crate::simulator) config: SimulatorConfig,
  /// Ordered diagnostic output for the terminal.
  pub(in crate::simulator) diagnostics: UnboundedSender<Diagnostic>,
  /// Sender used by background tasks to schedule engine work.
  pub(in crate::simulator) self_cmd_tx: UnboundedSender<EngineMessage>,
  /// Compiled CALL schemas indexed by protocol and action.
  pub(in crate::simulator) incoming_request_validators:
    BTreeMap<String, jsonschema::Validator>,
  /// Compiled CALLRESULT schemas indexed by protocol and action.
  pub(in crate::simulator) incoming_response_validators:
    BTreeMap<String, jsonschema::Validator>,
  /// IDs already received on this connection for duplicate detection.
  pub(in crate::simulator) incoming_message_ids: BTreeSet<String>,
  /// Persistent defaults keyed by their installation target, including zero.
  pub(in crate::simulator) default_profiles:
    BTreeMap<u16, StoredChargingProfile>,
  /// Station-wide maximum shared by all physical connectors.
  pub(in crate::simulator) station_max_profile: Option<StoredChargingProfile>,
  /// Independent main controller status reported as connector zero in 1.6.
  pub(in crate::simulator) controller: Service,
  /// Status evidence retained across connections to the same station target.
  pub(super) status_delivery: BTreeMap<u16, StatusDelivery>,
  /// Station-wide request inherited by newly added EVSEs.
  pub(super) station_availability: OperationalStatus,
  /// Physical connector state indexed by one-based ID.
  pub(in crate::simulator) connectors: BTreeMap<u16, ConnectorState>,
  /// Counts sessions from local creation until completion or rollback.
  pub(super) active_transactions: usize,
  /// Current OCPP values, access flags, and origins.
  pub(in crate::simulator) configuration:
    BTreeMap<ConfigurationKey, ConfigurationEntry>,
  /// Current security policy, inventory, and event history.
  pub(in crate::simulator) security: SecurityState,
  /// Version reported for the simulated local authorization list.
  pub(in crate::simulator) local_auth_list_version: i64,
  /// Preserves unsent transaction events and remote commitments in order.
  pub(super) retained_calls: RetainedCalls,
  /// Outbound calls waiting for their turn on the wire.
  pub(in crate::simulator) queue: VecDeque<QueuedCall>,
  /// Captured and live status calls occupying outbound slots.
  pub(super) queued_status_count: usize,
  /// Automatic charging updates sharing the status budget.
  pub(super) queued_charging_changes: usize,
  /// Provisional indications charged to the ordinary status budget.
  pub(super) provisional_status_count: usize,
  /// Queue entries visited or shifted to admit and select captured reports.
  #[cfg(test)]
  pub(super) status_selection_work: usize,
  /// One unwritten failed stop outcome per connector, by report sequence.
  pub(super) unsent_stop_outcomes: BTreeMap<u16, u64>,
  /// Ordering shared by successive selections from the same queue prefix.
  pub(super) retry_order: RetryOrder,
  /// Latest status per target, including offline changes for replay.
  pub(in crate::simulator) latest_statuses: BTreeMap<u16, StatusReport>,
  /// Next local order number for a status change or independent report.
  pub(in crate::simulator) next_status_sequence: u64,
  /// Reports waiting for admission, in delivery order.
  pub(in crate::simulator) deferred_statuses: BTreeMap<u64, DeferredStatus>,
  /// Live CSMS reservations that can still produce a release.
  pub(super) active_reservations: usize,
  /// Unwritten OCPP 2.x releases across the queue and deferred reports.
  pub(super) unsent_release_count: usize,
  /// Accepted status requests per target, including yielded requests.
  pub(super) unsent_status_triggers: BTreeMap<u16, StatusTriggers>,
  /// Last unwritten report per target across admission, in delivery order.
  pub(super) unwritten_statuses: BTreeMap<u16, u64>,
  /// Accepted live requests yielding their slots to earlier work.
  pub(super) waiting_status_triggers: WaitingStatusTriggers,
  /// Service advertised independently of physical connector state.
  pub(super) service: StationService,
  /// Single outstanding call awaiting a response or timeout.
  pub(in crate::simulator) pending: Option<PendingCall>,
  /// Counter used to assign outgoing CALL identifiers.
  pub(in crate::simulator) next_message_id: u64,
  /// Next engine-local transaction identifier.
  pub(in crate::simulator) next_tx_id: u64,
  /// Boot identity payload used to detect changes on reconnect.
  pub(in crate::simulator) last_boot_notification_payload: Option<Value>,
  /// Active periodic ticker, if enabled.
  pub(in crate::simulator) heartbeat: Option<HeartbeatTask>,
  /// Last negotiated endpoint, independent of an unconfirmed TLS upgrade.
  pub(super) last_connected_url: Option<url::Url>,
  /// Whether the WebSocket handshake has completed and the session is live.
  pub(in crate::simulator) connected: bool,
  /// Start of the outage, retained across unsuccessful reconnect attempts.
  pub(in crate::simulator) disconnected_at: Option<Instant>,
  /// Current registration decision used to gate outgoing calls.
  pub(in crate::simulator) boot_registration_status: BootRegistrationStatus,
  /// Earliest time at which boot registration may be retried.
  pub(in crate::simulator) boot_retry_after: Option<Instant>,
  /// State to refresh at the next publication.
  pub(super) snapshot_changes: super::observation::SnapshotChanges,
  /// Declared last so pending calls drop before the final shutdown event.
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
