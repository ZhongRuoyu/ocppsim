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

use crate::config::ResolvedConfig;
use crate::metering::{MeterReadings, MeterUpdate};
use crate::ocpp::{
  CertificateType, ChargingRateUnit, ConfigurationKey,
  ConnectorStatus as OcppConnectorStatus, Measurand, OcppVersion,
  SecurityEventType, StopReason, TransactionTriggerReason,
  parse_file_transfer_protocols,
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
#[cfg_attr(not(feature = "terminal"), expect(dead_code))]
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
  /// Full state captured for a diagnostic report.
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
// Headless instances use the shared engine with a closed diagnostic receiver.
#[cfg_attr(not(feature = "terminal"), expect(dead_code))]
#[derive(Debug, Clone)]
pub(crate) struct WorkState {
  /// Whether the WebSocket session is established.
  pub connected: bool,
  /// Number of outbound calls waiting to be sent.
  pub queue_depth: usize,
  /// Request currently awaiting a CSMS reply.
  pub pending: Option<super::events::PendingRequest>,
  /// Number of connectors with a transaction.
  pub active_transactions: usize,
  /// Whether a security change requires a new connection.
  pub pending_reconnect: bool,
}

/// Keeps the input's integer range with the update until it is applied.
#[derive(Debug, Clone)]
pub(crate) enum MeterInput {
  /// Accepts integer results within the terminal's literal range.
  #[cfg(feature = "terminal")]
  Terminal(MeterUpdate),
  /// Accepts the full integer range supported by the host's JSON numbers.
  Api(MeterUpdate),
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
    update: MeterInput,
  },
  /// Report a reading, optionally changing it first.
  SendMeterValue {
    /// Connector supplying the reading.
    connector: u16,
    /// Quantity to include in the outgoing report.
    measurand: Measurand,
    /// Local change to apply before capturing the sample.
    update: Option<MeterInput>,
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
  /// Change local connector state and report it when connected and registered.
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

/// Local connector state before mapping to a protocol-specific status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::simulator) enum ConnectorStatus {
  /// The connector is free for use.
  Available,
  /// A session is being prepared but energy transfer has not begun.
  Preparing,
  /// The connector is delivering energy.
  Charging,
  /// The station has paused energy delivery.
  SuspendedEvse,
  /// The vehicle has paused energy intake.
  SuspendedEv,
  /// Charging has ended but the connector is still in use.
  Finishing,
  /// A reservation holds this connector.
  Reserved,
  /// The connector is out of service.
  Unavailable,
  /// A fault prevents charging.
  Faulted,
  /// The connector is in use without a more specific charging phase.
  Occupied,
}

impl ConnectorStatus {
  /// Identifies service conditions that transaction changes cannot clear.
  pub(in crate::simulator) fn out_of_service(self) -> bool {
    matches!(self, Self::Faulted | Self::Unavailable)
  }

  /// Returns the canonical internal display name for the connector status.
  pub(in crate::simulator) fn display(self) -> &'static str {
    self.as_status().as_str()
  }

  /// Preserves the local charging phase for public snapshots.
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

  /// Returns the status visible to the CSMS in the active protocol.
  pub(in crate::simulator) fn wire_status(
    self,
    protocol: OcppVersion,
  ) -> OcppConnectorStatus {
    match protocol {
      OcppVersion::V1_6 => self.as_v1_6(),
      OcppVersion::V2_0_1 | OcppVersion::V2_1 => self.as_v2_x(),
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

  /// Maps the local phase of an active transaction to its OCPP 2.x state.
  pub(in crate::simulator) fn charging_state(self) -> &'static str {
    match self {
      // Occupied is the normal active state for an OCPP 2.x transaction.
      Self::Charging | Self::Occupied => "Charging",
      Self::Preparing | Self::Finishing => "EVConnected",
      Self::SuspendedEv => "SuspendedEV",
      Self::SuspendedEvse | Self::Unavailable | Self::Faulted => {
        "SuspendedEVSE"
      }
      Self::Available | Self::Reserved => "Idle",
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
  /// Whole tenths determined before the input decimal can round up.
  pub(in crate::simulator) tenths: f64,
  /// Rate unit used by the composite schedule.
  pub(in crate::simulator) unit: ChargingRateUnit,
  /// Effective purpose, independent of the installing dialect's spelling.
  pub(in crate::simulator) scope: ProfileScope,
  /// Effective priority, including zero for an omitted permissive level.
  pub(in crate::simulator) stack_level: i64,
}

impl StoredChargingProfile {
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

/// Mutable state associated with one physical connector.
#[derive(Debug, Clone)]
pub(in crate::simulator) struct ConnectorState {
  /// Current local availability and charging phase.
  pub(in crate::simulator) status: ConnectorStatus,
  /// Latest readings, including the persistent energy register.
  pub(in crate::simulator) meter_values: MeterReadings,
  /// Availability change deferred until the transaction ends.
  pub(in crate::simulator) scheduled_availability: Option<ConnectorStatus>,
  /// Current session, if the connector has one.
  pub(in crate::simulator) transaction: Option<TransactionState>,
}

impl ConnectorState {
  /// Returns the current session's override, if any.
  pub(in crate::simulator) fn transaction_profile(
    &self,
  ) -> Option<&StoredChargingProfile> {
    self
      .transaction
      .as_ref()
      .and_then(|tx| tx.charging_profile.as_ref())
  }
}

/// Tracks stop delivery and the connector status to restore on failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::simulator) enum StopState {
  /// No stop is outstanding.
  Idle,
  /// A stop is queued or in flight. Only a stop that still owns the
  /// transition to `Finishing` can restore the previous phase.
  Pending(Option<ConnectorStatus>),
  /// A write may have reached the CSMS without a usable reply.
  Uncertain,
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
  /// Status before the start or the latest explicit override during it.
  pub(in crate::simulator) start_rollback_status: ConnectorStatus,
  /// Stop delivery and rollback state, independent of explicit statuses.
  pub(in crate::simulator) stop: StopState,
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
  /// Whether the CSMS has accepted the transaction credential.
  pub(in crate::simulator) authorization_accepted: bool,
  /// Whether the transaction lost authorization.
  pub(in crate::simulator) deauthorized: bool,
  /// Numeric ID returned by the CSMS in an OCPP 1.6 start response.
  pub(in crate::simulator) v1_6_transaction_id: Option<i64>,
  /// CSMS identifier linking an OCPP 2.x remote start to this session.
  pub(in crate::simulator) remote_start_id: Option<i64>,
  /// Last transaction event sequence reserved at enqueue time.
  pub(in crate::simulator) seq_no: u64,
  /// Highest sequence that may already have reached the CSMS.
  pub(in crate::simulator) highest_attempted_seq_no: u64,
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
  /// Serialized request body before framing.
  pub(in crate::simulator) payload: Value,
  /// State needed to process the response or unwind the call.
  pub(in crate::simulator) context: PendingContext,
  /// Whether the CSMS explicitly requested this message.
  pub(in crate::simulator) triggered_by_csms: bool,
}

impl QueuedCall {
  /// Identifies the event carrying a pending remote start's correlation ID.
  pub(in crate::simulator) fn is_remote_start(&self) -> bool {
    self.payload["triggerReason"]
      == TransactionTriggerReason::RemoteStart.as_str()
  }
}

/// The single transmitted CALL awaiting a reply.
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
      || matches!(self.call.context, PendingContext::Boot)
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
  /// Report of a connector state transition.
  StatusNotification {
    /// Connector whose status was reported.
    connector: u16,
    /// State captured when the report was queued.
    status: ConnectorStatus,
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
  /// Meter samples that may depend on an earlier transaction start.
  MeterValues {
    /// Connector supplying the samples.
    connector: u16,
    /// Local ID of the OCPP 1.6 start that will supply the CSMS ID.
    pending_start: Option<u64>,
  },
  /// OCPP 2.x transaction event awaiting completion.
  TxEvent {
    /// Connector owning the transaction.
    connector: u16,
    /// Local session to which the response applies.
    local_tx_id: u64,
    /// Lifecycle transition reported by the call.
    event_type: TxEventType,
    /// Sequence reserved for this event.
    seq_no: u64,
    /// Identifies the credential sent with this event, if any.
    credential_generation: Option<u64>,
  },
}

impl PendingContext {
  /// Identifies the session targeted by a stop in either wire format.
  pub(in crate::simulator) fn stop_target(&self) -> Option<(u16, u64)> {
    match *self {
      Self::StopTxV1_6 {
        connector,
        local_tx_id,
      }
      | Self::TxEvent {
        connector,
        local_tx_id,
        event_type: TxEventType::Ended,
        ..
      } => Some((connector, local_tx_id)),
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

/// Captures a transition independently of any reports requested later.
#[derive(Debug)]
pub(in crate::simulator) struct StatusReport {
  /// Orders events even when their wall-clock timestamps are identical.
  pub(in crate::simulator) sequence: u64,
  /// Time of the last wire status change.
  pub(in crate::simulator) timestamp: String,
  /// Local status before conversion to the active wire protocol.
  pub(in crate::simulator) status: ConnectorStatus,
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
  pub(in crate::simulator) controller_status: ConnectorStatus,
  /// Last acknowledged wire status for each target eligible for replay.
  pub(in crate::simulator) reported_statuses:
    BTreeMap<u16, OcppConnectorStatus>,
  /// Whether the controller must go offline after the last transaction.
  pub(in crate::simulator) controller_inoperative_scheduled: bool,
  /// Physical connector state indexed by one-based ID.
  pub(in crate::simulator) connectors: BTreeMap<u16, ConnectorState>,
  /// Current OCPP values, access flags, and origins.
  pub(in crate::simulator) configuration:
    BTreeMap<ConfigurationKey, ConfigurationEntry>,
  /// Reservation IDs mapped to their assigned connectors.
  pub(in crate::simulator) reservations: BTreeMap<i64, u16>,
  /// Current security policy, inventory, and event history.
  pub(in crate::simulator) security: SecurityState,
  /// Version reported for the simulated local authorization list.
  pub(in crate::simulator) local_auth_list_version: i64,
  /// Unsent remote start updates retained across a lost connection.
  pub(in crate::simulator) retained_remote_starts: VecDeque<QueuedCall>,
  /// Outbound calls waiting for their turn on the wire.
  pub(in crate::simulator) queue: VecDeque<QueuedCall>,
  /// Latest status per target, including offline changes for replay.
  pub(in crate::simulator) latest_statuses: BTreeMap<u16, StatusReport>,
  /// Next local order number for a status change.
  pub(in crate::simulator) next_status_sequence: u64,
  /// Targets waiting for queue space, in order of their latest changes.
  pub(in crate::simulator) deferred_statuses:
    BTreeMap<u64, (u16, Option<OperationId>)>,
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
