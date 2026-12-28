//! Translate ordered engine diagnostics into terminal presentation.
use crate::simulator::{Diagnostic, LogLevel};
use crate::{
  ConfigurationKey, ConnectionState, MeterReading, OcppVersion, PendingRequest,
  Snapshot, Transaction,
};
use std::sync::Arc;

impl LogLevel {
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

/// Engine diagnostic translated for the interactive terminal.
#[derive(Debug, Clone)]
pub(super) enum UiEvent {
  /// Append a diagnostic line to the display.
  Log {
    /// Severity or traffic direction used for coloring.
    level: LogLevel,
    /// Sanitized text to show in the log.
    message: String,
  },
  /// Refresh the connection and outstanding work indicators.
  RuntimeState(SimulatorRuntimeState),
  /// Display the full charge point state.
  Snapshot(SimulatorSnapshot),
}

/// Work summary used to decide whether exiting needs confirmation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct SimulatorRuntimeState {
  /// Whether the WebSocket session is active.
  pub connected: bool,
  /// Number of calls waiting for transmission.
  pub queue_depth: usize,
  /// Action and message ID of the outstanding request.
  pub pending_action: Option<String>,
  /// Number of connectors with a transaction in progress.
  pub active_transactions: usize,
  /// Whether a security change has scheduled a reconnect.
  pub pending_reconnect: bool,
}

/// Display and completion data extracted from a simulator snapshot.
#[derive(Debug, Clone)]
pub(super) struct SimulatorSnapshot {
  /// Key metadata used for configuration completion.
  pub configuration: Vec<ConfigurationSnapshot>,
  /// Selected profile name, if configured.
  pub profile: Option<String>,
  /// Charge point identity for the current target.
  pub cp_id: Option<String>,
  /// Dialect used to choose valid completion candidates.
  pub protocol: OcppVersion,
  /// Display form of the target URL with secrets masked.
  pub connection_url: String,
  /// Whether the displayed configuration requires TLS for password changes.
  pub requires_tls: bool,
  /// Whether the simulator has an established connection.
  pub connected: bool,
  /// Current periodic heartbeat interval, if enabled.
  pub heartbeat_seconds: Option<u64>,
  /// Number of outbound calls waiting in the queue.
  pub queue_depth: usize,
  /// Formatted action and message ID of the current call.
  pub pending_action: Option<String>,
  /// OCPP 1.6 controller status shown in the station summary.
  pub controller_status: Option<crate::ConnectorStatus>,
  /// Connector details ordered by connector ID.
  pub connectors: Vec<ConnectorSnapshot>,
}

/// Configuration metadata for completion without exposing stored values.
#[derive(Debug, Clone, Copy)]
pub(super) struct ConfigurationSnapshot {
  /// OCPP key offered for completion.
  pub key: ConfigurationKey,
  /// Whether to exclude this key from writable value suggestions.
  pub read_only: bool,
}

/// Readings and session details displayed for one connector.
#[derive(Debug, Clone)]
pub(super) struct ConnectorSnapshot {
  /// One-based connector number.
  pub id: u16,
  /// Canonical spelling of the current connector state.
  pub status: String,
  /// Imported energy register in watt-hours.
  pub meter_wh: i64,
  /// Samples used to display the connector's measured quantities.
  pub meter_values: Vec<MeterReading>,
  /// Formatted identifiers for the active transaction, if any.
  pub transaction: Option<String>,
}

impl From<Diagnostic> for UiEvent {
  fn from(event: Diagnostic) -> Self {
    match event {
      Diagnostic::Log { level, message } => Self::Log { level, message },
      Diagnostic::RuntimeState(state) => {
        Self::RuntimeState(SimulatorRuntimeState {
          connected: state.connected,
          queue_depth: state.queue_depth,
          pending_action: state.pending.as_ref().map(display_pending),
          active_transactions: state.active_transactions,
          pending_reconnect: state.pending_reconnect,
        })
      }
      Diagnostic::Snapshot(snapshot) => {
        Self::Snapshot(terminal_snapshot(snapshot))
      }
    }
  }
}

/// Pairs the pending action with its OCPP message ID for display.
fn display_pending(request: &PendingRequest) -> String {
  format!("{} ({})", request.action, request.message_id)
}

/// Formats a 2.x transaction UUID or the local and CSMS IDs used for 1.6.
fn display_transaction(transaction: &Transaction) -> String {
  transaction.transaction_uid.as_ref().map_or_else(
    || {
      format!(
        "local={} remote={}",
        transaction.local_id,
        transaction
          .csms_id
          .map_or_else(|| "-".to_owned(), |id| id.to_string())
      )
    },
    |uid| format!("id={uid}"),
  )
}

/// Extracts terminal labels and completion metadata from a shared snapshot.
fn terminal_snapshot(snapshot: Arc<Snapshot>) -> SimulatorSnapshot {
  let state = Arc::unwrap_or_clone(snapshot);
  SimulatorSnapshot {
    configuration: state
      .configuration
      .into_iter()
      .map(|(key, value)| ConfigurationSnapshot {
        key,
        read_only: value.read_only,
      })
      .collect(),
    profile: state.profile,
    cp_id: state.cp_id,
    protocol: state.protocol,
    connection_url: state.connection_url.unwrap_or_default(),
    requires_tls: state.requires_tls,
    connected: state.connection == ConnectionState::Connected,
    heartbeat_seconds: state
      .heartbeat_interval
      .map(|interval| interval.as_secs()),
    queue_depth: state.queue_depth,
    pending_action: state.pending.as_ref().map(display_pending),
    controller_status: state.controller_status,
    connectors: state
      .connectors
      .into_iter()
      .map(|(id, state)| {
        let meter_wh = state
          .readings
          .iter()
          .find(|reading| {
            reading.measurand() == crate::Measurand::EnergyActiveImportRegister
          })
          .and_then(|reading| reading.value().as_i64())
          .unwrap_or_default();
        ConnectorSnapshot {
          id,
          meter_wh,
          status: state.status.as_str().to_owned(),
          transaction: state.transaction.as_ref().map(display_transaction),
          meter_values: state.readings,
        }
      })
      .collect(),
  }
}
