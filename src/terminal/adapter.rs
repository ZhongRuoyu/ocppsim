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

#[derive(Debug, Clone)]
pub(super) enum UiEvent {
  Log { level: LogLevel, message: String },
  RuntimeState(SimulatorRuntimeState),
  Snapshot(SimulatorSnapshot),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct SimulatorRuntimeState {
  pub connected: bool,
  pub queue_depth: usize,
  pub pending_action: Option<String>,
  pub active_transactions: usize,
  pub pending_reconnect: bool,
}

#[derive(Debug, Clone)]
pub(super) struct SimulatorSnapshot {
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
pub(super) struct ConfigurationSnapshot {
  pub key: ConfigurationKey,
  pub read_only: bool,
}

#[derive(Debug, Clone)]
pub(super) struct ConnectorSnapshot {
  pub id: u16,
  pub status: String,
  pub meter_wh: i64,
  pub meter_values: Vec<MeterReading>,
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

fn display_pending(request: &PendingRequest) -> String {
  format!("{} ({})", request.action, request.message_id)
}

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
    connected: state.connection == ConnectionState::Connected,
    heartbeat_seconds: state
      .heartbeat_interval
      .map(|interval| interval.as_secs()),
    queue_depth: state.queue_depth,
    pending_action: state.pending.as_ref().map(display_pending),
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
