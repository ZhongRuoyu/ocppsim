//! Runs the charge point and exposes commands, receipts, and observations.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Duration;

use anyhow::{Result, anyhow};
use futures_util::{Sink, SinkExt, StreamExt};
use http::HeaderValue;
use http::header::{AUTHORIZATION, SEC_WEBSOCKET_PROTOCOL};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio::sync::mpsc::{
  UnboundedReceiver, UnboundedSender, error::TryRecvError,
};
use tokio::time::{Instant, MissedTickBehavior};
use tokio_tungstenite::tungstenite::Error as WsError;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::client::Response;
use tokio_tungstenite::tungstenite::protocol::{Message, WebSocketConfig};
use tokio_tungstenite::{
  MaybeTlsStream, WebSocketStream, client_async_with_config,
};

use crate::ocpp::{
  BootReason, CertificateType, ChargingRateUnit, ConfigurationKey,
  ConnectorStatus, ExtendedTriggerMessage_V1_6, IdTokenType,
  IncomingAction_V1_6, IncomingAction_V2_X, OcppErrorCode, OcppFrame,
  OcppVersion, OutgoingAction, ReadingContext, ResponseStatus,
  StatusNotificationErrorCode, StopReason, TransactionTriggerReason,
  TriggerMessage_V1_6, TriggerMessage_V2_X, VariableAttributeType, build_call,
  build_call_error, build_call_result, build_call_result_error, parse_frame,
  validate_boot_notification_fields, validate_data_transfer_fields,
  validate_outbound_id_token,
};
use crate::sensitive::redact_url_secrets;
use crate::simulator::events::Publisher;
use crate::simulator::operation::{PendingOperation, Submission};

mod connector;
mod events;
mod observation;
mod operation;
mod runtime;
mod security;
mod settings;
mod support;
mod types;

pub use connector::{ConnectorCondition, ConnectorPhase};
use connector::{ConnectorState, OperationalStatus, Service};
pub use events::{
  ConfigurationValue, ConnectionState, Connector, Direction, Event, EventKind,
  Events, InstanceId, MessageKind, ObservationError, Observations,
  PendingRequest, ProtocolObservation, RuntimeFault, Snapshot, Transaction,
};
pub use operation::{
  DataTransferError, DataTransferOperation, DataTransferResponse, Delivery,
  ErrorKind, Operation, OperationError, OperationEvent, OperationId,
  OperationOutcome, OperationStage, StartTransactionOperation,
  TransactionStart,
};
pub use runtime::{Simulator, SimulatorHandle};
pub use settings::{
  SettingsError, SimulatorSettings, SimulatorSettingsBuilder,
};
pub use types::{BootRegistrationStatus, ConfigurationOrigin, PasswordPolicy};
// Commands and diagnostics are the in-process interface to the engine.
#[cfg(feature = "terminal")]
pub(crate) use types::ConnectionTarget;
pub(crate) use types::{Command, Diagnostic, LogLevel, WorkState};

pub(in crate::simulator) use redaction::{
  sanitized_trace_details, sanitized_trace_frame, sanitized_trace_frame_text,
  sanitized_trace_payload,
};
pub(in crate::simulator) use support::{
  REDACTED_SENSITIVE_VALUE, authorize_status, default_configuration_entries,
  map_stop_reason_v1_6, map_stop_reason_v2_x, now_timestamp,
  optional_u16_field, required_integer_field, required_string_field,
  required_u16_field, validate_websocket_response,
};
pub(in crate::simulator) use types::{
  ConfigurationEntry, Engine, HeartbeatTask, PendingCall, PendingContext,
  QueuedCall, SecurityProfileFallback, SecurityState, TransactionEventRequest,
  TransactionState, TxEventType, normalize_identifier,
};
use types::{
  EngineMessage, SecurityReconnectPlan, SimulatorConfig,
  SimulatorConnectionConfig, TransactionIdV1_6,
};

/// Negotiated WebSocket over either plain TCP or TLS.
type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;
/// The engine reads and writes in turn. A split sink would accept the
/// frame locally and hide a WebSocket refusal until flush.
type Connection = Box<WsStream>;

/// Maximum size of a reassembled incoming WebSocket message.
const MAX_WEBSOCKET_MESSAGE_BYTES: usize = 1024 * 1024;
/// Per-connection bound on the set used to detect duplicate message IDs.
const MAX_INBOUND_MESSAGE_IDS: usize = 100_000;
/// Minimum report capacity, independent of queue changes on reconnect.
const MIN_STATUS_BUDGET: usize = 1_000;
/// Fallback delay when a boot retry has no usable interval.
const DEFAULT_BOOT_RETRY_INTERVAL: Duration = Duration::from_secs(1);
/// Caps retry delays at OCPP's signed 32-bit limit to avoid timer overflow.
const MAX_BOOT_RETRY_INTERVAL: Duration = Duration::from_secs(0x7fff_ffff);

/// Common interface for WebSocket writers and test sinks.
pub(in crate::simulator) trait WsMessageSink:
  Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin
{
}

impl<T> WsMessageSink for T where
  T: Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin
{
}

/// Applies the inbound message size limit to the WebSocket defaults.
fn websocket_config() -> WebSocketConfig {
  WebSocketConfig::default().max_message_size(Some(MAX_WEBSOCKET_MESSAGE_BYTES))
}

/// Starts the single owner of mutable charge-point state.
fn spawn(
  config: SimulatorConfig,
  diagnostics: UnboundedSender<Diagnostic>,
  publisher: Option<Publisher>,
  interrupted: tokio::sync::watch::Receiver<Option<OperationId>>,
) -> (UnboundedSender<EngineMessage>, tokio::task::JoinHandle<()>) {
  let (commands, rx) = tokio::sync::mpsc::unbounded_channel();
  let mut simulator = Engine::new(config, diagnostics, commands.clone());
  if let Some(publisher) = publisher {
    simulator.initialize_observations(publisher);
    simulator.interrupt_write = Some(interrupted);
  }
  let owner = EngineTask {
    commands: rx,
    simulator,
  };
  (commands, tokio::spawn(run_simulator(owner)))
}

/// Drop queued submissions before the simulator publishes its shutdown event,
/// including when Tokio cancels the task before polling it for the first time.
struct EngineTask {
  /// Command queue drained before the engine publishes shutdown.
  commands: UnboundedReceiver<EngineMessage>,
  /// Exclusive owner of the mutable charge point state.
  simulator: Engine,
}

impl Drop for EngineTask {
  fn drop(&mut self) {
    self.commands.close();
    // Keep receipts alive until the final local changes are visible.
    let interrupted = self.simulator.take_interrupted_calls();
    self.simulator.publish_state();
    drop(interrupted);
    // Successful submissions can still be in the channel on cancellation.
    loop {
      match self.commands.try_recv() {
        Ok(EngineMessage::Command(_, Some(submission))) => {
          drop(submission.accept());
        }
        Ok(_) => {}
        // A concurrent synchronous send reserved its slot before close().
        Err(TryRecvError::Empty) => std::thread::yield_now(),
        Err(TryRecvError::Disconnected) => break,
      }
    }
  }
}

/// Drives the connected and offline loops and stops the ticker on exit.
async fn run_simulator(mut owner: EngineTask) {
  let simulator = &mut owner.simulator;
  let cmd_rx = &mut owner.commands;
  initialize_simulator_runtime(simulator);

  let mut connection: Option<Connection> = None;
  let mut timeout_tick = tokio::time::interval(Duration::from_millis(200));
  timeout_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

  'outer: loop {
    if connection.is_some() {
      if !handle_connected_loop_step(
        simulator,
        cmd_rx,
        &mut timeout_tick,
        &mut connection,
      )
      .await
      {
        break 'outer;
      }
    } else if !handle_offline_loop_step(simulator, cmd_rx, &mut connection)
      .await
    {
      break 'outer;
    }
  }

  simulator.stop_heartbeat();
}

/// Attempts one eligible call and polls for a command, frame, or timer tick.
async fn handle_connected_loop_step(
  simulator: &mut Engine,
  cmd_rx: &mut UnboundedReceiver<EngineMessage>,
  timeout_tick: &mut tokio::time::Interval,
  connection: &mut Option<Connection>,
) -> bool {
  let Some(mut io) = connection.take() else {
    return true;
  };
  let Some(next) = simulator.send_next_or_disconnect(io.as_mut()).await else {
    return true;
  };

  let mut outcome = CommandOutcome::Continue;
  let mut disconnected = false;

  tokio::select! {
    // Give ready input a turn between discards without waiting for a tick.
    () = tokio::task::yield_now(), if next == NextSend::Immediate => {}
    _ = timeout_tick.tick() => {
      simulator.check_pending_timeout();
      simulator.check_boot_retry();
    }
    maybe_command = cmd_rx.recv() => {
      handle_connected_command_result(
        simulator,
        maybe_command,
        io.as_mut(),
        &mut outcome,
      ).await;
    }
    message = io.next() => {
      disconnected = handle_connected_ws_message(
        simulator,
        message,
        io.as_mut(),
        &mut outcome,
      ).await;
    }
  }

  if disconnected {
    simulator.handle_disconnect("Disconnected.");
  }

  match outcome {
    CommandOutcome::Continue => {
      if !disconnected {
        *connection = Some(io);
      }
      true
    }
    CommandOutcome::Disconnect(operation) => {
      simulator.handle_disconnect("Disconnected.");
      if let Some(operation) = operation {
        simulator.acknowledge_disconnect(&operation);
        operation.complete_local();
      }
      true
    }
    CommandOutcome::Reconnect => {
      if !disconnected {
        match reconnect_after_security_change(simulator, &mut io, cmd_rx).await
        {
          OfflineOutcome::Connect(new_connection) => {
            *connection = Some(new_connection);
          }
          OfflineOutcome::Continue | OfflineOutcome::Canceled(_) => {}
          OfflineOutcome::Exit => return false,
        }
      }
      true
    }
    CommandOutcome::Exit => false,
  }
}

/// Dispatches a command or signals exit when the command channel closes.
async fn handle_connected_command_result(
  simulator: &mut Engine,
  maybe_command: Option<EngineMessage>,
  write: &mut impl WsMessageSink,
  outcome: &mut CommandOutcome,
) {
  match maybe_command {
    Some(command) => {
      match simulator.handle_connected_command(command, write).await {
        Ok(next) => {
          *outcome = next;
        }
        Err(error) => {
          simulator.log(LogLevel::Error, format!("Command failed: {error}"));
        }
      }
    }
    None => {
      *outcome = CommandOutcome::Exit;
    }
  }
}

/// Processes a read result and reports whether to drop the connection.
async fn handle_connected_ws_message(
  simulator: &mut Engine,
  message: Option<
    std::result::Result<Message, tokio_tungstenite::tungstenite::Error>,
  >,
  write: &mut impl WsMessageSink,
  outcome: &mut CommandOutcome,
) -> bool {
  match message {
    Some(Ok(frame)) => match simulator.handle_ws_message(frame, write).await {
      Ok(closed) => {
        if !closed && simulator.security.pending_reconnect.is_some() {
          *outcome = CommandOutcome::Reconnect;
        }
        closed
      }
      Err(error) => {
        if error.is::<DisconnectRequested>() {
          simulator.record_disconnect_interrupt();
        } else {
          // The frame was read successfully. A transport error or write
          // deadline from its handler belongs to the outgoing reply.
          let write_failed = error.is::<WsError>()
            || error
              .downcast_ref::<OperationError>()
              .is_some_and(|error| error.kind() == ErrorKind::Timeout);
          simulator.observe_fault(if write_failed {
            RuntimeFault::WriteFailed
          } else {
            RuntimeFault::ReceiveFailed
          });
          simulator.log(LogLevel::Error, format!("Connection error: {error}"));
        }
        true
      }
    },
    Some(Err(error)) => {
      simulator
        .observe_fault(crate::simulator::events::RuntimeFault::ReceiveFailed);
      simulator.log(LogLevel::Error, format!("WebSocket read error: {error}"));
      true
    }
    None => {
      simulator.log(LogLevel::Warn, "CSMS closed the WebSocket connection.");
      true
    }
  }
}

/// Reports startup state and starts the heartbeat timer if configured.
fn initialize_simulator_runtime(simulator: &mut Engine) {
  simulator.log_config_warnings();
  simulator.log(
    LogLevel::Info,
    "OCPP framing follows CALL/CALLRESULT/CALLERROR arrays from OCPP-J.",
  );
  simulator.log(
    LogLevel::Info,
    format!(
      "Configured WebSocket subprotocol: {}",
      simulator.config.protocol.subprotocol()
    ),
  );
  if simulator.config.strict {
    simulator.log(
      LogLevel::Info,
      "Strict inbound schema validation is enabled.",
    );
  }
  simulator.emit_snapshot();

  if let Some(seconds) = simulator.config.heartbeat_seconds {
    simulator.start_heartbeat(seconds);
  }
}

/// Processes one offline command and keeps a successful connection.
async fn handle_offline_loop_step(
  simulator: &mut Engine,
  cmd_rx: &mut UnboundedReceiver<EngineMessage>,
  connection: &mut Option<Connection>,
) -> bool {
  match cmd_rx.recv().await {
    Some(command) => {
      match simulator.handle_offline_command(command, cmd_rx).await {
        Ok(OfflineOutcome::Continue | OfflineOutcome::Canceled(_)) => true,
        Ok(OfflineOutcome::Connect(new_connection)) => {
          *connection = Some(new_connection);
          true
        }
        Ok(OfflineOutcome::Exit) => false,
        Err(error) => {
          simulator.log(LogLevel::Error, format!("Command failed: {error}"));
          true
        }
      }
    }
    None => false,
  }
}

/// Determines when the connected loop should try another queued call.
#[derive(Debug, PartialEq, Eq)]
enum NextSend {
  /// A pending exchange or lack of eligible work requires an external event.
  OnEvent,
  /// A discard freed a slot without starting an exchange.
  Immediate,
}

/// Next step after handling a command without an established connection.
#[derive(Debug)]
enum OfflineOutcome {
  /// A disconnect canceled the attempt and awaits local completion.
  Canceled(PendingOperation),
  /// Keep processing commands offline.
  Continue,
  /// Enter the connected loop with the negotiated socket.
  Connect(Connection),
  /// Terminate the simulator task.
  Exit,
}

/// Connection transition requested while processing a connected session.
#[derive(Debug)]
enum CommandOutcome {
  /// Keep the current socket open.
  Continue,
  /// Close the socket and complete the optional disconnect receipt.
  Disconnect(Option<PendingOperation>),
  /// Open a new session after a security change.
  Reconnect,
  /// Stop processing commands and close the session.
  Exit,
}

/// A requested disconnect interrupted a WebSocket write.
#[derive(Debug)]
struct DisconnectRequested;

impl std::fmt::Display for DisconnectRequested {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    formatter.write_str("Connection interrupted.")
  }
}

impl std::error::Error for DisconnectRequested {}

/// Keeps peer-supplied handshake text and credentials out of public receipts.
fn connection_failure(error: &anyhow::Error) -> OperationError {
  use tokio_tungstenite::tungstenite::error::ProtocolError;

  if let Some(cause) = error.downcast_ref::<OperationError>() {
    return cause.clone();
  }
  let Some(cause) = error.downcast_ref::<WsError>() else {
    // Local TLS errors name the file role. The I/O kind explains failures
    // such as a missing file or insufficient permissions without its contents.
    let diagnostic = error.to_string();
    let message = match error.downcast_ref::<std::io::Error>() {
      Some(io) => {
        format!("{} ({}).", diagnostic.trim_end_matches('.'), io.kind())
      }
      None => diagnostic,
    };
    return OperationError::new(
      ErrorKind::InvalidInput,
      crate::sensitive::sanitize_log_text(&message),
    );
  };
  match cause {
    WsError::Io(io) if security::rustls_error(cause).is_none() => {
      let kind = if io.kind() == std::io::ErrorKind::TimedOut {
        ErrorKind::Timeout
      } else {
        ErrorKind::Unavailable
      };
      OperationError::new(
        kind,
        format!("Could not reach the CSMS ({}).", io.kind()),
      )
    }
    WsError::Tls(_) | WsError::Io(_) => OperationError::new(
      ErrorKind::Unavailable,
      "TLS handshake with the CSMS failed.",
    ),
    WsError::Http(response) => OperationError::new(
      ErrorKind::Unavailable,
      format!(
        "CSMS rejected the WebSocket handshake with HTTP {}.",
        response.status().as_u16()
      ),
    ),
    WsError::Url(_) => {
      OperationError::new(ErrorKind::InvalidInput, "Invalid WebSocket URL.")
    }
    WsError::Protocol(ProtocolError::SecWebSocketSubProtocolError(_)) => {
      OperationError::new(
        ErrorKind::Protocol,
        "CSMS did not negotiate the required OCPP subprotocol.",
      )
    }
    _ => OperationError::new(
      ErrorKind::Protocol,
      "CSMS did not complete a valid WebSocket handshake.",
    ),
  }
}

/// Reconnects after a security change with optional profile rollback.
async fn reconnect_after_security_change(
  simulator: &mut Engine,
  connection: &mut Connection,
  cmd_rx: &mut UnboundedReceiver<EngineMessage>,
) -> OfflineOutcome {
  let Some(mut plan) = simulator.security.pending_reconnect.take() else {
    return OfflineOutcome::Continue;
  };
  simulator.emit_runtime_state();
  if simulator.close_connection(connection.as_mut()).await {
    simulator.record_disconnect_interrupt();
    simulator.handle_disconnect("Disconnected.");
    return OfflineOutcome::Continue;
  }
  simulator.handle_disconnect("Reconnecting after security parameter change.");

  match simulator.connect(cmd_rx, Some(&mut plan)).await {
    Ok(outcome) => outcome,
    Err(error) => {
      simulator.log(
        LogLevel::Error,
        format!("Reconnect after security parameter change failed: {error}"),
      );
      if let SecurityProfileFallback::Restore {
        profile,
        ws_url,
        entry,
      } = plan.fallback_security_profile
      {
        simulator.security.security_profile = profile;
        simulator.config.security_profile = profile;
        simulator.config.ws_url = ws_url;
        simulator
          .configuration
          .insert(ConfigurationKey::SecurityProfile, entry);
        simulator.snapshot_changes.all = true;
        simulator.emit_snapshot();
        simulator.log(
          LogLevel::Warn,
          "Falling back to the previous security profile.",
        );
        match simulator.connect(cmd_rx, None).await {
          Ok(outcome) => outcome,
          Err(error) => {
            simulator.log(
              LogLevel::Error,
              format!("Fallback reconnect failed: {error}"),
            );
            OfflineOutcome::Continue
          }
        }
      } else {
        OfflineOutcome::Continue
      }
    }
  }
}

impl Engine {
  /// Builds an initialized simulator state with default connector entries.
  fn new(
    config: SimulatorConfig,
    diagnostics: UnboundedSender<Diagnostic>,
    self_cmd_tx: UnboundedSender<EngineMessage>,
  ) -> Self {
    let configuration = default_configuration_entries(&config);
    let mut connectors = BTreeMap::new();
    for connector in 1..=config.connectors {
      connectors.insert(connector, ConnectorState::default());
    }
    let security = SecurityState::new(&config, &configuration);

    Self {
      config,
      diagnostics,
      snapshot_changes: observation::SnapshotChanges::all(),
      observations: None,
      interrupt_write: None,
      disconnect_interrupted_write: false,
      self_cmd_tx,
      incoming_request_validators: BTreeMap::new(),
      incoming_response_validators: BTreeMap::new(),
      incoming_message_ids: BTreeSet::new(),
      default_profiles: BTreeMap::new(),
      station_max_profile: None,
      controller: Service::default(),
      station_availability: OperationalStatus::Operative,
      status_delivery: BTreeMap::new(),
      connectors,
      active_transactions: 0,
      configuration,
      security,
      dispatch: None,
      response_origin: None,
      local_auth_list_version: 0,
      retained_calls: types::RetainedCalls::default(),
      queue: VecDeque::new(),
      queued_status_count: 0,
      queued_charging_changes: 0,
      provisional_status_count: 0,
      #[cfg(test)]
      status_selection_work: 0,
      unsent_stop_outcomes: BTreeMap::new(),
      retry_order: types::RetryOrder::Unknown,
      latest_statuses: BTreeMap::new(),
      next_status_sequence: 1,
      deferred_statuses: BTreeMap::new(),
      active_reservations: 0,
      unsent_release_count: 0,
      unsent_status_triggers: BTreeMap::new(),
      unwritten_statuses: BTreeMap::new(),
      waiting_status_triggers: types::WaitingStatusTriggers::default(),
      service: types::StationService::default(),
      pending: None,
      next_message_id: 1,
      next_tx_id: 1,
      last_boot_notification_payload: None,
      heartbeat: None,
      last_connected_url: None,
      connected: false,
      disconnected_at: None,
      boot_registration_status: BootRegistrationStatus::Accepted,
      boot_retry_after: None,
    }
  }

  /// Handles a command while disconnected from the CSMS.
  async fn handle_offline_command(
    &mut self,
    message: EngineMessage,
    cmd_rx: &mut UnboundedReceiver<EngineMessage>,
  ) -> Result<OfflineOutcome> {
    let (command, operation) = match message {
      EngineMessage::Command(command, submission) => {
        (command, submission.map(Submission::accept))
      }
      EngineMessage::Shutdown => {
        return Ok(OfflineOutcome::Exit);
      }
      EngineMessage::HeartbeatTick => {
        return Ok(OfflineOutcome::Continue);
      }
    };
    match command {
      Command::Connect(target) => {
        if let Some(target) = target {
          let target = SimulatorConnectionConfig::from(target);
          if let Err(error) = self.validate_connection_target(&target) {
            if let Some(operation) = operation {
              operation.fail(error.kind(), error.message());
            }
            self.log(LogLevel::Warn, error.message());
            return Ok(OfflineOutcome::Continue);
          }
          self.apply_connection_config(target);
          if let Some(operation) = &operation {
            operation.applied();
          }
        }
        if !self.has_connection_target() {
          if let Some(operation) = operation {
            operation.fail(
              ErrorKind::InvalidInput,
              "No connection target configured.",
            );
          }
          self.log(
            LogLevel::Warn,
            "No connection target configured. Use `connect <profile>` or \
            `connect <ws-url> <cp-id>`.",
          );
          return Ok(OfflineOutcome::Continue);
        }
        let result = self.connect(cmd_rx, None).await;
        if let Some(operation) = operation {
          match &result {
            Ok(OfflineOutcome::Connect(_)) => operation.complete_local(),
            Ok(_) => operation
              .fail(ErrorKind::Interrupted, "Connection attempt canceled."),
            Err(error) => {
              let failure = connection_failure(error);
              operation.fail(failure.kind(), failure.message());
            }
          }
        }
        result
      }
      Command::Disconnect => {
        let interrupted = if let Some(operation) = operation {
          let interrupted = self.acknowledge_disconnect(&operation);
          operation.complete_local();
          interrupted
        } else {
          false
        };
        if !interrupted {
          self.log(LogLevel::Warn, "Already disconnected.");
        }
        Ok(OfflineOutcome::Continue)
      }
      other => {
        self.dispatch_common(other, false, operation)?;
        Ok(OfflineOutcome::Continue)
      }
    }
  }

  /// Handles a command while connected, including connection-only commands.
  async fn handle_connected_command(
    &mut self,
    message: EngineMessage,
    write: &mut impl WsMessageSink,
  ) -> Result<CommandOutcome> {
    let (command, operation) = match message {
      EngineMessage::Command(command, submission) => {
        (command, submission.map(Submission::accept))
      }
      EngineMessage::Shutdown => {
        self.close_connection(write).await;
        return Ok(CommandOutcome::Exit);
      }
      EngineMessage::HeartbeatTick => {
        if self.should_enqueue_heartbeat_tick() {
          self.enqueue_heartbeat();
        }
        return Ok(CommandOutcome::Continue);
      }
    };
    match command {
      Command::Connect(_) => {
        if let Some(operation) = operation {
          operation.fail(ErrorKind::Unavailable, "Already connected.");
        }
        self.log(LogLevel::Warn, "Already connected.");
        Ok(CommandOutcome::Continue)
      }
      Command::Disconnect => {
        self.close_connection(write).await;
        Ok(CommandOutcome::Disconnect(operation))
      }
      other => {
        self.dispatch_common(other, true, operation)?;
        Ok(if self.security.pending_reconnect.is_some() {
          CommandOutcome::Reconnect
        } else {
          CommandOutcome::Continue
        })
      }
    }
  }

  /// Consume this disconnect's wake-up before releasing its reserved slot.
  /// A newer disconnect after a queued connect must still interrupt writes.
  fn acknowledge_disconnect(&mut self, operation: &PendingOperation) -> bool {
    if let Some(interrupt) = self.interrupt_write.as_mut() {
      let current = *interrupt.borrow_and_update();
      if current != Some(operation.id()) {
        interrupt.mark_changed();
      }
    }
    std::mem::take(&mut self.disconnect_interrupted_write)
  }

  /// Records a write interruption until the disconnect is acknowledged.
  fn record_disconnect_interrupt(&mut self) {
    self.disconnect_interrupted_write = true;
  }

  /// Routes shared commands through receipt tracking when requested.
  fn dispatch_common(
    &mut self,
    command: Command,
    connected: bool,
    operation: Option<PendingOperation>,
  ) -> Result<()> {
    if let Some(operation) = operation {
      self.handle_operation(command, connected, operation);
      Ok(())
    } else {
      self.handle_common_command(command, connected)
    }
  }

  /// Checks for duplicate boots, retry delays, and queue capacity.
  fn enqueue_boot_with_registration_state(&mut self) -> Result<()> {
    if self.boot_request_pending_or_queued() {
      let message = "A BootNotification is already outstanding.";
      self.reject_operation(ErrorKind::Unavailable, message);
      self.log(LogLevel::Warn, message);
      return Ok(());
    }
    if let Some(remaining) = self.boot_retry_remaining() {
      self.log_boot_retry_wait(remaining);
      self.reject_operation(
        ErrorKind::Unavailable,
        "Boot retry interval is active.",
      );
      return Ok(());
    }
    self.ensure_outbound_queue_capacity(
      OutgoingAction::BootNotification.as_str(),
    )?;
    self.queue_boot_with_registration_state()?;
    Ok(())
  }

  /// Returns whether a boot entered the queue and began awaiting a response.
  fn queue_boot_with_registration_state(&mut self) -> Result<bool> {
    let queued = self.enqueue_boot_notification()?;
    if queued {
      self.boot_registration_status = BootRegistrationStatus::AwaitingResponse;
      self.boot_retry_after = None;
      self.publish_state();
    }
    Ok(queued)
  }

  /// Tests whether the last registration outcome calls for another attempt.
  fn registration_needs_retry(&self) -> bool {
    matches!(
      self.boot_registration_status,
      BootRegistrationStatus::Pending
        | BootRegistrationStatus::Rejected
        | BootRegistrationStatus::Failed
    )
  }

  /// Returns the positive time left before registration can be retried.
  fn boot_retry_remaining(&self) -> Option<Duration> {
    self
      .boot_retry_after
      .and_then(|retry_after| {
        retry_after.checked_duration_since(Instant::now())
      })
      .filter(|remaining| !remaining.is_zero())
  }

  /// Reports the retry delay with a minimum displayed wait of one second.
  fn log_boot_retry_wait(&mut self, remaining: Duration) {
    self.log(
      LogLevel::Warn,
      format!(
        "BootNotification retry interval has not expired; retry in {}s.",
        remaining.as_secs().max(1)
      ),
    );
  }

  /// Checks both the in-flight call and waiting queue for a boot request.
  fn boot_request_pending_or_queued(&self) -> bool {
    self.pending.as_ref().is_some_and(|pending| {
      pending.call.action == OutgoingAction::BootNotification.as_str()
    }) || self
      .queue
      .iter()
      .any(|queued| queued.action == OutgoingAction::BootNotification.as_str())
  }

  /// Retries registration when connected, due, and free of outstanding boots.
  fn check_boot_retry(&mut self) {
    if !self.connected
      || !self.registration_needs_retry()
      || self.boot_retry_remaining().is_some()
      || self.boot_request_pending_or_queued()
    {
      return;
    }

    self.log(
      LogLevel::Info,
      "BootNotification retry interval expired; retrying.",
    );
    if let Err(error) = self.queue_boot_with_registration_state() {
      self.log(LogLevel::Error, format!("BootNotification failed: {error}"));
    }
  }

  /// Checks whether registration permits ordinary OCPP traffic.
  pub(in crate::simulator) fn post_boot_ocpp_requests_allowed(&self) -> bool {
    self.boot_registration_status == BootRegistrationStatus::Accepted
  }

  /// A repeat boot can gate traffic without revoking established service.
  /// At handshake time the last decision may still refer to another identity.
  fn service_established(&self) -> bool {
    self
      .service
      .established_identity
      .as_ref()
      .is_some_and(|identity| *identity == self.config.boot_identity())
  }

  /// Rejects the operation and logs the action if registration is incomplete.
  fn ensure_post_boot_ocpp_requests_allowed(&mut self, action: &str) -> bool {
    if self.post_boot_ocpp_requests_allowed() {
      return true;
    }
    self.reject_operation(
      ErrorKind::Unavailable,
      "Boot registration is not accepted.",
    );
    self.log(
      LogLevel::Warn,
      format!("BootNotification is not Accepted; not sending {action}."),
    );
    false
  }

  /// Rejects a command requiring a live connection when offline.
  fn ensure_connected_for_command(
    &mut self,
    is_connected: bool,
    action: &str,
  ) -> bool {
    if is_connected {
      return true;
    }
    self.reject_operation(
      ErrorKind::Unavailable,
      "The simulator is disconnected.",
    );
    self.log(
      LogLevel::Warn,
      format!("Not connected. Connect first to send {action}."),
    );
    false
  }

  /// Requires a connected and registered station for an outgoing command.
  fn ensure_can_send_ocpp_command(
    &mut self,
    is_connected: bool,
    action: &str,
  ) -> bool {
    self.ensure_connected_for_command(is_connected, action)
      && self.ensure_post_boot_ocpp_requests_allowed(action)
  }

  /// Permits offline changes only when the transaction command allows them.
  fn ensure_can_mutate_ocpp_transaction(
    &mut self,
    is_connected: bool,
    require_online: bool,
  ) -> bool {
    (!is_connected && !require_online)
      || self.ensure_can_send_ocpp_command(is_connected, "TransactionEvent")
  }

  /// Sends periodic heartbeats only when registered and otherwise idle.
  fn should_enqueue_heartbeat_tick(&self) -> bool {
    self.post_boot_ocpp_requests_allowed()
      && self.pending.is_none()
      && self.queue.is_empty()
  }

  /// Handles commands that are valid in both online and offline states.
  fn handle_common_command(
    &mut self,
    command: Command,
    is_connected: bool,
  ) -> Result<()> {
    match command {
      #[cfg(any(feature = "terminal", test))]
      Command::Status => self.emit_snapshot(),
      #[cfg(any(feature = "terminal", test))]
      Command::GetConfiguration { key } => {
        self.show_configuration(key.as_deref())?;
      }
      Command::SetConfiguration { key, value, policy } => {
        self.set_configuration_with_policy(&key, &value, policy)?;
      }
      Command::Boot => self.request_boot(is_connected)?,
      Command::Authorize { id_token } => {
        if !self.ensure_can_send_ocpp_command(is_connected, "Authorize") {
          return Ok(());
        }
        self.enqueue_authorize(id_token)?;
      }
      Command::DataTransfer {
        vendor_id,
        message_id,
        data,
      } => {
        if !self.ensure_can_send_ocpp_command(is_connected, "DataTransfer") {
          return Ok(());
        }
        self.enqueue_data_transfer(
          vendor_id.as_str(),
          message_id.as_deref(),
          data.as_ref(),
        )?;
      }
      Command::StartTransaction {
        connector,
        id_token,
        require_online,
      } => self.start_transaction_command(
        connector,
        id_token,
        require_online,
        is_connected,
      )?,
      Command::StopTransaction {
        connector,
        expected_local_id,
        reason,
        require_online,
      } => self.stop_transaction_command(
        connector,
        expected_local_id,
        reason,
        require_online,
        is_connected,
      )?,
      #[cfg(any(feature = "terminal", test))]
      Command::GetMeasurands {
        connector,
        measurand,
      } => self.show_measurands(connector, measurand)?,
      #[cfg(any(feature = "terminal", test))]
      Command::GetMeterValue {
        connector,
        measurand,
      } => self.show_meter_value(connector, measurand)?,
      Command::UpdateMeterValue { connector, update } => {
        self.update_meter_value(connector, update)?;
      }
      Command::SendMeterValue {
        connector,
        measurand,
        update,
      } => {
        self.send_meter_update(connector, measurand, update, is_connected)?;
      }
      Command::Heartbeat => {
        if self.ensure_can_send_ocpp_command(is_connected, "Heartbeat") {
          self.enqueue_heartbeat();
        }
      }
      Command::StartHeartbeat { seconds } => {
        self.start_local_heartbeat(seconds)?;
      }
      Command::StopHeartbeat => self.stop_heartbeat(),
      Command::ChangeConnector { connector, change } => {
        self.change_connector(connector, change, is_connected)?;
      }
      #[cfg(feature = "terminal")]
      Command::SetConnectorStatus { connector, status } => {
        self.set_connector_status(connector, &status, is_connected)?;
      }
      Command::Connect(_) | Command::Disconnect => {
        unreachable!("lifecycle commands are dispatched separately")
      }
    }
    Ok(())
  }

  /// Leaves the writer running when a repeat boot would block recovery.
  fn request_boot(&mut self, is_connected: bool) -> Result<()> {
    if !self.ensure_connected_for_command(is_connected, "BootNotification") {
      return Ok(());
    }
    if self.post_boot_ocpp_requests_allowed() {
      self.ensure_status_capacity(None)?;
    }
    self.enqueue_boot_with_registration_state()
  }

  /// Checks the connection requirements before creating a local transaction.
  fn start_transaction_command(
    &mut self,
    connector: u16,
    id_token: String,
    require_online: bool,
    is_connected: bool,
  ) -> Result<()> {
    if !self.ensure_can_mutate_ocpp_transaction(is_connected, require_online) {
      return Ok(());
    }
    self.start_transaction(connector, id_token, false, None, is_connected)?;
    self.mark_operation_applied();
    Ok(())
  }

  /// Chooses local completion or a registered connection for a requested stop.
  fn stop_transaction_command(
    &mut self,
    connector: u16,
    expected_local_id: Option<u64>,
    reason: Option<StopReason>,
    require_online: bool,
    is_connected: bool,
  ) -> Result<()> {
    let local_id = self
      .connector_ref(connector)?
      .transaction
      .as_ref()
      .map(|tx| tx.local_id);
    if let Some(id) = expected_local_id
      && local_id != Some(id)
    {
      return Err(
        OperationError::new(
          ErrorKind::TransactionMismatch,
          format!(
            "Transaction {id} is no longer active on connector {connector}."
          ),
        )
        .into(),
      );
    }
    let local_only = self.has_local_only_transaction(connector);
    if require_online && local_only {
      return Err(
        OperationError::new(
          ErrorKind::Unavailable,
          "This transaction started offline and can only be stopped locally.",
        )
        .into(),
      );
    }
    let report = is_connected && !local_only;
    if !self.ensure_can_mutate_ocpp_transaction(report, require_online) {
      return Ok(());
    }
    self.stop_transaction(
      connector,
      reason.map(StopReason::as_str),
      false,
      report,
    )?;
    self.mark_operation_applied();
    Ok(())
  }

  /// Explains why applying this target would orphan an active transaction.
  fn transaction_conflict(
    &self,
    target: &SimulatorConnectionConfig,
  ) -> Option<&'static str> {
    if self
      .connectors
      .iter()
      .any(|(&id, state)| id > target.connectors && state.transaction.is_some())
    {
      return Some("Cannot remove a connector with an active transaction.");
    }
    // Locally completed events still belong to the old station. Do
    // not send historical readings to a different CSMS or EVSE layout.
    let mut has_remote_transaction = self.connectors.values().any(|state| {
      state
        .transaction
        .as_ref()
        .is_some_and(|tx| tx.started_online)
    });
    for call in self.retained_calls.iter() {
      if let PendingContext::CompletedTxEvent { connector, .. } = call.context {
        if connector > target.connectors {
          return Some(
            "Cannot remove an EVSE with pending transaction events.",
          );
        }
        has_remote_transaction = true;
      }
    }
    // An upgrade changes the configured scheme before the handshake.
    // Keep the transaction's previous endpoint reachable until it succeeds.
    (has_remote_transaction
      && !target.matches_target(&self.config, self.last_connected_url.as_ref()))
    .then_some("Transaction events belong to the current CSMS and station.")
  }

  /// Checks only identifiers and profile filters that survive resizing.
  /// Even a hidden default can become active again after a transaction.
  fn validate_retained_integers(
    &self,
    target: &SimulatorConnectionConfig,
  ) -> Result<(), OperationError> {
    let check = |field: &str, value: i64| {
      i32::try_from(value).map_err(|_| {
        OperationError::new(
          ErrorKind::InvalidInput,
          format!(
            "Retained {field} {value} does not fit an OCPP {} integer.",
            target.protocol.label()
          ),
        )
      })
    };
    check("listVersion", self.local_auth_list_version)?;
    for (_, state) in self.connectors.range(..=target.connectors) {
      if let Some(id) = state.reservation_id() {
        check("reservationId", id)?;
        // A retained reservation must still be cancelable after the switch.
        if target.protocol == OcppVersion::V2_1 && target.strict && id < 0 {
          return Err(OperationError::new(
            ErrorKind::InvalidInput,
            format!(
              "Strict OCPP 2.1 cannot cancel retained reservationId {id}."
            ),
          ));
        }
      }
    }
    let defaults = self
      .default_profiles
      .range(..=target.connectors)
      .map(|(_, profile)| profile);
    let overrides = self
      .connectors
      .range(..=target.connectors)
      .filter_map(|(_, state)| state.transaction_profile());
    for profile in self
      .station_max_profile
      .iter()
      .chain(defaults)
      .chain(overrides)
    {
      if let Some(id) = profile.id {
        check("chargingProfileId", id)?;
      }
      check("stackLevel", profile.stack_level)?;
    }
    Ok(())
  }

  /// Checks the state that would survive a switch before changing settings.
  fn validate_connection_target(
    &self,
    target: &SimulatorConnectionConfig,
  ) -> Result<(), OperationError> {
    if let Some(message) = self.transaction_conflict(target) {
      return Err(OperationError::new(ErrorKind::Unavailable, message));
    }
    if target.matches_target(&self.config, None) {
      // A smaller profile must still fit all unsent releases and
      // cancellations for reservations on the remaining connectors.
      let limit = MIN_STATUS_BUDGET.max(usize::from(target.connectors));
      if self.unsent_releases().any(|id| id > target.connectors)
        || (target.outbound_queue_limit != 0
          && self.unsent_release_count
            + self.reservation_count(target.connectors)
            > limit)
      {
        return Err(OperationError::new(
          ErrorKind::Unavailable,
          "Connection settings cannot accommodate pending releases.",
        ));
      }
    }
    if target.protocol != OcppVersion::V1_6 {
      self.validate_retained_integers(target)?;
      // Settings survive a failed handshake. New connectors cannot
      // supply headroom for their own resize, and removed connectors
      // cannot supply it afterwards. Allow a reconnect that adds no work.
      if target.connectors != self.config.connectors
        && self.statuses_exceed_budget_for(
          target.outbound_queue_limit,
          usize::from(target.connectors.min(self.config.connectors)),
        )
        && self.resize_changes_charging(target.connectors)
      {
        return Err(OperationError::new(
          ErrorKind::QueueFull,
          "Earlier charging reports must drain before resizing the station.",
        ));
      }
    }
    for (&key, entry) in &self.configuration {
      if key != key.canonical()
        || !support::configuration_key_in_scope(key, target.protocol)
        || Self::profile_replaces_entry(
          key,
          entry,
          &target.ocpp_configs,
          self.security.cpo_name_is_derived,
        )
      {
        continue;
      }
      workflow::validate_configuration_value(
        target.protocol,
        key,
        &entry.value,
      )
      .map_err(|error| {
        OperationError::new(
          ErrorKind::InvalidInput,
          format!(
            "Retained {} is invalid for OCPP {}. {error}",
            key.as_str(),
            target.protocol.label()
          ),
        )
      })?;
    }
    Ok(())
  }

  /// Applies a connection target before opening the WebSocket.
  fn apply_connection_config(&mut self, config: SimulatorConnectionConfig) {
    self.snapshot_changes.all = true;
    let protocol_changed = self.config.protocol != config.protocol;
    let keep_registration = self.same_boot_registration_scope(&config);
    if !config.matches_target(&self.config, None) {
      self.security.signing_requests.clear();
      self.status_delivery.clear();
      self.deferred_statuses.clear();
      self.unsent_release_count = 0;
      self.unwritten_statuses.clear();
    }
    self.config.ocpp_configs = config.ocpp_configs;
    self.config.config_warnings = config.config_warnings;
    self.config.profile = config.profile;
    self.config.ws_url = Some(config.ws_url);
    self.config.cp_id = Some(config.cp_id);
    self.config.append_cp_id = config.append_cp_id;
    self.config.vendor = config.vendor;
    self.config.model = config.model;
    self.config.firmware = config.firmware;
    self.config.trace_frames = config.trace_frames;
    self.config.strict = config.strict;
    self.config.request_timeout = config.request_timeout;
    self.config.outbound_queue_limit = config.outbound_queue_limit;
    self.config.security_event_limit = config.security_event_limit;
    self.config.security_profile = config.security_profile;
    self.config.basic_auth_password = config.basic_auth_password;
    self.config.ca_cert_path = config.ca_cert_path;
    self.config.client_cert_path = config.client_cert_path;
    self.config.client_key_path = config.client_key_path;
    self.security.security_profile = self.config.security_profile;
    self.security.basic_auth_password = self.config.basic_auth_password.clone();
    self.enforce_security_event_limit();
    if protocol_changed {
      // Replay compares wire states. A single 2.x Occupied occurrence
      // can span several distinct 1.6 phases. Discard the old history
      // before resizing or applying limits under the new protocol.
      self.latest_statuses.clear();
    }
    if protocol_changed || self.config.connectors != config.connectors {
      self.update_charging_limits(
        |_| false,
        |station| {
          station.config.protocol = config.protocol;
          station.resize_connectors(config.connectors);
        },
      );
    }
    if !keep_registration {
      self.reset_boot_registration_state();
    }
    self.apply_heartbeat_config(config.heartbeat_seconds);
    self.refresh_runtime_configuration_entries();
    self.log_config_warnings();
    if protocol_changed {
      // A scheduled recovery can become legal under the new protocol,
      // even without a new physical input or a change in pressure.
      for id in 1..=self.config.connectors {
        self.resume_idle_service(id);
      }
      self.reconcile_reservations(false);
    }
    self.emit_snapshot();
  }

  /// Reports conflicts encountered while resolving the active settings.
  fn log_config_warnings(&self) {
    for warning in &self.config.config_warnings {
      self.log(LogLevel::Warn, warning.clone());
    }
  }

  /// Checks whether the target preserves registration and its retry deadline.
  fn same_boot_registration_scope(
    &self,
    target: &SimulatorConnectionConfig,
  ) -> bool {
    let current = &self.config;
    current.protocol == target.protocol
      && current.ws_url.as_deref() == Some(target.ws_url.as_str())
      && current.cp_id.as_deref() == Some(target.cp_id.as_str())
      && current.append_cp_id == target.append_cp_id
      && current.security_profile == target.security_profile
      && self.matches_basic_auth_password(target.basic_auth_password.as_deref())
      && current.ca_cert_path == target.ca_cert_path
      && current.client_cert_path == target.client_cert_path
      && current.client_key_path == target.client_key_path
  }

  /// Invalidates both established service and the current boot exchange.
  fn reset_boot_registration_state(&mut self) {
    self.service.established_identity = None;
    self.clear_boot_attempt();
  }

  /// Interrupting a repeat boot requires another attempt but does not
  /// revoke service established for the same station and CSMS.
  fn clear_boot_attempt(&mut self) {
    // Clearing the boot payload publishes None while registration gates traffic.
    self.boot_registration_status = BootRegistrationStatus::Rejected;
    self.last_boot_notification_payload = None;
    self.boot_retry_after = None;
  }

  /// Checks that both the CSMS URL and charge point ID are configured.
  fn has_connection_target(&self) -> bool {
    self.config.ws_url.is_some() && self.config.cp_id.is_some()
  }

  /// Adds connectors or removes obsolete ones and their associated state.
  fn resize_connectors(&mut self, count: u16) {
    let current = self.config.connectors;
    self.config.connectors = count;

    if count > current {
      for connector in current.saturating_add(1)..=count {
        let state = ConnectorState::new(self.station_availability);
        self.remember_status(connector, state.status());
        self.connectors.insert(connector, state);
      }
    } else if count < current {
      self.connectors.retain(|connector, _| *connector <= count);
      self.latest_statuses.retain(|id, _| *id <= count);
      self.unwritten_statuses.retain(|id, _| *id <= count);
      self.waiting_status_triggers.retain_connectors(count);
      self.unsent_status_triggers.retain(|&id, _| id <= count);
      self
        .deferred_statuses
        .retain(|_, work| work.connector <= count);
      self.active_reservations = self.reservation_count(count);
      self.unsent_release_count = self.unsent_releases().count();
      self.status_delivery.retain(|id, _| *id <= count);
      self.default_profiles.retain(|target, _| *target <= count);
    }
  }

  /// Updates the ticker while preserving a manual pause for unchanged settings.
  fn apply_heartbeat_config(&mut self, heartbeat_seconds: Option<u64>) {
    // An unchanged startup setting may differ from a runtime override.
    // Preserve a manual pause when the startup setting itself is unchanged.
    if self.config.heartbeat_seconds == heartbeat_seconds
      && self
        .heartbeat
        .as_ref()
        .is_none_or(|task| Some(task.seconds) == heartbeat_seconds)
    {
      return;
    }
    self.config.heartbeat_seconds = heartbeat_seconds;
    self.replace_heartbeat_timer(heartbeat_seconds);
  }

  /// Determines which values a profile replaces, including aliases.
  fn profile_replaces_entry(
    key: ConfigurationKey,
    entry: &ConfigurationEntry,
    configs: &BTreeMap<ConfigurationKey, String>,
    derived_name: bool,
  ) -> bool {
    let key = key.canonical();
    matches!(
      key,
      ConfigurationKey::NumberOfConnectors
        | ConfigurationKey::HeartbeatInterval
        | ConfigurationKey::SecurityProfile
        | ConfigurationKey::AuthorizationKey
    ) || entry.origin == ConfigurationOrigin::Profile
      || configs.contains_key(&key)
      || (key == ConfigurationKey::CpoName && derived_name)
  }

  /// Reconciles profile settings with runtime values and their origins.
  fn refresh_runtime_configuration_entries(&mut self) {
    self
      .snapshot_changes
      .configuration
      .extend(self.configuration.keys());
    let derived_name = self.security.cpo_name_is_derived;
    let defaults = default_configuration_entries(&self.config);
    self
      .configuration
      .retain(|key, _| defaults.contains_key(key));
    for (key, replacement) in defaults {
      let Some(entry) = self.configuration.get_mut(&key) else {
        self.configuration.insert(key, replacement);
        continue;
      };
      if !Self::profile_replaces_entry(
        key,
        entry,
        &self.config.ocpp_configs,
        derived_name,
      ) {
        continue;
      }
      if key == ConfigurationKey::CpoName {
        self.security.cpo_name.clone_from(&replacement.value);
        self.security.cpo_name_is_derived =
          replacement.origin != ConfigurationOrigin::Profile;
      }
      *entry = replacement;
    }
    self.security.supported_file_transfer_protocols =
      crate::ocpp::parse_file_transfer_protocols(
        &self.configuration[&ConfigurationKey::SupportedFileTransferProtocols]
          .value,
      );
    for key in [
      ConfigurationKey::AdditionalRootCertificateCheck,
      ConfigurationKey::CertificateSignedMaxChainSize,
      ConfigurationKey::MaxCertificateChainSize,
    ] {
      if let Some(entry) = self.configuration.get_mut(&key) {
        entry.read_only = true;
      }
    }
  }

  /// Opens the WebSocket while servicing commands until success or cancellation.
  async fn connect(
    &mut self,
    cmd_rx: &mut UnboundedReceiver<EngineMessage>,
    plan: Option<&mut SecurityReconnectPlan>,
  ) -> Result<OfflineOutcome> {
    use crate::simulator::events::{ConnectionState, RuntimeFault};

    self.observe_connection(ConnectionState::Connecting);
    let result = self.connect_inner(cmd_rx, plan).await;
    if !matches!(&result, Ok(OfflineOutcome::Connect(_))) {
      if result.is_err() {
        self.observe_fault(RuntimeFault::ConnectionFailed);
      }
      self.observe_connection(ConnectionState::Disconnected);
    }
    if let Ok(OfflineOutcome::Canceled(operation)) = result {
      operation.complete_local();
      return Ok(OfflineOutcome::Continue);
    }
    result
  }

  /// Handles commands during connection attempts under a shared deadline.
  async fn connect_inner(
    &mut self,
    cmd_rx: &mut UnboundedReceiver<EngineMessage>,
    mut plan: Option<&mut SecurityReconnectPlan>,
  ) -> Result<OfflineOutcome> {
    // TLS file preparation, handshake retries, and commands share one deadline.
    let deadline = tokio::time::sleep(self.config.request_timeout);
    tokio::pin!(deadline);
    let (result, url) = 'handshake: loop {
      let profile = self.security.security_profile;
      let password = self.security.basic_auth_password.clone();
      let url = self.config.connection_url()?;
      let attempt = self.connection_attempt(&url)?;
      tokio::pin!(attempt);
      loop {
        tokio::select! {
          result = &mut attempt => break 'handshake (result, url),
          () = &mut deadline => {
            return Err(OperationError::new(
              ErrorKind::Timeout, format!(
                "WebSocket connection attempt timed out after {}s.",
                self.config.request_timeout.as_secs_f64()
              ),
            ).into());
          }
          command = cmd_rx.recv() => {
            if let Some(outcome) = self.handle_connecting_command(command) {
              return Ok(outcome);
            }
            if profile != self.security.security_profile
              || !self.matches_basic_auth_password(password.as_deref()) {
              // Only the original handshake may roll back. Reusing its
              // fallback could send a new password over plaintext or
              // undo a later profile change.
              if let Some(plan) = &mut plan {
                plan.fallback_security_profile = SecurityProfileFallback::None;
              }
              self.publish_state();
              break;
            }
          }
        }
      }
    };
    let (stream, response) = result.inspect_err(|error| {
      if let Some(error) = error.downcast_ref::<WsError>() {
        self.record_secure_connection_failure(error);
      }
    })?;
    let connection = self.finish_connection(stream, &response)?;
    self.last_connected_url = Some(url);
    Ok(OfflineOutcome::Connect(connection))
  }

  /// Builds an attempt using the current credentials and transport settings.
  fn connection_attempt(
    &self,
    url: &url::Url,
  ) -> Result<impl Future<Output = Result<(WsStream, Response)>> + use<>> {
    self.validate_connection_security(url)?;
    let mut request = url.as_str().into_client_request()?;
    request.headers_mut().insert(
      SEC_WEBSOCKET_PROTOCOL,
      HeaderValue::from_str(self.config.protocol.subprotocol())?,
    );
    if let Some(header) = self.basic_auth_header()? {
      request.headers_mut().insert(AUTHORIZATION, header);
    }

    self.log(
      LogLevel::Info,
      format!(
        "Connecting to {} with subprotocol {} ...",
        redact_url_secrets(url.as_str()),
        self.config.protocol.subprotocol()
      ),
    );
    let transport = self.websocket_transport(request.uri());
    Ok(async move {
      let stream = transport.await?;
      Ok(
        client_async_with_config(request, stream, Some(websocket_config()))
          .await?,
      )
    })
  }

  /// Handles input during connection setup without restarting its deadline.
  fn handle_connecting_command(
    &mut self,
    command: Option<EngineMessage>,
  ) -> Option<OfflineOutcome> {
    let (command, operation) = match command {
      Some(EngineMessage::Command(command, submission)) => {
        (command, submission.map(Submission::accept))
      }
      Some(EngineMessage::HeartbeatTick) => return None,
      Some(EngineMessage::Shutdown) | None => {
        return Some(OfflineOutcome::Exit);
      }
    };
    match command {
      Command::Connect(_) => {
        if let Some(operation) = operation {
          operation.fail(
            ErrorKind::Unavailable,
            "A connection attempt is already in progress.",
          );
        }
        self.log(
          LogLevel::Warn,
          "Connection already in progress. Use `disconnect` to cancel it.",
        );
      }
      Command::Disconnect => {
        self.log(LogLevel::Info, "Connection attempt canceled.");
        self.emit_snapshot();
        if let Some(operation) = &operation {
          self.acknowledge_disconnect(operation);
        }
        return Some(
          operation.map_or(OfflineOutcome::Continue, OfflineOutcome::Canceled),
        );
      }
      command => {
        if let Err(error) = self.dispatch_common(command, false, operation) {
          self.log(LogLevel::Error, format!("Command failed: {error}"));
        }
      }
    }
    None
  }

  /// Validates the handshake and initializes the connected simulator state.
  fn finish_connection(
    &mut self,
    stream: WsStream,
    response: &Response,
  ) -> Result<Connection> {
    let subprotocol = self.config.protocol.subprotocol();
    validate_websocket_response(subprotocol, response.headers())?;
    self.begin_session()?;
    Ok(Box::new(stream))
  }

  /// Restores service and schedules the first reports after a valid handshake.
  fn begin_session(&mut self) -> Result<()> {
    let subprotocol = self.config.protocol.subprotocol();
    let offline = self
      .disconnected_at
      .take()
      .map_or(Duration::ZERO, |start| start.elapsed());
    self.connected = true;
    self.activate_csms_root();
    self.pending = None;
    self.queue.clear();
    self.queued_status_count = 0;
    self.queued_charging_changes = 0;
    self.incoming_message_ids.clear();
    self.log(
      LogLevel::Info,
      format!("Connected. Negotiated WebSocket subprotocol: {subprotocol}"),
    );

    self.reconcile_reconnected_statuses();
    if self.should_enqueue_boot_on_connect()? {
      self.queue_boot_with_registration_state()?;
    }
    if self.post_boot_ocpp_requests_allowed() {
      self.log(
        LogLevel::Info,
        "Skipping BootNotification on reconnect; boot payload is unchanged.",
      );
      self.enqueue_unreported_statuses(offline)?;
      self.enqueue_pending_security_event_notifications();
    } else if let Some(remaining) = self.boot_retry_remaining() {
      self.log_boot_retry_wait(remaining);
    }
    self.emit_snapshot();
    Ok(())
  }

  /// Checks retry timing, prior acceptance, and changes to the boot payload.
  fn should_enqueue_boot_on_connect(&self) -> Result<bool> {
    if self.boot_retry_remaining().is_some() {
      return Ok(false);
    }
    if self.boot_registration_status != BootRegistrationStatus::Accepted {
      return Ok(true);
    }
    self.boot_notification_changed()
  }

  /// Tries to flush a close frame and reports an interrupt by disconnect.
  async fn close_connection(&mut self, write: &mut impl WsMessageSink) -> bool {
    self
      .send_ws_message(write, Message::Close(None))
      .await
      .is_err_and(|error| error.is::<DisconnectRequested>())
  }

  /// Unwinds queued transaction changes before interrupting their receipts.
  fn take_interrupted_calls(&mut self) -> VecDeque<PendingOperation> {
    // Both shutdown and ordinary disconnection remove online service
    // restrictions before rollback and publication of the local state.
    self.connected = false;
    self.set_service_suspended(false);
    self.retain_unsent_releases();
    self.unsent_stop_outcomes.clear();
    self.waiting_status_triggers = types::WaitingStatusTriggers::default();
    for id in std::mem::take(&mut self.unsent_status_triggers).into_keys() {
      self.resume_after_trigger(id, None);
    }
    let mut interrupted = self.unwind_queued_calls();
    if let Some(pending) = self.pending.take() {
      self.interrupt_transaction_call(&pending.call.context);
      if let Some(operation) = pending.call.operation {
        interrupted.push_front(operation);
      }
    }
    if self.boot_registration_status == BootRegistrationStatus::AwaitingResponse
    {
      self.clear_boot_attempt();
    }
    interrupted
  }

  /// Rolls back unsubmitted work and preserves accepted commitments in
  /// queue order. The in-flight call still owns any uncertain outcome.
  fn unwind_queued_calls(&mut self) -> VecDeque<PendingOperation> {
    let calls = std::mem::take(&mut self.queue);
    self.queued_status_count = 0;
    self.queued_charging_changes = 0;
    // Bulk rollback can end many sessions. Filter their retained work
    // once after all outcomes are known, instead of once per start.
    let mut retained = VecDeque::new();
    let mut earlier = std::mem::take(&mut self.retained_calls).into_calls();
    let mut interrupted = VecDeque::new();
    // An accepted end owns its provisional status and unwritten
    // predecessors. Other 1.6 attempts cannot roll that status back.
    let stopping: BTreeSet<_> = calls
      .iter()
      .filter(|call| call.committed_stop)
      .filter_map(|call| call.context.stop_target())
      .collect();
    // Keep the pending call visible during rollback. A queued duplicate
    // cannot undo an earlier stop that may already have reached the CSMS.
    let mut before_stop = false;
    for mut call in calls.into_iter().rev() {
      // Interrupt the receipt once. Replaying the same sample still
      // belongs to its original operation, even after a refused write.
      if let Some(operation) = call.operation.take() {
        interrupted.push_front(operation);
      }
      before_stop |= call.committed_stop;
      let ending = call
        .context
        .transaction_target()
        .is_some_and(|target| stopping.contains(&target));
      if !ending {
        self.rollback_unsent_stop(&call.context);
      }
      match call.context {
        // An accepted remote start commits its first event, whether
        // the CSMS created the session or adopted a queued local start.
        PendingContext::StartTxV1_6 {
          connector,
          local_tx_id,
        }
        | PendingContext::TxEvent {
          connector,
          local_tx_id,
          event_type: TxEventType::Started,
          ..
        } if !ending && !self.owes_remote_start(connector, local_tx_id) => {
          if let Err(error) = self.rollback_unsent_start(connector, local_tx_id)
          {
            self.log(
              LogLevel::Error,
              format!("Failed to roll back unsent start: {error}"),
            );
          }
          continue;
        }
        PendingContext::TxEvent { event_type, .. } => {
          if !ending && event_type == TxEventType::Ended {
            continue;
          }
          // E11.FR.07 applies to every transaction event still queued.
          // A previous connection's trigger cannot bypass registration.
          call.triggered_by_csms = false;
          call.payload["offline"] = true.into();
        }
        PendingContext::CompletedTxEvent { .. } => {}
        PendingContext::MeterValues { .. } if ending => {}
        PendingContext::StopTxV1_6 { .. } if call.committed_stop => {}
        // Keep the position of an admitted report, never its old wire
        // value. Reconciliation decides which occurrences still apply.
        PendingContext::StatusNotification { .. } if before_stop => {
          call.payload = Value::Null;
        }
        _ => continue,
      }
      retained.push_front(call);
    }
    // A second outage can interrupt registration before the earlier
    // prefix was admitted. Newer transitions must follow that prefix.
    earlier.append(&mut retained);
    // Cancel only dependencies of starts rolled back above. Frozen
    // events no longer depend on a connector's current transaction.
    earlier.retain(|call| {
      call
        .context
        .transaction_target()
        .is_none_or(|(id, local_tx_id)| {
          self.transaction_mut(id, local_tx_id).is_ok()
        })
    });
    self.retained_calls.replace(earlier);
    interrupted
  }

  /// Marks simulator as disconnected, clears pending queue, and logs reason.
  fn handle_disconnect(&mut self, message: &str) {
    self.security.active_csms_root = None;
    // A planned security reconnect takes its fallback before closing.
    // Any remaining plan belongs to the connection that just ended.
    self.security.pending_reconnect = None;
    self.reset_inflight_security_event_notifications();
    let interrupted = self.take_interrupted_calls();
    // Rollback and removal of temporary service restrictions establish
    // the starting point for offline changes, in occurrence order.
    for id in 1..=self.config.connectors {
      self.remember_status(id, self.connectors[&id].status());
      self
        .recover_charging_changes(id)
        .expect("retained connector");
    }
    self.disconnected_at = Some(Instant::now());
    self.log(LogLevel::Warn, message);
    self.emit_snapshot();
    for operation in interrupted {
      operation.fail(ErrorKind::Interrupted, "The connection closed.");
    }
  }

  /// Schedules the next write or disconnects on a write failure.
  async fn send_next_or_disconnect(
    &mut self,
    write: &mut impl WsMessageSink,
  ) -> Option<NextSend> {
    let (index, error) = match self.try_send_next(write).await {
      Ok(next) => return Some(next),
      Err(error) => error,
    };
    // Preserve the write error for this receipt. Disconnect recovery
    // publishes the final state before waking any interrupted callers.
    let failed = match &mut self.pending {
      Some(pending) => &mut pending.call,
      None => &mut self.queue[index],
    };
    let operation = failed.operation.take();
    if error.is::<DisconnectRequested>() {
      self.record_disconnect_interrupt();
      self.handle_disconnect("Disconnected.");
    } else {
      self.observe_fault(events::RuntimeFault::WriteFailed);
      self.log(LogLevel::Error, format!("Send failed: {error}"));
      self.handle_disconnect("Connection lost while sending.");
    }
    if let Some(operation) = operation {
      let kind = error
        .downcast_ref::<OperationError>()
        .map_or(ErrorKind::Interrupted, OperationError::kind);
      operation.fail(kind, "Could not finish writing the OCPP request.");
    }
    None
  }

  /// Gives waiting calls the next slots before new input can overtake them.
  fn admit_waiting_calls(&mut self) {
    if self.post_boot_ocpp_requests_allowed() {
      self.restore_retained_calls(0);
      self.enqueue_deferred_status_notifications();
    }
  }

  /// Sends the first eligible CALL when no request is pending. On failure,
  /// returns its queue index so a refused write fails the correct receipt.
  async fn try_send_next(
    &mut self,
    write: &mut impl WsMessageSink,
  ) -> Result<NextSend, (usize, anyhow::Error)> {
    // Resolve the previous input before the next report or inbound CALL.
    self.update_status_pressure();
    let previous_depth = self.queue.len();
    self.admit_waiting_calls();
    // Authorization failure or cancellation can free space without a
    // write. Only wake capacity waiters here: a failed notification
    // must not immediately retry itself on every idle loop iteration.
    if self.security.notifications_deferred
      && self.has_outbound_queue_capacity(1)
    {
      self.enqueue_pending_security_event_notifications();
    }
    // Deferred calls can enter the queue even when no write can proceed.
    if self.queue.len() != previous_depth {
      self.publish_state();
    }
    if self.pending.is_some() {
      return Ok(NextSend::OnEvent);
    }
    let Some((index, mut call)) = self.take_next_call() else {
      return Ok(NextSend::OnEvent);
    };
    if self.superseded_release_correction(&call) {
      self.admit_waiting_calls();
      self.emit_runtime_state();
      return Ok(NextSend::Immediate);
    }
    if let Err(error) = self.prepare_transaction_write(&mut call) {
      self.admit_waiting_calls();
      self.emit_runtime_state();
      if let Some(operation) = &call.operation {
        operation.fail(ErrorKind::Interrupted, error.to_string());
      }
      self.log(
        LogLevel::Warn,
        format!("Discarded queued {}: {error}", call.action),
      );
      return Ok(NextSend::Immediate);
    }
    self
      .send_call_frame(write, index, call)
      .await
      .map_err(|error| (index, error))?;
    self.admit_waiting_calls();
    self.enqueue_pending_security_event_notifications();
    self.emit_runtime_state();
    let pending = self.pending.as_ref().expect("recorded the sent call");
    self.observe_outgoing_call(&pending.message_id, &pending.call);
    if let Some(operation) = &pending.call.operation {
      operation.sent(&pending.call.action, &pending.message_id);
    }
    Ok(NextSend::OnEvent)
  }

  /// Bypasses scheduling in tests while sampling the actual submitted call.
  #[cfg(test)]
  fn begin_call_write(&mut self, message_id: String) {
    let mut call = self.remove_queued_call(0).expect("queued CALL");
    self
      .prepare_transaction_write(&mut call)
      .expect("valid CALL");
    self.record_submitted_call(call, message_id);
  }

  /// Records a possible transmission before the next suspension point.
  fn begin_call_write_at(&mut self, index: usize, message_id: String) {
    let call = self.remove_queued_call(index).expect("selected CALL");
    self.record_submitted_call(call, message_id);
  }

  /// Commits the prepared sample and starts tracking the pending request.
  fn record_submitted_call(&mut self, call: QueuedCall, message_id: String) {
    self.record_transaction_write(&call.context);
    if let Some(operation) = &call.operation {
      let transaction_uid = match call.context {
        PendingContext::TxEvent { connector, .. } => {
          self.active_transaction_uid(connector)
        }
        _ => None,
      };
      operation.begin_write(&message_id, transaction_uid);
    }
    if let PendingContext::StatusNotification {
      connector,
      ref report,
      source,
    } = call.context
    {
      if self.unwritten_statuses.get(&connector) == Some(&report.sequence) {
        self.unwritten_statuses.remove(&connector);
      }
      self.record_status_write(connector, report, source);
      if call.triggered_by_csms {
        let triggers = self
          .unsent_status_triggers
          .get_mut(&connector)
          .expect("accepted status trigger");
        triggers.progress = types::TriggerProgress::Queued;
        triggers.count -= 1;
        if triggers.count == 0 {
          self.unsent_status_triggers.remove(&connector);
        } else {
          self.waiting_status_triggers.resume(connector);
        }
        self.resume_after_trigger(connector, Some(report.status));
      }
    }
    self.pending = Some(PendingCall {
      message_id,
      sent_at: Instant::now(),
      call,
    });
  }

  /// Checks whether the next event for this session must report an
  /// accepted remote start (F01.FR.19, F01.FR.25 and F02.FR.21).
  fn owes_remote_start(&self, connector: u16, local_tx_id: u64) -> bool {
    self
      .connectors
      .get(&connector)
      .and_then(|state| state.transaction.as_ref())
      .is_some_and(|tx| tx.local_id == local_tx_id && tx.remote_start_queued())
  }

  /// Allows CSMS-triggered reports during Pending without releasing local work.
  fn queued_call_allowed(&self, call: &QueuedCall) -> bool {
    // A captured sample belongs to its original transaction. A connector
    // trigger can also depend on a start queued after the trigger itself.
    if let PendingContext::MeterValues {
      connector,
      local_tx_id: Some(id),
    } = call.context
      && self.connectors[&connector]
        .transaction
        .as_ref()
        .is_some_and(|tx| {
          tx.local_id == id
            && tx.v1_6_transaction_id == TransactionIdV1_6::Pending
        })
    {
      return false;
    }
    if let PendingContext::TriggeredMeterValues { connector } = call.context
      && self
        .v1_6_meter_transaction(connector)
        .is_some_and(|tx| tx.v1_6_transaction_id == TransactionIdV1_6::Pending)
    {
      return false;
    }
    // A trigger during Pending or a state change during recovery can
    // pass ordinary traffic. The next event must still carry an accepted
    // remote start ID, even if its call awaits a free slot (F01.FR.25).
    if (call.context.is_charging_change()
      || (self.boot_registration_status == BootRegistrationStatus::Pending
        && call.triggered_by_csms))
      && let PendingContext::TxEvent {
        connector,
        local_tx_id,
        event_type: TxEventType::Updated,
        ..
      } = call.context
      && self.owes_remote_start(connector, local_tx_id)
    {
      return false;
    }
    self.post_boot_ocpp_requests_allowed()
      || call.action == OutgoingAction::BootNotification.as_str()
      || (self.boot_registration_status == BootRegistrationStatus::Pending
        && call.triggered_by_csms)
  }

  /// Checks the pending request timeout and clears stale pending state.
  fn check_pending_timeout(&mut self) {
    let Some(pending) = self.pending.take_if(|pending| {
      pending.sent_at.elapsed() >= self.config.request_timeout
    }) else {
      return;
    };

    self.observe_timeout(&pending);
    let action = &pending.call.action;
    let message_id = &pending.message_id;

    self.log(
      LogLevel::Warn,
      format!(
        "Timed out waiting for response to {action} (messageId={message_id})."
      ),
    );
    let _ = self.with_response_origin(pending.call.operation_id, |engine| {
      engine.handle_pending_failure_context(
        &pending.call.context,
        types::StopState::Uncertain,
      )
    });
    self.emit_runtime_state();
    if let Some(operation) = pending.call.operation {
      operation
        .fail(ErrorKind::Timeout, "Timed out awaiting the OCPP response.");
    }
  }

  /// Restores local state for pending calls that failed before a valid response.
  fn handle_pending_failure_context(
    &mut self,
    context: &PendingContext,
    stop_outcome: types::StopState,
  ) -> Result<()> {
    let result = match context {
      PendingContext::Boot => {
        self.fail_boot_registration();
        Ok(())
      }
      PendingContext::StartTxV1_6 {
        connector,
        local_tx_id,
      }
      | PendingContext::TxEvent {
        connector,
        local_tx_id,
        event_type: TxEventType::Started,
        ..
      } => self.cancel_start_and_report(*connector, *local_tx_id),
      PendingContext::StopTxV1_6 { connector, .. }
      | PendingContext::TxEvent {
        connector,
        event_type: TxEventType::Ended,
        ..
      } => {
        let changes = self.fail_stop(context, stop_outcome);
        self.recover_charging_changes(*connector)?;
        self
          .report_transaction_status(*connector, changes)
          .map(|seq| {
            self.unsent_stop_outcomes.insert(*connector, seq);
          })
      }
      PendingContext::TxEvent { .. }
      | PendingContext::CompletedTxEvent { .. }
      | PendingContext::Heartbeat
      | PendingContext::DataTransfer
      | PendingContext::DiagnosticsStatusNotification
      | PendingContext::FirmwareStatusNotification
      | PendingContext::LogStatusNotification
      | PendingContext::SignCertificate { .. }
      | PendingContext::SignedFirmwareStatusNotification
      | PendingContext::Authorize { .. }
      | PendingContext::RemoteStartAuthorizeV1_6 { .. }
      | PendingContext::StatusNotification { .. }
      | PendingContext::TriggeredStatus { .. }
      | PendingContext::TriggeredMeterValues { .. }
      | PendingContext::MeterValues { .. } => Ok(()),
      PendingContext::SecurityEventNotification { event_id } => {
        self.retry_security_event_notification(*event_id);
        Ok(())
      }
    };
    if let Err(error) = &result {
      self.log(
        LogLevel::Error,
        format!("Failed to apply pending response rollback: {error}"),
      );
    }
    result
  }
}

mod incoming;
mod payloads;
mod redaction;
mod workflow;

#[cfg(test)]
mod tests;
