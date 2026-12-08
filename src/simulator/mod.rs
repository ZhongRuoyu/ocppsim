use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{Sink, SinkExt, StreamExt};
use http::HeaderValue;
use http::header::{AUTHORIZATION, SEC_WEBSOCKET_PROTOCOL};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tokio::time::MissedTickBehavior;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::client::Response;
use tokio_tungstenite::tungstenite::protocol::{Message, WebSocketConfig};
use tokio_tungstenite::{
  MaybeTlsStream, WebSocketStream, connect_async_tls_with_config,
};
use url::Url;

use crate::metering::MeterReadings;
use crate::ocpp::{
  BootReason, CertificateType, ChargingRateUnit, ConfigurationKey,
  ExtendedTriggerMessage_V1_6, IdTokenType, IncomingAction_V1_6,
  IncomingAction_V2_X, OcppErrorCode, OcppFrame, OcppVersion, OutgoingAction,
  ReadingContext, ResponseStatus, StatusNotificationErrorCode, StopReason,
  TransactionTriggerReason, TriggerMessage_V1_6, TriggerMessage_V2_X,
  VariableAttributeType, build_call, build_call_error, build_call_result,
  build_call_result_error, parse_frame, validate_boot_notification_fields,
  validate_data_transfer_fields, validate_outbound_id_token,
};
use crate::sensitive::redact_url_secrets;

mod security;
mod support;
mod types;

pub(in crate::simulator) use redaction::{
  sanitized_trace_details, sanitized_trace_frame, sanitized_trace_frame_text,
  sanitized_trace_payload,
};
pub(in crate::simulator) use support::{
  REDACTED_SENSITIVE_VALUE, authorize_status, default_configuration_entries,
  map_stop_reason_v1_6, map_stop_reason_v2_x, now_timestamp,
  optional_u16_field, required_i64_field, required_string_field,
  required_u16_field, required_u64_field, validate_negotiated_subprotocol,
};
pub(in crate::simulator) use types::{
  BootRegistrationStatus, ConfigurationEntry, ConfigurationOrigin,
  ConnectorState, ConnectorStatus, HeartbeatTask, PendingCall, PendingContext,
  QueuedCall, SecurityProfileFallback, SecurityState, Simulator,
  TransactionEventRequest, TransactionState, TxEventType, normalize_identifier,
};
pub use types::{
  ConfigurationSnapshot, ConnectorSnapshot, SimulatorCommand, SimulatorConfig,
  SimulatorConnectionConfig, SimulatorRuntimeState, SimulatorSnapshot, UiEvent,
  UiLogLevel,
};

type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;
type WsWrite = SplitSink<WsStream, Message>;
type WsRead = SplitStream<WsStream>;

const MAX_WEBSOCKET_MESSAGE_BYTES: usize = 1024 * 1024;
const MAX_INBOUND_MESSAGE_IDS: usize = 100_000;
const DEFAULT_BOOT_RETRY_INTERVAL: Duration = Duration::from_secs(1);
// Preserve the full OCPP signed 32-bit interval range without overflowing timers.
const MAX_BOOT_RETRY_INTERVAL: Duration = Duration::from_secs(0x7fff_ffff);

#[derive(PartialEq, Eq)]
struct BootRegistrationScope {
  ws_url: Option<String>,
  cp_id: Option<String>,
  append_cp_id: bool,
  protocol: OcppVersion,
  security_profile: Option<u8>,
  basic_auth_password: Option<String>,
  ca_cert_path: Option<PathBuf>,
  client_cert_path: Option<PathBuf>,
  client_key_path: Option<PathBuf>,
}

pub(in crate::simulator) trait WsMessageSink:
  Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin
{
}

impl<T> WsMessageSink for T where
  T: Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin
{
}

fn websocket_config() -> WebSocketConfig {
  WebSocketConfig::default().max_message_size(Some(MAX_WEBSOCKET_MESSAGE_BYTES))
}

/// Wakes stalled writes while keeping disconnects in command order.
#[derive(Clone)]
pub(crate) struct CommandSender {
  commands: UnboundedSender<SimulatorCommand>,
  disconnects: tokio::sync::watch::Sender<u64>,
}

impl CommandSender {
  pub(crate) fn channel() -> (Self, UnboundedReceiver<SimulatorCommand>) {
    let (commands, receiver) = tokio::sync::mpsc::unbounded_channel();
    let (disconnects, _) = tokio::sync::watch::channel(0);
    (
      Self {
        commands,
        disconnects,
      },
      receiver,
    )
  }

  pub(crate) fn send(
    &self,
    command: SimulatorCommand,
  ) -> Result<(), tokio::sync::mpsc::error::SendError<SimulatorCommand>> {
    if matches!(command, SimulatorCommand::Disconnect) {
      self
        .disconnects
        .send_modify(|count| *count = count.wrapping_add(1));
    }
    self.commands.send(command)
  }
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

/// Runs the simulator event loop and bridges UI commands, WS I/O, and state.
pub async fn run_simulator(
  config: SimulatorConfig,
  mut cmd_rx: UnboundedReceiver<SimulatorCommand>,
  ui_tx: UnboundedSender<UiEvent>,
  control: CommandSender,
) {
  let mut simulator = Simulator::new(config, ui_tx, control.commands);
  simulator.interrupt_write = Some(control.disconnects.subscribe());
  initialize_simulator_runtime(&mut simulator);

  let mut connection: Option<Connection> = None;
  let mut timeout_tick = tokio::time::interval(Duration::from_millis(200));
  timeout_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

  'outer: loop {
    if connection.is_some() {
      if !handle_connected_loop_step(
        &mut simulator,
        &mut cmd_rx,
        &mut timeout_tick,
        &mut connection,
      )
      .await
      {
        break 'outer;
      }
    } else if !handle_offline_loop_step(
      &mut simulator,
      &mut cmd_rx,
      &mut connection,
    )
    .await
    {
      break 'outer;
    }
  }

  simulator.stop_heartbeat();
}

async fn handle_connected_loop_step(
  simulator: &mut Simulator,
  cmd_rx: &mut UnboundedReceiver<SimulatorCommand>,
  timeout_tick: &mut tokio::time::Interval,
  connection: &mut Option<Connection>,
) -> bool {
  let Some(mut io) = connection.take() else {
    return true;
  };
  if let Err(error) = simulator.try_send_next(&mut io.write).await {
    if error.is::<DisconnectRequested>() {
      simulator.security.pending_reconnect = None;
      simulator.handle_disconnect("Disconnected.");
    } else {
      simulator.log(UiLogLevel::Error, format!("Send failed: {error}"));
      simulator.handle_disconnect("Connection lost while sending.");
    }
    return true;
  }

  let mut outcome = CommandOutcome::Continue;
  let mut disconnected = false;

  tokio::select! {
    _ = timeout_tick.tick() => {
      simulator.check_pending_timeout();
      simulator.check_boot_retry();
    }
    maybe_command = cmd_rx.recv() => {
      handle_connected_command_result(
        simulator,
        maybe_command,
        &mut io.write,
        &mut outcome,
      ).await;
    }
    message = io.read.next() => {
      disconnected = handle_connected_ws_message(
        simulator,
        message,
        &mut io.write,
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
    CommandOutcome::Disconnect => {
      simulator.handle_disconnect("Disconnected.");
      true
    }
    CommandOutcome::Reconnect => {
      if !disconnected {
        match reconnect_after_security_change(simulator, &mut io, cmd_rx).await
        {
          OfflineOutcome::Connect(new_connection) => {
            *connection = Some(new_connection);
          }
          OfflineOutcome::Continue => {}
          OfflineOutcome::Exit => return false,
        }
      }
      true
    }
    CommandOutcome::Exit => false,
  }
}

async fn handle_connected_command_result(
  simulator: &mut Simulator,
  maybe_command: Option<SimulatorCommand>,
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
          simulator.log(UiLogLevel::Error, format!("Command failed: {error}"));
        }
      }
    }
    None => {
      *outcome = CommandOutcome::Exit;
    }
  }
}

async fn handle_connected_ws_message(
  simulator: &mut Simulator,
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
          simulator.security.pending_reconnect = None;
        } else {
          simulator
            .log(UiLogLevel::Error, format!("Connection error: {error}"));
        }
        true
      }
    },
    Some(Err(error)) => {
      simulator
        .log(UiLogLevel::Error, format!("WebSocket read error: {error}"));
      true
    }
    None => {
      simulator.log(UiLogLevel::Warn, "CSMS closed the WebSocket connection.");
      true
    }
  }
}

fn initialize_simulator_runtime(simulator: &mut Simulator) {
  simulator.log_config_warnings();
  simulator.log(
    UiLogLevel::Info,
    "OCPP framing follows CALL/CALLRESULT/CALLERROR arrays from OCPP-J.",
  );
  simulator.log(
    UiLogLevel::Info,
    format!(
      "Configured WebSocket subprotocol: {}",
      simulator.config.protocol.subprotocol()
    ),
  );
  if simulator.config.strict {
    simulator.log(
      UiLogLevel::Info,
      "Strict inbound schema validation is enabled.",
    );
  }
  simulator.emit_snapshot();

  if let Some(seconds) = simulator.config.heartbeat_seconds {
    simulator.start_heartbeat(seconds);
  }
}

async fn handle_offline_loop_step(
  simulator: &mut Simulator,
  cmd_rx: &mut UnboundedReceiver<SimulatorCommand>,
  connection: &mut Option<Connection>,
) -> bool {
  match cmd_rx.recv().await {
    Some(command) => {
      match simulator.handle_offline_command(command, cmd_rx).await {
        Ok(OfflineOutcome::Continue) => true,
        Ok(OfflineOutcome::Connect(new_connection)) => {
          *connection = Some(new_connection);
          true
        }
        Ok(OfflineOutcome::Exit) => false,
        Err(error) => {
          simulator.log(UiLogLevel::Error, format!("Command failed: {error}"));
          true
        }
      }
    }
    None => false,
  }
}

#[derive(Debug)]
struct Connection {
  write: WsWrite,
  read: WsRead,
}

#[derive(Debug)]
enum OfflineOutcome {
  Continue,
  Connect(Connection),
  Exit,
}

#[derive(Debug)]
enum CommandOutcome {
  Continue,
  Disconnect,
  Reconnect,
  Exit,
}

async fn reconnect_after_security_change(
  simulator: &mut Simulator,
  connection: &mut Connection,
  cmd_rx: &mut UnboundedReceiver<SimulatorCommand>,
) -> OfflineOutcome {
  let Some(plan) = simulator.security.pending_reconnect.take() else {
    return OfflineOutcome::Continue;
  };
  simulator.emit_runtime_state();
  if simulator.close_connection(&mut connection.write).await {
    simulator.handle_disconnect("Disconnected.");
    return OfflineOutcome::Continue;
  }
  simulator.handle_disconnect("Reconnecting after security parameter change.");

  match simulator.connect(cmd_rx).await {
    Ok(outcome) => outcome,
    Err(error) => {
      simulator.log(
        UiLogLevel::Error,
        format!("Reconnect after security parameter change failed: {error}"),
      );
      if let SecurityProfileFallback::Restore { profile, origin } =
        plan.fallback_security_profile
      {
        simulator.security.security_profile = profile;
        simulator.config.security_profile = profile;
        simulator.update_configuration_value(
          ConfigurationKey::SecurityProfile,
          &profile.unwrap_or(0).to_string(),
          origin,
        );
        simulator.log(
          UiLogLevel::Warn,
          "Falling back to the previous security profile.",
        );
        match simulator.connect(cmd_rx).await {
          Ok(outcome) => outcome,
          Err(error) => {
            simulator.log(
              UiLogLevel::Error,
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

impl Simulator {
  /// Builds an initialized simulator state with default connector entries.
  fn new(
    config: SimulatorConfig,
    ui_tx: UnboundedSender<UiEvent>,
    self_cmd_tx: UnboundedSender<SimulatorCommand>,
  ) -> Self {
    let configuration = default_configuration_entries(&config);
    let mut connectors = BTreeMap::new();
    for connector in 1..=config.connectors {
      connectors.insert(
        connector,
        ConnectorState {
          status: ConnectorStatus::Available,
          meter_values: MeterReadings::default(),
          offered_limit: None,
          scheduled_availability: None,
          transaction: None,
        },
      );
    }
    let security = SecurityState::new(&config, &configuration);

    Self {
      config,
      ui_tx,
      self_cmd_tx,
      interrupt_write: None,
      handled_disconnects: 0,
      incoming_request_validators: BTreeMap::new(),
      incoming_response_validators: BTreeMap::new(),
      incoming_message_ids: BTreeSet::new(),
      connectors,
      configuration,
      reservations: BTreeMap::new(),
      charging_profiles: BTreeMap::new(),
      security,
      local_auth_list_version: 0,
      queue: VecDeque::new(),
      pending: None,
      next_message_id: 1,
      next_tx_id: 1,
      last_boot_notification_payload: None,
      heartbeat: None,
      connected: false,
      boot_registration_status: BootRegistrationStatus::Accepted,
      boot_retry_after: None,
    }
  }

  /// Handles a command while disconnected from the CSMS.
  async fn handle_offline_command(
    &mut self,
    command: SimulatorCommand,
    cmd_rx: &mut UnboundedReceiver<SimulatorCommand>,
  ) -> Result<OfflineOutcome> {
    match command {
      SimulatorCommand::Connect { config } => {
        if let Some(config) = config {
          if let Some(reason) = self.transaction_conflict(&config) {
            self.log(UiLogLevel::Warn, reason);
            return Ok(OfflineOutcome::Continue);
          }
          self.apply_connection_config(*config);
        }
        if !self.has_connection_target() {
          self.log(
            UiLogLevel::Warn,
            "No connection target configured. Use `connect <profile>` or \
            `connect <ws-url> <cp-id>`.",
          );
          return Ok(OfflineOutcome::Continue);
        }
        self.connect(cmd_rx).await
      }
      SimulatorCommand::Disconnect => {
        self.handled_disconnects = self.handled_disconnects.wrapping_add(1);
        self.log(UiLogLevel::Warn, "Already disconnected.");
        Ok(OfflineOutcome::Continue)
      }
      SimulatorCommand::Shutdown => Ok(OfflineOutcome::Exit),
      other => {
        self.handle_common_command(other, false)?;
        Ok(OfflineOutcome::Continue)
      }
    }
  }

  /// Handles a command while connected, including connection-only commands.
  async fn handle_connected_command(
    &mut self,
    command: SimulatorCommand,
    write: &mut impl WsMessageSink,
  ) -> Result<CommandOutcome> {
    match command {
      SimulatorCommand::Connect { .. } => {
        self.log(UiLogLevel::Warn, "Already connected.");
        Ok(CommandOutcome::Continue)
      }
      SimulatorCommand::Disconnect => {
        self.close_connection(write).await;
        self.handled_disconnects = self.handled_disconnects.wrapping_add(1);
        Ok(CommandOutcome::Disconnect)
      }
      SimulatorCommand::Shutdown => {
        self.close_connection(write).await;
        Ok(CommandOutcome::Exit)
      }
      other => {
        self.handle_common_command(other, true)?;
        Ok(if self.security.pending_reconnect.is_some() {
          CommandOutcome::Reconnect
        } else {
          CommandOutcome::Continue
        })
      }
    }
  }

  fn enqueue_boot_with_registration_state(&mut self) -> Result<()> {
    if self.boot_request_pending_or_queued() {
      let message = "A BootNotification is already outstanding.";
      self.log(UiLogLevel::Warn, message);
      return Ok(());
    }
    if let Some(remaining) = self.boot_retry_remaining() {
      self.log_boot_retry_wait(remaining);
      return Ok(());
    }
    self.ensure_outbound_queue_capacity(
      OutgoingAction::BootNotification.as_str(),
    )?;
    self.queue_boot_with_registration_state()
  }

  fn queue_boot_with_registration_state(&mut self) -> Result<()> {
    if self.enqueue_boot_notification()? {
      self.boot_registration_status = BootRegistrationStatus::AwaitingResponse;
      self.boot_retry_after = None;
    }
    Ok(())
  }

  fn registration_needs_retry(&self) -> bool {
    matches!(
      self.boot_registration_status,
      BootRegistrationStatus::Pending
        | BootRegistrationStatus::Rejected
        | BootRegistrationStatus::Failed
    )
  }

  fn boot_retry_remaining(&self) -> Option<Duration> {
    self
      .boot_retry_after
      .and_then(|retry_after| {
        retry_after.checked_duration_since(Instant::now())
      })
      .filter(|remaining| !remaining.is_zero())
  }

  fn log_boot_retry_wait(&mut self, remaining: Duration) {
    self.log(
      UiLogLevel::Warn,
      format!(
        "BootNotification retry interval has not expired; retry in {}s.",
        remaining.as_secs().max(1)
      ),
    );
  }

  fn boot_request_pending_or_queued(&self) -> bool {
    self.pending.as_ref().is_some_and(|pending| {
      pending.call.action == OutgoingAction::BootNotification.as_str()
    }) || self
      .queue
      .iter()
      .any(|queued| queued.action == OutgoingAction::BootNotification.as_str())
  }

  fn check_boot_retry(&mut self) {
    if !self.connected
      || !self.registration_needs_retry()
      || self.boot_retry_remaining().is_some()
      || self.boot_request_pending_or_queued()
    {
      return;
    }

    self.log(
      UiLogLevel::Info,
      "BootNotification retry interval expired; retrying.",
    );
    if let Err(error) = self.queue_boot_with_registration_state() {
      self.log(
        UiLogLevel::Error,
        format!("BootNotification failed: {error}"),
      );
    }
  }

  pub(in crate::simulator) fn post_boot_ocpp_requests_allowed(&self) -> bool {
    self.boot_registration_status == BootRegistrationStatus::Accepted
  }

  fn ensure_post_boot_ocpp_requests_allowed(&mut self, action: &str) -> bool {
    if self.post_boot_ocpp_requests_allowed() {
      return true;
    }
    self.log(
      UiLogLevel::Warn,
      format!("BootNotification is not Accepted; not sending {action}."),
    );
    false
  }

  fn ensure_connected_for_command(
    &mut self,
    is_connected: bool,
    action: &str,
  ) -> bool {
    if is_connected {
      return true;
    }
    self.log(
      UiLogLevel::Warn,
      format!("Not connected. Connect first to send {action}."),
    );
    false
  }

  fn ensure_can_send_ocpp_command(
    &mut self,
    is_connected: bool,
    action: &str,
  ) -> bool {
    self.ensure_connected_for_command(is_connected, action)
      && self.ensure_post_boot_ocpp_requests_allowed(action)
  }

  fn ensure_can_mutate_ocpp_transaction(&mut self, is_connected: bool) -> bool {
    !is_connected
      || self.ensure_post_boot_ocpp_requests_allowed("TransactionEvent")
  }

  fn should_enqueue_heartbeat_tick(&self, is_connected: bool) -> bool {
    is_connected
      && self.post_boot_ocpp_requests_allowed()
      && self.pending.is_none()
      && self.queue.is_empty()
  }

  /// Handles commands that are valid in both online and offline states.
  fn handle_common_command(
    &mut self,
    command: SimulatorCommand,
    is_connected: bool,
  ) -> Result<()> {
    match command {
      SimulatorCommand::Status => self.emit_snapshot(),
      SimulatorCommand::GetConfiguration { key } => {
        self.show_configuration(key.as_deref())?;
      }
      SimulatorCommand::SetConfiguration { key, value } => {
        self.set_local_configuration(&key, &value)?;
      }
      SimulatorCommand::Boot => {
        if !self.ensure_connected_for_command(is_connected, "BootNotification")
        {
          return Ok(());
        }
        self.enqueue_boot_with_registration_state()?;
      }
      SimulatorCommand::Authorize { id_token } => {
        if !self.ensure_can_send_ocpp_command(is_connected, "Authorize") {
          return Ok(());
        }
        self.enqueue_authorize(id_token)?;
      }
      SimulatorCommand::DataTransfer {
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
          data.as_deref(),
        )?;
      }
      SimulatorCommand::StartTransaction {
        connector,
        id_token,
      } => {
        self.start_transaction_command(connector, id_token, is_connected)?;
      }
      SimulatorCommand::StopTransaction { connector, reason } => {
        let report =
          is_connected && !self.has_local_only_transaction(connector);
        if !self.ensure_can_mutate_ocpp_transaction(report) {
          return Ok(());
        }
        self.stop_transaction(connector, reason.as_deref(), false, report)?;
      }
      SimulatorCommand::GetMeasurands {
        connector,
        measurand,
      } => self.show_measurands(connector, measurand)?,
      SimulatorCommand::GetMeterValue {
        connector,
        measurand,
      } => self.show_meter_value(connector, measurand)?,
      SimulatorCommand::UpdateMeterValue { connector, update } => {
        self.update_meter_value(connector, update)?;
      }
      SimulatorCommand::SendMeterValue {
        connector,
        measurand,
        update,
      } => {
        self.send_meter_update(connector, measurand, update, is_connected)?;
      }
      SimulatorCommand::Heartbeat => {
        if !self.ensure_can_send_ocpp_command(is_connected, "Heartbeat") {
          return Ok(());
        }
        self.enqueue_heartbeat();
      }
      SimulatorCommand::StartHeartbeat { seconds } => {
        self.start_local_heartbeat(seconds)?;
      }
      SimulatorCommand::StopHeartbeat => self.stop_heartbeat(),
      SimulatorCommand::SetConnectorStatus { connector, status } => {
        let notify = is_connected && self.post_boot_ocpp_requests_allowed();
        self.set_connector_status(connector, &status, notify)?;
      }
      SimulatorCommand::HeartbeatTick => {
        if self.should_enqueue_heartbeat_tick(is_connected) {
          self.enqueue_heartbeat();
        }
      }
      SimulatorCommand::Connect { .. }
      | SimulatorCommand::Disconnect
      | SimulatorCommand::Shutdown => {}
    }
    Ok(())
  }

  /// Applies boot-registration gating to a locally requested transaction start.
  fn start_transaction_command(
    &mut self,
    connector: u16,
    id_token: String,
    is_connected: bool,
  ) -> Result<()> {
    if !self.ensure_can_mutate_ocpp_transaction(is_connected) {
      return Ok(());
    }
    self.start_transaction(connector, id_token, false, None, is_connected)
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
    let has_remote_transaction = self.connectors.values().any(|state| {
      state.transaction.as_ref().is_some_and(|tx| {
        tx.started_online
          || tx.remote_start_id.is_some()
          || tx.highest_attempted_seq_no > 0
      })
    });
    (has_remote_transaction && !target.same_transaction_target(&self.config))
      .then_some(
        "An active transaction belongs to the current CSMS and station.",
      )
  }

  /// Applies an interactive connection target before opening the WebSocket.
  fn apply_connection_config(&mut self, config: SimulatorConnectionConfig) {
    let previous_boot_scope = self.boot_registration_scope();
    self.config.ocpp_configs = config.ocpp_configs;
    self.config.config_warnings = config.config_warnings;
    self.config.profile = config.profile;
    self.config.ws_url = Some(config.ws_url);
    self.config.cp_id = Some(config.cp_id);
    self.config.append_cp_id = config.append_cp_id;
    self.config.protocol = config.protocol;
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
    if previous_boot_scope != self.boot_registration_scope() {
      self.reset_boot_registration_state();
    }
    self.enforce_security_event_limit();
    self.resize_connectors(config.connectors);
    self.apply_heartbeat_config(config.heartbeat_seconds);
    self.refresh_runtime_configuration_entries();
    self.log_config_warnings();
    self.emit_snapshot();
  }

  fn log_config_warnings(&self) {
    for warning in &self.config.config_warnings {
      self.log(UiLogLevel::Warn, warning.clone());
    }
  }

  fn boot_registration_scope(&self) -> BootRegistrationScope {
    BootRegistrationScope {
      ws_url: self.config.ws_url.clone(),
      cp_id: self.config.cp_id.clone(),
      append_cp_id: self.config.append_cp_id,
      protocol: self.config.protocol,
      security_profile: self.config.security_profile,
      basic_auth_password: self.config.basic_auth_password.clone(),
      ca_cert_path: self.config.ca_cert_path.clone(),
      client_cert_path: self.config.client_cert_path.clone(),
      client_key_path: self.config.client_key_path.clone(),
    }
  }

  fn reset_boot_registration_state(&mut self) {
    self.boot_registration_status = BootRegistrationStatus::Rejected;
    self.last_boot_notification_payload = None;
    self.boot_retry_after = None;
  }

  fn has_connection_target(&self) -> bool {
    self.config.ws_url.is_some() && self.config.cp_id.is_some()
  }

  fn resize_connectors(&mut self, count: u16) {
    let current = self.config.connectors;
    self.config.connectors = count;

    if count > current {
      for connector in current.saturating_add(1)..=count {
        self.connectors.insert(
          connector,
          ConnectorState {
            status: ConnectorStatus::Available,
            meter_values: MeterReadings::default(),
            offered_limit: None,
            scheduled_availability: None,
            transaction: None,
          },
        );
      }
    } else if count < current {
      self.connectors.retain(|connector, _| *connector <= count);
      self.reservations.retain(|_, connector| *connector <= count);
      self
        .charging_profiles
        .retain(|connector, _| *connector <= count);
    }
  }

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
    if let Some(seconds) = heartbeat_seconds {
      self.start_heartbeat(seconds);
    } else {
      self.stop_heartbeat();
    }
  }

  fn refresh_runtime_configuration_entries(&mut self) {
    let mut local_entries = default_configuration_entries(&self.config);
    let refresh_organization = self.security.cpo_name_is_derived
      || self
        .config
        .ocpp_configs
        .contains_key(&ConfigurationKey::CpoName)
      || self.configuration[&ConfigurationKey::CpoName].origin
        == ConfigurationOrigin::Profile;
    if refresh_organization {
      self
        .security
        .cpo_name
        .clone_from(&local_entries[&ConfigurationKey::CpoName].value);
      self.security.cpo_name_is_derived = !self
        .config
        .ocpp_configs
        .contains_key(&ConfigurationKey::CpoName);
    }
    for (key, entry) in &mut self.configuration {
      let connection_setting = matches!(
        key,
        ConfigurationKey::NumberOfConnectors
          | ConfigurationKey::HeartbeatInterval
          | ConfigurationKey::SecurityProfile
          | ConfigurationKey::AuthorizationKey
          | ConfigurationKey::BasicAuthPassword
      );
      let organization = matches!(
        key,
        ConfigurationKey::CpoName | ConfigurationKey::OrganizationName
      );
      // A profile replaces declared values and clears its old values, but
      // leaves unrelated explicit runtime overrides intact.
      let refresh = connection_setting
        || (organization && refresh_organization)
        || (!organization
          && (entry.origin == ConfigurationOrigin::Profile
            || self.config.ocpp_configs.contains_key(&key.canonical())));
      if refresh && let Some(local_entry) = local_entries.remove(key) {
        *entry = local_entry;
      }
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
    cmd_rx: &mut UnboundedReceiver<SimulatorCommand>,
  ) -> Result<OfflineOutcome> {
    // TLS file preparation, handshake retries, and commands share one deadline.
    let deadline = tokio::time::sleep(self.config.request_timeout);
    tokio::pin!(deadline);
    let result = 'handshake: loop {
      let profile = self.security.security_profile;
      let password = self.security.basic_auth_password.clone();
      let attempt = self.connection_attempt()?;
      tokio::pin!(attempt);
      loop {
        tokio::select! {
          result = &mut attempt => break 'handshake result,
          () = &mut deadline => {
            return Err(anyhow!(
                "WebSocket connection attempt timed out after {}s.",
                self.config.request_timeout.as_secs_f64()
            ));
          }
          command = cmd_rx.recv() => {
            if let Some(outcome) = self.handle_connecting_command(command) {
              return Ok(outcome);
            }
            if profile != self.security.security_profile
              || password != self.security.basic_auth_password {
              self.reset_boot_registration_state();
              break;
            }
          }
        }
      }
    };
    let (stream, response) = result.inspect_err(|error| {
      if let Some(error) =
        error.downcast_ref::<tokio_tungstenite::tungstenite::Error>()
      {
        self.record_secure_connection_failure(error);
      }
    })?;
    self
      .finish_connection(stream, &response)
      .map(OfflineOutcome::Connect)
  }

  /// Builds an attempt using the current credentials and transport settings.
  fn connection_attempt(
    &self,
  ) -> Result<impl Future<Output = Result<(WsStream, Response)>> + use<>> {
    let url = self.config.connection_url()?;
    self.validate_connection_security(&url)?;
    let mut request = url.as_str().into_client_request()?;
    request.headers_mut().insert(
      SEC_WEBSOCKET_PROTOCOL,
      HeaderValue::from_str(self.config.protocol.subprotocol())?,
    );
    if let Some(header) = self.basic_auth_header()? {
      request.headers_mut().insert(AUTHORIZATION, header);
    }

    self.log(
      UiLogLevel::Info,
      format!(
        "Connecting to {} with subprotocol {} ...",
        redact_url_secrets(url.as_str()),
        self.config.protocol.subprotocol()
      ),
    );
    let connector = self.websocket_connector(&url);
    Ok(async move {
      Ok(
        connect_async_tls_with_config(
          request,
          Some(websocket_config()),
          false,
          connector.await?,
        )
        .await?,
      )
    })
  }

  /// Handles input during connection setup without restarting its deadline.
  fn handle_connecting_command(
    &mut self,
    command: Option<SimulatorCommand>,
  ) -> Option<OfflineOutcome> {
    match command {
      Some(SimulatorCommand::Connect { .. }) => {
        self.log(
          UiLogLevel::Warn,
          "Connection already in progress. Use `disconnect` to cancel it.",
        );
      }
      Some(SimulatorCommand::Disconnect) => {
        self.handled_disconnects = self.handled_disconnects.wrapping_add(1);
        self.log(UiLogLevel::Info, "Connection attempt canceled.");
        self.emit_snapshot();
        return Some(OfflineOutcome::Continue);
      }
      Some(SimulatorCommand::Shutdown) | None => {
        return Some(OfflineOutcome::Exit);
      }
      Some(command) => {
        if let Err(error) = self.handle_common_command(command, false) {
          self.log(UiLogLevel::Error, format!("Command failed: {error}"));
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
    let expected_subprotocol = self.config.protocol.subprotocol();
    let negotiated = response
      .headers()
      .get(SEC_WEBSOCKET_PROTOCOL)
      .and_then(|value| value.to_str().ok());
    let negotiated =
      validate_negotiated_subprotocol(expected_subprotocol, negotiated)?;

    self.connected = true;
    self.pending = None;
    self.queue.clear();
    self.incoming_message_ids.clear();
    self.log(
      UiLogLevel::Info,
      format!("Connected. Negotiated WebSocket subprotocol: {negotiated}"),
    );

    if self.should_enqueue_boot_on_connect()? {
      self.enqueue_boot_with_registration_state()?;
    } else if let Some(remaining) = self.boot_retry_remaining() {
      self.log_boot_retry_wait(remaining);
    } else {
      self.log(
        UiLogLevel::Info,
        "Skipping BootNotification on reconnect; boot payload is unchanged.",
      );
    }
    self.emit_snapshot();

    let (write, read) = stream.split();
    Ok(Connection { write, read })
  }

  fn should_enqueue_boot_on_connect(&self) -> Result<bool> {
    if self.boot_retry_remaining().is_some() {
      return Ok(false);
    }
    if self.boot_registration_status != BootRegistrationStatus::Accepted {
      return Ok(true);
    }
    self.boot_notification_changed()
  }

  fn connection_url(&self) -> Result<Url> {
    self.config.connection_url()
  }

  /// Tries to flush a close frame and reports an interrupt by disconnect.
  async fn close_connection(&mut self, write: &mut impl WsMessageSink) -> bool {
    self
      .send_ws_message(write, Message::Close(None))
      .await
      .is_err_and(|error| error.is::<DisconnectRequested>())
  }

  /// Marks simulator as disconnected, clears pending queue, and logs reason.
  fn handle_disconnect(&mut self, message: &str) {
    self.connected = false;
    self.reset_inflight_security_event_notifications();
    self.pending = None;
    // Later stops may have observed an earlier stop's Finishing status.
    // A pending call already reached the transport and is excluded here.
    while let Some(call) = self.queue.pop_back() {
      self.restore_unsent_stop(&call.context);
      match call.context {
        PendingContext::StartTxV1_6 {
          connector,
          local_tx_id,
        }
        | PendingContext::TxEvent {
          connector,
          local_tx_id,
          event_type: TxEventType::Started,
          ..
        } => {
          if let Err(error) =
            self.cancel_transaction_start(connector, local_tx_id)
          {
            self.log(
              UiLogLevel::Error,
              format!("Failed to roll back unsent start: {error}"),
            );
          }
        }
        PendingContext::TxEvent {
          connector,
          local_tx_id,
          ..
        } => {
          if let Ok(tx) = self.transaction_mut(connector, local_tx_id) {
            tx.seq_no = tx.highest_attempted_seq_no;
          }
        }
        _ => {}
      }
    }
    if self.boot_registration_status == BootRegistrationStatus::AwaitingResponse
    {
      self.reset_boot_registration_state();
    }
    self.log(UiLogLevel::Warn, message);
    self.emit_snapshot();
  }

  /// Sends the next queued CALL frame when no pending request exists.
  async fn try_send_next(
    &mut self,
    write: &mut impl WsMessageSink,
  ) -> Result<()> {
    if self.pending.is_some() {
      return Ok(());
    }
    let Some(mut call) = self.queue.pop_front() else {
      return Ok(());
    };
    if !self.queued_call_allowed(&call) {
      if let Some(index) = self
        .queue
        .iter()
        .position(|queued| self.queued_call_allowed(queued))
        && let Some(allowed_call) = self.queue.remove(index)
      {
        self.queue.push_front(call);
        self.queue.push_front(allowed_call);
        return Ok(());
      }
      self.queue.push_front(call);
      return Ok(());
    }
    if let Err(error) = self.prepare_transaction_write(&mut call) {
      self.emit_runtime_state();
      self.log(
        UiLogLevel::Warn,
        format!("Discarded queued {}: {error}", call.action),
      );
      return Ok(());
    }
    self.enqueue_pending_security_event_notifications();

    let message_id = self.next_message_id();
    let payload = build_call(&message_id, &call.action, &call.payload);
    self
      .send_text(
        write,
        payload,
        UiLogLevel::Tx,
        format!("CALL {} {}", message_id, call.action),
      )
      .await?;

    self.pending = Some(PendingCall {
      message_id,
      sent_at: Instant::now(),
      call,
    });
    self.emit_runtime_state();
    Ok(())
  }

  /// Allows CSMS-triggered reports during Pending without releasing local work.
  fn queued_call_allowed(&self, call: &QueuedCall) -> bool {
    // A CSMS trigger can bypass the registration gate, but its meter report
    // must still wait for the transaction ID assigned to the sample.
    if matches!(
      call.context,
      PendingContext::MeterValues {
        pending_start: Some(_),
        ..
      }
    ) {
      return false;
    }
    // A triggered update may bypass registration, but never its online start.
    if call.triggered_by_csms
      && let PendingContext::TxEvent {
        connector,
        local_tx_id,
        event_type: TxEventType::Updated,
        ..
      } = call.context
      && let Some(tx) = self
        .connectors
        .get(&connector)
        .and_then(|state| state.transaction.as_ref())
      && tx.local_id == local_tx_id
      && tx.started_online
      && tx.highest_attempted_seq_no == 0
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
    let Some(pending) = self.pending.as_ref() else {
      return;
    };
    if pending.sent_at.elapsed() < self.config.request_timeout {
      return;
    }

    let action = pending.call.action.clone();
    let message_id = pending.message_id.clone();
    let context = pending.call.context.clone();

    self.log(
      UiLogLevel::Warn,
      format!(
        "Timed out waiting for response to {action} (messageId={message_id})."
      ),
    );
    let _ = self.handle_pending_failure_context(&context);
    self.pending = None;
    self.emit_runtime_state();
  }

  /// Restores local state for pending calls that failed before a valid response.
  fn handle_pending_failure_context(
    &mut self,
    context: &PendingContext,
  ) -> Result<()> {
    let result = match context {
      PendingContext::Boot => {
        self.fail_boot_registration();
        Ok(())
      }
      PendingContext::StartTxV1_6 {
        connector,
        local_tx_id,
      } => self
        .cancel_transaction_start(*connector, *local_tx_id)
        .and_then(|()| self.enqueue_status_notification(*connector)),
      PendingContext::StopTxV1_6 {
        connector,
        local_tx_id,
        ..
      } => self
        .restore_active_transaction_status(*connector, *local_tx_id)
        .and_then(|()| self.enqueue_status_notification(*connector)),
      PendingContext::TxEvent {
        connector,
        local_tx_id,
        event_type: TxEventType::Started,
        ..
      } => self
        .cancel_transaction_start(*connector, *local_tx_id)
        .and_then(|()| self.enqueue_status_notification(*connector)),
      PendingContext::TxEvent {
        connector,
        local_tx_id,
        event_type: TxEventType::Ended,
        ..
      } => self
        .restore_active_transaction_status(*connector, *local_tx_id)
        .and_then(|()| self.enqueue_status_notification(*connector)),
      PendingContext::TxEvent { .. }
      | PendingContext::Heartbeat
      | PendingContext::DataTransfer
      | PendingContext::DiagnosticsStatusNotification
      | PendingContext::FirmwareStatusNotification
      | PendingContext::LogStatusNotification
      | PendingContext::SignCertificate
      | PendingContext::SignedFirmwareStatusNotification
      | PendingContext::Authorize { .. }
      | PendingContext::RemoteStartAuthorizeV1_6 { .. }
      | PendingContext::StatusNotification { .. }
      | PendingContext::MeterValues { .. } => Ok(()),
      PendingContext::SecurityEventNotification { event_id } => {
        self.retry_security_event_notification(*event_id);
        Ok(())
      }
    };
    if let Err(error) = &result {
      self.log(
        UiLogLevel::Error,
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
