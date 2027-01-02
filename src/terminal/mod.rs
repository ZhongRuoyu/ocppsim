//! Interactive terminal interface for the charge-point simulator.
//!
//! [`run`] is the entry point used by the `ocppsim` executable.
//! Applications that provide their own UI or manage multiple charge points
//! can start instances directly with [`crate::Simulator::start`].

mod adapter;
mod app;
pub(crate) mod args;
pub(crate) mod commands;
mod version;

#[cfg(test)]
pub(crate) use tests::submit_test_disconnect;

use std::backtrace::Backtrace;
use std::panic;
use std::process;
use std::thread;

use crate::sensitive::redact_text_secrets;
use crate::simulator::{Command, ConnectionTarget, Diagnostic};
use crate::{ErrorKind, Simulator, SimulatorHandle, StopReason};
use anyhow::Result;
use app::{InputAction, TerminalApp, TerminalSession, restore_console};
use args::{Cli, CliArgs, CliCommand, ResolvedCliArgs};
use clap::Parser;
use commands::{
  ConnectTarget, UserCommand, help_text, parse_command,
  redact_sensitive_command, standards_text,
};
use tokio::sync::mpsc::UnboundedReceiver;

/// Runs the interactive application with this process's arguments and terminal.
///
/// Run this on a multithreaded Tokio runtime with I/O and time enabled so the
/// simulator can process commands while the terminal polls for input.
/// In interactive mode this function reads CLI settings, enters raw terminal
/// mode, and runs until the operator exits.
/// Connection errors appear in the terminal and the operator can try another
/// connection.
///
/// This entry point installs a process-wide panic hook that restores the
/// terminal and exits the process on panic. Argument parsing can also exit
/// the process, for example after printing help.
///
/// # Errors
///
/// Returns an error if configuration, runtime setup, terminal I/O, or
/// opening the optional log file fails.
/// Writing shell completion output can also return an I/O error.
///
/// # Examples
///
/// Start the terminal from a binary with Tokio's `macros` and
/// `rt-multi-thread` features enabled.
///
/// ```no_run
/// #[tokio::main]
/// async fn main() -> Result<(), Box<dyn std::error::Error>> {
///   ocppsim::terminal::run().await?;
///   Ok(())
/// }
/// ```
pub async fn run() -> Result<()> {
  install_panic_hook();
  args::complete_from_env();
  let cli = Cli::parse();
  if let Some(CliCommand::Completions { shell }) = cli.command {
    args::write_completion_script(shell, &mut std::io::stdout())?;
    return Ok(());
  }

  let cli_args = cli.args;
  let resolved = cli_args.clone().resolve()?;
  let protocol = resolved.protocol;

  let settings = resolved.simulator_settings()?;
  let (diagnostics, mut ui_rx) = tokio::sync::mpsc::unbounded_channel();
  let (runtime, _) = Simulator::start_with_diagnostics(settings, diagnostics)?;

  let mut terminal = TerminalSession::new()?;
  let mut app = TerminalApp::new(protocol);
  app.set_profile_completions(args::profile_completion_names(
    resolved.config_path.as_deref(),
  ));
  // The first prompt can precede the first diagnostic snapshot.
  app.set_connection_target(
    resolved.profile.clone(),
    resolved.ws_url.clone(),
    runtime.handle().observations().requires_tls(),
  );
  if let Some(path) = resolved.log_path.as_ref() {
    app.enable_log_path(path)?;
    app.push_info(format!("Appending logs to {}", path.display()));
  }

  log_profile_source(&mut app, &resolved);
  app.push_info(format!(
    "Simulator ready: cp-id={} protocol={} connectors={}",
    display_optional(resolved.cp_id.as_deref()),
    protocol.label(),
    resolved.connectors
  ));
  app.push_info("Type `help` for commands.");
  app.push_info(
    "Type `connect [<profile> | <ws-url> <cp-id>]` \
    to open a CSMS connection.",
  );

  loop {
    apply_diagnostics(&mut app, &mut ui_rx);
    terminal.draw(&mut app)?;
    let input = TerminalSession::poll_input(&mut app)?;
    if handle_input(input, &cli_args, runtime.handle(), &mut app, &mut ui_rx) {
      break;
    }
  }

  terminal.draw(&mut app)?;
  let _ = runtime.shutdown().await;
  Ok(())
}

/// Applies all pending simulator updates without waiting for new ones.
fn apply_diagnostics(
  app: &mut TerminalApp,
  diagnostics: &mut UnboundedReceiver<Diagnostic>,
) {
  while let Ok(event) = diagnostics.try_recv() {
    app.apply(event.into());
  }
}

/// Handles one poll result and returns whether the terminal should exit.
fn handle_input(
  input: InputAction,
  cli_args: &CliArgs,
  handle: &SimulatorHandle,
  app: &mut TerminalApp,
  diagnostics: &mut UnboundedReceiver<Diagnostic>,
) -> bool {
  let command = match input {
    InputAction::ExitRequested => UserCommand::Exit,
    InputAction::Submitted(line) if !line.is_empty() => {
      app.push_user_input(&redact_sensitive_command(&line));
      match parse_command(&line) {
        Ok(command) => command,
        Err(message) => {
          app.push_error(message);
          return false;
        }
      }
    }
    InputAction::None | InputAction::Submitted(_) => return false,
  };

  // Exit must account for work that arrived during the poll, including
  // changes since a confirmation prompt. Other commands need the displayed
  // state so an unseen fallback cannot weaken a password write's TLS policy.
  if matches!(command, UserCommand::Exit) {
    apply_diagnostics(app, diagnostics);
  }
  handle_user_command(command, cli_args, handle, app)
}

/// Installs a process-wide panic hook that restores the terminal and prints
/// a structured panic report with a captured backtrace.
fn install_panic_hook() {
  panic::set_hook(Box::new(|info| {
    restore_console();

    let current_thread = thread::current();
    let thread_name = current_thread.name().unwrap_or("<unnamed>").to_string();
    let location = info.location().map_or_else(
      || "<unknown>".to_string(),
      |loc| format!("{}:{}:{}", loc.file(), loc.line(), loc.column()),
    );
    let message = redact_text_secrets(&panic_message(info));
    let backtrace =
      redact_text_secrets(&Backtrace::force_capture().to_string());

    eprintln!();
    eprintln!("==================================================");
    eprintln!("ocppsim panic");
    eprintln!("thread:   {thread_name}");
    eprintln!("location: {location}");
    eprintln!("message:  {message}");
    eprintln!();
    eprintln!("backtrace:");
    eprintln!("{backtrace}");
    eprintln!("==================================================");
    eprintln!();

    process::exit(101);
  }));
}

/// Extracts a human-readable panic message from panic payload metadata.
fn panic_message(info: &panic::PanicHookInfo<'_>) -> String {
  if let Some(value) = info.payload().downcast_ref::<&str>() {
    return (*value).to_string();
  }
  if let Some(value) = info.payload().downcast_ref::<String>() {
    return value.clone();
  }
  "<non-string panic payload>".to_string()
}

/// Logs which profile and config file were used, when profile mode is active.
fn log_profile_source(app: &mut TerminalApp, resolved: &ResolvedCliArgs) {
  let Some(profile) = &resolved.profile else {
    return;
  };
  let path = resolved.config_path.as_ref().map_or_else(
    || "<unknown>".to_string(),
    |item| item.display().to_string(),
  );
  app.push_info(format!("Loaded profile `{profile}` from {path}"));
}

/// Substitutes a dash for missing or empty display text.
fn display_optional(value: Option<&str>) -> &str {
  value.filter(|item| !item.is_empty()).unwrap_or("-")
}

/// Converts a parsed user command into simulator actions.
///
/// Returns `true` when the UI loop should exit, otherwise `false`.
fn handle_user_command(
  command: UserCommand,
  cli_args: &CliArgs,
  handle: &SimulatorHandle,
  app: &mut TerminalApp,
) -> bool {
  if !matches!(command, UserCommand::Exit) {
    app.cancel_exit_confirmation();
  }

  let command = match command {
    UserCommand::Status => Command::Status,
    UserCommand::GetConfiguration { key } => Command::GetConfiguration { key },
    UserCommand::SetConfiguration { key, value } => {
      handle.terminal_configuration(key, value, app.requires_tls())
    }
    UserCommand::Connect { target } => {
      match resolve_connect_target(target, cli_args) {
        Ok(target) => Command::Connect(target),
        Err(error) => {
          app.push_error(error.to_string());
          return false;
        }
      }
    }
    UserCommand::Disconnect => return submit_disconnect(handle, app),
    UserCommand::Boot => Command::Boot,
    UserCommand::Authorize { id_token } => Command::Authorize { id_token },
    UserCommand::DataTransfer {
      vendor_id,
      message_id,
      data,
    } => Command::DataTransfer {
      vendor_id,
      message_id,
      data: data.map(serde_json::Value::String),
    },
    UserCommand::Start {
      connector,
      id_token,
    } => Command::StartTransaction {
      connector,
      id_token,
      require_online: false,
    },
    UserCommand::Stop { connector, reason } => Command::StopTransaction {
      connector,
      expected_local_id: None,
      reason: reason.as_deref().and_then(StopReason::parse_user_input),
      require_online: false,
    },
    UserCommand::SetConnectorStatus { connector, status } => {
      Command::SetConnectorStatus { connector, status }
    }
    UserCommand::GetMeasurands {
      connector,
      measurand,
    } => Command::GetMeasurands {
      connector,
      measurand,
    },
    UserCommand::GetMeterValue {
      connector,
      measurand,
    } => Command::GetMeterValue {
      connector,
      measurand,
    },
    UserCommand::UpdateMeterValue { connector, update } => {
      Command::UpdateMeterValue { connector, update }
    }
    UserCommand::SendMeterValue {
      connector,
      measurand,
      update,
    } => Command::SendMeterValue {
      connector,
      measurand,
      update,
    },
    UserCommand::Heartbeat => Command::Heartbeat,
    UserCommand::HeartbeatStart { seconds } => {
      Command::StartHeartbeat { seconds }
    }
    UserCommand::HeartbeatStop => Command::StopHeartbeat,
    UserCommand::Clear => {
      app.clear_logs();
      return false;
    }
    UserCommand::Standards => {
      app.push_info(standards_text(app.protocol()));
      return false;
    }
    UserCommand::Help => {
      app.push_info(help_text());
      return false;
    }
    UserCommand::Exit => return app.request_exit(),
  };
  if handle.submit_for_diagnostics(command).is_err() {
    app.push_error("Simulator task is no longer running.");
    return true;
  }
  false
}

/// Requests a disconnect and signals exit only if the simulator is unavailable.
fn submit_disconnect(handle: &SimulatorHandle, app: &mut TerminalApp) -> bool {
  match handle.disconnect_for_diagnostics() {
    Ok(()) => false,
    Err(error) if error.kind() == ErrorKind::QueueFull => {
      app.push_info("Disconnect already in progress.");
      false
    }
    Err(_) => {
      app.push_error("Simulator task is no longer running.");
      true
    }
  }
}

/// Resolves a new target or returns `None` to reuse the current configuration.
fn resolve_connect_target(
  target: ConnectTarget,
  cli_args: &CliArgs,
) -> Result<Option<ConnectionTarget>> {
  let resolved = match target {
    ConnectTarget::Current => return Ok(None),
    ConnectTarget::Profile { name } => {
      cli_args.resolve_profile_for_connect(&name)?
    }
    ConnectTarget::Direct { ws_url, cp_id } => {
      cli_args.resolve_direct_for_connect(ws_url, cp_id)?
    }
  };
  Ok(Some(resolved.simulator_settings()?.try_into()?))
}

#[cfg(test)]
mod tests {
  mod local;
  mod security;

  use std::path::PathBuf;
  use std::time::Duration;

  use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
  use futures_util::{SinkExt, StreamExt};
  use http::header::SEC_WEBSOCKET_PROTOCOL;
  use tokio::net::TcpListener;
  use tokio::sync::mpsc;
  use tokio::time::timeout;
  use tokio_tungstenite::accept_hdr_async;
  use tokio_tungstenite::tungstenite::Message;
  use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

  use super::*;
  use crate::simulator::LogLevel;
  use crate::{ConnectorStatus, EventKind, OcppVersion, SimulatorSettings};

  #[tokio::test]
  async fn terminal_status_zero_addresses_only_the_1_6_controller() {
    let cli = test_cli_args();
    for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1]
    {
      let settings = SimulatorSettings::builder()
        .protocol(protocol)
        .build()
        .unwrap();
      let (simulator, _) = Simulator::start(settings).unwrap();
      let handle = simulator.handle().clone();
      let mut app = TerminalApp::new(protocol);
      let before = handle.observations().snapshot();
      for command in
        ["connector-status 0 Faulted", "connector-status 0 Charging"]
      {
        assert!(!dispatch(command, &cli, &handle, &mut app));
      }
      simulator.shutdown().await.unwrap();
      let after = handle.observations().snapshot();
      assert_eq!(
        after.controller_status,
        (protocol == OcppVersion::V1_6).then_some(ConnectorStatus::Faulted)
      );
      assert_eq!(after.connectors, before.connectors);
    }
    for command in ["start 0 driver", "stop 0", "meter 0", "measurand 0"] {
      assert!(parse_command(command).is_err(), "{command}");
    }
  }

  #[tokio::test]
  async fn meter_bounds_are_shared_by_terminal_and_api_commands() {
    use crate::{Measurand, MeterUpdate};

    let (simulator, _) =
      Simulator::start(SimulatorSettings::default()).unwrap();
    let handle = simulator.handle();
    let cli = test_cli_args();
    let mut app = TerminalApp::new(handle.observations().snapshot().protocol);
    for input in [
      "measurand 1 Power.Active.Import 18446744073709551615",
      "measurand 1 Power.Active.Import +=1",
      "send-measurand 1 Power.Active.Import +=1",
    ] {
      assert!(!dispatch(input, &cli, handle, &mut app));
    }

    // All three increases must fail. Wait for a valid decrement on the
    // same queue to check that each failure preserved the original value.
    let power = Measurand::PowerActiveImport;
    let adjust = |delta: i32| MeterUpdate::Adjust(power, delta.into());
    handle
      .submit_for_diagnostics(Command::UpdateMeterValue {
        connector: 1,
        update: adjust(10),
      })
      .unwrap();
    handle
      .update_meter(1, adjust(-1))
      .unwrap()
      .wait()
      .await
      .unwrap();
    let snapshot = handle.observations().snapshot();
    let reading = snapshot.connectors[&1]
      .readings
      .iter()
      .find(|reading| reading.measurand() == power)
      .unwrap();
    assert_eq!(reading.value().as_u64(), Some(u64::MAX - 1));
    simulator.shutdown().await.unwrap();
  }

  #[tokio::test]
  async fn terminal_commands_keep_updates_and_reports_in_order() {
    let protocol = OcppVersion::V2_1;
    let settings = SimulatorSettings::builder()
      .protocol(protocol)
      .connectors(2)
      .build()
      .unwrap();
    let (sender, mut diagnostics) = mpsc::unbounded_channel();
    let (simulator, _) =
      Simulator::start_with_diagnostics(settings, sender).unwrap();
    let handle = simulator.handle().clone();
    let cli_args = test_cli_args();
    let mut app = TerminalApp::new(protocol);

    for input in [
      r#"config set CpoName "Example Operator""#,
      "config get CpoName",
      "config set HeartbeatInterval invalid",
      "connector-status 2 f-a-u-l-t-e-d",
      "meter 2 42",
      "meter 2",
      "send-meter 2 +=8",
      "meter 2",
      "measurand 2 sOC 75.5",
      "send-soc 2 -=2.5",
      "soc 2",
      "heartbeat start 12",
      "heartbeat stop",
      "heartbeat",
      "start 1 TOKEN",
      "stop 1 hard-reset",
      "authorize TOKEN",
      "data-transfer vendor message payload",
      "status",
    ] {
      assert!(!dispatch(input, &cli_args, &handle, &mut app), "{input}");
    }
    simulator.shutdown().await.unwrap();

    let snapshot = handle.observations().snapshot();
    assert_eq!(snapshot.connectors[&2].status, ConnectorStatus::Faulted);
    assert!(snapshot.connectors[&1].transaction.is_none());
    assert!(snapshot.heartbeat_interval.is_none());

    let mut logs = Vec::new();
    while let Some(event) = diagnostics.recv().await {
      if let Diagnostic::Log { message, .. } = event {
        logs.push(message);
      }
    }
    let mut remaining = logs.iter();
    for expected in [
      "CpoName=Example Operator (read-write, origin=local)",
      "CpoName=Example Operator (read-write, origin=local)",
      "Command failed: Invalid value for HeartbeatInterval:",
      "Connector 2 status set to Faulted",
      "Connector 2 meter=42Wh",
      "Not connected. Connect first to send MeterValues.",
      "Connector 2 meter=50Wh",
      "Not connected. Connect first to send MeterValues.",
      "Connector 2 SoC=73.0Percent",
      "Not connected. Connect first to send Heartbeat.",
      "Not connected. Connect first to send Authorize.",
      "Not connected. Connect first to send DataTransfer.",
    ] {
      assert!(
        remaining.any(|line| line.starts_with(expected)),
        "Missing ordered diagnostic {expected:?} in {logs:?}"
      );
    }
  }

  #[tokio::test]
  async fn terminal_connect_preserves_profile_settings_and_frame_tracing() {
    const DEADLINE: Duration = Duration::from_secs(3);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer_address = listener.local_addr().unwrap();
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
      .join("target")
      .join(format!("terminal-trace-{}.toml", std::process::id()));
    let config = TestConfig(path);
    std::fs::create_dir_all(config.0.parent().unwrap()).unwrap();
    std::fs::write(
      &config.0,
      format!(
        "[charge-points.trace]\n\
         ws-url = 'ws://{peer_address}/ocpp'\n\
         id = 'TRACE-CP'\n\
         protocol = '1.6'\n\
         trace-frames = true\n"
      ),
    )
    .unwrap();
    let mut cli_args = test_cli_args();
    cli_args.config_path = Some(config.0.clone());

    let (sender, mut diagnostics) = mpsc::unbounded_channel();
    let (simulator, _) =
      Simulator::start_with_diagnostics(SimulatorSettings::default(), sender)
        .unwrap();
    let mut app = TerminalApp::new(OcppVersion::V1_6);
    assert!(!dispatch(
      "connect trace",
      &cli_args,
      simulator.handle(),
      &mut app,
    ));

    let mut socket =
      timeout(DEADLINE, accept_peer(&listener, "/ocpp/TRACE-CP"))
        .await
        .unwrap();
    timeout(DEADLINE, accept_boot(&mut socket)).await.unwrap();
    timeout(DEADLINE, async {
      let mut sent_trace = false;
      while let Some(event) = diagnostics.recv().await {
        if let Diagnostic::Log { level, message } = event {
          if matches!(level, LogLevel::Tx)
            && message.starts_with("[2,")
            && message.contains("BootNotification")
          {
            sent_trace = true;
          }
          if matches!(level, LogLevel::Rx)
            && message.starts_with("[3,")
            && message.contains("Accepted")
          {
            assert!(sent_trace);
            return;
          }
        }
      }
      panic!("Expected incoming and outgoing frame traces");
    })
    .await
    .unwrap();
    simulator.shutdown().await.unwrap();
  }

  type Peer = tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>;

  async fn accept_peer(listener: &TcpListener, expected_path: &str) -> Peer {
    accept_peer_for(listener, expected_path, OcppVersion::V1_6).await
  }

  async fn accept_peer_for(
    listener: &TcpListener,
    expected_path: &str,
    protocol: OcppVersion,
  ) -> Peer {
    let (stream, _) = listener.accept().await.unwrap();
    // Tungstenite requires its unboxed error response in this callback.
    #[allow(clippy::result_large_err)]
    let handshake = |request: &Request, mut response: Response| {
      assert_eq!(request.uri().path(), expected_path);
      let offered = &request.headers()[SEC_WEBSOCKET_PROTOCOL];
      assert_eq!(offered, protocol.subprotocol());
      response
        .headers_mut()
        .insert(SEC_WEBSOCKET_PROTOCOL, offered.clone());
      Ok(response)
    };
    accept_hdr_async(stream, handshake).await.unwrap()
  }

  async fn receive_call(peer: &mut Peer, action: &str) -> serde_json::Value {
    let frame = peer.next().await.unwrap().unwrap();
    let call: serde_json::Value =
      serde_json::from_str(frame.to_text().unwrap()).unwrap();
    assert_eq!(call[0], 2);
    assert_eq!(call[2], action);
    call
  }

  async fn reply(
    peer: &mut Peer,
    call: &serde_json::Value,
    payload: serde_json::Value,
  ) {
    let frame = serde_json::json!([3, call[1], payload]);
    peer.send(Message::text(frame.to_string())).await.unwrap();
  }

  async fn accept_boot(peer: &mut Peer) {
    let boot = receive_call(peer, "BootNotification").await;
    reply(
      peer,
      &boot,
      serde_json::json!({
        "status": "Accepted",
        "currentTime": "2026-12-01T00:00:00Z",
        "interval": 30,
      }),
    )
    .await;
  }

  async fn connected_terminal(
    protocol: OcppVersion,
    queue_limit: usize,
  ) -> (
    Simulator,
    TerminalApp,
    Peer,
    mpsc::UnboundedReceiver<Diagnostic>,
  ) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/ocpp", listener.local_addr().unwrap());
    let settings = SimulatorSettings::builder()
      .protocol(protocol)
      .connection(url, "CP")
      .connectors(1)
      .outbound_queue_limit(queue_limit)
      .build()
      .unwrap();
    let (sender, diagnostics) = mpsc::unbounded_channel();
    let (simulator, _) =
      Simulator::start_with_diagnostics(settings, sender).unwrap();
    let mut app = TerminalApp::new(protocol);
    assert!(!dispatch(
      "connect",
      &test_cli_args(),
      simulator.handle(),
      &mut app
    ));
    let peer = accept_peer_for(&listener, "/ocpp/CP", protocol).await;
    (simulator, app, peer, diagnostics)
  }

  async fn registered_terminal(
    queue_limit: usize,
  ) -> (
    Simulator,
    TerminalApp,
    Peer,
    mpsc::UnboundedReceiver<Diagnostic>,
    serde_json::Value,
  ) {
    let (simulator, mut app, mut peer, diagnostics) =
      connected_terminal(OcppVersion::V1_6, queue_limit).await;
    accept_boot(&mut peer).await;
    let status = receive_call(&mut peer, "StatusNotification").await;
    assert_eq!(status[3]["connectorId"], 0);
    // Stop periodic ticks while the first boot report is on the wire.
    assert!(!dispatch(
      "heartbeat stop",
      &test_cli_args(),
      simulator.handle(),
      &mut app
    ));
    (simulator, app, peer, diagnostics, status)
  }

  #[tokio::test]
  async fn offline_completion_requires_exit_confirmation() {
    use serde_json::json;

    for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
      timeout(Duration::from_secs(3), async {
        let (simulator, mut app, mut peer, mut diagnostics) =
          connected_terminal(protocol, 2).await;
        let handle = simulator.handle();
        accept_boot(&mut peer).await;
        let status = receive_call(&mut peer, "StatusNotification").await;
        reply(&mut peer, &status, json!({})).await;
        let mut start = handle.start_transaction(1, "driver").unwrap();
        let event = receive_call(&mut peer, "TransactionEvent").await;
        assert_eq!(event[3]["eventType"], "Started");
        reply(
          &mut peer,
          &event,
          json!({"idTokenInfo":{"status":"Accepted"}}),
        )
        .await;
        start.wait().await.unwrap();
        let status = receive_call(&mut peer, "StatusNotification").await;
        reply(&mut peer, &status, json!({})).await;
        handle.disconnect().unwrap().wait().await.unwrap();
        handle
          .stop_transaction(1, None)
          .unwrap()
          .wait()
          .await
          .unwrap();

        // No status command or active transaction should be necessary.
        let cli = test_cli_args();
        assert!(!handle_input(
          InputAction::Submitted("exit".into()),
          &cli,
          handle,
          &mut app,
          &mut diagnostics,
        ));
        let key = KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE);
        assert!(handle_input(
          app.handle_key_event(key),
          &cli,
          handle,
          &mut app,
          &mut diagnostics,
        ));
        simulator.shutdown().await.unwrap();
      })
      .await
      .expect("offline completion deadline");
    }
  }

  #[tokio::test]
  async fn deferred_reports_require_a_current_exit_confirmation() {
    use serde_json::{Value, json};

    timeout(Duration::from_secs(3), async {
      let (simulator, mut app, mut peer, mut diagnostics) =
        connected_terminal(OcppVersion::V1_6, 1).await;
      let handle = simulator.handle();
      let cli = test_cli_args();
      let boot = receive_call(&mut peer, "BootNotification").await;
      reply(
        &mut peer,
        &boot,
        json!({
          "status": "Pending",
          "interval": 300,
          "currentTime": "2026-12-01T00:00:00Z"
        }),
      )
      .await;
      while let Some(event) = diagnostics.recv().await {
        let idle = matches!(&event, Diagnostic::RuntimeState(work)
          if work.connected && work.queue_depth == 0 && work.pending.is_none());
        app.apply(event.into());
        if idle {
          break;
        }
      }
      assert_eq!(
        handle.observations().snapshot().registration,
        Some(crate::BootRegistrationStatus::Pending)
      );
      assert!(app.request_exit());

      // The idle physical connector is already unavailable until boot.
      // Address the 1.6 controller so both changes are visible.
      for change in ["Inoperative", "Operative"] {
        let request = json!([2, change, "ChangeAvailability", {
          "connectorId": 0, "type": change
        }]);
        peer.send(Message::text(request.to_string())).await.unwrap();
        let response = peer.next().await.unwrap().unwrap();
        assert_eq!(
          serde_json::from_str::<Value>(response.to_text().unwrap()).unwrap(),
          json!([3, change, {"status": "Accepted"}])
        );
        let input = if change == "Operative" {
          // Confirmation can arrive while the second update is in the
          // diagnostic channel. Applying it must invalidate the first yes.
          let key = KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE);
          let action = app.handle_key_event(key);
          assert!(matches!(action, InputAction::ExitRequested));
          action
        } else {
          InputAction::Submitted("exit".into())
        };
        assert!(!handle_input(
          input,
          &cli,
          handle,
          &mut app,
          &mut diagnostics,
        ));
        let state = handle.observations().snapshot();
        assert_eq!(state.queue_depth, 0);
        assert!(state.pending.is_none());
      }
      // Local changes must also publish work without a status command.
      assert!(!dispatch(
        "connector-status 1 Faulted",
        &cli,
        handle,
        &mut app,
      ));
      loop {
        let event = diagnostics.recv().await.unwrap();
        let updated = matches!(&event, Diagnostic::RuntimeState(work)
          if work.deferred_statuses == 3 && work.queue_depth == 0);
        app.apply(event.into());
        if updated {
          break;
        }
      }
      assert!(!app.request_exit());
      handle.disconnect().unwrap().wait().await.unwrap();
      assert!(handle_input(
        InputAction::Submitted("quit".into()),
        &cli,
        handle,
        &mut app,
        &mut diagnostics,
      ));
      simulator.shutdown().await.unwrap();
    })
    .await
    .unwrap();
  }

  #[tokio::test]
  async fn terminal_keeps_transactions_with_extended_replies() {
    timeout(Duration::from_secs(3), async {
      let (simulator, mut app, mut peer, _, status) =
        registered_terminal(2).await;
      let cli_args = test_cli_args();
      let handle = simulator.handle();
      reply(&mut peer, &status, serde_json::json!({})).await;
      let status = receive_call(&mut peer, "StatusNotification").await;
      reply(&mut peer, &status, serde_json::json!({})).await;

      assert!(!dispatch("start 1 TOKEN", &cli_args, handle, &mut app));
      let start = receive_call(&mut peer, "StartTransaction").await;
      reply(
        &mut peer,
        &start,
        serde_json::json!({
          "transactionId": 42,
          "idTagInfo": {"status": "Accepted"},
          "vendorExtension": true,
        }),
      )
      .await;

      let status = receive_call(&mut peer, "StatusNotification").await;
      assert_eq!(status[3]["status"], "Charging");
      reply(&mut peer, &status, serde_json::json!({})).await;
      assert!(!dispatch("stop 1", &cli_args, handle, &mut app));
      let stop = receive_call(&mut peer, "StopTransaction").await;
      assert_eq!(stop[3]["transactionId"], 42);
      simulator.shutdown().await.unwrap();
    })
    .await
    .expect("terminal command response deadline");
  }

  #[tokio::test]
  async fn terminal_updates_local_status_with_a_full_queue() {
    timeout(Duration::from_secs(3), async {
      let (simulator, mut app, mut peer, mut diagnostics, status) =
        registered_terminal(1).await;
      let cli_args = test_cli_args();
      let handle = simulator.handle();
      // Connector zero is in flight and connector one fills the only slot.
      for input in ["connector-status 1 Faulted", "status"] {
        assert!(!dispatch(input, &cli_args, handle, &mut app));
      }
      while let Some(event) = diagnostics.recv().await {
        if let Diagnostic::Snapshot(snapshot, _) = event
          && snapshot.connectors[&1].status == ConnectorStatus::Faulted
        {
          assert_eq!(snapshot.queue_depth, 1);
          reply(&mut peer, &status, serde_json::json!({})).await;
          for expected in ["Available", "Faulted"] {
            let report = receive_call(&mut peer, "StatusNotification").await;
            assert_eq!(report[3]["connectorId"], 1);
            assert_eq!(report[3]["status"], expected);
            reply(&mut peer, &report, serde_json::json!({})).await;
          }
          simulator.shutdown().await.unwrap();
          return;
        }
      }
      panic!("Expected the diagnostic snapshot for the status command");
    })
    .await
    .expect("terminal command response deadline");
  }

  #[tokio::test]
  async fn terminal_honors_disconnect_after_a_queued_reconnect() {
    use crate::ConnectionState;

    timeout(Duration::from_secs(3), async {
      let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
      let settings = SimulatorSettings::builder()
        .protocol(OcppVersion::V1_6)
        .connection(
          format!("ws://{}/ocpp", listener.local_addr().unwrap()),
          "CP",
        )
        .build()
        .unwrap();
      let (sender, mut diagnostics) = mpsc::unbounded_channel();
      let (simulator, _) =
        Simulator::start_with_diagnostics(settings, sender).unwrap();
      let handle = simulator.handle();
      let cli = test_cli_args();
      let mut app = TerminalApp::new(OcppVersion::V1_6);
      assert!(!dispatch("connect", &cli, handle, &mut app));
      let mut peer = accept_peer(&listener, "/ocpp/CP").await;
      receive_call(&mut peer, "BootNotification").await;

      // Keep the listener open but withhold the second WebSocket handshake.
      // Submit the batch before this current-thread runtime polls the engine.
      let mut events = handle.observations().subscribe();
      for input in [
        "disconnect",
        "connect",
        "disconnect",
        "meter 1 73",
        "status",
      ] {
        assert!(!dispatch(input, &cli, handle, &mut app));
      }
      while !matches!(
        events.recv().await.unwrap().kind,
        EventKind::ConnectionChanged(ConnectionState::Connecting)
      ) {}

      // Only the status command after the batch sees the marker reading.
      // If the final disconnect was dropped, its snapshot is still Connecting.
      loop {
        let event = diagnostics.recv().await.unwrap();
        if let Diagnostic::Snapshot(snapshot, _) = event
          && snapshot.connectors[&1].readings[0].value().as_i64() == Some(73)
        {
          assert_eq!(snapshot.connection, ConnectionState::Disconnected);
          break;
        }
      }
      simulator.shutdown().await.unwrap();
    })
    .await
    .expect("terminal reconnect and disconnect deadline");
  }

  #[tokio::test]
  async fn local_commands_do_not_submit_operations() {
    let (simulator, mut events) =
      Simulator::start(SimulatorSettings::default()).unwrap();
    let cli_args = test_cli_args();
    let handle = simulator.handle();
    let mut app = TerminalApp::new(OcppVersion::V2_1);
    for input in ["help", "standards", "clear"] {
      assert!(!dispatch(input, &cli_args, handle, &mut app));
    }
    assert!(dispatch("exit", &cli_args, handle, &mut app));
    simulator.shutdown().await.unwrap();
    while let Ok(event) = events.recv().await {
      assert!(!matches!(event.kind, EventKind::Operation(_)));
    }
  }

  #[tokio::test]
  async fn risky_exit_requires_confirmation_and_non_exit_cancels_it() {
    let (simulator, _) =
      Simulator::start(SimulatorSettings::default()).unwrap();
    let cli_args = test_cli_args();
    let handle = simulator.handle();
    let mut app = TerminalApp::new(OcppVersion::V2_1);
    app.apply(adapter::UiEvent::RuntimeState(
      adapter::SimulatorRuntimeState {
        active_transactions: 1,
        ..adapter::SimulatorRuntimeState::default()
      },
    ));
    for input in ["exit", "status"] {
      assert!(!dispatch(input, &cli_args, handle, &mut app));
    }
    assert!(!dispatch("quit", &cli_args, handle, &mut app));
    let action = app
      .handle_key_event(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE));
    assert!(matches!(action, InputAction::ExitRequested));
    assert!(app.request_exit());
    simulator.shutdown().await.unwrap();
  }

  fn dispatch(
    input: &str,
    cli_args: &CliArgs,
    handle: &SimulatorHandle,
    app: &mut TerminalApp,
  ) -> bool {
    let command = parse_command(input).expect("valid command");
    handle_user_command(command, cli_args, handle, app)
  }

  fn test_cli_args() -> CliArgs {
    Cli::try_parse_from(["ocppsim"]).unwrap().args
  }

  pub(crate) fn submit_test_disconnect(handle: &SimulatorHandle) {
    let cli_args = test_cli_args();
    let mut app = TerminalApp::new(OcppVersion::V1_6);
    assert!(!dispatch("disconnect", &cli_args, handle, &mut app));
    // A repeat while the reserved slot is in use must leave the UI open.
    assert!(!dispatch("disconnect", &cli_args, handle, &mut app));
  }

  struct TestConfig(PathBuf);

  impl Drop for TestConfig {
    fn drop(&mut self) {
      let _ = std::fs::remove_file(&self.0);
    }
  }
}
