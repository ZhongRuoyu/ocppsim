use std::io::ErrorKind;

use futures_util::StreamExt;
use http::HeaderValue;
use http::header::SEC_WEBSOCKET_PROTOCOL;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, accept_hdr_async};

use super::*;
use crate::ocpp::{OcppFrame, parse_frame};
use crate::simulator::types::{ConfigurationEntry, SecurityReconnectPlan};
use crate::simulator::{
  Connection, OfflineOutcome, reconnect_after_security_change,
};

const TEST_DEADLINE: Duration = Duration::from_secs(2);
const SCHEMES: &[&str] = &[
  "ws",
  #[cfg(feature = "tls-aws-lc-rs")]
  "wss",
];

struct TestRuntime {
  commands: mpsc::UnboundedSender<EngineMessage>,
  events: mpsc::UnboundedReceiver<Diagnostic>,
  task: JoinHandle<()>,
}

impl TestRuntime {
  fn new(config: SimulatorConfig) -> Self {
    let (ui_tx, events) = mpsc::unbounded_channel();
    let (_, interrupted) = tokio::sync::watch::channel(None);
    let (commands, task) =
      crate::simulator::spawn(config, ui_tx, None, interrupted);
    Self {
      commands,
      events,
      task,
    }
  }

  fn send(&self, command: impl Into<EngineMessage>) {
    self
      .commands
      .send(command.into())
      .expect("send simulator command");
  }

  async fn wait_for_event(&mut self, matches: impl Fn(&Diagnostic) -> bool) {
    timeout(TEST_DEADLINE, async {
      while let Some(event) = self.events.recv().await {
        if matches(&event) {
          return;
        }
      }
      panic!("simulator ended before expected event");
    })
    .await
    .expect("simulator must remain responsive");
  }

  async fn wait_for_log(&mut self, expected: &str) {
    self
      .wait_for_event(|event| {
        matches!(event, Diagnostic::Log { message, .. }
          if message.contains(expected))
      })
      .await;
  }

  async fn shutdown(mut self) {
    self.send(EngineMessage::Shutdown);
    timeout(TEST_DEADLINE, &mut self.task)
      .await
      .expect("shutdown must cancel a pending connection")
      .expect("simulator task");
  }
}

impl Drop for TestRuntime {
  fn drop(&mut self) {
    // Also stop the simulator when a responsiveness assertion fails.
    self.task.abort();
  }
}

async fn pending_connection(
  scheme: &str,
  request_timeout: Duration,
) -> (TestRuntime, TcpStream, TcpListener) {
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
  let address = listener.local_addr().expect("address");
  let mut config = simulator_test_config(OcppVersion::V1_6);
  config.ws_url = Some(format!("{scheme}://{address}/ocpp/CP-TEST"));
  config.request_timeout = request_timeout;
  config.heartbeat_seconds = None;
  let runtime = TestRuntime::new(config);
  runtime.send(Command::Connect(None));
  let (socket, _) = timeout(TEST_DEADLINE, listener.accept())
    .await
    .expect("connection started")
    .expect("accept connection");
  (runtime, socket, listener)
}

async fn assert_connection_closed(socket: &mut TcpStream) {
  let mut received = Vec::new();
  let result = timeout(TEST_DEADLINE, socket.read_to_end(&mut received))
    .await
    .expect("cancellation must close the socket");
  if let Err(error) = result {
    assert_eq!(error.kind(), ErrorKind::ConnectionReset);
  }
  assert!(
    !String::from_utf8_lossy(&received).contains("BootNotification"),
    "canceled handshakes must not send OCPP messages"
  );
}

#[tokio::test]
async fn pending_handshake_keeps_commands_and_shutdown_responsive() {
  for &scheme in SCHEMES {
    let (mut runtime, mut socket, _listener) =
      pending_connection(scheme, Duration::from_secs(30)).await;
    runtime.send(Command::Connect(None));
    runtime.send(Command::UpdateMeterValue {
      connector: 1,
      update: MeterInput::Api(MeterUpdate::Set(MeterReading::energy(42))),
    });
    runtime.send(Command::Status);
    runtime.wait_for_log("Connection already in progress").await;
    runtime
      .wait_for_event(|event| {
        matches!(event, Diagnostic::Snapshot(snapshot, _)
        if snapshot.connection != crate::ConnectionState::Connected && snapshot.connectors[&1].readings.iter().any(|reading|
            reading.measurand() == crate::Measurand::EnergyActiveImportRegister
              && reading.value().as_i64() == Some(42)))
      })
      .await;
    runtime.shutdown().await;
    assert_connection_closed(&mut socket).await;
  }
}

#[tokio::test]
async fn disconnect_cancels_handshake_and_allows_a_new_connection() {
  let (mut runtime, mut first_socket, listener) =
    pending_connection("ws", Duration::from_secs(30)).await;
  runtime.send(Command::Disconnect);
  runtime.wait_for_log("Connection attempt canceled").await;
  assert_connection_closed(&mut first_socket).await;

  runtime.send(Command::Connect(None));
  let (socket, _) = timeout(TEST_DEADLINE, listener.accept())
    .await
    .expect("new connection started")
    .expect("accept new connection");
  // Tungstenite requires its unboxed HTTP error response in this callback.
  #[allow(clippy::result_large_err)]
  let callback = |request: &Request, mut response: Response| {
    assert_eq!(request.headers()[SEC_WEBSOCKET_PROTOCOL], "ocpp1.6");
    response
      .headers_mut()
      .insert(SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static("ocpp1.6"));
    Ok(response)
  };
  let mut server = timeout(TEST_DEADLINE, accept_hdr_async(socket, callback))
    .await
    .expect("handshake deadline")
    .expect("server handshake");
  runtime.wait_for_log("Connected. Negotiated").await;
  let boot = timeout(TEST_DEADLINE, server.next())
    .await
    .expect("boot deadline")
    .expect("boot frame")
    .expect("read boot");
  assert!(matches!(
    parse_frame(boot.to_text().expect("boot text")).expect("OCPP frame"),
    OcppFrame::Call { action, .. } if action == "BootNotification"
  ));
  runtime.shutdown().await;
}

#[tokio::test]
async fn handshake_deadline_is_not_reset_by_incoming_commands() {
  for &scheme in SCHEMES {
    let (mut runtime, mut socket, _listener) =
      pending_connection(scheme, Duration::from_millis(150)).await;
    let commands = runtime.commands.clone();
    let traffic = tokio::spawn(async move {
      while commands.send(EngineMessage::HeartbeatTick).is_ok() {
        tokio::time::sleep(Duration::from_millis(10)).await;
      }
    });
    runtime.wait_for_log("connection attempt timed out").await;
    traffic.abort();
    assert_connection_closed(&mut socket).await;
    runtime.send(Command::Status);
    runtime
      .wait_for_event(|event| {
        matches!(event, Diagnostic::Snapshot(snapshot, _) if snapshot.connection != crate::ConnectionState::Connected)
      })
      .await;
    runtime.shutdown().await;
  }
}

/// Opens a local session without a WebSocket handshake.
pub(super) async fn initial_connection(
  listener: &TcpListener,
) -> (Connection, TcpStream) {
  connection_with_config(listener, WebSocketConfig::default()).await
}

async fn connection_with_config(
  listener: &TcpListener,
  config: WebSocketConfig,
) -> (Connection, TcpStream) {
  let address = listener.local_addr().unwrap();
  let client = TcpStream::connect(address).await.unwrap();
  let (server, _) = listener.accept().await.unwrap();
  let stream = WebSocketStream::from_raw_socket(
    MaybeTlsStream::Plain(client),
    Role::Client,
    Some(config),
  )
  .await;
  (Box::new(stream), server)
}

#[tokio::test]
async fn a_refused_websocket_frame_leaves_the_start_unsent() {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  // Force Tungstenite to refuse the CALL before writing any bytes.
  let config = WebSocketConfig::default()
    .write_buffer_size(0)
    .max_write_buffer_size(1);
  let (connection, mut server) =
    connection_with_config(&listener, config).await;
  let mut connection = Some(connection);
  let mut station = super::boot::registered_station();
  station
    .start_transaction(1, "driver".into(), false, None, true)
    .unwrap();
  let (_commands, mut queue) = mpsc::unbounded_channel();
  let mut tick = tokio::time::interval(Duration::from_secs(1));
  crate::simulator::handle_connected_loop_step(
    &mut station,
    &mut queue,
    &mut tick,
    &mut connection,
  )
  .await;
  assert!(connection.is_none());
  let received = timeout(TEST_DEADLINE, server.read(&mut [0]))
    .await
    .unwrap()
    .unwrap();
  assert_eq!(received, 0);
  assert!(station.connectors[&1].transaction.is_none());
}

#[tokio::test]
async fn failed_security_reconnect_restores_configuration_origin() {
  for origin in [
    ConfigurationOrigin::Default,
    ConfigurationOrigin::Local,
    ConfigurationOrigin::Csms,
  ] {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let (mut connection, _server) = initial_connection(&listener).await;
    let mut simulator = simulator_for_tests();
    let (publisher, observations, _) =
      crate::simulator::events::Publisher::new(simulator.config.protocol);
    simulator.observations = Some(publisher);
    simulator.connected = true;
    // Fail both connection attempts before network I/O.
    simulator.config.ws_url = Some("invalid URL".to_string());
    simulator.config.security_profile = Some(2);
    simulator.security.security_profile = Some(2);
    simulator.update_configuration_value(
      ConfigurationKey::SecurityProfile,
      "2",
      ConfigurationOrigin::Csms,
    );
    simulator.security.pending_reconnect = Some(SecurityReconnectPlan {
      fallback_security_profile: SecurityProfileFallback::Restore {
        ws_url: simulator.config.ws_url.clone(),
        profile: None,
        entry: ConfigurationEntry {
          value: "0".to_string(),
          read_only: false,
          origin,
        },
      },
    });
    let (_commands, mut cmd_rx) = mpsc::unbounded_channel();
    let outcome = reconnect_after_security_change(
      &mut simulator,
      &mut connection,
      &mut cmd_rx,
    )
    .await;

    assert!(matches!(outcome, OfflineOutcome::Continue));
    assert_eq!(simulator.config.security_profile, None);
    assert_eq!(simulator.security.security_profile, None);
    let entry = &simulator.configuration[&ConfigurationKey::SecurityProfile];
    assert_eq!(entry.value, "0");
    assert_eq!(entry.origin, origin);
    let snapshot = observations.snapshot();
    assert_eq!(snapshot.connection, crate::ConnectionState::Disconnected);
    let restored = &snapshot.configuration[&ConfigurationKey::SecurityProfile];
    assert_eq!(restored.value.as_deref(), Some("0"));
    assert_eq!(restored.origin, origin);
  }
}

/// Verifies that the fallback request uses the original profile 1 key.
#[cfg(feature = "tls-aws-lc-rs")]
async fn accept_fallback(plain: TcpStream) -> WebSocketStream<TcpStream> {
  use base64::prelude::{BASE64_STANDARD, Engine as _};

  let mut credentials = b"CP-TEST:".to_vec();
  credentials.extend([0xab; 16]);
  let expected = format!("Basic {}", BASE64_STANDARD.encode(credentials));
  #[allow(clippy::result_large_err)]
  let accept = |request: &Request, mut response: Response| {
    assert_eq!(request.headers()[http::header::AUTHORIZATION], expected);
    response
      .headers_mut()
      .insert(SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static("ocpp1.6"));
    Ok(response)
  };
  accept_hdr_async(plain, accept).await.unwrap()
}

#[cfg(feature = "tls-aws-lc-rs")]
#[tokio::test]
async fn queued_passwords_cannot_follow_an_upgrade_back_to_plaintext() {
  use crate::simulator::events::Publisher;
  use crate::{ConnectionState, SimulatorHandle};

  for profile in ["2", "3"] {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (mut connection, _server) = initial_connection(&listener).await;
    let address = listener.local_addr().unwrap();
    let mut config = simulator_test_config(OcppVersion::V1_6);
    config.ws_url = Some(format!("ws://{address}/ocpp/CP-TEST"));
    config.security_profile = Some(1);
    config.basic_auth_password = Some("ab".repeat(16));
    config.ca_cert_path = Some("tests/loopback-csms.pem".into());
    config.client_cert_path = Some("tests/loopback-station.pem".into());
    config.client_key_path = config.client_cert_path.clone();
    let (publisher, observations, _) = Publisher::new(config.protocol);
    let (logs, mut diagnostics) = mpsc::unbounded_channel();
    let (commands, mut rx) = mpsc::unbounded_channel();
    let mut station = Engine::new(config, logs, commands.clone());
    station.connected = true;
    station.initialize_observations(publisher);
    let key = ConfigurationKey::SecurityProfile;
    assert_eq!(
      station.set_configuration_value(key, profile, ConfigurationOrigin::Csms),
      ResponseStatus::Accepted
    );

    // Hold admitted commands until fallback starts. This forces the race
    // without depending on the scheduler or filling the command queue.
    let (sender, mut held) = mpsc::unbounded_channel();
    let (interrupt, _) = tokio::sync::watch::channel(None);
    let handle = SimulatorHandle::new(sender, interrupt, observations.clone());
    let peer = async {
      let (mut tls, _) = listener.accept().await.unwrap();
      let mut prefix = [0; 2];
      tls.read_exact(&mut prefix).await.unwrap();
      assert_eq!(prefix, [0x16, 0x03]);
      let snapshot = observations.snapshot();
      assert_eq!(snapshot.connection, ConnectionState::Connecting);
      assert_eq!(snapshot.configuration[&key].value.as_deref(), Some(profile));
      let mut receipts = Vec::new();
      for alias in [
        ConfigurationKey::AuthorizationKey,
        ConfigurationKey::BasicAuthPassword,
      ] {
        receipts
          .push(handle.set_configuration(alias, "41".repeat(16)).unwrap());
        #[cfg(feature = "terminal")]
        handle
          .submit_for_diagnostics(handle.terminal_configuration(
            alias.as_str().to_ascii_lowercase(),
            "42".repeat(16),
            false,
          ))
          .unwrap();
      }
      let mut equivalent = handle
        .set_configuration(ConfigurationKey::AuthorizationKey, "AB".repeat(16))
        .unwrap();
      drop(tls);
      let (plain, _) = listener.accept().await.unwrap();
      assert_eq!(
        observations.snapshot().configuration[&key].value.as_deref(),
        Some("1")
      );
      while let Ok(message) = held.try_recv() {
        commands.send(message).unwrap();
      }
      for mut receipt in receipts {
        let error = receipt.wait().await.unwrap_err();
        assert_eq!(error.kind(), crate::ErrorKind::Unavailable);
        assert!(!error.was_applied());
        assert_eq!(error.delivery(), crate::Delivery::NotSent);
      }
      equivalent.wait().await.unwrap();
      accept_fallback(plain).await
    };
    let reconnect = Box::pin(reconnect_after_security_change(
      &mut station,
      &mut connection,
      &mut rx,
    ));
    let (outcome, _socket) =
      timeout(TEST_DEADLINE, async { tokio::join!(reconnect, peer) })
        .await
        .unwrap();
    assert!(matches!(outcome, OfflineOutcome::Connect(_)));
    let logs = drain_log_messages(&mut diagnostics);
    assert_eq!(
      logs
        .iter()
        .filter(|line| line.contains("requires TLS"))
        .count(),
      if cfg!(feature = "terminal") { 4 } else { 2 }
    );
    assert!(
      !logs.iter().any(|line| line.contains(&"41".repeat(16))
        || line.contains(&"42".repeat(16)))
    );
  }
}

#[tokio::test]
async fn profile_one_password_changes_require_explicit_permission() {
  use crate::simulator::CommandOutcome;
  use crate::simulator::events::Publisher;
  use crate::{SimulatorHandle, SimulatorSettings};

  let mut station = simulator_for_tests();
  let (publisher, observations, _) = Publisher::new(station.config.protocol);
  station.initialize_observations(publisher);
  let (commands, mut queue) = mpsc::unbounded_channel();
  let (interrupt, _) = tokio::sync::watch::channel(None);
  let handle = SimulatorHandle::new(commands, interrupt, observations);
  let target = |scheme, profile| {
    SimulatorSettings::builder()
      .protocol(OcppVersion::V1_6)
      .connection(format!("{scheme}://localhost/ocpp"), "CP-TEST")
      .security_profile(profile)
      .basic_auth_password("ab".repeat(16))
      .build()
      .unwrap()
      .connection_config()
      .unwrap()
  };
  station.apply_connection_config(target("wss", 2));
  let key = ConfigurationKey::BasicAuthPassword;
  let mut stale = handle.set_configuration(key, "41".repeat(16)).unwrap();
  let mut ordinary = handle
    .set_configuration(ConfigurationKey::HeartbeatInterval, "60")
    .unwrap();
  let mut permitted = handle
    .set_basic_auth_password(
      "42".repeat(16),
      crate::PasswordPolicy::AllowPlaintext,
    )
    .unwrap();
  // Only the caller's explicit permission survives the switch to profile 1.
  station.apply_connection_config(target("ws", 1));
  station.connected = true;
  station.publish_state();
  let (mut write, _read, _tx, _peer) =
    super::ws_lifecycle::in_memory_ws_pair().await;
  for _ in 0..2 {
    let result = station
      .handle_connected_command(queue.try_recv().unwrap(), &mut write)
      .await
      .unwrap();
    assert!(matches!(result, CommandOutcome::Continue));
  }
  assert!(!stale.wait().await.unwrap_err().was_applied());
  ordinary.wait().await.unwrap();
  assert!(station.matches_basic_auth_password(Some(&"ab".repeat(16))));
  let result = station
    .handle_connected_command(queue.try_recv().unwrap(), &mut write)
    .await
    .unwrap();
  assert!(matches!(result, CommandOutcome::Reconnect));
  permitted.wait().await.unwrap();
  assert!(station.matches_basic_auth_password(Some(&"42".repeat(16))));

  #[cfg(feature = "terminal")]
  {
    station.handle_disconnect("Disconnected.");
    let command = handle.terminal_configuration(
      "AuthorizationKey".into(),
      "43".repeat(16),
      false,
    );
    handle.submit_for_diagnostics(command).unwrap();
    station
      .handle_offline_command(queue.try_recv().unwrap(), &mut queue)
      .await
      .unwrap();
    assert!(station.matches_basic_auth_password(Some(&"43".repeat(16))));
  }
}

#[tokio::test]
async fn canceling_security_reconnect_does_not_start_fallback() {
  for command in [Command::Disconnect.into(), EngineMessage::Shutdown] {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let address = listener.local_addr().expect("address");
    let (mut connection, _server) = initial_connection(&listener).await;
    let (mut simulator, mut events) =
      simulator_for_tests_with_protocol_and_ui(OcppVersion::V1_6);
    simulator.connected = true;
    simulator.config.ws_url = Some(format!("ws://{address}/ocpp/CP-TEST"));
    simulator.security.pending_reconnect = Some(SecurityReconnectPlan {
      fallback_security_profile: SecurityProfileFallback::Restore {
        ws_url: simulator.config.ws_url.clone(),
        profile: Some(1),
        entry: ConfigurationEntry {
          value: "1".to_string(),
          read_only: false,
          origin: ConfigurationOrigin::Local,
        },
      },
    });
    let (commands, mut cmd_rx) = mpsc::unbounded_channel();
    let shutdown = matches!(command, EngineMessage::Shutdown);
    let reconnect = Box::pin(reconnect_after_security_change(
      &mut simulator,
      &mut connection,
      &mut cmd_rx,
    ));
    let cancel = async {
      let (socket, _) = listener.accept().await.expect("reconnect socket");
      commands.send(command).expect("cancel reconnect");
      socket
    };
    let (outcome, mut socket) =
      timeout(TEST_DEADLINE, async { tokio::join!(reconnect, cancel) })
        .await
        .expect("reconnect cancellation must be immediate");
    assert_eq!(matches!(outcome, OfflineOutcome::Exit), shutdown);
    assert!(!matches!(outcome, OfflineOutcome::Connect(_)));
    assert_eq!(simulator.config.security_profile, None);
    assert!(simulator.security.pending_reconnect.is_none());
    assert!(
      drain_log_messages(&mut events)
        .iter()
        .all(|message| !message.contains("Falling back"))
    );
    assert_connection_closed(&mut socket).await;
  }
}

#[tokio::test]
async fn password_change_restarts_the_pending_handshake() {
  let (runtime, mut first, listener) =
    pending_connection("ws", Duration::from_secs(30)).await;
  runtime.send(Command::SetConfiguration {
    key: "AuthorizationKey".into(),
    value: "0123456789abcdef0123456789abcdef".into(),
    policy: crate::PasswordPolicy::AllowPlaintext,
  });
  let (mut second, _) = timeout(TEST_DEADLINE, listener.accept())
    .await
    .unwrap()
    .unwrap();
  assert_connection_closed(&mut first).await;
  runtime.shutdown().await;
  assert_connection_closed(&mut second).await;
}
