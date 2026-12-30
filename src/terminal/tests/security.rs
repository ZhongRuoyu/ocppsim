//! Exercises password writes across terminal and engine profile transitions.

use base64::prelude::{BASE64_STANDARD, Engine as _};
use tokio::net::TcpStream;

use super::*;
use crate::ConfigurationKey::SecurityProfile;

const DEADLINE: Duration = Duration::from_secs(3);

/// Starts with Basic Auth and the material needed for either TLS profile.
fn profile_one(listener: &TcpListener) -> SimulatorSettings {
  SimulatorSettings::builder()
    .protocol(OcppVersion::V1_6)
    .connection(
      format!("ws://{}/ocpp", listener.local_addr().unwrap()),
      "CP",
    )
    .security_profile(1)
    .basic_auth_password("ab".repeat(16))
    .ca_certificate("tests/loopback-csms.pem")
    .client_certificate(
      "tests/loopback-station.pem",
      "tests/loopback-station.pem",
    )
    .build()
    .unwrap()
}

/// Submits both aliases without letting the engine run between commands.
fn change_passwords(
  handle: &SimulatorHandle,
  app: &mut TerminalApp,
  events: &mut mpsc::UnboundedReceiver<Diagnostic>,
) {
  let cli = test_cli_args();
  for (key, byte) in [("AuthorizationKey", "41"), ("BasicAuthPassword", "42")] {
    let line = format!("config set {key} {}", byte.repeat(16));
    assert!(!handle_input(
      InputAction::Submitted(line),
      &cli,
      handle,
      app,
      events,
    ));
  }
}

/// Checks both command outcomes before letting the handshake finish.
async fn expect_rejections(events: &mut mpsc::UnboundedReceiver<Diagnostic>) {
  let mut rejected = 0;
  while rejected < 2 {
    if let Diagnostic::Log { level, message } = events.recv().await.unwrap() {
      assert!(!message.contains("write-only"));
      if message.contains("requires TLS") {
        assert!(matches!(level, LogLevel::Error));
        rejected += 1;
      }
    }
  }
}

/// Verifies the actual profile 1 credentials and completes the handshake.
async fn accept_password(stream: TcpStream, byte: u8) -> Peer {
  let mut credentials = b"CP:".to_vec();
  credentials.extend([byte; 16]);
  let expected = format!("Basic {}", BASE64_STANDARD.encode(credentials));
  #[allow(clippy::result_large_err)]
  let handshake = |request: &Request, mut response: Response| {
    assert_eq!(request.headers()[http::header::AUTHORIZATION], expected);
    response.headers_mut().insert(
      SEC_WEBSOCKET_PROTOCOL,
      OcppVersion::V1_6.subprotocol().parse().unwrap(),
    );
    Ok(response)
  };
  accept_hdr_async(stream, handshake).await.unwrap()
}

#[tokio::test]
async fn offline_profile_is_published_before_the_terminal_acknowledges_it() {
  for profile in ["2", "3"] {
    timeout(DEADLINE, async {
      let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
      let settings = profile_one(&listener);
      let (tx, mut events) = mpsc::unbounded_channel();
      let (simulator, _) =
        Simulator::start_with_diagnostics(settings.clone(), tx).unwrap();
      let handle = simulator.handle();
      let mut app = TerminalApp::new(OcppVersion::V1_6);
      let line = format!("config set SecurityProfile {profile}");
      assert!(!dispatch(&line, &test_cli_args(), handle, &mut app));

      // Withhold the redraw to isolate the engine's submission-time check.
      let mut pending = Vec::new();
      loop {
        let event = events.recv().await.unwrap();
        if let Diagnostic::Log { message, .. } = &event
          && message.starts_with(&format!("SecurityProfile={profile} "))
        {
          break;
        }
        pending.push(event);
      }
      let snapshot = handle.observations().snapshot();
      assert_eq!(
        snapshot.configuration[&SecurityProfile].value.as_deref(),
        Some(profile)
      );
      let mut connect = handle.connect_with(settings).unwrap();
      change_passwords(handle, &mut app, &mut events);
      for event in pending {
        app.apply(event.into());
      }
      assert!(app.taskbar_line().contains("wss://"));
      expect_rejections(&mut events).await;
      let _peer =
        accept_password(listener.accept().await.unwrap().0, 0xab).await;
      connect.wait().await.unwrap();
      simulator.shutdown().await.unwrap();
    })
    .await
    .unwrap();
  }
}

#[cfg(feature = "tls-aws-lc-rs")]
#[tokio::test]
async fn fallback_protects_writes_until_the_terminal_displays_profile_one() {
  use tokio::io::AsyncReadExt;

  for profile in ["2", "3"] {
    timeout(DEADLINE, async {
      let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
      let (tx, mut events) = mpsc::unbounded_channel();
      let (simulator, _) =
        Simulator::start_with_diagnostics(profile_one(&listener), tx).unwrap();
      let handle = simulator.handle();
      let mut app = TerminalApp::new(OcppVersion::V1_6);
      let cli = test_cli_args();
      assert!(!dispatch("connect", &cli, handle, &mut app));
      let mut peer = accept_peer(&listener, "/ocpp/CP").await;
      receive_call(&mut peer, "BootNotification").await;
      let line = format!("config set SecurityProfile {profile}");
      assert!(!dispatch(&line, &cli, handle, &mut app));
      let (mut tls, _) = listener.accept().await.unwrap();
      let mut prefix = [0; 2];
      tls.read_exact(&mut prefix).await.unwrap();
      assert_eq!(prefix, [0x16, 0x03]);
      apply_diagnostics(&mut app, &mut events);
      assert!(app.taskbar_line().contains("wss://"));

      // Fall back between drawing the prompt and submitting the command.
      drop(tls);
      let (plain, _) = listener.accept().await.unwrap();
      let snapshot = handle.observations().snapshot();
      assert_eq!(
        snapshot.configuration[&SecurityProfile].value.as_deref(),
        Some("1")
      );
      change_passwords(handle, &mut app, &mut events);
      apply_diagnostics(&mut app, &mut events);
      assert!(app.taskbar_line().contains("ws://"));
      expect_rejections(&mut events).await;
      let mut fallback = accept_password(plain, 0xab).await;
      receive_call(&mut fallback, "BootNotification").await;

      // A fresh profile 1 write remains available after the redraw.
      let line = format!("config set BasicAuthPassword {}", "43".repeat(16));
      assert!(!handle_input(
        InputAction::Submitted(line),
        &cli,
        handle,
        &mut app,
        &mut events,
      ));
      let _retry =
        accept_password(listener.accept().await.unwrap().0, 0x43).await;
      simulator.shutdown().await.unwrap();
    })
    .await
    .unwrap();
  }
}
