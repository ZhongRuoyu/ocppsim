use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::timeout;

use super::{
  TerminalApp, dispatch, receive_call, registered_terminal, reply,
  test_cli_args,
};
use crate::simulator::{Diagnostic, LogLevel};
use crate::{
  ConnectorStatus, ErrorKind, Measurand, OcppVersion, Simulator,
  SimulatorSettings,
};

const DEADLINE: Duration = Duration::from_secs(3);

#[tokio::test]
async fn local_controls_remain_usable_at_tracked_submission_capacity() {
  let (simulator, mut app, mut peer, mut diagnostics, status) =
    timeout(DEADLINE, registered_terminal(1_000)).await.unwrap();
  reply(&mut peer, &status, serde_json::json!({})).await;
  timeout(DEADLINE, receive_call(&mut peer, "StatusNotification"))
    .await
    .unwrap();
  let handle = simulator.handle();
  let mut heartbeat = handle.start_heartbeat(12).unwrap();
  timeout(DEADLINE, heartbeat.wait()).await.unwrap().unwrap();

  // Withhold the connector status reply to keep all 256 heartbeats queued.
  let mut pending: Vec<_> =
    (0..256).map(|_| handle.heartbeat().unwrap()).collect();
  assert_eq!(handle.heartbeat().unwrap_err().kind(), ErrorKind::QueueFull);
  timeout(DEADLINE, async {
    while let Some(event) = diagnostics.recv().await {
      if matches!(
        event,
        Diagnostic::RuntimeState(state) if state.queue_depth == 256
      ) {
        return;
      }
    }
    panic!("expected all tracked requests to reach the engine queue");
  })
  .await
  .unwrap();

  let cli_args = test_cli_args();
  for input in [
    "status",
    "connector-status 1 Faulted",
    "meter 1 42",
    "heartbeat stop",
    "config get HeartbeatInterval",
    "meter 1",
  ] {
    assert!(!dispatch(input, &cli_args, handle, &mut app), "{input}");
  }
  let logs = timeout(DEADLINE, async {
    let mut logs = Vec::new();
    let mut reported_status = false;
    while let Some(event) = diagnostics.recv().await {
      match event {
        Diagnostic::Snapshot(snapshot, _) => {
          reported_status |= snapshot.connectors[&1].status
            == ConnectorStatus::Available
            && snapshot.heartbeat_interval == Some(Duration::from_secs(12));
        }
        Diagnostic::Log { message, .. } => {
          let complete = message == "Connector 1 meter=42Wh";
          logs.push(message);
          if complete {
            assert!(reported_status, "the queued status report was processed");
            return logs;
          }
        }
        Diagnostic::RuntimeState(_) => {}
      }
    }
    panic!("expected the final local meter report");
  })
  .await
  .expect("local controls must not wait for network receipt capacity");
  for expected in [
    "Connector 1 status set to Faulted",
    "Periodic heartbeat stopped.",
    "HeartbeatInterval=12 (read-write, origin=local)",
  ] {
    assert!(
      logs.iter().any(|line| line == expected),
      "missing {expected}"
    );
  }
  let snapshot = handle.observations().snapshot();
  // The terminal's status change also queued its notification.
  assert_eq!(snapshot.queue_depth, pending.len() + 1);
  assert_eq!(snapshot.connectors[&1].status, ConnectorStatus::Faulted);
  assert!(snapshot.heartbeat_interval.is_none());
  let reading = snapshot.connectors[&1]
    .readings
    .iter()
    .find(|reading| {
      reading.measurand() == Measurand::EnergyActiveImportRegister
    })
    .unwrap();
  assert_eq!(reading.value().as_i64(), Some(42));
  assert_eq!(handle.heartbeat().unwrap_err().kind(), ErrorKind::QueueFull);
  assert!(
    pending[0]
      .wait_for(Duration::from_millis(1))
      .await
      .is_none()
  );
  timeout(DEADLINE, simulator.shutdown())
    .await
    .unwrap()
    .unwrap();
}

#[tokio::test]
async fn invalid_configuration_and_status_errors_follow_prior_commands() {
  let (sender, mut diagnostics) = mpsc::unbounded_channel();
  let (simulator, _) =
    Simulator::start_with_diagnostics(SimulatorSettings::default(), sender)
      .unwrap();
  let cli_args = test_cli_args();
  let mut app = TerminalApp::new(OcppVersion::V1_6);
  for input in [
    "meter 1 42",
    "meter 1",
    "config set UnknownKey true",
    "meter 1 43",
    "meter 1",
    "connector-status 1 InvalidStatus",
    "meter 1 44",
    "meter 1",
  ] {
    assert!(
      !dispatch(input, &cli_args, simulator.handle(), &mut app),
      "{input}"
    );
  }
  timeout(DEADLINE, simulator.shutdown())
    .await
    .unwrap()
    .unwrap();
  let logs = timeout(DEADLINE, async {
    let mut logs = Vec::new();
    while let Some(event) = diagnostics.recv().await {
      if let Diagnostic::Log { level, message } = event {
        if message.starts_with("Command failed:") {
          assert!(matches!(level, LogLevel::Error));
        }
        logs.push(message);
      }
    }
    logs
  })
  .await
  .unwrap();
  let mut remaining = logs.iter();
  for expected in [
    "Connector 1 meter=42Wh",
    "Command failed: Unsupported configuration item: UnknownKey.",
    "Connector 1 meter=43Wh",
    "Command failed: Invalid status. Use one of:",
    "Connector 1 meter=44Wh",
  ] {
    assert!(
      remaining.any(|message| message.starts_with(expected)),
      "missing ordered diagnostic {expected:?} in {logs:?}"
    );
  }
}
