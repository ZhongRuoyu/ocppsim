//! Exercise the simulator the same way as an external Rust application.

use std::time::Duration;

use ocppsim::{
  ConfigurationKey, ConfigurationOrigin, ConnectionState, ConnectorStatus,
  Delivery, ErrorKind, EventKind, Measurand, MeterDelta, MeterError,
  MeterReading, MeterUpdate, MeterValue, ObservationError, OcppVersion,
  OperationOutcome, OperationStage, PasswordPolicy, Simulator,
  SimulatorSettings,
};
use tokio::net::TcpListener;
use tokio::time::timeout;

/// Checks the JSON behavior a host gets by depending on the simulator.
/// CI runs this separately from builds that opt into either JSON feature.
#[test]
#[ignore = "requires the simulator's own serde_json feature selection"]
fn default_json_behavior_for_embedded_callers() {
  #[derive(Debug, PartialEq, serde::Deserialize)]
  #[serde(untagged)]
  enum Measurement {
    Count(u64),
    Reading(f64),
  }

  assert_eq!(
    serde_json::from_str::<Measurement>("1.5").unwrap(),
    Measurement::Reading(1.5)
  );
  for key in [
    "$serde_json::private::Number",
    "$serde_json::private::RawValue",
  ] {
    let json = format!(r#"{{"{key}":"42"}}"#);
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(value[key], "42");
  }
}

/// Maximum wait for a simulator operation, observation, or connection attempt.
const DEADLINE: Duration = Duration::from_secs(3);

#[tokio::test]
async fn password_policy_checks_the_configured_profile_while_offline() {
  use ConfigurationKey::{AuthorizationKey, BasicAuthPassword};
  use PasswordPolicy::{AllowPlaintext, RequireTls};

  assert_eq!(PasswordPolicy::default(), RequireTls);
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for profile in [None, Some(1), Some(2), Some(3)] {
      let mut builder = SimulatorSettings::builder()
        .protocol(protocol)
        .basic_auth_password("ab".repeat(16));
      if let Some(profile) = profile {
        builder = builder.security_profile(profile);
      }
      if profile == Some(3) {
        builder = builder.client_certificate(
          "tests/loopback-station.pem",
          "tests/loopback-station.pem",
        );
      }
      let (simulator, _) = Simulator::start(builder.build().unwrap()).unwrap();
      let handle = simulator.handle();
      let before = handle.observations().snapshot();
      let changes = [
        handle.set_configuration(AuthorizationKey, "41".repeat(16)),
        handle.set_configuration(BasicAuthPassword, "42".repeat(16)),
        handle.set_basic_auth_password("43".repeat(16), RequireTls),
      ];
      for change in changes {
        let result = change.unwrap().wait().await;
        if matches!(profile, Some(2 | 3)) {
          assert_eq!(result.unwrap(), OperationOutcome::Local);
        } else {
          let error = result.unwrap_err();
          assert_eq!(error.kind(), ErrorKind::Unavailable);
          assert!(!error.was_applied());
          assert_eq!(handle.observations().snapshot(), before);
        }
      }
      for policy in [RequireTls, AllowPlaintext] {
        let mut invalid =
          handle.set_basic_auth_password("bad", policy).unwrap();
        let error = invalid.wait().await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(!error.was_applied());
        assert!(!error.message().contains("bad"));
      }
      let mut change = handle
        .set_basic_auth_password("44".repeat(16), AllowPlaintext)
        .unwrap();
      assert_eq!(change.wait().await.unwrap(), OperationOutcome::Local);
      let after = handle.observations().snapshot();
      assert_eq!(after.connection, ConnectionState::Disconnected);
      assert!(!after.pending_reconnect);
      for key in [AuthorizationKey, BasicAuthPassword] {
        assert_eq!(
          after.configuration[&key].origin,
          ConfigurationOrigin::Local
        );
        assert!(after.configuration[&key].value.is_none());
      }
      simulator.shutdown().await.unwrap();
    }
  }
}

#[tokio::test]
async fn a_local_condition_can_hide_a_phase_change_without_losing_it() {
  use ocppsim::{ConnectorCondition, ConnectorPhase};

  let (simulator, mut events) =
    Simulator::start(SimulatorSettings::default()).unwrap();
  let handle = simulator.handle();
  let before = handle.observations().snapshot();
  let error = handle
    .set_connector_phase(0, ConnectorPhase::Preparing)
    .unwrap()
    .wait()
    .await
    .unwrap_err();
  assert_eq!(error.kind(), ErrorKind::InvalidInput);
  assert!(!error.was_applied());
  assert_eq!(handle.observations().snapshot(), before);

  for mut operation in [
    handle
      .set_connector_condition(1, ConnectorCondition::Faulted)
      .unwrap(),
    handle
      .set_connector_phase(1, ConnectorPhase::Preparing)
      .unwrap(),
  ] {
    assert_eq!(operation.wait().await.unwrap(), OperationOutcome::Local);
  }
  let snapshot = handle.observations().snapshot();
  let hidden = &snapshot.connectors[&1];
  assert_eq!(hidden.phase, ConnectorPhase::Preparing);
  assert_eq!(hidden.condition, ConnectorCondition::Faulted);
  assert_eq!(hidden.status, ConnectorStatus::Faulted);
  timeout(DEADLINE, async {
    while !matches!(
      events.recv().await.unwrap().kind,
      EventKind::ConnectorChanged {connector: 1, state: Some(ref state), ..}
        if state == hidden
    ) {}
  })
  .await
  .unwrap();

  handle
    .set_connector_condition(1, ConnectorCondition::Normal)
    .unwrap()
    .wait()
    .await
    .unwrap();
  assert_eq!(
    handle.observations().snapshot().connectors[&1].status,
    ConnectorStatus::Preparing
  );
  simulator.shutdown().await.unwrap();
}

#[tokio::test]
async fn offline_controller_status_is_published_separately() {
  let (simulator, mut events) =
    Simulator::start(SimulatorSettings::default()).unwrap();
  let handle = simulator.handle();
  let before = handle.observations().snapshot();
  assert_eq!(before.controller_status, Some(ConnectorStatus::Available));
  let mut change = handle
    .set_connector_status(0, ConnectorStatus::Faulted)
    .unwrap();
  assert_eq!(change.wait().await.unwrap(), OperationOutcome::Local);
  let after = handle.observations().snapshot();
  assert_eq!(after.controller_status, Some(ConnectorStatus::Faulted));
  assert_eq!(after.connectors, before.connectors);
  timeout(DEADLINE, async {
    while !matches!(
      events.recv().await.unwrap().kind,
      EventKind::ControllerStatusChanged(Some(ConnectorStatus::Faulted))
    ) {}
  })
  .await
  .unwrap();
  simulator.shutdown().await.unwrap();
}

#[test]
fn meter_validation_errors_can_be_matched_and_propagated() {
  for (measurand, value, expected) in [
    (
      Measurand::EnergyActiveImportRegister,
      u64::MAX,
      MeterError::InvalidEnergyRegister,
    ),
    (
      Measurand::DisplayTargetSoc,
      101,
      MeterError::InvalidStateOfCharge,
    ),
    (
      Measurand::DisplayInletHot,
      2,
      MeterError::InvalidDisplayFlag,
    ),
    (Measurand::PowerFactor, 2, MeterError::InvalidPowerFactor),
  ] {
    assert_eq!(MeterReading::new(measurand, value), Err(expected));
  }
  assert_eq!(
    MeterReading::soc(-0.5),
    Err(MeterError::InvalidStateOfCharge)
  );
  let error: Box<dyn std::error::Error> =
    MeterReading::soc(f64::NAN).unwrap_err().into();
  assert_eq!(
    error.downcast_ref::<MeterError>(),
    Some(&MeterError::NonFinite)
  );
  assert_eq!(
    MeterDelta::Float(f64::INFINITY).negated(),
    Err(MeterError::NonFinite)
  );
  assert_eq!(
    MeterDelta::Integer(i128::MIN).negated(),
    Err(MeterError::DeltaOutOfRange)
  );
}

#[test]
fn meter_values_support_native_numbers_and_exact_conversions() {
  let current = MeterReading::new(Measurand::CurrentImport, 16).unwrap();
  assert_eq!(current.value(), MeterValue::Integer(16));
  assert_eq!(current.value().as_u64(), Some(16));
  assert_eq!(current.value().as_f64(), Some(16.0));

  let voltage = MeterReading::new(Measurand::Voltage, 230.5).unwrap();
  assert_eq!(voltage.value(), MeterValue::Float(230.5));
  assert_eq!(voltage.value().as_i64(), None);
  assert_eq!(MeterValue::from(u64::MAX).as_i64(), None);
  assert_eq!(MeterValue::from(u64::MAX).as_f64(), None);
  assert_eq!(MeterValue::from(i64::MIN).as_u64(), None);
  assert_eq!(MeterValue::from(1_u64 << 63).as_f64(), Some(2_f64.powi(63)));
  assert_eq!(
    MeterDelta::from(u64::MAX),
    MeterDelta::Integer(u64::MAX.into())
  );
  assert_eq!(MeterDelta::from(i128::MAX), MeterDelta::Integer(i128::MAX));
  assert_eq!(MeterDelta::from(0.5), MeterDelta::Float(0.5));
}

#[tokio::test]
async fn integer_overflow_leaves_the_stored_reading_unchanged() {
  let (simulator, _) = Simulator::start(SimulatorSettings::default()).unwrap();
  let handle = simulator.handle();
  let measurand = Measurand::PowerActiveImport;
  for (initial, delta) in
    [(MeterValue::from(u64::MAX), 1), (i64::MIN.into(), -1)]
  {
    let reading = MeterReading::new(measurand, initial).unwrap();
    handle
      .update_meter(1, MeterUpdate::Set(reading))
      .unwrap()
      .wait()
      .await
      .unwrap();
    let mut change = handle
      .update_meter(
        1,
        MeterUpdate::Adjust(measurand, MeterDelta::Integer(delta)),
      )
      .unwrap();
    assert_eq!(
      change.wait().await.unwrap_err().kind(),
      ErrorKind::InvalidInput
    );
    let snapshot = handle.observations().snapshot();
    let reading = snapshot.connectors[&1]
      .readings
      .iter()
      .find(|r| r.measurand() == measurand)
      .unwrap();
    assert_eq!(reading.value(), initial);
  }
  simulator.shutdown().await.unwrap();
}

#[tokio::test]
async fn combined_meter_reports_whether_the_local_delta_applied() {
  let (simulator, mut events) =
    Simulator::start(SimulatorSettings::default()).unwrap();
  let handle = simulator.handle();
  for (delta, kind) in [
    (10, ErrorKind::Unavailable),
    (i64::MAX, ErrorKind::InvalidInput),
  ] {
    let update =
      MeterUpdate::Adjust(Measurand::EnergyActiveImportRegister, delta.into());
    let mut operation = handle.send_meter_with_update(1, update).unwrap();
    let error = operation.wait_for(DEADLINE).await.unwrap().unwrap_err();
    assert_eq!(error.kind(), kind);
    assert_eq!(error.delivery(), Delivery::NotSent);
    assert_eq!(error.was_applied(), kind == ErrorKind::Unavailable);
    let expected = if kind == ErrorKind::Unavailable {
      vec![
        OperationStage::Submitted,
        OperationStage::Applied,
        OperationStage::Finished(Err(error)),
      ]
    } else {
      vec![
        OperationStage::Submitted,
        OperationStage::Finished(Err(error)),
      ]
    };
    for stage in expected {
      let observed = timeout(DEADLINE, async {
        loop {
          if let EventKind::Operation(progress) =
            events.recv().await.unwrap().kind
            && progress.id == operation.id()
          {
            return progress.stage;
          }
        }
      })
      .await
      .unwrap();
      assert_eq!(observed, stage);
    }
    let snapshot = handle.observations().snapshot();
    assert_eq!(
      snapshot.connectors[&1].readings[0].value().as_i64(),
      Some(10)
    );
  }
  simulator.shutdown().await.unwrap();
}

#[tokio::test]
async fn offline_start_receipts_retain_their_own_transaction() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let settings = SimulatorSettings::builder()
      .protocol(protocol)
      .build()
      .unwrap();
    let (simulator, _) = Simulator::start(settings).unwrap();
    let handle = simulator.handle();
    let mut start = handle.start_transaction(1, "driver").unwrap();
    let controller = handle.clone();
    controller
      .stop_transaction(1, None)
      .unwrap()
      .wait()
      .await
      .unwrap();
    assert!(
      controller.observations().snapshot().connectors[&1]
        .transaction
        .is_none()
    );
    let started = start.wait().await.unwrap();
    assert_eq!(start.wait_for(DEADLINE).await.unwrap().unwrap(), started);
    let transaction = started.transaction;
    assert_eq!(transaction.local_id, 1);
    assert_eq!(transaction.csms_id, None);
    assert_eq!(
      transaction.transaction_uid.is_some(),
      protocol != OcppVersion::V1_6
    );
    assert_eq!(started.message_id, None);
    simulator.shutdown().await.unwrap();
  }
}

#[tokio::test]
async fn guarded_stops_check_the_transaction_at_dispatch() {
  let (simulator, _) = Simulator::start(SimulatorSettings::default()).unwrap();
  let handle = simulator.handle();
  let other = handle.clone();
  let first = handle
    .start_transaction(1, "first")
    .unwrap()
    .wait()
    .await
    .unwrap();
  let first_id = first.transaction.local_id;

  // Queue the replacement and both stale stops before the engine runs again.
  let mut end = other.stop_transaction(1, None).unwrap();
  let mut ready = other
    .set_connector_status(1, ConnectorStatus::Available)
    .unwrap();
  let mut start = other.start_transaction(1, "second").unwrap();
  let stale = handle
    .stop_transaction_if_current(1, first_id, None)
    .unwrap();
  let stale_online = handle
    .stop_transaction_online_if_current(1, first_id, None)
    .unwrap();
  end.wait().await.unwrap();
  ready.wait().await.unwrap();
  let second = start.wait().await.unwrap().transaction;
  assert_ne!(second.local_id, first_id);
  for mut stop in [stale, stale_online] {
    let error = stop.wait().await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::TransactionMismatch);
    assert_eq!(error.delivery(), Delivery::NotSent);
    assert!(!error.was_applied());
  }
  assert_eq!(
    handle.observations().snapshot().connectors[&1]
      .transaction
      .as_ref(),
    Some(&second)
  );

  let mut stop = handle
    .stop_transaction_if_current(1, second.local_id, None)
    .unwrap();
  assert_eq!(stop.wait().await.unwrap(), OperationOutcome::Local);
  let mut retry = handle
    .stop_transaction_if_current(1, second.local_id, None)
    .unwrap();
  assert_eq!(
    retry.wait().await.unwrap_err().kind(),
    ErrorKind::TransactionMismatch
  );
  simulator.shutdown().await.unwrap();
}

#[tokio::test]
async fn settings_state_and_lifetimes_are_per_instance() {
  let settings = SimulatorSettings::builder().connectors(2).build().unwrap();
  let (first, _) = Simulator::start(settings).unwrap();
  let (second, _) = Simulator::start(SimulatorSettings::default()).unwrap();
  let observer = first.handle().observations();
  assert_ne!(observer.id(), second.handle().observations().id());
  assert_eq!(observer.snapshot().connectors.len(), 2);

  let receipt = first.handle().update_meter(
    2,
    MeterUpdate::Set(MeterReading::energy(9_007_199_254_740_993)),
  );
  assert_eq!(
    receipt.unwrap().wait().await.unwrap(),
    OperationOutcome::Local
  );
  let snapshot = observer.snapshot();
  let reading = &snapshot.connectors[&2].readings[0];
  assert_eq!(reading.measurand(), Measurand::EnergyActiveImportRegister);
  assert_eq!(reading.value().as_i64(), Some(9_007_199_254_740_993));
  assert_eq!(reading.unit(), "Wh");
  let config = first
    .handle()
    .set_configuration(ConfigurationKey::CpoName, "Operator")
    .unwrap()
    .wait()
    .await;
  assert_eq!(config.unwrap(), OperationOutcome::Local);
  let entry = &observer.snapshot().configuration[&ConfigurationKey::CpoName];
  assert_eq!(entry.value.as_deref(), Some("Operator"));
  assert_eq!(entry.origin, ConfigurationOrigin::Local);
  let refused = first
    .handle()
    .send_meter(2, Measurand::Soc)
    .unwrap()
    .wait()
    .await
    .unwrap_err();
  assert_eq!(refused.kind(), ErrorKind::Unavailable);
  assert_eq!(refused.delivery(), Delivery::NotSent);

  let handle = first.handle().clone();
  first.shutdown().await.unwrap();
  assert_eq!(
    handle.observations().snapshot().connection,
    ConnectionState::Shutdown
  );
  assert_eq!(
    handle.heartbeat().unwrap_err().kind(),
    ErrorKind::Unavailable
  );
  let snapshot = second.handle().observations().snapshot();
  assert_eq!(snapshot.connectors.len(), 1);
  assert_ne!(
    snapshot.configuration[&ConfigurationKey::CpoName]
      .value
      .as_deref(),
    Some("Operator")
  );
  second
    .handle()
    .set_connector_status(1, ConnectorStatus::Preparing)
    .unwrap()
    .wait()
    .await
    .unwrap();
  second.shutdown().await.unwrap();
}

#[tokio::test]
async fn initial_connectors_do_not_overflow_the_first_subscription() {
  let settings = SimulatorSettings::builder()
    .connectors(300)
    .build()
    .unwrap();
  let (simulator, mut events) = Simulator::start(settings).unwrap();
  let handle = simulator.handle();
  let (initial, sequence) = handle.observations().snapshot_with_sequence();
  assert_eq!(initial.connectors.len(), 300);
  assert_eq!(sequence, 0);
  let mut change = handle
    .set_connector_status(300, ConnectorStatus::Preparing)
    .unwrap();
  let first = events.recv().await.unwrap();
  assert_eq!(first.sequence, 1);
  assert!(matches!(first.kind, EventKind::Operation(op)
    if op.id == change.id() && op.stage == OperationStage::Submitted));
  change.wait().await.unwrap();
  simulator.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_slow_observer_does_not_block_results_or_hide_lost_history() {
  let (simulator, mut slow) =
    Simulator::start(SimulatorSettings::default()).unwrap();
  let handle = simulator.handle();
  for value in 1..=300 {
    let mut operation = handle
      .update_meter(1, MeterUpdate::Set(MeterReading::energy(value)))
      .unwrap();
    assert_eq!(
      operation.wait_for(DEADLINE).await.unwrap().unwrap(),
      OperationOutcome::Local
    );
  }
  assert!(
    matches!(slow.recv().await, Err(ObservationError::Lagged(n)) if n > 0)
  );
  let observations = handle.observations().clone();
  let (snapshot, through) = observations.snapshot_with_sequence();
  assert_eq!(
    snapshot.connectors[&1].readings[0].value().as_i64(),
    Some(300)
  );
  let oldest = slow.recv().await.unwrap().sequence;
  assert!(oldest < through);
  simulator.shutdown().await.unwrap();
  loop {
    let event = slow.recv().await.unwrap();
    if event.sequence > through {
      assert!(matches!(
        event.kind,
        EventKind::ConnectionChanged(ConnectionState::Shutdown)
      ));
      assert_eq!(event.sequence, observations.snapshot_with_sequence().1);
      break;
    }
  }
  assert_eq!(slow.recv().await.unwrap_err(), ObservationError::Closed);
}

#[tokio::test]
async fn canceling_a_wait_preserves_the_receipt_and_disconnect_cancels_setup() {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let target = format!("ws://{}/charge", listener.local_addr().unwrap());
  let settings = SimulatorSettings::builder()
    .connection(target, "CP")
    .build()
    .unwrap();
  let (simulator, _) = Simulator::start(SimulatorSettings::default()).unwrap();
  let handle = simulator.handle();
  let mut attempt = handle.connect_with(settings).unwrap();
  let (_unresponsive_peer, _) =
    timeout(DEADLINE, listener.accept()).await.unwrap().unwrap();
  assert_eq!(attempt.wait_for(Duration::from_millis(1)).await, None);
  assert_eq!(
    handle.observations().snapshot().connection,
    ConnectionState::Connecting
  );
  handle
    .disconnect()
    .unwrap()
    .wait_for(DEADLINE)
    .await
    .unwrap()
    .unwrap();
  let error = attempt.wait_for(DEADLINE).await.unwrap().unwrap_err();
  assert_eq!(error.kind(), ErrorKind::Interrupted);
  assert_eq!(error.delivery(), Delivery::NotSent);
  assert_eq!(
    handle.observations().snapshot().connection,
    ConnectionState::Disconnected
  );

  let mut second = handle.connect().unwrap();
  let (_second_peer, _) =
    timeout(DEADLINE, listener.accept()).await.unwrap().unwrap();
  let observations = handle.observations().clone();
  drop(simulator);
  assert_eq!(
    second.wait_for(DEADLINE).await.unwrap().unwrap_err().kind(),
    ErrorKind::Interrupted
  );
  // Cancellation joins asynchronously when the owner is dropped.
  let mut events = observations.subscribe();
  timeout(DEADLINE, async {
    while observations.snapshot().connection != ConnectionState::Shutdown {
      let _ = events.recv().await;
    }
  })
  .await
  .unwrap();
}

#[test]
fn tls_file_preparation_shares_the_connection_deadline_and_cancellation() {
  let runtime = tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .start_paused(true)
    .max_blocking_threads(1)
    .build()
    .unwrap();
  runtime.block_on(async {
    // Occupy the blocking pool to hold file setup without relying on a slow
    // filesystem or a platform-specific special file.
    let (release, blocked) = std::sync::mpsc::channel::<()>();
    let (started, ready) = tokio::sync::oneshot::channel();
    let worker = tokio::task::spawn_blocking(move || {
      started.send(()).unwrap();
      let _ = blocked.recv();
    });
    ready.await.unwrap();
    let settings = SimulatorSettings::builder()
      .connection("wss://localhost", "CP")
      .security_profile(2)
      .basic_auth_password("00112233445566778899aabbccddeeff")
      .ca_certificate("target/missing-ca.pem")
      .request_timeout(Duration::from_secs(5))
      .build()
      .unwrap();
    let (simulator, _) = Simulator::start(settings).unwrap();
    let handle = simulator.handle();
    let mut attempt = handle.connect().unwrap();
    handle.stop_heartbeat().unwrap().wait().await.unwrap();
    assert_eq!(
      handle.observations().snapshot().connection,
      ConnectionState::Connecting
    );
    tokio::time::advance(Duration::from_secs(4)).await;
    handle
      .set_basic_auth_password(
        "0123456789abcdef0123456789abcdef",
        PasswordPolicy::RequireTls,
      )
      .unwrap()
      .wait()
      .await
      .unwrap();
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::time::resume();
    let error = attempt
      .wait_for(DEADLINE)
      .await
      .expect("a credential change keeps the original deadline")
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Timeout);

    let mut attempt = handle.connect().unwrap();
    handle.stop_heartbeat().unwrap().wait().await.unwrap();
    simulator.shutdown().await.unwrap();
    assert_eq!(
      attempt.wait().await.unwrap_err().kind(),
      ErrorKind::Interrupted
    );
    drop(release);
    worker.await.unwrap();
  });
}

#[test]
fn starting_outside_tokio_returns_an_error() {
  let Err(error) = Simulator::start(SimulatorSettings::default()) else {
    panic!("a simulator needs a runtime");
  };
  assert_eq!(error.kind(), ErrorKind::Unavailable);
}

#[tokio::test]
async fn dropping_before_first_poll_finishes_submissions_before_shutdown() {
  // The current-thread runtime cannot poll the spawned simulator until
  // this test yields, so the receipt is still in the command channel.
  let (simulator, mut events) =
    Simulator::start(SimulatorSettings::default()).unwrap();
  let mut pending = simulator.handle().stop_heartbeat().unwrap();
  drop(simulator);
  assert_eq!(
    pending.wait().await.unwrap_err().kind(),
    ErrorKind::Interrupted
  );
  let mut stages = Vec::new();
  loop {
    let event = events.recv().await.unwrap();
    match event.kind {
      EventKind::Operation(operation) if operation.id == pending.id() => {
        stages.push(operation.stage);
      }
      EventKind::ConnectionChanged(ConnectionState::Shutdown) => break,
      _ => {}
    }
  }
  assert!(matches!(
    stages.as_slice(),
    [OperationStage::Submitted, OperationStage::Finished(Err(_))]
  ));
  assert_eq!(events.recv().await.unwrap_err(), ObservationError::Closed);
}

#[tokio::test]
async fn a_full_submission_queue_still_allows_disconnect_and_shutdown() {
  let (simulator, _) = Simulator::start(SimulatorSettings::default()).unwrap();
  // A current-thread runtime cannot consume these commands until we yield.
  let handle = simulator.handle();
  let mut operations = Vec::new();
  loop {
    match handle.stop_heartbeat() {
      Ok(receipt) => operations.push(receipt),
      Err(error) => {
        assert_eq!(error.kind(), ErrorKind::QueueFull);
        break;
      }
    }
    assert!(operations.len() <= 256);
  }
  let mut disconnect = handle.disconnect().unwrap();
  simulator.shutdown().await.unwrap();
  assert_eq!(disconnect.wait().await.unwrap(), OperationOutcome::Local);
  for mut operation in operations {
    assert_eq!(operation.wait().await.unwrap(), OperationOutcome::Local);
  }
}
