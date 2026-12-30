use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, Wake, Waker};

use futures_util::Sink;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::{Error, Message};

use super::ws_lifecycle::in_memory_ws_pair;
use super::*;
use crate::simulator::events::Publisher;
use crate::{EventKind, Observations, SimulatorHandle, Snapshot};
#[cfg(feature = "terminal")]
use {
  crate::simulator::{handle_connected_loop_step, handle_offline_loop_step},
  crate::terminal::submit_test_disconnect,
  crate::{ConnectionState, Delivery, ErrorKind},
  futures_util::{FutureExt, StreamExt},
  http::header::SEC_WEBSOCKET_PROTOCOL,
  tokio::net::{TcpListener, TcpStream},
  tokio_tungstenite::tungstenite::handshake::server::{Request, Response},
  tokio_tungstenite::{WebSocketStream, accept_hdr_async},
};

/// Capture the published state at the instant an event wakes a subscriber.
struct CaptureSnapshot(Observations, OnceLock<Snapshot>);

impl Wake for CaptureSnapshot {
  fn wake(self: Arc<Self>) {
    self.1.get_or_init(|| self.0.snapshot());
  }
}

/// Captures the snapshot as soon as an event wakes the subscriber.
pub(super) async fn snapshot_at_next_event(
  observations: &Observations,
  work: impl Future<Output = ()>,
) -> (EventKind, Snapshot) {
  let capture =
    Arc::new(CaptureSnapshot(observations.clone(), OnceLock::new()));
  let waker = Waker::from(capture.clone());
  let mut events = observations.subscribe();
  let mut event = std::pin::pin!(events.recv());
  assert!(
    event
      .as_mut()
      .poll(&mut Context::from_waker(&waker))
      .is_pending()
  );
  work.await;
  (event.await.unwrap().kind, capture.1.get().unwrap().clone())
}

#[tokio::test]
async fn oversized_number_omits_the_observation_payload_only() {
  for strict in [false, true] {
    let (mut write, _read, _tx, mut rx) = in_memory_ws_pair().await;
    let mut station = simulator_for_tests_with_protocol(OcppVersion::V2_1);
    let (publisher, observations, _) = Publisher::new(station.config.protocol);
    station.initialize_observations(publisher);
    station.config.strict = strict;
    station.connected = true;
    let id: Value =
      serde_json::from_str(&format!("1.{}", "0".repeat(32768))).unwrap();
    let request = crate::ocpp::build_call(
      "trigger",
      "TriggerMessage",
      &json!({"requestedMessage":"StatusNotification", "evse":{"id":id}}),
    );
    let (event, _) = snapshot_at_next_event(&observations, async {
      station.handle_ws_text(request, &mut write).await.unwrap();
    })
    .await;
    let EventKind::Protocol(message) = event else {
      panic!("expected a protocol observation");
    };
    assert_eq!(message.message_id.as_deref(), Some("trigger"));
    assert_eq!(message.action.as_deref(), Some("TriggerMessage"));
    assert!(message.payload.is_none());
    let crate::ocpp::OcppFrame::CallResult { payload, .. } =
      super::ws_lifecycle::read_ocpp_frame(&mut rx).await
    else {
      panic!("expected a trigger response");
    };
    assert_eq!(payload["status"], "Accepted");
    assert_eq!(station.queue[0].payload["evseId"], 1);
  }
}

#[tokio::test]
async fn outgoing_events_publish_the_pending_request_and_applied_config() {
  let (mut write, _read, _server_write, _server_read) =
    in_memory_ws_pair().await;
  let mut engine = simulator_for_tests();
  let (publisher, observations, _) = Publisher::new(engine.config.protocol);
  engine.initialize_observations(publisher);
  engine.connected = true;
  let (commands, mut queue) = mpsc::unbounded_channel();
  let (interrupt, _) = tokio::sync::watch::channel(None);
  let handle = SimulatorHandle::new(commands, interrupt, observations.clone());
  let heartbeat = handle.heartbeat().unwrap();
  engine
    .handle_connected_command(queue.try_recv().unwrap(), &mut write)
    .await
    .unwrap();
  let (event, sent) = snapshot_at_next_event(&observations, async {
    engine.try_send_next(&mut write).await.unwrap();
  })
  .await;
  let EventKind::Protocol(call) = event else {
    panic!("expected a CALL")
  };
  assert_eq!(sent.queue_depth, 0);
  let pending = sent.pending.unwrap();
  assert_eq!(pending.operation_id, Some(heartbeat.id()));
  assert_eq!(Some(pending.message_id), call.message_id);

  let (event, replied) = snapshot_at_next_event(&observations, async {
    engine
      .handle_incoming_call(
        &mut write,
        "change",
        "ChangeConfiguration",
        json!({"key": "CpoName", "value": "New operator"}),
      )
      .await
      .unwrap();
  })
  .await;
  let EventKind::Protocol(reply) = event else {
    panic!("expected a reply")
  };
  assert_eq!(reply.kind, crate::MessageKind::CallResult);
  assert_eq!(reply.message_id.as_deref(), Some("change"));
  assert_eq!(
    replied.configuration[&crate::ConfigurationKey::CpoName]
      .value
      .as_deref(),
    Some("New operator")
  );
}

#[tokio::test]
async fn snapshots_count_deferred_reports_once_queued_behind_a_pending_call() {
  for limit in [1, 2] {
    let mut station = super::boot::registered_station();
    station.config.outbound_queue_limit = limit;
    let (publisher, observations, _) = Publisher::new(station.config.protocol);
    station.initialize_observations(publisher);
    let (mut write, _read, _tx, _peer) = in_memory_ws_pair().await;

    // Leave the reservation report pending while the controller fails.
    assert_eq!(
      station.reserve_connector(1, 42).unwrap(),
      ResponseStatus::Accepted
    );
    station.try_send_next(&mut write).await.unwrap();
    let pending = observations.snapshot().pending.unwrap();
    let (commands, mut queue) = mpsc::unbounded_channel();
    let (interrupt, _) = tokio::sync::watch::channel(None);
    let handle = SimulatorHandle::new(commands, interrupt, observations);
    let _change = handle
      .set_connector_status(0, crate::ConnectorStatus::Faulted)
      .unwrap();
    station
      .handle_connected_command(queue.try_recv().unwrap(), &mut write)
      .await
      .unwrap();
    station.try_send_next(&mut write).await.unwrap();

    // The release report fits behind the controller report only at limit 2.
    let snapshot = handle.observations().snapshot();
    assert_eq!(snapshot.pending, Some(pending));
    assert_eq!(station.queue.len(), limit);
    assert_eq!(snapshot.queue_depth, station.queue.len());
  }
}

#[tokio::test]
async fn profile_switch_publishes_the_complete_target_at_the_first_event() {
  use ConfigurationKey::{CpoName, NumberOfConnectors, SecurityProfile};

  for (running, seconds) in [(false, 17), (true, 17), (true, 0), (true, 10)] {
    let protocol = OcppVersion::V2_1;
    let mut station = simulator_for_tests_with_protocol(protocol);
    if running {
      station.start_heartbeat(10);
    }
    station
      .set_local_configuration("OrganizationName", &"x".repeat(501))
      .unwrap();
    let (publisher, observations, _) = Publisher::new(protocol);
    station.initialize_observations(publisher);
    let target = crate::SimulatorSettings::builder()
      .protocol(OcppVersion::V1_6)
      .connection("ws://localhost", "CP")
      .connectors(3)
      .heartbeat_seconds(seconds)
      .configuration(CpoName, "operator")
      .build()
      .unwrap()
      .connection_config()
      .unwrap();
    station.validate_connection_target(&target).unwrap();

    let (_, first) = snapshot_at_next_event(&observations, async {
      station.apply_connection_config(target);
    })
    .await;
    assert_eq!(first.protocol, OcppVersion::V1_6);
    assert_eq!(first.connectors.len(), 3);
    assert_eq!(
      first.configuration[&NumberOfConnectors].value.as_deref(),
      Some("3")
    );
    assert_eq!(
      first.configuration[&CpoName].value.as_deref(),
      Some("operator")
    );
    assert!(!first.configuration[&SecurityProfile].read_only);
    assert_eq!(
      first.heartbeat_interval,
      (seconds != 0).then(|| Duration::from_secs(seconds))
    );
    assert_eq!(first, observations.snapshot());
    station.stop_heartbeat();
  }
}

struct StalledSink;

impl Sink<Message> for StalledSink {
  type Error = Error;

  fn poll_ready(
    self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
  ) -> Poll<Result<(), Self::Error>> {
    Poll::Ready(Ok(()))
  }

  fn start_send(self: Pin<&mut Self>, _item: Message) -> Result<(), Error> {
    Ok(())
  }

  fn poll_flush(
    self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
  ) -> Poll<Result<(), Self::Error>> {
    Poll::Pending
  }

  fn poll_close(
    self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
  ) -> Poll<Result<(), Self::Error>> {
    Poll::Pending
  }
}

#[tokio::test(start_paused = true)]
async fn interrupted_starts_leave_no_meter_dependency_on_reconnect() {
  for stalled in [false, true] {
    let (mut write, _read, _tx, _rx) = in_memory_ws_pair().await;
    let mut station = super::boot::registered_station();
    station
      .start_transaction(1, "driver".into(), false, None, true)
      .unwrap();
    if stalled {
      let next = station.send_next_or_disconnect(&mut StalledSink).await;
      assert!(next.is_none());
    } else {
      station.try_send_next(&mut write).await.unwrap();
      station.handle_disconnect("Lost the start reply.");
    }
    station.connected = true;
    assert!(station.connectors[&1].transaction.is_some());
    assert!(station.stop_transaction(1, None, false, true).is_err());
    station.enqueue_triggered_meter_values(1).unwrap();
    station.try_send_next(&mut write).await.unwrap();
    let report = &station.pending.as_ref().unwrap().call;
    assert_eq!(report.action, "MeterValues");
    assert!(report.payload.get("transactionId").is_none());
  }
}

#[tokio::test(start_paused = true)]
async fn interrupted_stop_writes_cannot_be_rolled_back_by_a_retry() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    station.connected = true;
    station
      .start_transaction(1, "driver".into(), false, None, true)
      .unwrap();
    station.queue.clear();
    if protocol == OcppVersion::V1_6 {
      station.set_v1_6_transaction_id(1, 1, 42).unwrap();
    }
    station.stop_transaction(1, None, false, true).unwrap();
    let next = station.send_next_or_disconnect(&mut StalledSink).await;
    assert!(next.is_none());
    station.connected = true;
    station.stop_transaction(1, None, false, true).unwrap();
    station.handle_disconnect("retry never sent");
    assert_eq!(station.connectors[&1].status(), ConnectorStatus::Finishing);
  }
}

#[tokio::test]
async fn stalled_text_and_pong_writes_disconnect_on_timeout() {
  let mut simulator = simulator_for_tests();
  simulator.config.request_timeout = Duration::from_millis(10);
  let mut write = StalledSink;
  let error = tokio::time::timeout(
    Duration::from_secs(1),
    simulator.send_text(
      &mut write,
      "[]".to_string(),
      LogLevel::Tx,
      "test".to_string(),
    ),
  )
  .await
  .expect("text write must respect its deadline")
  .expect_err("stalled text write should fail");
  assert!(error.to_string().contains("WebSocket write timed out"));

  let mut outcome = crate::simulator::CommandOutcome::Continue;
  let (publisher, _, mut events) = Publisher::new(simulator.config.protocol);
  simulator.observations = Some(publisher);
  let disconnected = tokio::time::timeout(
    Duration::from_secs(1),
    crate::simulator::handle_connected_ws_message(
      &mut simulator,
      Some(Ok(Message::Ping(Vec::new().into()))),
      &mut write,
      &mut outcome,
    ),
  )
  .await
  .expect("pong write must respect its deadline");
  assert!(
    disconnected,
    "a partially written connection must be dropped"
  );
  let event = timeout(Duration::from_secs(1), events.recv())
    .await
    .unwrap()
    .unwrap();
  assert!(matches!(
    event.kind,
    EventKind::RuntimeError(crate::RuntimeFault::WriteFailed)
  ));
}

#[tokio::test]
async fn failed_security_replies_cannot_reconnect_a_later_session() {
  use crate::simulator::{CommandOutcome, handle_connected_ws_message};

  let password = "0123456789abcdef0123456789abcdef";
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    station.connected = true;
    let (publisher, observations, _) = Publisher::new(protocol);
    station.initialize_observations(publisher);
    let request = if protocol == OcppVersion::V1_6 {
      json!([2, "change", "ChangeConfiguration", {
        "key": "AuthorizationKey", "value": password
      }])
    } else {
      json!([2, "change", "SetVariables", {
        "setVariableData": [set_variable_data("BasicAuthPassword", password)]
      }])
    };
    // Drop both peer halves so the reply fails after the change is applied.
    let (mut write, _read, _, _) = in_memory_ws_pair().await;
    let mut outcome = CommandOutcome::Continue;
    let disconnected = handle_connected_ws_message(
      &mut station,
      Some(Ok(Message::text(request.to_string()))),
      &mut write,
      &mut outcome,
    )
    .await;
    assert!(disconnected);
    assert!(matches!(outcome, CommandOutcome::Continue));
    station.handle_disconnect("Lost configuration reply");
    let snapshot = observations.snapshot();
    assert_eq!(snapshot.connection, crate::ConnectionState::Disconnected);
    assert!(!snapshot.pending_reconnect);
    assert_eq!(
      station.config.basic_auth_password.as_deref(),
      Some(password)
    );

    // The first boot response on a fresh connection must leave it open.
    let (mut write, _rx, _tx, _peer) = in_memory_ws_pair().await;
    station.connected = true;
    station.enqueue_boot_with_registration_state().unwrap();
    station.try_send_next(&mut write).await.unwrap();
    let id = &station.pending.as_ref().unwrap().message_id;
    let reply = json!([3, id, {
      "status": "Accepted", "currentTime": now_timestamp(), "interval": 60
    }]);
    let disconnected = handle_connected_ws_message(
      &mut station,
      Some(Ok(Message::text(reply.to_string()))),
      &mut write,
      &mut outcome,
    )
    .await;
    assert!(!disconnected);
    assert!(matches!(outcome, CommandOutcome::Continue));
    assert_eq!(
      station.boot_registration_status,
      BootRegistrationStatus::Accepted
    );
  }
}

#[tokio::test]
async fn stalled_close_write_respects_deadline() {
  let mut simulator = simulator_for_tests();
  simulator.config.request_timeout = Duration::from_millis(10);
  tokio::time::timeout(
    Duration::from_secs(1),
    simulator.close_connection(&mut StalledSink),
  )
  .await
  .expect("close write must respect its deadline");
}

#[tokio::test(start_paused = true)]
async fn failed_correction_write_still_rolls_back_a_remote_start() {
  let mut engine = simulator_for_tests_with_protocol(OcppVersion::V2_1);
  engine.config.strict = true;
  engine.connected = true;
  engine
    .start_transaction(1, "driver".into(), true, Some(12), true)
    .unwrap();
  let (mut write, _read, _server_write, _server_read) =
    in_memory_ws_pair().await;
  engine.try_send_next(&mut write).await.unwrap();
  let id = &engine.pending.as_ref().unwrap().message_id;
  let response = json!([3, id, {}]).to_string();
  let error = engine
    .handle_ws_text(response, &mut StalledSink)
    .await
    .unwrap_err();
  assert!(error.to_string().contains("WebSocket write timed out"));
  assert!(engine.pending.is_none());
  assert!(engine.connectors[&1].transaction.is_none());
}

#[tokio::test]
async fn dropping_simulator_cancels_heartbeat_task() {
  let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
  let (ui_tx, _ui_rx) = mpsc::unbounded_channel();
  let mut simulator =
    Engine::new(simulator_test_config(OcppVersion::V1_6), ui_tx, cmd_tx);
  simulator.start_heartbeat(10);
  assert!(matches!(
    cmd_rx.recv().await,
    Some(EngineMessage::HeartbeatTick)
  ));
  drop(simulator);

  assert!(
    tokio::time::timeout(Duration::from_secs(1), cmd_rx.recv())
      .await
      .expect("heartbeat sender must be dropped on cancellation")
      .is_none()
  );
}

#[cfg(feature = "terminal")]
#[tokio::test]
async fn terminal_disconnect_interrupts_a_stalled_write_and_allows_reconnect() {
  const DEADLINE: Duration = Duration::from_secs(2);
  let protocol = OcppVersion::V1_6;
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let mut config = simulator_test_config(protocol);
  config.ws_url = Some(format!("ws://{}/ocpp", listener.local_addr().unwrap()));
  let (diagnostics, mut log_rx) = mpsc::unbounded_channel();
  let (commands, mut cmd_rx) = mpsc::unbounded_channel();
  let (interrupt, interrupted) = tokio::sync::watch::channel(None);
  let (publisher, observations, mut events) = Publisher::new(protocol);
  let handle = SimulatorHandle::new(commands.clone(), interrupt, observations);
  let mut engine = Engine::new(config, diagnostics, commands);
  engine.connected = true;
  engine.observations = Some(publisher);
  engine.interrupt_write = Some(interrupted);
  let mut heartbeat = handle.heartbeat().unwrap();
  engine
    .handle_connected_command(cmd_rx.try_recv().unwrap(), &mut StalledSink)
    .await
    .unwrap();

  {
    let mut sink = StalledSink;
    let write = engine.send_next_or_disconnect(&mut sink);
    tokio::pin!(write);
    assert!(futures_util::poll!(&mut write).is_pending());
    submit_test_disconnect(&handle);
    assert!(timeout(DEADLINE, write).await.unwrap().is_none());
  }
  let error = heartbeat.wait_for(DEADLINE).await.unwrap().unwrap_err();
  assert_eq!(error.kind(), ErrorKind::Interrupted);
  assert_eq!(error.delivery(), Delivery::Uncertain);
  assert_eq!(error.message_id(), Some("m1"));

  let mut connection = None;
  assert!(
    timeout(
      DEADLINE,
      handle_offline_loop_step(&mut engine, &mut cmd_rx, &mut connection),
    )
    .await
    .expect("the queued disconnect must be processed before its deadline")
  );
  assert!(
    cmd_rx.try_recv().is_err(),
    "repeat disconnect must coalesce"
  );
  assert_eq!(
    handle.observations().snapshot().connection,
    ConnectionState::Disconnected
  );
  assert_eq!(drain_log_messages(&mut log_rx), ["Disconnected."]);
  while let Some(Ok(event)) = events.recv().now_or_never() {
    assert!(!matches!(event.kind, EventKind::RuntimeError(_)));
  }
  let mut connect = handle.connect().unwrap();
  let (running, mut peer) = timeout(DEADLINE, async {
    tokio::join!(
      handle_offline_loop_step(&mut engine, &mut cmd_rx, &mut connection),
      accept_reconnect(&listener, protocol),
    )
  })
  .await
  .unwrap();
  assert!(running);
  connect.wait_for(DEADLINE).await.unwrap().unwrap();
  assert!(
    !engine
      .interrupt_write
      .as_ref()
      .unwrap()
      .has_changed()
      .unwrap()
  );
  let write = &mut connection.as_mut().unwrap().write;
  assert!(
    timeout(DEADLINE, engine.send_next_or_disconnect(write))
      .await
      .unwrap()
      .is_some()
  );
  let boot = timeout(DEADLINE, peer.next())
    .await
    .unwrap()
    .unwrap()
    .unwrap();
  assert!(boot.to_text().unwrap().contains("BootNotification"));

  submit_test_disconnect(&handle);
  timeout(
    DEADLINE,
    finish_graceful_close(&mut engine, &mut cmd_rx, &mut connection, &mut peer),
  )
  .await
  .expect("the peer must receive a close frame");
}

#[cfg(feature = "terminal")]
async fn finish_graceful_close(
  engine: &mut Engine,
  commands: &mut mpsc::UnboundedReceiver<EngineMessage>,
  connection: &mut Option<super::super::Connection>,
  peer: &mut WebSocketStream<TcpStream>,
) {
  let mut tick = tokio::time::interval(Duration::from_millis(200));
  while connection.is_some() {
    assert!(
      handle_connected_loop_step(engine, commands, &mut tick, connection).await
    );
  }
  assert!(matches!(
    peer.next().await.unwrap().unwrap(),
    Message::Close(_)
  ));
}

#[cfg(feature = "terminal")]
#[tokio::test]
async fn queued_disconnects_acknowledge_only_their_own_writes() {
  const DEADLINE: Duration = Duration::from_secs(2);
  let mut engine = simulator_for_tests();
  let (commands, mut queue) = mpsc::unbounded_channel();
  let (interrupt, interrupted) = tokio::sync::watch::channel(None);
  engine.interrupt_write = Some(interrupted);
  let (_publisher, observations, _events) = Publisher::new(OcppVersion::V1_6);
  let handle = SimulatorHandle::new(commands, interrupt, observations);

  let mut first = handle.disconnect().unwrap();
  let _connect = handle.connect().unwrap();
  // Embedded callers still get a busy result. Terminal input preserves the
  // later disconnect in FIFO order, even when submitted from another handle.
  assert_eq!(
    handle.disconnect().unwrap_err().kind(),
    ErrorKind::QueueFull
  );
  handle.clone().disconnect_for_diagnostics().unwrap();
  let mut connection = None;
  timeout(
    DEADLINE,
    handle_offline_loop_step(&mut engine, &mut queue, &mut connection),
  )
  .await
  .expect("first disconnect was queued");
  first.wait_for(DEADLINE).await.unwrap().unwrap();
  assert_eq!(
    handle.disconnect().unwrap_err().kind(),
    ErrorKind::QueueFull
  );

  // Drive the point after a completed reconnect, before the loop can read the
  // last command. Its wake-up must still interrupt a blocked socket flush.
  assert!(matches!(
    queue.try_recv().unwrap(),
    EngineMessage::Command(Command::Connect(_), Some(_))
  ));
  let mut sink = StalledSink;
  let error = timeout(
    DEADLINE,
    engine.send_ws_message(&mut sink, Message::Ping(Vec::new().into())),
  )
  .await
  .expect("later disconnect still wakes a blocked write")
  .unwrap_err();
  assert!(error.is::<super::super::DisconnectRequested>());
  timeout(
    DEADLINE,
    handle_offline_loop_step(&mut engine, &mut queue, &mut connection),
  )
  .await
  .expect("last disconnect was queued");
  assert!(
    !engine
      .interrupt_write
      .as_ref()
      .unwrap()
      .has_changed()
      .unwrap()
  );
  assert!(
    handle.disconnect().is_ok(),
    "reserved slot must be released"
  );
}

#[cfg(feature = "terminal")]
async fn accept_reconnect(
  listener: &TcpListener,
  protocol: OcppVersion,
) -> WebSocketStream<TcpStream> {
  let (stream, _) = listener.accept().await.unwrap();
  // Tungstenite requires its unboxed error type in this callback.
  #[allow(clippy::result_large_err)]
  let handshake = |_: &Request, mut response: Response| {
    response.headers_mut().insert(
      SEC_WEBSOCKET_PROTOCOL,
      protocol.subprotocol().parse().unwrap(),
    );
    Ok(response)
  };
  accept_hdr_async(stream, handshake).await.unwrap()
}

#[tokio::test]
async fn a_queued_disconnect_interrupts_a_stalled_write() {
  let mut station = simulator_for_tests();
  let (sender, mut commands) = mpsc::unbounded_channel();
  let (interrupt, interrupted) = tokio::sync::watch::channel(None);
  let (_publisher, observations, _) = Publisher::new(OcppVersion::V1_6);
  let handle = SimulatorHandle::new(sender, interrupt, observations);
  station.interrupt_write = Some(interrupted);
  let mut disconnect = handle.disconnect().unwrap();
  let error = timeout(
    Duration::from_secs(1),
    station.send_ws_message(&mut StalledSink, Message::Pong(Vec::new().into())),
  )
  .await
  .unwrap()
  .unwrap_err();
  assert!(error.is::<super::super::DisconnectRequested>());
  let command = commands.recv().await.unwrap();
  station
    .handle_offline_command(command, &mut commands)
    .await
    .unwrap();
  disconnect.wait().await.unwrap();
  assert!(
    timeout(
      Duration::from_millis(10),
      station
        .send_ws_message(&mut StalledSink, Message::Pong(Vec::new().into()))
    )
    .await
    .is_err()
  );
}

#[tokio::test(start_paused = true)]
async fn a_failed_status_write_leaves_the_original_change_for_replay() {
  let mut station = super::boot::registered_station();
  station.set_connector_status(0, "Faulted", true).unwrap();
  let then = "2024-01-01T00:00:00Z";
  station.latest_statuses.get_mut(&0).unwrap().timestamp = then.into();
  station
    .set_connector_status(1, "Unavailable", true)
    .unwrap();
  station.enqueue_status_notification(0).unwrap();
  let next = station.send_next_or_disconnect(&mut StalledSink).await;
  assert!(next.is_none());
  station.connected = true;
  station.enqueue_unreported_statuses(Duration::ZERO).unwrap();
  assert_eq!(station.queue[0].payload["connectorId"], 0);
  assert_eq!(station.queue[0].payload["timestamp"], then);
  assert_eq!(station.queue[1].payload["connectorId"], 1);
}
