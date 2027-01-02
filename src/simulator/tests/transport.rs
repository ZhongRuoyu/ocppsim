use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, Wake, Waker};

use futures_util::Sink;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::error::ProtocolError;
use tokio_tungstenite::tungstenite::{Error, Message};

use super::ws_lifecycle::in_memory_ws_pair;
use super::*;
use crate::simulator::EngineTask;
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
async fn projected_number_size_does_not_affect_the_trigger() {
  for strict in [false, true] {
    let (mut write, _read, _tx, mut rx) = in_memory_ws_pair().await;
    let mut station = simulator_for_tests_with_protocol(OcppVersion::V2_1);
    let (publisher, observations, _) = Publisher::new(station.config.protocol);
    station.initialize_observations(publisher);
    station.config.strict = strict;
    station.connected = true;
    let id = format!("1.{}", "0".repeat(32768));
    let request = format!(
      r#"[2,"trigger","TriggerMessage",{{
      "requestedMessage":"StatusNotification","evse":{{"id":{id}}}
    }}]"#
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
    // Only a host retaining all digits has an oversized number to project.
    let stored: Value = serde_json::from_str(&id).unwrap();
    if stored.to_string().len() > 80 {
      assert!(message.payload.is_none());
    } else {
      assert_eq!(message.payload.unwrap()["evse"]["id"], stored);
    }
    let crate::ocpp::OcppFrame::CallResult { payload, .. } =
      super::ws_lifecycle::read_ocpp_frame(&mut rx).await
    else {
      panic!("expected a trigger response");
    };
    assert_eq!(payload["status"], "Accepted");
    assert_eq!(sampled_payload(&station, &station.queue[0])["evseId"], 1);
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

use BlockedSink::{
  ClosedOnReady, ClosedOnSend, FullOnFlush, FullOnSend, NotReady,
  SendAfterClosing, StalledFlush, WriteError,
};

#[derive(Debug)]
pub(super) enum BlockedSink {
  NotReady,
  ClosedOnReady,
  ClosedOnSend,
  SendAfterClosing,
  FullOnSend,
  WriteError,
  FullOnFlush(Option<Message>),
  StalledFlush,
  Delayed {
    wait: Pin<Box<tokio::time::Sleep>>,
    flush: Duration,
  },
}

impl Sink<Message> for BlockedSink {
  type Error = Error;

  fn poll_ready(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Result<(), Self::Error>> {
    match self.get_mut() {
      Self::NotReady => Poll::Pending,
      Self::ClosedOnReady => Poll::Ready(Err(Error::AlreadyClosed)),
      Self::Delayed { wait, .. } => wait.as_mut().poll(cx).map(Ok),
      _ => Poll::Ready(Ok(())),
    }
  }

  fn start_send(self: Pin<&mut Self>, item: Message) -> Result<(), Error> {
    match self.get_mut() {
      Self::ClosedOnSend => Err(Error::AlreadyClosed),
      Self::SendAfterClosing => {
        Err(Error::Protocol(ProtocolError::SendAfterClosing))
      }
      Self::FullOnSend => Err(Error::WriteBufferFull(Box::new(item))),
      Self::WriteError => Err(Error::Io(std::io::ErrorKind::BrokenPipe.into())),
      Self::FullOnFlush(buffer) => {
        *buffer = Some(item);
        Ok(())
      }
      Self::Delayed { wait, flush } => {
        *wait = Box::pin(tokio::time::sleep(*flush));
        Ok(())
      }
      Self::StalledFlush => Ok(()),
      _ => panic!("sink was never ready"),
    }
  }

  fn poll_flush(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Result<(), Self::Error>> {
    match self.get_mut() {
      Self::FullOnFlush(buffer) => {
        let item = buffer.take().expect("flush follows submission");
        Poll::Ready(Err(Error::WriteBufferFull(Box::new(item))))
      }
      Self::StalledFlush => Poll::Pending,
      Self::Delayed { wait, .. } => wait.as_mut().poll(cx).map(Ok),
      _ => panic!("sink never accepted a frame"),
    }
  }

  fn poll_close(
    self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
  ) -> Poll<Result<(), Self::Error>> {
    Poll::Pending
  }
}

/// Dispatches a start through the public API and holds it before the write.
async fn queued_start(
  protocol: OcppVersion,
  sink: &mut BlockedSink,
) -> (EngineTask, Observations, crate::StartTransactionOperation) {
  let mut station = super::boot::registered_station_for(protocol);
  let (publisher, observations, _) = Publisher::new(protocol);
  station.initialize_observations(publisher);
  let (commands, mut queue) = mpsc::unbounded_channel();
  let (interrupt, _) = tokio::sync::watch::channel(None);
  let handle = SimulatorHandle::new(commands, interrupt, observations.clone());
  let start = handle.start_transaction(1, "driver").unwrap();
  station
    .handle_connected_command(queue.try_recv().unwrap(), sink)
    .await
    .unwrap();
  let owner = EngineTask {
    commands: queue,
    simulator: station,
  };
  (owner, observations, start)
}

#[tokio::test(start_paused = true)]
async fn start_receipts_distinguish_unsent_and_uncertain_writes() {
  use crate::{Delivery, ErrorKind};
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for (mut sink, kind, delivery) in [
      (NotReady, ErrorKind::Timeout, Delivery::NotSent),
      (ClosedOnReady, ErrorKind::Interrupted, Delivery::NotSent),
      (ClosedOnSend, ErrorKind::Interrupted, Delivery::NotSent),
      (SendAfterClosing, ErrorKind::Interrupted, Delivery::NotSent),
      (FullOnSend, ErrorKind::Interrupted, Delivery::NotSent),
      (WriteError, ErrorKind::Interrupted, Delivery::Uncertain),
      (
        FullOnFlush(None),
        ErrorKind::Interrupted,
        Delivery::Uncertain,
      ),
      (StalledFlush, ErrorKind::Timeout, Delivery::Uncertain),
    ] {
      let (mut owner, observations, mut start) =
        queued_start(protocol, &mut sink).await;
      let station = &mut owner.simulator;
      let before = observations.snapshot();
      let tx = before.connectors[&1].transaction.as_ref().unwrap();
      // Observe the state at completion, before the engine can do more work.
      let capture = Arc::new(CaptureSnapshot(observations, OnceLock::new()));
      let waker = Waker::from(capture.clone());
      let mut receipt = std::pin::pin!(start.wait());
      assert!(
        receipt
          .as_mut()
          .poll(&mut Context::from_waker(&waker))
          .is_pending()
      );
      assert!(station.send_next_or_disconnect(&mut sink).await.is_none());
      let error = receipt.await.unwrap_err();
      assert_eq!(error.kind(), kind);
      assert_eq!(error.delivery(), delivery, "{protocol:?} {sink:?}");
      let attempted = delivery == Delivery::Uncertain;
      assert_eq!(error.message_id(), attempted.then_some("m1"));
      let uid = tx.transaction_uid.as_deref().filter(|_| attempted);
      assert_eq!(error.transaction_uid(), uid);
      let snapshot = capture.1.get().unwrap();
      assert_eq!(snapshot.connection, crate::ConnectionState::Disconnected);
      assert_eq!(snapshot.connectors[&1].transaction.is_some(), attempted);
      assert!(snapshot.pending.is_none());
      assert_eq!(snapshot.queue_depth, 0);
    }
  }
}

#[tokio::test(start_paused = true)]
async fn readiness_and_flush_share_a_deadline_before_the_response_timer() {
  for (ready, flush, written) in [(20, 20, false), (10, 15, true)] {
    let mut sink = BlockedSink::Delayed {
      wait: Box::pin(tokio::time::sleep(Duration::from_secs(ready))),
      flush: Duration::from_secs(flush),
    };
    let (mut owner, _, mut start) =
      queued_start(OcppVersion::V2_1, &mut sink).await;
    let station = &mut owner.simulator;
    station.config.request_timeout = Duration::from_secs(30);
    let next = station.send_next_or_disconnect(&mut sink).await;
    assert_eq!(next.is_some(), written);
    if written {
      // A slow successful write still leaves the full response interval.
      tokio::time::advance(Duration::from_secs(29)).await;
      station.check_pending_timeout();
      assert!(station.pending.is_some());
      tokio::time::advance(Duration::from_secs(1)).await;
      station.check_pending_timeout();
      assert!(station.pending.is_none());
    }
    let error = start.wait().await.unwrap_err();
    assert_eq!(error.kind(), crate::ErrorKind::Timeout);
    assert_eq!(error.delivery(), crate::Delivery::Uncertain);
  }
}

#[tokio::test]
async fn shutdown_restores_suspended_connectors_alongside_start_rollback() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut sink = NotReady;
    let (mut owner, observations, mut start) =
      queued_start(protocol, &mut sink).await;
    owner.simulator.config.outbound_queue_limit = 1;
    super::backlog::fill_backlog(&mut owner.simulator, 1);
    {
      let send = owner.simulator.send_next_or_disconnect(&mut sink);
      tokio::pin!(send);
      assert!(futures_util::poll!(&mut send).is_pending());
    }
    let suspended = observations.snapshot();
    assert!(suspended.connectors[&1].transaction.is_some());
    assert_eq!(
      suspended.connectors[&2].status,
      ConnectorStatus::Unavailable
    );

    // Only connector 1 has a transaction to roll back. Connector 2
    // must recover in the same publication, before the receipt resolves.
    let (_, rollback) =
      snapshot_at_next_event(&observations, async { drop(owner) }).await;
    let error = start.wait().await.unwrap_err();
    assert_eq!(error.delivery(), crate::Delivery::NotSent);
    let shutdown = observations.snapshot();
    assert_eq!(shutdown.connection, crate::ConnectionState::Shutdown);
    for id in [1, 2] {
      assert!(shutdown.connectors[&id].transaction.is_none());
      assert_eq!(shutdown.connectors[&id].status, ConnectorStatus::Available);
      assert_eq!(rollback.connectors[&id], shutdown.connectors[&id]);
    }
  }
}

#[tokio::test]
async fn task_cancellation_rolls_back_only_unsubmitted_starts() {
  for mut sink in [NotReady, StalledFlush] {
    let (mut owner, observations, mut start) =
      queued_start(OcppVersion::V2_1, &mut sink).await;
    {
      let send = owner.simulator.send_next_or_disconnect(&mut sink);
      tokio::pin!(send);
      assert!(futures_util::poll!(&mut send).is_pending());
    }
    drop(owner);
    let error = start.wait().await.unwrap_err();
    let snapshot = observations.snapshot();
    if matches!(sink, NotReady) {
      assert_eq!(error.delivery(), crate::Delivery::NotSent);
      assert!(snapshot.connectors[&1].transaction.is_none());
    } else {
      assert_eq!(error.delivery(), crate::Delivery::Uncertain);
      assert!(snapshot.connectors[&1].transaction.is_some());
    }
  }
}

#[tokio::test(start_paused = true)]
async fn a_trigger_shares_its_slot_with_an_earlier_deferred_change() {
  use crate::ocpp::TriggerMessage_V2_X;

  let mut station = super::boot::registered_station_for(OcppVersion::V2_1);
  station.config.outbound_queue_limit = 1;
  station.boot_registration_status = BootRegistrationStatus::AwaitingResponse;
  station.set_connector_status(1, "Faulted", true).unwrap();
  station
    .trigger_message_v2_x(TriggerMessage_V2_X::StatusNotification, Some(1))
    .unwrap();
  station
    .apply_call_result_context(
      &PendingContext::Boot,
      &json!({"status":"Accepted"}),
    )
    .unwrap();
  let mut sink = NotReady;
  {
    let send = station.try_send_next(&mut sink);
    tokio::pin!(send);
    assert!(futures_util::poll!(&mut send).is_pending());
  }
  assert_eq!(station.queue.len(), 1);
  assert!(!station.queue[0].triggered_by_csms);
  assert!(station.pending.is_none());
  let (mut write, _rx, _tx, _peer) = in_memory_ws_pair().await;
  station.try_send_next(&mut write).await.unwrap();
  assert_eq!(station.queue.len(), 1);
  assert!(station.queue[0].triggered_by_csms);
}

#[tokio::test(start_paused = true)]
async fn a_release_survives_refusal_but_only_current_state_follows_a_write() {
  for protocol in v2_x_protocols() {
    for mut sink in [NotReady, FullOnSend, WriteError, StalledFlush] {
      let mut station = super::boot::registered_station_for(protocol);
      station.config.outbound_queue_limit = 1;
      station.reserve_connector(1, 42).unwrap();
      station.begin_call_write("reserved".into());
      station.handle_call_result("reserved", &json!({})).unwrap();
      station.set_connector_status(1, "Preparing", false).unwrap();
      station.cancel_reservation(42).unwrap();
      let release = station.queue[0].payload.clone();
      assert_eq!(release["connectorStatus"], "Available");
      let unsent = matches!(sink, NotReady | FullOnSend);
      for _ in 0..2 {
        assert!(station.send_next_or_disconnect(&mut sink).await.is_none());
        assert_eq!(station.deferred_statuses.len(), usize::from(unsent));
        station.connected = true;
        station.disconnected_at = None;
        station.reconcile_reconnected_statuses();
        station.enqueue_unreported_statuses(Duration::ZERO).unwrap();
        if unsent {
          assert_eq!(station.queue[0].payload, release);
        }
      }
      if unsent {
        station.begin_call_write("release".into());
        station.handle_call_result("release", &json!({})).unwrap();
        station.enqueue_deferred_status_notifications();
      }
      let actual = station.queue.pop_front().unwrap();
      assert_eq!(actual.payload["evseId"], 1);
      assert_eq!(actual.payload["connectorStatus"], "Occupied");
      assert!(station.queue.is_empty());
      assert!(station.deferred_statuses.is_empty());
    }
  }
}

#[tokio::test(start_paused = true)]
async fn only_a_possible_write_can_expose_an_outdated_status() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for mut sink in [NotReady, FullOnSend, StalledFlush] {
      let mut station = super::boot::registered_station_for(protocol);
      station.set_connector_status(1, "Faulted", true).unwrap();
      station.set_connector_status(1, "Available", true).unwrap();
      assert!(station.send_next_or_disconnect(&mut sink).await.is_none());
      station.connected = true;
      station.enqueue_unreported_statuses(Duration::ZERO).unwrap();
      // Replay the reversal only if the peer may have seen the fault.
      if matches!(sink, StalledFlush) {
        let report = station.queue.pop_front().unwrap();
        let PendingContext::StatusNotification {
          connector, report, ..
        } = report.context
        else {
          panic!("expected status replay");
        };
        assert_eq!(connector, 1);
        assert_eq!(report.status, ConnectorStatus::Available);
      }
      assert!(station.queue.is_empty());
    }
  }
}

#[tokio::test(start_paused = true)]
async fn only_an_unsent_remote_start_event_is_retained_for_reconnect() {
  for protocol in v2_x_protocols() {
    for (mut sink, existing) in [
      (FullOnSend, false),
      (StalledFlush, false),
      (FullOnSend, true),
      (StalledFlush, true),
    ] {
      let (mut write, _read, _tx, _peer) = in_memory_ws_pair().await;
      let mut station = super::boot::registered_station_for(protocol);
      if existing {
        super::boot::start_online_transaction(&mut station, &mut write).await;
      }
      station
        .handle_incoming_call(
          &mut write,
          "bind",
          "RequestStartTransaction",
          json!({"evseId":1, "remoteStartId":42,
          "idToken":{"idToken":"remote", "type":"Central"}}),
        )
        .await
        .unwrap();
      let mut event = station.queue[0].payload.clone();
      assert_eq!(
        event["eventType"],
        if existing { "Updated" } else { "Started" }
      );
      assert_eq!(event["transactionInfo"]["remoteStartId"], 42);
      assert!(station.send_next_or_disconnect(&mut sink).await.is_none());
      let tx = station.connectors[&1].transaction.as_ref().unwrap();
      assert_eq!(tx.remote_start_queued(), matches!(sink, FullOnSend));
      station.connected = true;
      station.try_send_next(&mut write).await.unwrap();
      if matches!(sink, FullOnSend) {
        event["offline"] = true.into();
        assert_eq!(station.pending.as_ref().unwrap().call.payload, event);
      } else {
        assert!(station.pending.is_none());
      }
      station.stop_transaction(1, None, false, true).unwrap();
      assert_eq!(
        station.queue[0].payload["seqNo"],
        if existing { 3 } else { 2 }
      );
    }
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
      let next = station.send_next_or_disconnect(&mut StalledFlush).await;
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
async fn stop_retries_preserve_only_attempted_writes() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for mut sink in [NotReady, StalledFlush] {
      let (mut write, _read, _tx, _peer) = in_memory_ws_pair().await;
      let mut station = super::boot::registered_station_for(protocol);
      station
        .start_transaction(1, "driver".into(), false, None, true)
        .unwrap();
      station.try_send_next(&mut write).await.unwrap();
      let id = station.pending.as_ref().unwrap().message_id.clone();
      let response = if protocol == OcppVersion::V1_6 {
        json!({"transactionId":42,"idTagInfo":{"status":"Accepted"}})
      } else {
        json!({"idTokenInfo":{"status":"Accepted"}})
      };
      station.handle_call_result(&id, &response).unwrap();
      station.try_send_next(&mut write).await.unwrap();
      let id = station.pending.as_ref().unwrap().message_id.clone();
      station.handle_call_result(&id, &json!({})).unwrap();
      let before = station.connectors[&1].status();
      station.stop_transaction(1, None, false, true).unwrap();
      assert!(station.send_next_or_disconnect(&mut sink).await.is_none());
      let attempted = matches!(sink, StalledFlush);
      let expected = if attempted {
        ConnectorStatus::Finishing
      } else {
        before
      };
      assert_eq!(station.connectors[&1].status(), expected);

      station.connected = true;
      station.stop_transaction(1, None, false, true).unwrap();
      let retry = &station.queue[0].payload;
      if protocol == OcppVersion::V1_6 {
        assert_eq!(retry["transactionId"], 42);
      } else {
        assert_eq!(retry["seqNo"], if attempted { 3 } else { 2 });
      }
      station.handle_disconnect("retry never sent");
      assert_eq!(station.connectors[&1].status(), expected);
    }
  }
}

#[tokio::test]
async fn stalled_text_and_pong_writes_disconnect_on_timeout() {
  let mut simulator = simulator_for_tests();
  simulator.config.request_timeout = Duration::from_millis(10);
  let mut write = StalledFlush;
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
    simulator.close_connection(&mut StalledFlush),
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
    .handle_ws_text(response, &mut StalledFlush)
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
    .handle_connected_command(cmd_rx.try_recv().unwrap(), &mut StalledFlush)
    .await
    .unwrap();

  {
    let mut sink = StalledFlush;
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
  let write = connection.as_deref_mut().unwrap();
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
  let mut sink = StalledFlush;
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
    station
      .send_ws_message(&mut StalledFlush, Message::Pong(Vec::new().into())),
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
        .send_ws_message(&mut StalledFlush, Message::Pong(Vec::new().into()))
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
  let next = station.send_next_or_disconnect(&mut StalledFlush).await;
  assert!(next.is_none());
  station.connected = true;
  station.enqueue_unreported_statuses(Duration::ZERO).unwrap();
  assert_eq!(station.queue[0].payload["connectorId"], 0);
  assert_eq!(station.queue[0].payload["timestamp"], then);
  assert_eq!(station.queue[1].payload["connectorId"], 1);
}
