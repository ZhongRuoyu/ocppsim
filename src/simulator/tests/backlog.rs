//! Exercises admission and recovery with a blocked status writer.

use super::boot::{registered_station_for, trigger_status_for};
use super::state::change_station_availability;
use super::ws_lifecycle::{in_memory_ws_pair, read_ocpp_frame};
use super::*;
use crate::ocpp::{OcppFrame, TriggerMessage_V1_6, build_call};
use crate::simulator::MIN_STATUS_BUDGET;

/// Independently counts the owners of each outstanding obligation.
#[track_caller]
fn check_status_accounting(station: &Engine) {
  let queued = station
    .queue
    .iter()
    .filter(|call| call.action == "StatusNotification")
    .count();
  let mut provisional = 0;
  let mut reservations = 0;
  let mut transactions = 0;
  for state in station.connectors.values() {
    if let Some(tx) = &state.transaction {
      transactions += 1;
      provisional += tx.provisional_changes.len();
      provisional += usize::from(tx.start_status.is_some());
      if let Some(stop) = &tx.stop_status {
        provisional += usize::from(!stop.reserved);
      }
    }
    reservations += usize::from(state.reservation_id().is_some());
  }
  assert_eq!(station.queued_status_count, queued);
  assert_eq!(
    station.retained_calls.transaction_calls,
    station
      .retained_calls
      .iter()
      .filter(|call| call.action != "StatusNotification")
      .count()
  );
  let transition = |call: &&crate::simulator::QueuedCall| {
    call.payload["eventType"] == "Updated"
      && matches!(
        call.payload["triggerReason"].as_str(),
        Some(
          "ChargingStateChanged"
            | "EVCommunicationLost"
            | "CablePluggedIn"
            | "AbnormalCondition"
        )
      )
  };
  assert_eq!(
    station.retained_calls.charging_changes,
    station.retained_calls.iter().filter(transition).count()
  );
  assert_eq!(
    station.queued_charging_changes,
    station.queue.iter().filter(transition).count()
  );
  let mut triggers = std::collections::BTreeMap::new();
  let mut orders = std::collections::BTreeSet::new();
  for call in &station.queue {
    if let PendingContext::TriggeredStatus { connector, order } = call.context {
      assert!(orders.insert(order));
      *triggers.entry(connector).or_insert(0) += 1;
    }
  }
  let queued_live = orders.len();
  for (order, connector) in
    station.waiting_status_triggers.checked_orders(station)
  {
    assert!(orders.insert(order));
    *triggers.entry(connector).or_insert(0) += 1;
  }
  assert_eq!(station.unsent_status_triggers.len(), triggers.len());
  for (id, count) in triggers {
    assert_eq!(station.unsent_status_triggers[&id].count, count);
  }
  assert_eq!(
    orders.len(),
    queued_live + station.waiting_status_triggers.len()
  );
  assert_eq!(station.provisional_status_count, provisional);
  for (&id, &sequence) in &station.unsent_stop_outcomes {
    assert!(
      station
        .deferred_statuses
        .get(&sequence)
        .is_some_and(|work| work.connector == id)
        || station.queue.iter().any(|call| matches!(
          &call.context,
          PendingContext::StatusNotification { connector, report, .. }
            if *connector == id && report.sequence == sequence
        ))
    );
  }
  assert_eq!(station.active_reservations, reservations);
  assert_eq!(station.active_transactions, transactions);
  assert_eq!(
    station.unsent_release_count,
    station.unsent_releases().count()
  );
}

#[test]
fn status_counts_follow_rollback_and_service_loss() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for attempted in [false, true] {
      let mut station = registered_station_for(protocol);
      station
        .start_transaction(1, "driver".into(), false, None, true)
        .unwrap();
      station.stop_transaction(1, None, false, true).unwrap();
      station.reserve_connector(2, 42).unwrap();
      check_status_accounting(&station);
      if attempted {
        station.begin_call_write("start".into());
      }
      station.handle_disconnect("lost transaction exchange");
      check_status_accounting(&station);
      assert_eq!(station.provisional_status_count, 0);
      assert_eq!(station.active_reservations, 1);
      resume_registration(&mut station);
      station.enqueue_all_status_notifications().unwrap();
      check_status_accounting(&station);
      station.set_connector_status(2, "Faulted", true).unwrap();
      check_status_accounting(&station);
      assert_eq!(station.active_reservations, 0);
    }
  }
}

#[test]
fn terminal_work_counts_sessions_until_completion_or_rollback() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let (mut station, mut diagnostics) =
      simulator_for_tests_with_protocol_and_ui(protocol);
    let mut check = |expected| {
      let mut updates = 0;
      while let Ok(event) = diagnostics.try_recv() {
        match event {
          Diagnostic::RuntimeState(work) | Diagnostic::Snapshot(_, work) => {
            assert_eq!(work.active_transactions, expected);
            updates += 1;
          }
          Diagnostic::Log { .. } => {}
        }
      }
      assert!(updates > 0);
    };
    station
      .start_transaction(1, "local".into(), false, None, false)
      .unwrap();
    check(1);
    super::boot::register_station(&mut station);
    check(1);
    station
      .start_transaction(2, "online".into(), false, None, true)
      .unwrap();
    check(2);
    // Only the unwritten start rolls back on disconnect.
    station.handle_disconnect("before submission");
    check(1);
    station.stop_transaction(1, None, false, false).unwrap();
    check(0);
  }
}

#[test]
fn yielding_and_settling_work_cannot_create_more_status_capacity() {
  let mut station = registered_station_for(OcppVersion::V1_6);
  station.config.outbound_queue_limit = 3;
  let trigger = TriggerMessage_V1_6::StatusNotification;
  station
    .trigger_message_v1_6_standard(trigger, Some(1))
    .unwrap();
  station
    .start_transaction(1, "driver".into(), false, None, true)
    .unwrap();
  station.stop_transaction(1, None, false, true).unwrap();
  // One trigger and both provisional transaction reports fill the last
  // three places, even before the start has a CSMS transaction ID.
  for _ in 0..MIN_STATUS_BUDGET {
    station.enqueue_status_notification(2).unwrap();
  }
  assert!(!station.status_backlog_full());
  station.enqueue_status_notification(2).unwrap();
  assert!(station.status_backlog_full());
  check_status_accounting(&station);
  let (_, start) = station.take_next_call().unwrap();
  check_status_accounting(&station);
  assert_eq!(station.waiting_status_triggers.len(), 1);
  assert!(station.status_backlog_full());
  assert_eq!(
    station
      .trigger_message_v1_6_standard(trigger, Some(2))
      .unwrap(),
    ResponseStatus::Rejected
  );
  station
    .apply_call_result_context(
      &start.context,
      &json!({
        "transactionId": 42, "idTagInfo": {"status":"Accepted"}
      }),
    )
    .unwrap();
  check_status_accounting(&station);
  assert!(station.status_backlog_full());
  station.config.outbound_queue_limit = 0;
  assert!(!station.status_backlog_full());
}

#[test]
fn status_pressure_rejects_local_work_before_mutation() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for pending in [false, true] {
      let mut station = registered_station_for(protocol);
      station.config.outbound_queue_limit = 1;
      if pending {
        station.boot_registration_status = BootRegistrationStatus::Pending;
      }
      let mut rejected = false;
      for status in ["Faulted", "Available"]
        .into_iter()
        .cycle()
        .take(2 * MIN_STATUS_BUDGET)
      {
        let previous = station.connectors[&1].status();
        if station.set_connector_status(1, status, true).is_err() {
          assert_eq!(station.connectors[&1].status(), previous);
          rejected = true;
          break;
        }
      }
      assert!(rejected, "{protocol:?} pending={pending}");
    }
  }
}

/// Attaches public operation receipts to an existing station.
fn command_handle(
  station: &mut Engine,
) -> (
  crate::SimulatorHandle,
  mpsc::UnboundedReceiver<EngineMessage>,
) {
  let (publisher, observations, _) =
    crate::simulator::events::Publisher::new(station.config.protocol);
  station.initialize_observations(publisher);
  let (commands, queue) = mpsc::unbounded_channel();
  let (interrupt, _) = tokio::sync::watch::channel(None);
  let handle = crate::SimulatorHandle::new(commands, interrupt, observations);
  (handle, queue)
}

#[tokio::test]
async fn pending_local_operation_reports_queue_full_without_applying() {
  let mut station = registered_station_for(OcppVersion::V2_0_1);
  station.boot_registration_status = BootRegistrationStatus::Pending;
  for _ in 0..MIN_STATUS_BUDGET + 3 {
    station.enqueue_status_notification(1).unwrap();
  }
  let (handle, mut queue) = command_handle(&mut station);
  check_status_rejected(&mut station, &handle, &mut queue).await;
}

/// Checks admission through the public receipt and published state.
async fn check_status_rejected(
  station: &mut Engine,
  handle: &crate::SimulatorHandle,
  queue: &mut mpsc::UnboundedReceiver<EngineMessage>,
) {
  let before = handle.observations().snapshot().connectors[&1].clone();
  let mut operation = handle
    .set_connector_status(1, ConnectorStatus::Faulted)
    .unwrap();
  let (mut write, _rx, _tx, _peer) = in_memory_ws_pair().await;
  station
    .handle_connected_command(queue.try_recv().unwrap(), &mut write)
    .await
    .unwrap();
  let error = operation.wait().await.unwrap_err();
  assert_eq!(error.kind(), crate::ErrorKind::QueueFull);
  assert_eq!(error.delivery(), crate::Delivery::NotSent);
  assert!(!error.was_applied());
  assert_eq!(handle.observations().snapshot().connectors[&1], before);
}

#[tokio::test]
async fn registration_blocks_new_reservations_but_allows_live_triggers() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    station.connected = true;
    station.boot_registration_status = BootRegistrationStatus::Pending;
    for id in 1..=10 {
      assert_eq!(
        station.reserve_connector(1, id).unwrap(),
        ResponseStatus::Unavailable
      );
    }
    assert!(station.deferred_statuses.is_empty());
    trigger_status_for(&mut station, "TriggerMessage", 1).await;
    let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
    station.try_send_next(&mut write).await.unwrap();
    let OcppFrame::Call {
      payload,
      message_id,
      ..
    } = read_ocpp_frame(&mut peer).await
    else {
      panic!("expected live status")
    };
    let field = if protocol == OcppVersion::V1_6 {
      "status"
    } else {
      "connectorStatus"
    };
    assert_eq!(payload[field], "Unavailable");
    station.handle_call_result(&message_id, &json!({})).unwrap();
    station
      .apply_call_result_context(
        &PendingContext::Boot,
        &json!({
          "status": "Accepted", "interval": 0
        }),
      )
      .unwrap();
    assert_eq!(
      station.reserve_connector(1, 42).unwrap(),
      ResponseStatus::Accepted
    );
  }
}

#[tokio::test(start_paused = true)]
async fn registration_restoration_precedes_a_reservation_in_1_6() {
  for limit in [1, 2, 3] {
    let mut station = simulator_for_tests();
    station.config.outbound_queue_limit = limit;
    station.begin_session().unwrap();
    station.begin_call_write("first".into());
    station
      .handle_call_result(
        "first",
        &json!({
          "status":"Pending", "interval":10, "currentTime":now_timestamp()
        }),
      )
      .unwrap();
    trigger_status_for(&mut station, "TriggerMessage", 2).await;
    assert_eq!(write_status(&mut station).await["status"], "Unavailable");
    acknowledge_status(&mut station);
    tokio::time::advance(Duration::from_secs(11)).await;
    station.check_boot_retry();
    station.begin_call_write("retry".into());
    station
      .handle_call_result(
        "retry",
        &json!({
          "status":"Accepted", "interval":0, "currentTime":now_timestamp()
        }),
      )
      .unwrap();
    assert_eq!(write_status(&mut station).await["connectorId"], 0);
    tokio::time::advance(Duration::from_secs(10)).await;
    let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
    station
      .handle_incoming_call(
        &mut write,
        "reserve",
        "ReserveNow",
        json!({
          "connectorId": 2, "reservationId": 7, "idTag": "driver",
          "expiryDate": "2035-01-01T00:00:00Z"
        }),
      )
      .await
      .unwrap();
    let OcppFrame::CallResult { payload, .. } =
      read_ocpp_frame(&mut peer).await
    else {
      panic!("expected a reservation decision")
    };
    assert_eq!(payload["status"], "Accepted");
    acknowledge_status(&mut station);
    let mut reports = Vec::new();
    while !station.queue.is_empty() {
      let status = write_status(&mut station).await;
      if status["connectorId"] == 2 {
        reports.push(status["status"].clone());
      }
      acknowledge_status(&mut station);
    }
    assert_eq!(
      reports,
      [json!("Available"), json!("Reserved")],
      "limit {limit}"
    );
    check_status_accounting(&station);
  }
}

#[tokio::test]
async fn registration_preserves_an_unwritten_outage_and_restoration_in_1_6() {
  for limit in 1..=4 {
    // Reserve while the fault, outage or controller baseline is in flight.
    for reserve_at in 0..=2 {
      let mut station = simulator_for_tests();
      station.config.outbound_queue_limit = limit;
      station.begin_session().unwrap();
      station.begin_call_write("boot".into());
      station.set_connector_status(1, "Faulted", true).unwrap();
      station.set_connector_status(1, "Available", true).unwrap();
      station
        .handle_call_result(
          "boot",
          &json!({
            "status":"Accepted", "interval":0, "currentTime":now_timestamp()
          }),
        )
        .unwrap();

      let mut reports = Vec::new();
      let mut written = 0;
      while !station.queue.is_empty() {
        let report = write_status(&mut station).await;
        if report["connectorId"] == 1 {
          reports.push(report["status"].clone());
        }
        if written == reserve_at {
          assert_eq!(
            station.reserve_connector(1, 7).unwrap(),
            ResponseStatus::Accepted
          );
        }
        written += 1;
        acknowledge_status(&mut station);
      }
      assert_eq!(
        reports,
        ["Faulted", "Unavailable", "Available", "Reserved"],
        "limit={limit}, reserve_at={reserve_at}"
      );
      check_status_accounting(&station);
    }
  }
}

/// Leaves the writer blocked with work for one EVSE.
pub(super) fn fill_backlog(station: &mut Engine, evse: u16) {
  for _ in 0..MIN_STATUS_BUDGET + 10 {
    station.enqueue_status_notification(evse).unwrap();
  }
  assert!(station.status_backlog_full());
  station.update_status_pressure();
}

#[tokio::test(start_paused = true)]
async fn cancellation_is_answered_before_unrelated_reports_drain() {
  for protocol in v2_x_protocols() {
    let mut station = registered_station_for(protocol);
    station.config.outbound_queue_limit = 1;
    assert_eq!(
      station.reserve_connector(2, 42).unwrap(),
      ResponseStatus::Accepted
    );
    fill_backlog(&mut station, 1);
    let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
    let request =
      build_call("cancel", "CancelReservation", &json!({"reservationId":42}));
    station.handle_ws_text(request, &mut write).await.unwrap();
    assert_no_reservations(&station);
    let OcppFrame::CallResult {
      message_id,
      payload,
    } = read_ocpp_frame(&mut peer).await
    else {
      panic!("expected cancellation reply")
    };
    assert_eq!(message_id, "cancel");
    assert_eq!(payload["status"], "Accepted");
    let reports = station
      .deferred_statuses
      .values()
      .filter(|work| work.connector == 2)
      .map(|work| work.report.status)
      .collect::<Vec<_>>();
    assert_eq!(
      reports,
      [ConnectorStatus::Available, ConnectorStatus::Unavailable]
    );
    station.handle_disconnect("before writing any status");
    assert_eq!(station.deferred_statuses.len(), 1);
    let release = station.deferred_statuses.values().next().unwrap();
    assert_eq!(release.connector, 2);
    assert_eq!(release.report.status, ConnectorStatus::Available);
  }
}

#[tokio::test(start_paused = true)]
async fn slow_but_responsive_peer_receives_accepted_trigger_under_pressure() {
  let mut station = registered_station_for(OcppVersion::V2_1);
  station.config.outbound_queue_limit = 2;
  trigger_status_for(&mut station, "TriggerMessage", 1).await;
  fill_backlog(&mut station, 1);
  let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
  let request = build_call(
    "change",
    "ChangeAvailability",
    &json!({"operationalStatus":"Inoperative"}),
  );
  station.handle_ws_text(request, &mut write).await.unwrap();
  let mut trigger_count = 0;
  let mut replied = false;
  while !station.queue.is_empty()
    || !station.deferred_statuses.is_empty()
    || !station.waiting_status_triggers.is_empty()
  {
    assert!(station.send_next_or_disconnect(&mut write).await.is_some());
    let mut frame = read_ocpp_frame(&mut peer).await;
    if let OcppFrame::CallResult { message_id, .. } = frame {
      assert_eq!(message_id, "change");
      replied = true;
      frame = read_ocpp_frame(&mut peer).await;
    }
    let OcppFrame::Call {
      message_id,
      payload,
      ..
    } = frame
    else {
      panic!("expected status report")
    };
    if station.pending.as_ref().unwrap().call.triggered_by_csms {
      assert_eq!(payload["evseId"], 1);
      trigger_count += 1;
    }
    tokio::time::advance(station.config.request_timeout / 3).await;
    station.handle_call_result(&message_id, &json!({})).unwrap();
  }
  assert!(replied);
  assert_eq!(trigger_count, 1);
  assert!(station.connected);
}

#[tokio::test]
async fn live_trigger_survives_repeated_booking_and_cancellation() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for slots in [1, 4] {
      let mut station = registered_station_for(protocol);
      station.config.outbound_queue_limit = slots;
      trigger_status_for(&mut station, "TriggerMessage", 1).await;
      let mut expected = std::collections::VecDeque::new();
      let mut delivered = false;
      let mut booked = None;
      for i in 0..32 {
        if i >= 2 {
          let current = station.status_for_report(1).unwrap();
          let payload = write_status(&mut station).await;
          let status = status_value(&payload);
          if station.pending.as_ref().unwrap().call.triggered_by_csms {
            assert!(expected.is_empty());
            assert_eq!(status, current.as_str());
            acknowledge_status(&mut station);
            delivered = true;
            break;
          }
          if status == "Unavailable" {
            assert!(expected.is_empty());
          } else {
            assert_eq!(status, expected.pop_front().unwrap());
          }
        }
        if let Some(id) = booked.take() {
          assert_eq!(
            station.cancel_reservation(id).unwrap(),
            ResponseStatus::Accepted
          );
          if protocol != OcppVersion::V1_6
            || station.status_for_report(1).unwrap()
              == ConnectorStatus::Available
          {
            expected.push_back("Available");
          }
        } else {
          let status = station.status_for_report(1).unwrap();
          let result = station.reserve_connector(1, i).unwrap();
          if result == ResponseStatus::Accepted {
            assert_eq!(status, ConnectorStatus::Available);
            expected.push_back("Reserved");
            booked = Some(i);
          } else {
            assert_eq!(status, ConnectorStatus::Unavailable);
            assert_eq!(result, ResponseStatus::Unavailable);
          }
        }
        assert!(!station.service.suspended);
        assert_eq!(
          station.status_for_report(2).unwrap(),
          ConnectorStatus::Available
        );
        if i >= 2 {
          acknowledge_status(&mut station);
        }
      }
      assert!(delivered, "{protocol:?}, slots={slots}");
      drain_statuses(&mut station);
      assert_eq!(
        station.reserve_connector(1, 99).unwrap(),
        ResponseStatus::Accepted
      );
    }
  }
}

fn status_value(payload: &Value) -> &str {
  payload["connectorStatus"]
    .as_str()
    .or_else(|| payload["status"].as_str())
    .unwrap()
}

#[tokio::test]
async fn repeat_boot_cannot_keep_passing_an_accepted_live_trigger() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = registered_station_for(protocol);
    trigger_status_for(&mut station, "TriggerMessage", 1).await;
    // Queueing a boot immediately gates the writer, even if the live
    // request has not had a chance to yield yet.
    assert!(station.request_boot(true).is_err());
    if protocol == OcppVersion::V1_6 {
      assert_eq!(
        station
          .trigger_message_v1_6_standard(
            TriggerMessage_V1_6::BootNotification,
            None
          )
          .unwrap(),
        ResponseStatus::Rejected
      );
    }
    assert!(station.post_boot_ocpp_requests_allowed());
    assert_eq!(status_value(&write_status(&mut station).await), "Available");
    assert!(station.pending.as_ref().unwrap().call.triggered_by_csms);
    acknowledge_status(&mut station);
    station.request_boot(true).unwrap();
    assert_eq!(station.queue[0].action, "BootNotification");
  }
}

#[tokio::test]
async fn interrupted_live_trigger_restores_service_after_reservation_churn() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for written in [false, true] {
      let mut station = registered_station_for(protocol);
      station.config.outbound_queue_limit = 1;
      let (handle, mut queue) = command_handle(&mut station);
      trigger_status_for(&mut station, "TriggerMessage", 1).await;
      for id in 1..=2 {
        assert_eq!(
          station.reserve_connector(1, id).unwrap(),
          ResponseStatus::Accepted
        );
        station.cancel_reservation(id).unwrap();
        if id == 1 {
          assert_eq!(
            status_value(&write_status(&mut station).await),
            "Reserved"
          );
          acknowledge_status(&mut station);
          // No service change for a single yield.
          assert_eq!(
            station.status_for_report(1).unwrap(),
            ConnectorStatus::Available
          );
        }
      }
      // H02 requires the release notice even during a service outage.
      let release = (protocol != OcppVersion::V1_6).then_some("Available");
      for expected in ["Available", "Reserved"]
        .into_iter()
        .chain(release)
        .chain(["Unavailable"])
      {
        let payload = write_status(&mut station).await;
        assert_eq!(status_value(&payload), expected);
        assert!(!station.pending.as_ref().unwrap().call.triggered_by_csms);
        acknowledge_status(&mut station);
      }
      assert_eq!(
        station.reserve_connector(1, 3).unwrap(),
        ResponseStatus::Unavailable
      );
      let before = handle.observations().snapshot();
      assert_eq!(before.connectors[&1].status, ConnectorStatus::Unavailable);
      assert_eq!(before.connectors[&2].status, ConnectorStatus::Available);
      station.config.outbound_queue_limit = 3;
      assert!(station.has_outbound_queue_capacity(1));
      check_status_rejected(&mut station, &handle, &mut queue).await;
      if written {
        assert_eq!(
          status_value(&write_status(&mut station).await),
          "Unavailable"
        );
        assert!(station.pending.as_ref().unwrap().call.triggered_by_csms);
      }
      station.handle_disconnect("interrupt live status");
      assert_eq!(
        handle.observations().snapshot().connectors[&1].status,
        ConnectorStatus::Available
      );
      resume_registration(&mut station);
      reconnect(&mut station);
      assert!(station.unsent_status_triggers.is_empty());
      assert_eq!(status_value(&write_status(&mut station).await), "Available");
      acknowledge_status(&mut station);
      assert_eq!(
        station.reserve_connector(1, 3).unwrap(),
        ResponseStatus::Accepted
      );
    }
  }
}

#[tokio::test]
async fn a_boot_baseline_reuses_only_an_uninterrupted_release() {
  for protocol in v2_x_protocols() {
    for unplugged in [false, true] {
      let mut station = registered_station_for(protocol);
      station.config.outbound_queue_limit = 1;
      trigger_status_for(&mut station, "TriggerMessage", 1).await;
      station.reserve_connector(1, 7).unwrap();
      assert_eq!(status_value(&write_status(&mut station).await), "Reserved");
      acknowledge_status(&mut station);
      station.cancel_reservation(7).unwrap();
      assert_eq!(
        station.status_for_report(1).unwrap(),
        ConnectorStatus::Unavailable
      );
      station.handle_disconnect("release still unwritten");
      if unplugged {
        station.set_connector_status(1, "Preparing", false).unwrap();
        station.set_connector_status(1, "Available", false).unwrap();
      }
      station.config.firmware = "changed".into();
      super::boot::accept_registration(&mut station);
      let mut reports = Vec::new();
      while !station.queue.is_empty() {
        let report = write_status(&mut station).await;
        if report["evseId"] == 1 {
          reports.push(report["connectorStatus"].clone());
        }
        acknowledge_status(&mut station);
      }
      assert_eq!(
        reports,
        vec![json!("Available"); 1 + usize::from(unplugged)]
      );
      assert_eq!(station.unsent_release_count, 0);
      check_status_accounting(&station);
    }
  }
}

#[test]
fn charging_changes_share_the_status_budget_and_leave_room_for_stops() {
  for protocol in v2_x_protocols() {
    let mut station = charging_station(protocol, 1);
    let profile = |limit| {
      json!({
        "chargingSchedule": [{
          "chargingRateUnit": "W",
          "chargingSchedulePeriod": [{"startPeriod": 0, "limit": limit}]
        }]
      })
    };
    for _ in 0..MIN_STATUS_BUDGET + station.connectors.len() {
      station.defer_status_notification(2, ConnectorStatus::Available);
    }
    assert!(!station.status_backlog_full());
    assert_eq!(
      station.apply_set_charging_profile(1, &profile(0)).unwrap(),
      ResponseStatus::Accepted
    );
    assert!(station.status_backlog_full());
    assert_eq!(
      station.apply_set_charging_profile(1, &profile(10)).unwrap(),
      ResponseStatus::Rejected
    );
    assert_eq!(station.connectors[&1].charging_state(), "SuspendedEVSE");
    assert_eq!(station.queued_charging_changes, 1);
    assert!(station.has_outbound_queue_capacity(1));
    station.stop_transaction(1, None, true, true).unwrap();
    assert!(station.queue.back().unwrap().committed_stop);
    check_status_accounting(&station);
  }
}

/// Sends a credential replacement with a transaction-specific limit.
async fn replace_with_limit(
  station: &mut Engine,
  id: i64,
  limit: i64,
) -> Value {
  let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
  let request = json!({
    "evseId": 1, "remoteStartId": id,
    "idToken": {"idToken": format!("driver-{id}"), "type": "Central"},
    "chargingProfile": {
      "id": 1, "stackLevel": 0, "chargingProfilePurpose": "TxProfile",
      "chargingProfileKind": "Absolute",
      "chargingSchedule": [{
        "id": 1, "startSchedule": now_timestamp(), "chargingRateUnit": "W",
        "chargingSchedulePeriod": [{"startPeriod": 0, "limit": limit}]
      }]
    }
  });
  station
    .handle_incoming_call(
      &mut write,
      &format!("remote-{id}"),
      "RequestStartTransaction",
      request,
    )
    .await
    .unwrap();
  let OcppFrame::CallResult { payload, .. } = read_ocpp_frame(&mut peer).await
  else {
    panic!("expected a replacement decision")
  };
  payload
}

#[tokio::test]
async fn replacement_profiles_respect_pressure_before_changing_credentials() {
  for protocol in v2_x_protocols() {
    let mut station = registered_station_for(protocol);
    station.config.outbound_queue_limit = 3;
    station
      .start_transaction(1, "initial".into(), false, None, true)
      .unwrap();
    station.begin_call_write("previous".into());
    // Keep the next credential ahead of its own suspension or resumption.
    let budget = MIN_STATUS_BUDGET + station.connectors.len();
    for index in 0..=budget {
      let id = i64::try_from(index).unwrap();
      let response = replace_with_limit(&mut station, id, 10 * (id % 2)).await;
      // The start's occupancy is still waiting behind the replacements.
      // With that report plus one transition per accepted replacement,
      // the next change must be rejected once the threshold is crossed.
      if index == budget {
        assert_eq!(response["status"], "Rejected");
        assert_eq!(station.queue.len(), budget + 1);
        let tx = station.connectors[&1].transaction.as_ref().unwrap();
        assert_eq!(tx.remote_start_id, Some(id - 1));
        assert_eq!(tx.id_token, format!("driver-{}", id - 1));
        assert_eq!(tx.credential_generation, u64::try_from(id).unwrap());
        assert_eq!(
          station.connectors[&1].charging_state(),
          if id % 2 == 0 {
            "Charging"
          } else {
            "SuspendedEVSE"
          }
        );
        break;
      }
      assert_eq!(response["status"], "Accepted");
      station
        .handle_call_result(
          "previous",
          &json!({"idTokenInfo":{"status":"Accepted"}}),
        )
        .unwrap();
      assert_eq!(station.queue[0].payload["triggerReason"], "RemoteStart");
      station.begin_call_write("previous".into());
    }
    check_status_accounting(&station);
  }
}

#[tokio::test]
async fn at_capacity_a_queued_start_can_only_take_a_no_cost_override() {
  for protocol in v2_x_protocols() {
    let mut station = registered_station_for(protocol);
    station.config.outbound_queue_limit = 1;
    station
      .start_transaction(1, "initial".into(), false, None, true)
      .unwrap();
    fill_backlog(&mut station, 2);
    let initial = station.queue[0].payload.clone();
    assert_eq!(
      replace_with_limit(&mut station, 1, 0).await["status"],
      "Rejected"
    );
    assert_eq!(station.queue[0].payload, initial);
    assert!(station.connectors[&1].transaction_profile().is_none());
    assert_eq!(
      replace_with_limit(&mut station, 2, 10).await["status"],
      "Accepted"
    );
    assert_eq!(station.queue.len(), 1);
    let start = &station.queue[0].payload;
    assert_eq!(start["seqNo"], 1);
    assert_eq!(start["transactionInfo"]["remoteStartId"], 2);
    assert_eq!(start["transactionInfo"]["chargingState"], "Charging");
    assert_eq!(start["idToken"]["idToken"], "driver-2");
    check_status_accounting(&station);
  }
}

#[test]
fn another_outage_during_registration_keeps_the_earlier_changes_first() {
  for protocol in v2_x_protocols() {
    let mut station = charging_station(protocol, 1);
    station.handle_disconnect("offline suspension");
    station
      .set_connector_status(1, "SuspendedEV", false)
      .unwrap();
    station.config.firmware = "changed".into();
    resume_registration(&mut station);
    station.begin_call_write("boot".into());
    station.set_connector_status(1, "Charging", true).unwrap();
    station.handle_disconnect("boot interrupted");
    check_status_accounting(&station);
    assert_eq!(station.retained_calls.charging_changes, 2);
    super::boot::accept_registration(&mut station);
    for (seq, expected) in [(2, "SuspendedEV"), (3, "Charging")] {
      let event = &station.queue[0].payload;
      assert_eq!(event["seqNo"], seq);
      assert_eq!(event["offline"], true);
      assert_eq!(event["transactionInfo"]["chargingState"], expected);
      assert_schema_valid(
        &schema_path(v2_x_schema_dir(protocol), "TransactionEventRequest.json"),
        event,
      );
      station.begin_call_write("change".into());
      station.handle_call_result("change", &json!({})).unwrap();
    }
    check_status_accounting(&station);
  }
}

#[tokio::test(start_paused = true)]
async fn a_refused_trigger_keeps_its_place_across_credential_replacement() {
  use super::transport::BlockedSink::{ClosedOnReady, FullOnSend, NotReady};
  use crate::ocpp::TriggerMessage_V2_X;

  for protocol in v2_x_protocols() {
    for mut sink in [ClosedOnReady, FullOnSend, NotReady] {
      let mut station = registered_station_for(protocol);
      station
        .start_transaction(1, "driver".into(), false, None, true)
        .unwrap();
      station.begin_call_write("start".into());
      station.handle_disconnect("lost authorization response");

      // Two changes predate the boot attempt. Two more wait behind it.
      let change = |station: &mut Engine, energy, phase| {
        station
          .set_meter_value(1, MeterReading::energy(energy))
          .unwrap();
        station
          .set_connector_status(1, phase, station.connected)
          .unwrap();
      };
      change(&mut station, 100, "SuspendedEV");
      change(&mut station, 200, "Charging");
      station.config.firmware = "changed".into();
      resume_registration(&mut station);
      station.begin_call_write("boot".into());
      station
        .handle_call_result(
          "boot",
          &json!({
            "status": "Pending", "interval": 1, "currentTime": now_timestamp()
          }),
        )
        .unwrap();
      change(&mut station, 300, "SuspendedEV");
      change(&mut station, 400, "Charging");
      assert_eq!(
        station
          .trigger_message_v2_x(TriggerMessage_V2_X::TransactionEvent, Some(1))
          .unwrap(),
        ResponseStatus::Accepted
      );
      assert!(station.send_next_or_disconnect(&mut sink).await.is_none());
      tokio::time::advance(Duration::from_secs(2)).await;
      super::boot::accept_registration(&mut station);
      assert_eq!(
        replace_with_limit(&mut station, 42, 10).await["status"],
        "Accepted"
      );

      // The new credential must go first. Each captured transition must
      // keep its relative sequence, and the trigger still samples live.
      station
        .set_meter_value(1, MeterReading::energy(500))
        .unwrap();
      for seq in [6, 2, 3, 4, 5, 7] {
        let (action, event) = write_next(&mut station).await;
        assert_eq!(action, "TransactionEvent");
        assert_eq!(event["seqNo"], seq);
        if seq == 6 {
          assert_eq!(event["triggerReason"], "RemoteStart");
          assert_eq!(event["transactionInfo"]["remoteStartId"], 42);
        } else {
          let reason = if seq == 7 {
            "Trigger"
          } else {
            "ChargingStateChanged"
          };
          assert_eq!(event["triggerReason"], reason);
          assert_eq!(event["offline"], true);
          assert_eq!(
            event["meterValue"][0]["sampledValue"][0]["value"],
            if seq == 7 { 500 } else { (seq - 1) * 100 }
          );
        }
        let id = station.pending.as_ref().unwrap().message_id.clone();
        station
          .handle_call_result(
            &id,
            &json!({"idTokenInfo":{"status":"Accepted"}}),
          )
          .unwrap();
      }
    }
  }
}

#[tokio::test]
async fn retained_charging_pressure_applies_before_reconnect_is_published() {
  use super::transport::snapshot_at_next_event;

  for protocol in v2_x_protocols() {
    let mut station = charging_station(protocol, 1);
    station.set_connector_status(2, "Faulted", true).unwrap();
    assert_eq!(
      write_status(&mut station).await["connectorStatus"],
      "Faulted"
    );
    acknowledge_status(&mut station);
    station.handle_disconnect("offline repair");
    station.set_connector_status(2, "Available", false).unwrap();
    let phases = ["SuspendedEV", "Charging"];
    let count = MIN_STATUS_BUDGET + station.connectors.len() + 1;
    for index in 0..count {
      station
        .set_connector_status(1, phases[index % 2], false)
        .unwrap();
    }
    let (handle, _commands) = command_handle(&mut station);
    let (_, snapshot) = snapshot_at_next_event(handle.observations(), async {
      resume_registration(&mut station);
    })
    .await;
    assert_eq!(snapshot.connection, crate::ConnectionState::Connected);
    assert_eq!(snapshot.connectors[&2].status, ConnectorStatus::Unavailable);

    let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
    let mut changes = Vec::new();
    let mut updates = 0;
    while !station.queue.is_empty() {
      station.try_send_next(&mut write).await.unwrap();
      let OcppFrame::Call {
        action,
        message_id,
        payload,
      } = read_ocpp_frame(&mut peer).await
      else {
        panic!("expected a report")
      };
      if action == "TransactionEvent" {
        updates += 1;
      } else if payload["evseId"] == 2 {
        changes.push(payload["connectorStatus"].clone());
      }
      station.handle_call_result(&message_id, &json!({})).unwrap();
      station.admit_waiting_calls();
    }
    assert_eq!(updates, count);
    assert_eq!(changes, ["Unavailable", "Available"]);
    assert_eq!(
      handle.observations().snapshot().connectors[&2].status,
      ConnectorStatus::Available
    );
    check_status_accounting(&station);
  }
}

#[tokio::test(start_paused = true)]
async fn retained_meter_samples_keep_their_origin_across_write_failures() {
  use super::transport::{BlockedSink, snapshot_at_next_event};
  use crate::ocpp::TriggerMessage_V2_X;

  for protocol in v2_x_protocols() {
    for (sink, trigger) in [
      (None, false),
      (Some(BlockedSink::FullOnSend), false),
      (Some(BlockedSink::NotReady), true),
    ] {
      let mut station = charging_station(protocol, 1);
      station.config.outbound_queue_limit = 2;
      let (handle, mut commands) = command_handle(&mut station);
      let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
      station
        .set_meter_value(1, MeterReading::energy(100))
        .unwrap();
      let mut meter = handle
        .send_meter(1, Measurand::EnergyActiveImportRegister)
        .unwrap();
      station
        .handle_connected_command(commands.try_recv().unwrap(), &mut write)
        .await
        .unwrap();
      if trigger {
        // Only the trigger times out. The earlier meter operation
        // stays queued until disconnect interrupts it.
        station.boot_registration_status = BootRegistrationStatus::Pending;
        assert_eq!(
          station
            .trigger_message_v2_x(
              TriggerMessage_V2_X::TransactionEvent,
              Some(1)
            )
            .unwrap(),
          ResponseStatus::Accepted
        );
      }
      if let Some(mut sink) = sink {
        assert!(station.send_next_or_disconnect(&mut sink).await.is_none());
      } else {
        station.handle_disconnect("queued sample");
      }
      let error = meter.wait().await.unwrap_err();
      assert_eq!(error.kind(), crate::ErrorKind::Interrupted);
      assert_eq!(error.delivery(), crate::Delivery::NotSent);
      station
        .set_meter_value(1, MeterReading::energy(200))
        .unwrap();
      if trigger {
        super::boot::accept_registration(&mut station);
      } else {
        resume_registration(&mut station);
      }
      let (event, snapshot) =
        snapshot_at_next_event(handle.observations(), async {
          station.try_send_next(&mut write).await.unwrap();
        })
        .await;
      let OcppFrame::Call {
        message_id,
        payload,
        ..
      } = read_ocpp_frame(&mut peer).await
      else {
        panic!("expected a replayed sample")
      };
      assert_eq!(payload["meterValue"][0]["sampledValue"][0]["value"], 100);
      assert_eq!(payload["offline"], true);
      let pending = snapshot.pending.unwrap();
      assert_eq!(pending.message_id, message_id);
      assert_eq!(pending.operation_id, Some(meter.id()));
      let (reply, _) = snapshot_at_next_event(handle.observations(), async {
        station
          .handle_ws_text(json!([3, message_id, {}]).to_string(), &mut write)
          .await
          .unwrap();
      })
      .await;
      for observed in [event, reply] {
        let crate::EventKind::Protocol(frame) = observed else {
          panic!("expected a protocol observation")
        };
        assert_eq!(frame.message_id.as_ref(), Some(&message_id));
        assert_eq!(frame.operation_id, Some(meter.id()));
      }
      assert_eq!(meter.wait().await.unwrap_err(), error);
    }
  }
}

#[test]
fn offline_admission_preserves_earlier_transitions_and_local_controls() {
  for protocol in v2_x_protocols() {
    let mut station = charging_station(protocol, 1);
    station.handle_disconnect("offline");
    let budget = MIN_STATUS_BUDGET + station.connectors.len();
    let phases = ["SuspendedEV", "Charging"];
    for index in 0..=budget {
      station
        .set_connector_status(1, phases[index % 2], false)
        .unwrap();
    }
    let previous = station.connectors[&1].charging_state();
    assert!(
      station
        .set_connector_status(1, phases[(budget + 1) % 2], false)
        .is_err()
    );
    station.set_connector_status(1, previous, false).unwrap();
    station.set_connector_status(2, "Faulted", false).unwrap();
    assert_eq!(station.connectors[&1].charging_state(), previous);
    assert_eq!(station.retained_calls.len(), budget + 1);
    check_status_accounting(&station);
    station.stop_transaction(1, None, false, false).unwrap();
    assert!(station.connectors[&1].transaction.is_none());
    assert_eq!(station.retained_calls.len(), budget + 2);
    let end = &station.retained_calls.back().unwrap().payload;
    assert_eq!(end["eventType"], "Ended");
    assert_eq!(end["seqNo"], budget + 3);
    assert_eq!(end["offline"], true);
    check_status_accounting(&station);
  }
}

#[test]
fn pending_stop_charges_offline_faults_to_the_status_budget() {
  for protocol in v2_x_protocols() {
    for accepted in [true, false] {
      let mut station = charging_station(protocol, 1);
      station.config.outbound_queue_limit = 4;
      station
        .set_connector_status(1, "SuspendedEVSE", true)
        .unwrap();
      drain_statuses(&mut station);
      station.stop_transaction(1, None, true, true).unwrap();
      station.handle_disconnect("remote end not yet submitted");

      // Repeated repairs never resume this EVSE. Each distinct fault
      // still owns a report if the CSMS rejects the stop on recovery.
      let count = MIN_STATUS_BUDGET + station.connectors.len() + 1;
      for _ in 0..count {
        station.set_connector_status(1, "Faulted", false).unwrap();
        station
          .set_connector_status(1, "SuspendedEVSE", false)
          .unwrap();
      }
      assert!(station.status_backlog_full());
      assert!(station.set_connector_status(1, "Faulted", false).is_err());
      assert_eq!(station.connectors[&1].status(), ConnectorStatus::Finishing);
      check_status_accounting(&station);
      resume_registration(&mut station);
      station.begin_call_write("end".into());
      if accepted {
        station.handle_call_result("end", &json!({})).unwrap();
        assert_eq!(station.queued_charging_changes, 0);
      } else {
        station
          .handle_call_error("end", "InternalError", "")
          .unwrap();
        assert_eq!(station.queued_charging_changes, count);
        for (i, call) in station
          .queue
          .iter()
          .filter(|call| call.action == "TransactionEvent")
          .enumerate()
        {
          assert_eq!(call.payload["seqNo"], i + 4);
          assert_eq!(call.payload["triggerReason"], "AbnormalCondition");
          assert_eq!(call.payload["offline"], true);
        }
      }
      assert_eq!(station.provisional_status_count, 0);
      check_status_accounting(&station);
    }
  }
}

#[tokio::test]
async fn offline_stops_freeze_only_their_own_interleaved_history() {
  use crate::ocpp::TriggerMessage_V2_X;

  for protocol in v2_x_protocols() {
    let mut station = charging_fleet(protocol, 2);
    station.config.outbound_queue_limit = 2;
    for id in [1, 2] {
      assert_eq!(
        station
          .trigger_message_v2_x(TriggerMessage_V2_X::TransactionEvent, Some(id))
          .unwrap(),
        ResponseStatus::Accepted
      );
    }
    station.handle_disconnect("both triggers waiting");
    for id in [1, 2] {
      station
        .set_connector_status(id, "SuspendedEV", false)
        .unwrap();
    }
    for (id, wh) in [(2, 200), (1, 100)] {
      station
        .set_meter_value(id, MeterReading::energy(wh))
        .unwrap();
      station.stop_transaction(id, None, false, false).unwrap();
      station
        .set_meter_value(id, MeterReading::energy(999))
        .unwrap();
      check_status_accounting(&station);
    }
    // Reuse the second EVSE before either completed session is reported.
    station.set_connector_status(2, "Available", false).unwrap();
    station
      .start_transaction(2, "local".into(), false, None, false)
      .unwrap();
    resume_registration(&mut station);
    reconnect(&mut station);
    for (id, reason, wh) in [
      (1, "Trigger", 100),
      (2, "Trigger", 200),
      (1, "ChargingStateChanged", 0),
      (2, "ChargingStateChanged", 0),
      (2, "StopAuthorized", 200),
      (1, "StopAuthorized", 100),
    ] {
      let (action, event) = write_next(&mut station).await;
      assert_eq!(action, "TransactionEvent");
      assert_eq!(event["evse"]["id"], id);
      assert_eq!(event["triggerReason"], reason);
      assert_eq!(event["offline"], true);
      assert_eq!(event["meterValue"][0]["sampledValue"][0]["value"], wh);
      let message = station.pending.as_ref().unwrap().message_id.clone();
      station.handle_call_result(&message, &json!({})).unwrap();
    }
    assert!(station.has_local_only_transaction(2));
    assert!(station.retained_calls.is_empty());
    check_status_accounting(&station);
  }
}

#[tokio::test]
async fn withdrawing_a_local_end_releases_only_unsubmitted_samples() {
  use crate::ocpp::TriggerMessage_V2_X;

  for protocol in v2_x_protocols() {
    let mut station = charging_station(protocol, 2);
    station.config.outbound_queue_limit = 3;
    for _ in 0..2 {
      assert_eq!(
        station
          .trigger_message_v2_x(TriggerMessage_V2_X::TransactionEvent, Some(2))
          .unwrap(),
        ResponseStatus::Accepted
      );
    }
    station
      .set_meter_value(2, MeterReading::energy(100))
      .unwrap();
    station.stop_transaction(2, None, false, true).unwrap();
    let (_, first) = write_next(&mut station).await;
    assert_eq!(first["triggerReason"], "Trigger");
    assert_eq!(first["seqNo"], 2);
    assert_eq!(first["meterValue"][0]["sampledValue"][0]["value"], 100);
    station.handle_disconnect("one trigger sent, stop unsubmitted");

    station
      .set_meter_value(2, MeterReading::energy(200))
      .unwrap();
    station
      .set_connector_status(2, "SuspendedEV", false)
      .unwrap();
    station
      .set_meter_value(2, MeterReading::energy(300))
      .unwrap();
    station.stop_transaction(2, None, false, false).unwrap();
    assert!(station.connectors[&2].transaction.is_none());
    let mut smaller =
      SimulatorConnectionConfig::from_config(station.config.clone()).unwrap();
    smaller.connectors = 1;
    assert_eq!(
      station
        .validate_connection_target(&smaller)
        .unwrap_err()
        .kind(),
      crate::ErrorKind::Unavailable
    );

    resume_registration(&mut station);
    let schema =
      schema_path(v2_x_schema_dir(protocol), "TransactionEventRequest.json");
    for (seq, reason, wh) in [
      (4, "Trigger", 300),
      (3, "ChargingStateChanged", 200),
      (5, "StopAuthorized", 300),
    ] {
      let (action, event) = write_next(&mut station).await;
      assert_eq!(action, "TransactionEvent");
      assert_schema_valid(&schema, &event);
      assert_eq!(event["seqNo"], seq);
      assert_eq!(event["triggerReason"], reason);
      assert_eq!(event["offline"], true);
      assert_eq!(event["meterValue"][0]["sampledValue"][0]["value"], wh);
      let id = station.pending.as_ref().unwrap().message_id.clone();
      station.handle_call_result(&id, &json!({})).unwrap();
    }
    station.handle_disconnect("delivery complete");
    station.validate_connection_target(&smaller).unwrap();
  }
}

/// Starts a transfer whose share of the station limit depends on its size.
fn capped_charging_station(protocol: OcppVersion, watts: f64) -> Engine {
  let mut station = charging_station(protocol, 1);
  station.resize_connectors(1);
  let cap = json!({
    "chargingProfilePurpose": "ChargingStationMaxProfile",
    "chargingSchedule": [{
      "chargingRateUnit": "W",
      "chargingSchedulePeriod": [{"startPeriod": 0, "limit": watts}]
    }]
  });
  assert_eq!(
    station.apply_set_charging_profile(0, &cap).unwrap(),
    ResponseStatus::Accepted
  );
  station
}

/// Collects offline transitions behind a reversible stop without a queue cap.
fn pending_stop_with_history(protocol: OcppVersion, count: usize) -> Engine {
  let mut station = capped_charging_station(protocol, 0.1);
  station.config.outbound_queue_limit = 0;
  station.stop_transaction(1, None, true, true).unwrap();
  station.handle_disconnect("remote stop awaiting delivery");
  for i in 0..count {
    let phase = ["SuspendedEV", "Charging"][i % 2];
    station.set_connector_status(1, phase, false).unwrap();
  }
  let tx = station.connectors[&1].transaction.as_ref().unwrap();
  assert_eq!(tx.provisional_changes.len(), count);
  station
}

#[test]
fn admission_compares_with_the_latest_provisional_sample() {
  use crate::simulator::connector::{ConnectorChange, ConnectorCondition};

  for protocol in v2_x_protocols() {
    let mut station = pending_stop_with_history(protocol, 1002);
    station
      .set_connector_status(1, "Unavailable", false)
      .unwrap();
    station.config.outbound_queue_limit = 1;
    assert!(station.status_backlog_full());
    let before = station.provisional_status_count;

    // The last provisional sample is SuspendedEVSE. Clearing the outage
    // would resume charging, even though the pre-stop state was Charging.
    let repair = ConnectorChange::Condition(ConnectorCondition::Normal);
    assert!(station.change_connector(1, repair, false).is_err());
    assert_eq!(
      station.connectors[&1].status(),
      ConnectorStatus::Unavailable
    );

    // Splitting the last tenth of a watt suspends the underlying phase.
    // Neither the resize nor the subsequent repair now adds a sample.
    let mut target =
      SimulatorConnectionConfig::from_config(station.config.clone()).unwrap();
    target.connectors = 2;
    station.validate_connection_target(&target).unwrap();
    station.apply_connection_config(target);
    station.change_connector(1, repair, false).unwrap();
    assert_eq!(station.connectors[&1].charging_state(), "SuspendedEVSE");
    assert_eq!(station.provisional_status_count, before);
    check_status_accounting(&station);
  }
}

#[test]
fn resize_admission_depends_on_the_effective_charging_change() {
  for protocol in v2_x_protocols() {
    let mut station = capped_charging_station(protocol, 0.2);
    station.handle_disconnect("offline");
    let phases = ["SuspendedEV", "Charging"];
    for index in 0..MIN_STATUS_BUDGET + 2 {
      station
        .set_connector_status(1, phases[index % 2], false)
        .unwrap();
    }
    let reports = station.retained_calls.len();
    assert!(station.status_backlog_full());
    let mut target =
      SimulatorConnectionConfig::from_config(station.config.clone()).unwrap();

    // Reducing a positive share from 0.2 W to 0.1 W keeps charging.
    target.connectors = 2;
    station.validate_connection_target(&target).unwrap();
    // A third connector would suspend the session. Only an explicit
    // increase in capacity can admit this change before recovery.
    target.connectors = 3;
    assert_eq!(
      station
        .validate_connection_target(&target)
        .unwrap_err()
        .kind(),
      crate::ErrorKind::QueueFull
    );
    target.outbound_queue_limit = 0;
    station.validate_connection_target(&target).unwrap();
    target.outbound_queue_limit = reports;
    station.validate_connection_target(&target).unwrap();
    station.apply_connection_config(target.clone());
    assert_eq!(station.retained_calls.len(), reports + 1);
    assert_eq!(station.connectors[&1].charging_state(), "SuspendedEVSE");

    // A lower limit applies immediately to a resize that would resume
    // charging. Another zero allocation still permits reconnection.
    target.outbound_queue_limit = 1;
    target.connectors = 2;
    assert_eq!(
      station
        .validate_connection_target(&target)
        .unwrap_err()
        .kind(),
      crate::ErrorKind::QueueFull
    );
    target.connectors = 4;
    station.validate_connection_target(&target).unwrap();
    station.apply_connection_config(target.clone());
    assert_eq!(station.retained_calls.len(), reports + 1);

    // A fault has its own cause even while suspended. Restoring a
    // positive share underneath that fault cannot resume charging.
    station.set_connector_status(1, "Faulted", false).unwrap();
    assert_eq!(
      station.retained_calls.back().unwrap().payload["triggerReason"],
      "AbnormalCondition"
    );
    assert_eq!(station.retained_calls.len(), reports + 2);
    target.connectors = 1;
    station.validate_connection_target(&target).unwrap();
    station.apply_connection_config(target);
    assert_eq!(station.connectors[&1].charging_state(), "SuspendedEVSE");
    assert_eq!(station.retained_calls.len(), reports + 2);
    check_status_accounting(&station);
  }
}

#[tokio::test]
async fn live_trigger_survives_profile_changes_on_one_or_all_connectors() {
  for target in [0, 1] {
    let mut station = charging_fleet(OcppVersion::V1_6, 2);
    trigger_status_for(&mut station, "TriggerMessage", 1).await;
    let apply = |station: &mut Engine, id, limit| {
      station
        .apply_set_charging_profile(
          id,
          &json!({
            "chargingSchedule": {
              "chargingSchedulePeriod": [{"startPeriod":0,"limit":limit}]
            }
          }),
        )
        .unwrap()
    };
    let mut expected = std::collections::VecDeque::new();
    let mut delivered = false;
    for i in 0..32 {
      if i >= 2 {
        let current = station.status_for_report(1).unwrap();
        let payload = write_status(&mut station).await;
        if station.pending.as_ref().unwrap().call.triggered_by_csms {
          assert_eq!(payload["connectorId"], 1);
          assert_eq!(status_value(&payload), current.as_str());
          assert!(expected.is_empty());
          acknowledge_status(&mut station);
          delivered = true;
          break;
        }
        if payload["connectorId"] == 1 {
          assert_eq!(status_value(&payload), expected.pop_front().unwrap());
        }
      }
      if i < 2 || target == 1 || i % 2 == 1 {
        let before = station.status_for_report(1).unwrap();
        let limit = if before == ConnectorStatus::Charging {
          0
        } else {
          16
        };
        let response = apply(&mut station, target, limit);
        let current = station.status_for_report(1).unwrap();
        if response == ResponseStatus::Accepted {
          assert_ne!(before, current);
          expected.push_back(current.as_str());
        } else {
          assert_eq!(response, ResponseStatus::Rejected);
          assert_eq!(before, current);
          assert_eq!(apply(&mut station, 2, 16), ResponseStatus::Accepted);
        }
      }
      if i >= 2 {
        acknowledge_status(&mut station);
      }
    }
    assert!(delivered, "target={target}");
    assert_eq!(apply(&mut station, target, 16), ResponseStatus::Accepted);
  }
}

#[tokio::test]
async fn moving_a_profile_cannot_displace_a_protected_sample() {
  for (target, purpose) in [
    (0, "ChargePointMaxProfile"),
    (0, "TxDefaultProfile"),
    (1, "TxDefaultProfile"),
    (1, "TxProfile"),
  ] {
    let mut station = charging_fleet(OcppVersion::V1_6, 1);
    let apply = |station: &mut Engine, connector, id, limit| {
      let scope = if connector == target {
        purpose
      } else {
        "TxDefaultProfile"
      };
      station
        .apply_set_charging_profile(
          connector,
          &json!({
            "chargingProfileId": id,
            "chargingProfilePurpose": scope,
            "chargingSchedulePeriod": [{"startPeriod":0,"limit":limit}]
          }),
        )
        .unwrap()
    };
    trigger_status_for(&mut station, "TriggerMessage", 1).await;
    for limit in [0, 16] {
      assert_eq!(
        apply(&mut station, target, 7, limit),
        ResponseStatus::Accepted
      );
    }
    for (i, expected) in ["SuspendedEVSE", "Charging", "SuspendedEVSE"]
      .into_iter()
      .enumerate()
    {
      let report = write_status(&mut station).await;
      assert_eq!(report["status"], expected);
      if i == 0 {
        assert_eq!(apply(&mut station, target, 7, 0), ResponseStatus::Accepted);
      }
      acknowledge_status(&mut station);
    }
    assert_eq!(apply(&mut station, 2, 8, 16), ResponseStatus::Accepted);
    assert_eq!(apply(&mut station, 2, 7, 16), ResponseStatus::Rejected);
    let sample = write_status(&mut station).await;
    assert!(station.pending.as_ref().unwrap().call.triggered_by_csms);
    assert_eq!(sample["status"], "SuspendedEVSE");
    acknowledge_status(&mut station);
    assert_eq!(apply(&mut station, 2, 7, 16), ResponseStatus::Accepted);
    assert_eq!(write_status(&mut station).await["status"], "Charging");
  }
}

#[tokio::test]
async fn live_triggers_survive_continuous_local_and_mixed_changes() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for mixed in [false, true] {
      let mut station = registered_station_for(protocol);
      station.config.outbound_queue_limit = 2;
      trigger_status_for(&mut station, "TriggerMessage", 1).await;
      let second = if protocol == OcppVersion::V1_6 {
        station.trigger_message_v1_6_standard(
          TriggerMessage_V1_6::StatusNotification,
          Some(1),
        )
      } else {
        station.trigger_message_v2_x(
          crate::ocpp::TriggerMessage_V2_X::StatusNotification,
          Some(1),
        )
      };
      assert_eq!(second.unwrap(), ResponseStatus::Accepted);
      let mut live = 0;
      for i in 0..48 {
        if i >= 2 {
          let current = station.status_for_report(1).unwrap();
          let payload = write_status(&mut station).await;
          if station.pending.as_ref().unwrap().call.triggered_by_csms {
            assert_eq!(status_value(&payload), current.as_str());
            live += 1;
            if live == 2 {
              acknowledge_status(&mut station);
              break;
            }
          }
        }
        let before = station.status_for_report(1).unwrap();
        if mixed && i % 4 == 0 && before == ConnectorStatus::Available {
          assert_eq!(
            station.reserve_connector(1, i).unwrap(),
            ResponseStatus::Accepted
          );
        } else if let Some(id) = station.connectors[&1].reservation_id() {
          assert_eq!(
            station.cancel_reservation(id).unwrap(),
            ResponseStatus::Accepted
          );
        } else {
          let next = if before == ConnectorStatus::Available {
            "Faulted"
          } else {
            "Available"
          };
          if station.set_connector_status(1, next, true).is_err() {
            assert_eq!(station.status_for_report(1).unwrap(), before);
          }
        }
        if i >= 2 {
          acknowledge_status(&mut station);
        }
      }
      assert_eq!(live, 2, "{protocol:?}, mixed={mixed}");
      assert!(station.unsent_status_triggers.is_empty());
      assert!(!station.service.suspended);
      station.set_connector_status(1, "Available", true).unwrap();
      check_status_accounting(&station);
    }
  }
}

fn change_availability(
  station: &mut Engine,
  id: u16,
  kind: &str,
) -> ResponseStatus {
  if station.config.protocol == OcppVersion::V1_6 {
    station.change_availability_v1_6(&json!({"connectorId":id,"type":kind}))
  } else {
    station.change_availability_v2_x(&json!({
      "evse":{"id":id},"operationalStatus":kind
    }))
  }
  .unwrap()
}

#[tokio::test]
async fn a_live_trigger_progresses_during_continuous_availability_changes() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1, OcppVersion::V1_6] {
    let mut station = registered_station_for(protocol);
    station.config.outbound_queue_limit = 1;
    trigger_status_for(&mut station, "TriggerMessage", 1).await;
    let mut expected = std::collections::VecDeque::new();
    let mut live = false;
    // Keep a later change waiting whenever a report reaches the wire.
    for i in 0..32 {
      if i >= 2 {
        let payload = write_status(&mut station).await;
        let status = status_value(&payload);
        if station.pending.as_ref().unwrap().call.triggered_by_csms {
          assert!(expected.is_empty());
          assert_eq!(status, station.status_for_report(1).unwrap().as_str());
          live = true;
          acknowledge_status(&mut station);
          break;
        }
        assert_eq!(status, expected.pop_front().unwrap());
      }
      let previous = station.status_for_report(1).unwrap();
      let kind = if i % 2 == 0 {
        "Inoperative"
      } else {
        "Operative"
      };
      let response = change_availability(&mut station, 1, kind);
      let current = station.status_for_report(1).unwrap();
      if previous != current {
        assert_eq!(response, ResponseStatus::Accepted);
        expected.push_back(current.as_str());
      } else if response == ResponseStatus::Rejected {
        assert_eq!(kind, "Operative");
        assert_eq!(previous, ConnectorStatus::Unavailable);
      }
      if i >= 2 {
        acknowledge_status(&mut station);
      }
    }
    assert!(live, "{protocol:?}");
    assert_eq!(
      change_availability(&mut station, 1, "Operative"),
      ResponseStatus::Accepted
    );
  }
}

#[tokio::test]
async fn a_station_schedule_cannot_starve_a_trigger_on_an_idle_sibling() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = charging_station(protocol, 2);
    trigger_status_for(&mut station, "TriggerMessage", 1).await;
    let mut live = false;
    for i in 0..32 {
      let outage = i % 2 == 0;
      let kind = if outage { "Inoperative" } else { "Operative" };
      let expected = if outage {
        ResponseStatus::Scheduled
      } else {
        ResponseStatus::Accepted
      };
      assert_eq!(change_station_availability(&mut station, kind), expected);
      if i == 0 {
        continue;
      }
      let payload = write_status(&mut station).await;
      if station.pending.as_ref().unwrap().call.triggered_by_csms {
        let field = if protocol == OcppVersion::V1_6 {
          "status"
        } else {
          "connectorStatus"
        };
        assert_eq!(
          payload[field],
          station.status_for_report(1).unwrap().as_str()
        );
        live = true;
      }
      acknowledge_status(&mut station);
      if live {
        break;
      }
    }
    assert!(live, "{protocol:?}");
    change_station_availability(&mut station, "Operative");
    drain_statuses(&mut station);
    assert_eq!(
      station.status_for_report(1).unwrap(),
      ConnectorStatus::Available
    );
  }
}

#[tokio::test]
async fn interrupted_live_sample_releases_scheduled_service() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let field = if protocol == OcppVersion::V1_6 {
      "status"
    } else {
      "connectorStatus"
    };
    for written in [false, true] {
      let mut station = charging_station(protocol, 2);
      trigger_status_for(&mut station, "TriggerMessage", 1).await;
      change_station_availability(&mut station, "Inoperative");
      assert_eq!(write_status(&mut station).await[field], "Unavailable");
      acknowledge_status(&mut station);
      assert_eq!(
        change_station_availability(&mut station, "Operative"),
        ResponseStatus::Accepted
      );
      if written {
        assert_eq!(write_status(&mut station).await[field], "Unavailable");
        assert!(station.pending.as_ref().unwrap().call.triggered_by_csms);
      }
      // Neither the hold nor a stale Unavailable may survive a disconnect.
      reconnect(&mut station);
      assert_eq!(
        station.status_for_report(1).unwrap(),
        ConnectorStatus::Available
      );
      assert_eq!(write_status(&mut station).await[field], "Available");
      acknowledge_status(&mut station);
      assert!(station.unsent_status_triggers.is_empty());
    }
  }
}

#[tokio::test]
async fn local_inputs_cannot_reopen_service_ahead_of_a_waiting_trigger() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = charging_station(protocol, 2);
    if protocol != OcppVersion::V1_6 {
      station.set_connector_status(1, "Preparing", true).unwrap();
      drain_statuses(&mut station);
    }
    let (handle, mut queue) = command_handle(&mut station);
    trigger_status_for(&mut station, "TriggerMessage", 1).await;
    change_station_availability(&mut station, "Inoperative");
    assert_eq!(
      status_value(&write_status(&mut station).await),
      "Unavailable"
    );
    acknowledge_status(&mut station);
    change_station_availability(&mut station, "Operative");
    assert_eq!(
      station.status_for_report(1).unwrap(),
      ConnectorStatus::Unavailable
    );
    station.config.outbound_queue_limit = 3;
    let mut op = if protocol == OcppVersion::V1_6 {
      handle.set_connector_condition(1, crate::ConnectorCondition::Normal)
    } else {
      handle.set_connector_phase(1, crate::ConnectorPhase::Available)
    }
    .unwrap();
    let (mut write, _rx, _tx, _peer) = in_memory_ws_pair().await;
    station
      .handle_connected_command(queue.try_recv().unwrap(), &mut write)
      .await
      .unwrap();
    let state = handle.observations().snapshot();
    assert_eq!(
      state.connectors[&1].status,
      ConnectorStatus::Unavailable,
      "{protocol:?}"
    );
    assert_eq!(
      station.reserve_connector(1, 8).unwrap(),
      ResponseStatus::Unavailable
    );
    for live in [false, true] {
      assert_eq!(
        status_value(&write_status(&mut station).await),
        "Unavailable"
      );
      assert_eq!(
        station.pending.as_ref().unwrap().call.triggered_by_csms,
        live
      );
      acknowledge_status(&mut station);
    }
    op.wait().await.unwrap();
    assert_eq!(status_value(&write_status(&mut station).await), "Available");
    acknowledge_status(&mut station);
    assert_eq!(
      station.reserve_connector(1, 8).unwrap(),
      ResponseStatus::Accepted
    );
    check_status_accounting(&station);
  }
}

#[tokio::test]
async fn light_traffic_during_recovery_cannot_starve_a_status_trigger() {
  for protocol in v2_x_protocols() {
    let mut station = simulator_for_tests_with_protocol(protocol);
    station.resize_connectors(199);
    super::boot::register_station(&mut station);
    station.config.outbound_queue_limit = 1;
    trigger_status_for(&mut station, "TriggerMessage", 1).await;
    for _ in 0..MIN_STATUS_BUDGET + station.connectors.len() {
      station.enqueue_status_notification(2).unwrap();
    }
    station.update_status_pressure();
    assert!(station.service.suspended);

    let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
    let mut reports = Vec::new();
    let mut next_change = None;
    for sent in 0..2 * MIN_STATUS_BUDGET {
      station.try_send_next(&mut write).await.unwrap();
      let Some(pending) = &station.pending else {
        break;
      };
      let OcppFrame::Call { payload, .. } = read_ocpp_frame(&mut peer).await
      else {
        panic!("expected status report")
      };
      if payload["evseId"] == 1 {
        reports.push((
          payload["connectorStatus"].clone(),
          pending.call.triggered_by_csms,
        ));
      }

      // Without spare capacity these two changes create another 398
      // outage and recovery reports, keeping the trigger blocked.
      if !station.service.suspended {
        next_change.get_or_insert(sent);
      }
      if next_change == Some(sent) {
        for status in ["Inoperative", "Operative"] {
          let response = station
            .change_availability_v2_x(&json!({
              "evse":{"id":2}, "operationalStatus":status
            }))
            .unwrap();
          assert_eq!(response, ResponseStatus::Accepted);
          station.update_status_pressure();
        }
        next_change = Some(sent + 400);
      }
      acknowledge_status(&mut station);
    }
    assert_eq!(
      reports,
      [
        (json!("Unavailable"), false),
        (json!("Unavailable"), true),
        (json!("Available"), false),
      ],
      "{protocol:?}"
    );
    assert!(!station.service.suspended);
    assert!(station.queue.is_empty());
    assert!(station.deferred_statuses.is_empty());
    assert!(station.waiting_status_triggers.is_empty());
  }
}

#[tokio::test]
async fn release_pressure_cannot_starve_an_accepted_status_trigger() {
  for protocol in v2_x_protocols() {
    for booked in [998, 985] {
      let mut station = simulator_for_tests_with_protocol(protocol);
      station.resize_connectors(1000);
      super::boot::register_station(&mut station);
      let free = 1000 - booked;
      for id in free + 1..=1000 {
        let result = station.reserve_connector(id, id.into()).unwrap();
        assert_eq!(result, ResponseStatus::Accepted);
      }
      drain_statuses(&mut station);
      trigger_status_for(&mut station, "TriggerMessage", 1).await;

      // Fill only the release budget. Repeat one booking on each recovery
      // while the writer acknowledges every report.
      let cycle = |station: &mut Engine, id| {
        assert_eq!(
          station.reserve_connector(2, id).unwrap(),
          ResponseStatus::Accepted
        );
        station.update_status_pressure();
        assert_eq!(
          station.cancel_reservation(id).unwrap(),
          ResponseStatus::Accepted
        );
        station.update_status_pressure();
      };
      for id in 1..=free {
        cycle(&mut station, id.into());
      }
      assert!(station.service.suspended);
      let mut recoveries = 0;
      let mut triggered = 0;
      let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
      for _ in 0..200 {
        let suspended = station.service.suspended;
        station.update_status_pressure();
        if suspended && !station.service.suspended {
          recoveries += 1;
          cycle(&mut station, 1000 + recoveries);
        }
        if matches!(
          station.try_send_next(&mut write).await.unwrap(),
          crate::simulator::NextSend::Immediate
        ) {
          continue;
        }
        let Some(pending) = &station.pending else {
          break;
        };
        let OcppFrame::Call { payload, .. } = read_ocpp_frame(&mut peer).await
        else {
          panic!("expected a status report")
        };
        if pending.call.triggered_by_csms {
          assert_eq!(payload["evseId"], 1);
          let current = station.status_for_report(1).unwrap();
          assert_eq!(payload["connectorStatus"], current.as_str());
          triggered += 1;
        }
        acknowledge_status(&mut station);
      }
      assert_eq!(triggered, 1, "{protocol:?} booked={booked}");
      assert_eq!(recoveries, 1, "{protocol:?} booked={booked}");
      assert!(!station.service.suspended);
      assert_eq!(station.active_reservations, usize::from(booked));
      assert!(station.queue.is_empty());
      assert!(station.deferred_statuses.is_empty());
      assert!(station.waiting_status_triggers.is_empty());
      check_status_accounting(&station);
    }
  }
}

#[tokio::test]
async fn repeat_boot_reports_unavailability_before_the_next_reservation() {
  for protocol in v2_x_protocols() {
    let mut station = registered_station_for(protocol);
    station.boot_registration_status = BootRegistrationStatus::Pending;
    let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
    for i in 0..MIN_STATUS_BUDGET + 3 {
      let state = if i % 2 == 0 {
        "Inoperative"
      } else {
        "Operative"
      };
      let change = build_call(
        &i.to_string(),
        "ChangeAvailability",
        &json!({"evse":{"id":1},"operationalStatus":state}),
      );
      station.handle_ws_text(change, &mut write).await.unwrap();
      let _ = read_ocpp_frame(&mut peer).await;
    }
    trigger_status_for(&mut station, "TriggerMessage", 2).await;
    station.try_send_next(&mut write).await.unwrap();
    let OcppFrame::Call {
      payload,
      message_id,
      ..
    } = read_ocpp_frame(&mut peer).await
    else {
      panic!("expected live status")
    };
    assert_eq!(payload["connectorStatus"], "Unavailable");
    station.handle_call_result(&message_id, &json!({})).unwrap();
    let before = station.deferred_statuses.len();
    for id in 2..=10 {
      assert_eq!(
        station.reserve_connector(2, id).unwrap(),
        ResponseStatus::Unavailable
      );
    }
    assert_eq!(station.deferred_statuses.len(), before);
  }
}

#[test]
fn station_availability_accounts_for_suspended_evses() {
  for protocol in v2_x_protocols() {
    let mut station = charging_station(protocol, 1);
    station.set_connector_status(1, "Faulted", true).unwrap();
    fill_backlog(&mut station, 2);
    assert_eq!(
      station.status_for_report(2).unwrap(),
      ConnectorStatus::Unavailable
    );
    assert_eq!(
      change_station_availability(&mut station, "Inoperative"),
      ResponseStatus::Accepted,
      "{protocol:?}"
    );
    // G03 still addresses the EVSE's own administrative state.
    assert_eq!(
      station
        .change_availability_v2_x(&json!({
          "evse":{"id":2}, "operationalStatus":"Operative"
        }))
        .unwrap(),
      ResponseStatus::Accepted
    );
    drain_statuses(&mut station);
    station.set_connector_status(1, "Occupied", true).unwrap();
    for id in 1..=2 {
      assert_eq!(
        station.status_for_report(id).unwrap(),
        ConnectorStatus::Unavailable
      );
    }
    assert_eq!(station.queue[0].payload["connectorStatus"], "Unavailable");
  }
}

#[test]
fn matching_station_request_ignores_an_individual_evse_outage() {
  for protocol in v2_x_protocols() {
    let mut station = charging_station(protocol, 2);
    station.boot_registration_status = BootRegistrationStatus::Pending;
    station
      .change_availability_v2_x(&json!({
        "evse":{"id":1},"operationalStatus":"Inoperative"
      }))
      .unwrap();
    fill_backlog(&mut station, 2);
    let before = station.deferred_statuses.len();
    let result = station
      .change_availability_v2_x(&json!({"operationalStatus":"Operative"}))
      .unwrap();
    assert_eq!(result, ResponseStatus::Accepted);
    assert_eq!(station.deferred_statuses.len(), before);
    assert_eq!(
      station.connectors[&1].status(),
      ConnectorStatus::Unavailable
    );
    assert_eq!(station.connectors[&2].status(), ConnectorStatus::Occupied);
  }
}

#[test]
fn pending_availability_changes_stop_at_capacity_and_retries_still_work() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = registered_station_for(protocol);
    station.config.outbound_queue_limit = 1;
    station.boot_registration_status = BootRegistrationStatus::Pending;
    for _ in 0..MIN_STATUS_BUDGET {
      assert_eq!(
        change_station_availability(&mut station, "Inoperative"),
        ResponseStatus::Accepted
      );
      if change_station_availability(&mut station, "Operative")
        == ResponseStatus::Rejected
      {
        break;
      }
    }
    assert!(station.status_backlog_full());
    let depth = station.deferred_statuses.len();
    assert_eq!(
      change_station_availability(&mut station, "Inoperative"),
      ResponseStatus::Accepted
    );
    assert_eq!(
      change_station_availability(&mut station, "Operative"),
      ResponseStatus::Rejected
    );
    assert_eq!(station.deferred_statuses.len(), depth);
    station.check_boot_retry();
    assert_eq!(station.queue.front().unwrap().action, "BootNotification");
  }
}

#[tokio::test]
async fn a_full_release_backlog_reserves_room_for_the_last_cancellation() {
  for protocol in v2_x_protocols() {
    let mut station = registered_station_for(protocol);
    station.config.outbound_queue_limit = 1;
    // Seed the retained history, then exercise admission with one
    // remaining place and no room in the ordinary outbound queue.
    for id in 1..i64::try_from(MIN_STATUS_BUDGET).unwrap() {
      station.reserve_connector(1, id).unwrap();
      station.cancel_reservation(id).unwrap();
    }
    station.handle_disconnect("unsent");
    resume_registration(&mut station);
    assert_eq!(
      station.reserve_connector(2, 42).unwrap(),
      ResponseStatus::Accepted
    );
    station.update_status_pressure();
    assert_eq!(
      station.status_for_report(1).unwrap(),
      ConnectorStatus::Unavailable
    );
    assert_eq!(
      station.cancel_reservation(42).unwrap(),
      ResponseStatus::Accepted
    );
    station.handle_disconnect("before writing the release");
    assert_eq!(station.deferred_statuses.len(), MIN_STATUS_BUDGET);

    for attempt in 1..=3 {
      resume_registration(&mut station);
      let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
      station.send_next_or_disconnect(&mut write).await.unwrap();
      let OcppFrame::Call { payload, .. } = read_ocpp_frame(&mut peer).await
      else {
        panic!("expected release")
      };
      assert_eq!(payload["connectorStatus"], "Available");
      station.handle_disconnect("lost acknowledgment");
      assert_eq!(station.deferred_statuses.len(), MIN_STATUS_BUDGET - attempt);
    }
  }
}

#[test]
fn reconnect_sends_each_unsent_release_before_current_status_samples() {
  let mut station = registered_station_for(OcppVersion::V2_0_1);
  station.config.outbound_queue_limit = 2;
  station.set_connector_status(1, "Faulted", true).unwrap();
  let mut releases = Vec::new();
  for id in 1..=3 {
    station.reserve_connector(2, id).unwrap();
    station.cancel_reservation(id).unwrap();
    releases.push(*station.deferred_statuses.keys().next_back().unwrap());
  }
  // A reduced queue limit cannot discard or reorder older releases.
  station.config.outbound_queue_limit = 1;
  for expected in releases {
    station.handle_disconnect("reply lost");
    resume_registration(&mut station);
    let PendingContext::StatusNotification { report, .. } =
      &station.queue[0].context
    else {
      panic!("expected retained release")
    };
    assert_eq!(report.sequence, expected);
    assert_eq!(station.queue[0].payload["evseId"], 2);
    station.begin_call_write("release".into());
  }
  station.handle_disconnect("final reply lost");
  resume_registration(&mut station);
  assert!(!station.release_backlog_full());
  assert!(
    station.queue.iter().any(|call| call.payload["evseId"] == 1)
      || station
        .deferred_statuses
        .values()
        .any(|work| work.connector == 1)
  );
}

#[test]
fn pressure_preserves_occupied_phases_in_1_6() {
  for phase in ["Finishing", "Preparing"] {
    let mut station = registered_station_for(OcppVersion::V1_6);
    station.set_connector_status(1, phase, true).unwrap();
    drain_statuses(&mut station);
    fill_backlog(&mut station, 2);
    let during = station.status_for_report(1).unwrap();
    let mut reports = Vec::new();
    while let Some(call) = station.queue.front() {
      if call.payload["connectorId"] == 1 {
        reports.push(call.payload["status"].clone());
      }
      station.begin_call_write("status".into());
      acknowledge_status(&mut station);
      station.update_status_pressure();
      station.admit_waiting_calls();
    }
    assert!(reports.is_empty(), "{phase}: {reports:?}");
    assert_eq!(during.as_str(), phase);
    assert!(!station.service.suspended);
  }
}

#[tokio::test]
async fn a_remote_stop_under_pressure_reports_finishing_once_in_1_6() {
  let mut station = charging_station(OcppVersion::V1_6, 1);
  fill_backlog(&mut station, 2);
  let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
  let stop = build_call(
    "stop",
    "RemoteStopTransaction",
    &json!({"transactionId":42}),
  );
  station.handle_ws_text(stop, &mut write).await.unwrap();
  let OcppFrame::CallResult { payload, .. } = read_ocpp_frame(&mut peer).await
  else {
    panic!("expected a remote stop response")
  };
  assert_eq!(payload["status"], "Accepted");
  let mut reports = Vec::new();
  loop {
    station.try_send_next(&mut write).await.unwrap();
    if station.pending.is_none() {
      break;
    }
    let OcppFrame::Call {
      message_id,
      action,
      payload,
    } = read_ocpp_frame(&mut peer).await
    else {
      panic!("expected a stop or status report")
    };
    if action == "StopTransaction" {
      assert!(station.service.suspended);
      reports.push(json!(action));
    } else if payload["connectorId"] == 1 {
      reports.push(payload["status"].clone());
    }
    station.handle_call_result(&message_id, &json!({})).unwrap();
  }
  assert_eq!(reports, [json!("StopTransaction"), json!("Finishing")]);
  assert_eq!(
    station.status_for_report(1).unwrap(),
    ConnectorStatus::Finishing
  );
}

#[test]
fn a_scheduled_station_outage_cannot_cycle_occupied_siblings_in_1_6() {
  for phase in ["Preparing", "Finishing", "Occupied"] {
    let mut station = charging_station(OcppVersion::V1_6, 1);
    station.set_connector_status(2, phase, true).unwrap();
    drain_statuses(&mut station);
    fill_backlog(&mut station, 1);
    let before = station.deferred_statuses.len();
    for _ in 0..20 {
      assert_eq!(
        change_station_availability(&mut station, "Inoperative"),
        ResponseStatus::Scheduled
      );
      assert_eq!(
        change_station_availability(&mut station, "Operative"),
        ResponseStatus::Accepted
      );
    }
    assert_eq!(station.deferred_statuses.len(), before);
    assert_eq!(station.status_for_report(2).unwrap().as_str(), phase);
    // A direct request cannot use the transaction on connector 1.
    assert_eq!(
      station
        .change_availability_v1_6(
          &json!({"connectorId":2,"type":"Inoperative"})
        )
        .unwrap(),
      ResponseStatus::Rejected
    );
    drain_statuses(&mut station);
    station.complete_transaction_stop(1, 1).unwrap();
    station.set_connector_status(2, "Available", true).unwrap();
    assert_eq!(
      station.status_for_report(2).unwrap(),
      ConnectorStatus::Available
    );
  }
}

#[test]
fn scheduled_recovery_of_an_idle_sibling_in_1_6_needs_no_retry() {
  for stop_first in [true, false] {
    let mut station = charging_station(OcppVersion::V1_6, 1);
    let request = |station: &mut Engine, kind| {
      station
        .change_availability_v1_6(&json!({"connectorId":2,"type":kind}))
        .unwrap()
    };
    assert_eq!(
      request(&mut station, "Inoperative"),
      ResponseStatus::Accepted
    );
    station.set_connector_status(2, "Preparing", true).unwrap();
    drain_statuses(&mut station);
    fill_backlog(&mut station, 1);
    assert_eq!(
      change_station_availability(&mut station, "Operative"),
      ResponseStatus::Scheduled
    );
    if stop_first {
      station.complete_transaction_stop(1, 1).unwrap();
    }
    let mut reports = Vec::new();
    while let Some(call) = station.queue.front() {
      if call.payload["connectorId"] == 2 {
        reports.push(call.payload["status"].clone());
      }
      station.begin_call_write("status".into());
      acknowledge_status(&mut station);
      station.update_status_pressure();
      station.admit_waiting_calls();
    }
    if !stop_first {
      station.complete_transaction_stop(1, 1).unwrap();
    }
    assert_eq!(reports, [json!("Preparing")]);
    assert_eq!(request(&mut station, "Operative"), ResponseStatus::Accepted);
    assert_eq!(
      station.status_for_report(2).unwrap(),
      ConnectorStatus::Preparing
    );
    assert!(station.validate_start_connector(2).is_ok());
    assert!(station.queue.is_empty());
  }
}

#[test]
fn scheduled_recovery_waits_for_a_permitted_phase_in_1_6() {
  for (phase, expected) in [
    ("Finishing", ConnectorStatus::Unavailable),
    ("Faulted", ConnectorStatus::Faulted),
  ] {
    let mut station = charging_station(OcppVersion::V1_6, 1);
    station
      .change_availability_v1_6(&json!({"connectorId":2,"type":"Inoperative"}))
      .unwrap();
    station.set_connector_status(2, "Preparing", true).unwrap();
    station.set_connector_status(2, phase, true).unwrap();
    drain_statuses(&mut station);
    fill_backlog(&mut station, 1);
    assert_eq!(
      change_station_availability(&mut station, "Operative"),
      ResponseStatus::Scheduled
    );
    drain_statuses(&mut station);
    station.complete_transaction_stop(1, 1).unwrap();
    assert_eq!(station.status_for_report(2).unwrap(), expected);
    station.set_connector_status(2, "Preparing", true).unwrap();
    assert_eq!(station.queue[0].payload["status"], "Preparing");
  }
}

#[test]
fn changing_protocol_rechecks_scheduled_idle_recovery() {
  for protocol in v2_x_protocols() {
    let mut station = charging_station(OcppVersion::V1_6, 1);
    change_availability(&mut station, 2, "Inoperative");
    station.set_connector_status(2, "Finishing", true).unwrap();
    drain_statuses(&mut station);
    fill_backlog(&mut station, 1);
    assert_eq!(
      change_station_availability(&mut station, "Operative"),
      ResponseStatus::Scheduled
    );
    drain_statuses(&mut station);
    station.complete_transaction_stop(1, 1).unwrap();
    station.handle_disconnect("switch protocol");
    assert_eq!(
      station.connectors[&2].status(),
      ConnectorStatus::Unavailable
    );
    let mut target =
      SimulatorConnectionConfig::from_config(station.config.clone()).unwrap();
    target.protocol = protocol;
    station.validate_connection_target(&target).unwrap();
    station.apply_connection_config(target);
    super::boot::accept_registration(&mut station);
    let mut reports = Vec::new();
    while let Some(call) = station.queue.front() {
      if call.payload["evseId"] == 2 {
        reports.push(call.payload["connectorStatus"].clone());
      }
      station.begin_call_write("status".into());
      acknowledge_status(&mut station);
      station.admit_waiting_calls();
    }
    assert_eq!(reports, [json!("Occupied")]);
    assert_eq!(station.connectors[&2].status(), ConnectorStatus::Finishing);
  }
}

#[test]
fn a_repair_can_restore_service_and_set_a_local_reservation_together() {
  let mut station = charging_station(OcppVersion::V1_6, 1);
  station
    .change_availability_v1_6(&json!({"connectorId":2,"type":"Inoperative"}))
    .unwrap();
  station.set_connector_status(2, "Preparing", true).unwrap();
  station.set_connector_status(2, "Faulted", true).unwrap();
  drain_statuses(&mut station);
  fill_backlog(&mut station, 1);
  change_station_availability(&mut station, "Operative");
  drain_statuses(&mut station);
  station.set_connector_status(2, "Reserved", true).unwrap();
  assert_eq!(
    station.status_for_report(2).unwrap(),
    ConnectorStatus::Reserved
  );
  assert_eq!(station.queue[0].payload["status"], "Reserved");
}

#[test]
fn an_uncanceled_station_outage_applies_when_the_sibling_is_released() {
  for phase in ["Finishing", "Preparing"] {
    let mut station = charging_station(OcppVersion::V1_6, 1);
    station.set_connector_status(2, phase, true).unwrap();
    drain_statuses(&mut station);
    fill_backlog(&mut station, 1);
    assert_eq!(
      change_station_availability(&mut station, "Inoperative"),
      ResponseStatus::Scheduled
    );
    drain_statuses(&mut station);
    assert_eq!(station.status_for_report(2).unwrap().as_str(), phase);
    assert!(station.validate_start_connector(2).is_err());
    station.set_connector_status(2, "Available", true).unwrap();
    if phase == "Preparing" {
      // 4.9 allows B1 followed by A8, but no direct B8 transition.
      assert_eq!(station.queue[0].payload["status"], "Available");
      station.begin_call_write("unplug".into());
      acknowledge_status(&mut station);
      station.admit_waiting_calls();
    }
    assert_eq!(station.queue[0].payload["status"], "Unavailable");
    assert_eq!(
      station.status_for_report(2).unwrap(),
      ConnectorStatus::Unavailable
    );
  }
}

#[test]
fn pressure_permits_canceling_a_scheduled_station_outage_in_1_6() {
  let mut station = charging_station(OcppVersion::V1_6, 1);
  fill_backlog(&mut station, 1);
  let before = station.deferred_statuses.len();
  for _ in 0..20 {
    assert_eq!(
      change_station_availability(&mut station, "Inoperative"),
      ResponseStatus::Scheduled
    );
    // A request for the idle connector alone has no transaction to
    // wait for and remains subject to the usual admission limit.
    assert_eq!(
      station
        .change_availability_v1_6(&json!({"connectorId":2,"type":"Operative"}))
        .unwrap(),
      ResponseStatus::Rejected
    );
    assert_eq!(
      change_station_availability(&mut station, "Operative"),
      ResponseStatus::Accepted
    );
  }
  assert_eq!(station.deferred_statuses.len(), before);
  assert_eq!(
    station.status_for_report(2).unwrap(),
    ConnectorStatus::Unavailable
  );
  drain_statuses(&mut station);
  assert_eq!(
    station.status_for_report(2).unwrap(),
    ConnectorStatus::Available
  );
  station.complete_transaction_stop(1, 1).unwrap();
  assert_eq!(station.controller.status(), ConnectorStatus::Available);
  assert_eq!(station.connectors[&1].status(), ConnectorStatus::Finishing);
}

#[test]
fn pressure_permits_scheduling_controller_recovery_in_1_6() {
  let mut station = charging_station(OcppVersion::V1_6, 1);
  // Leave only the controller administratively down after the local repair.
  station
    .set_connector_status(0, "Unavailable", true)
    .unwrap();
  assert_eq!(
    change_station_availability(&mut station, "Inoperative"),
    ResponseStatus::Scheduled
  );
  station.set_connector_status(0, "Available", true).unwrap();
  assert_eq!(
    station
      .change_availability_v1_6(&json!({"connectorId":2,"type":"Operative"}))
      .unwrap(),
    ResponseStatus::Accepted
  );
  fill_backlog(&mut station, 1);
  assert_eq!(
    change_station_availability(&mut station, "Operative"),
    ResponseStatus::Scheduled
  );
  drain_statuses(&mut station);
  assert_eq!(station.controller.status(), ConnectorStatus::Unavailable);
  station.complete_transaction_stop(1, 1).unwrap();
  assert_eq!(station.controller.status(), ConnectorStatus::Available);
  station.enqueue_deferred_status_notifications();
  assert_eq!(station.queue[0].payload["connectorId"], 0);
  assert_eq!(station.queue[0].payload["status"], "Available");
}

fn drain_statuses(station: &mut Engine) {
  while !station.queue.is_empty() {
    station.begin_call_write("status".into());
    acknowledge_status(station);
    station.update_status_pressure();
    station.admit_waiting_calls();
  }
  assert!(!station.status_backlog_full());
}

#[test]
fn pressure_cannot_cycle_an_idle_connector_while_its_neighbor_charges() {
  for protocol in v2_x_protocols() {
    let mut station = charging_station(protocol, 2);
    station.set_connector_status(1, "Occupied", true).unwrap();
    station.boot_registration_status = BootRegistrationStatus::Pending;
    fill_backlog(&mut station, 2);
    let before = station.deferred_statuses.len();
    for _ in 0..20 {
      for (status, expected) in [
        ("Inoperative", ResponseStatus::Scheduled),
        ("Operative", ResponseStatus::Accepted),
      ] {
        let response = station
          .change_availability_v2_x(&json!({"operationalStatus":status}))
          .unwrap();
        assert_eq!(response, expected);
      }
    }
    assert_eq!(station.deferred_statuses.len(), before);
  }
}

/// Starts a transaction and acknowledges the initial charging report.
fn charging_station(protocol: OcppVersion, connector: u16) -> Engine {
  let mut station = registered_station_for(protocol);
  station.config.outbound_queue_limit = 1;
  station
    .start_transaction(connector, "driver".into(), false, None, true)
    .unwrap();
  station.begin_call_write("start".into());
  let accepted = if protocol == OcppVersion::V1_6 {
    json!({"idTagInfo": {"status": "Accepted"}, "transactionId": 42})
  } else {
    json!({"idTokenInfo": {"status": "Accepted"}})
  };
  station.handle_call_result("start", &accepted).unwrap();
  station.begin_call_write("status".into());
  station.handle_call_result("status", &json!({})).unwrap();
  station
}

#[tokio::test]
async fn invalid_local_changes_are_independent_of_capacity() {
  for status_full in [false, true] {
    let mut station = charging_station(OcppVersion::V1_6, 1);
    if status_full {
      for _ in 0..MIN_STATUS_BUDGET + 4 {
        station.defer_status_notification(2, ConnectorStatus::Available);
      }
    } else {
      station.enqueue_heartbeat();
    }
    let (handle, mut queue) = command_handle(&mut station);
    let (mut write, _rx, _tx, _peer) = in_memory_ws_pair().await;
    let before = handle.observations().snapshot();
    let mut start = handle.start_transaction(1, "busy").unwrap();
    let mut controller = handle
      .set_connector_status(0, ConnectorStatus::Charging)
      .unwrap();
    let mut unknown = handle
      .set_connector_status(3, ConnectorStatus::Available)
      .unwrap();
    for _ in 0..3 {
      station
        .handle_connected_command(queue.try_recv().unwrap(), &mut write)
        .await
        .unwrap();
    }
    for error in [
      start.wait().await.unwrap_err(),
      controller.wait().await.unwrap_err(),
      unknown.wait().await.unwrap_err(),
    ] {
      assert_eq!(error.kind(), crate::ErrorKind::InvalidInput);
      assert!(!error.was_applied());
    }
    let after = handle.observations().snapshot();
    assert_eq!(after.connectors, before.connectors);
    assert_eq!(after.queue_depth, before.queue_depth);
  }
}

#[tokio::test]
async fn missing_legacy_stop_id_is_independent_of_capacity() {
  for lost_reply in [true, false] {
    for (queue_full, status_full) in
      [(false, false), (false, true), (true, false)]
    {
      let mut station = registered_station_for(OcppVersion::V1_6);
      station.config.outbound_queue_limit = 1;
      if !lost_reply {
        station.handle_disconnect("offline start");
      }
      station
        .start_transaction(1, "driver".into(), false, None, lost_reply)
        .unwrap();
      if lost_reply {
        station.begin_call_write("start".into());
        station.handle_disconnect("lost start response");
      }
      resume_registration(&mut station);
      while !station.queue.is_empty() {
        station.begin_call_write("status".into());
        acknowledge_status(&mut station);
        station.admit_waiting_calls();
      }
      if queue_full {
        station.enqueue_heartbeat();
      }
      if status_full {
        for _ in 0..MIN_STATUS_BUDGET + 4 {
          station.defer_status_notification(2, ConnectorStatus::Available);
        }
      }
      assert_eq!(station.status_backlog_full(), status_full);
      let (handle, mut queue) = command_handle(&mut station);
      let before = handle.observations().snapshot();
      let (mut write, _rx, _tx, _peer) = in_memory_ws_pair().await;
      let mut stop = handle.stop_transaction(1, None).unwrap();
      station
        .handle_connected_command(queue.try_recv().unwrap(), &mut write)
        .await
        .unwrap();
      let error = stop.wait().await.unwrap_err();
      assert_eq!(error.kind(), crate::ErrorKind::InvalidInput);
      assert_eq!(error.delivery(), crate::Delivery::NotSent);
      assert!(!error.was_applied());
      let after = handle.observations().snapshot();
      assert_eq!(after.connectors, before.connectors);
      assert_eq!(after.queue_depth, before.queue_depth);
    }
  }
}

#[tokio::test]
async fn duplicate_stops_keep_their_error_under_status_pressure() {
  for protocol in v2_x_protocols() {
    for in_flight in [false, true] {
      let mut station = charging_station(protocol, 1);
      station.config.outbound_queue_limit = 2;
      station.stop_transaction(1, None, false, true).unwrap();
      if in_flight {
        station.begin_call_write("end".into());
      }
      for _ in 0..MIN_STATUS_BUDGET + 3 {
        station.defer_status_notification(2, ConnectorStatus::Available);
      }
      assert!(station.status_backlog_full());
      assert!(station.has_outbound_queue_capacity(1));
      let (handle, mut queue) = command_handle(&mut station);
      let (mut write, _rx, _tx, _peer) = in_memory_ws_pair().await;
      let mut duplicate = handle.stop_transaction(1, None).unwrap();
      station
        .handle_connected_command(queue.try_recv().unwrap(), &mut write)
        .await
        .unwrap();
      let error = duplicate.wait().await.unwrap_err();
      assert_eq!(error.kind(), crate::ErrorKind::Unavailable);
      assert_eq!(error.delivery(), crate::Delivery::NotSent);
      assert!(!error.was_applied());
      // A remote retry reuses the outstanding end without allocating work.
      station.stop_transaction(1, None, true, true).unwrap();
      assert_eq!(station.queue.len(), usize::from(!in_flight));
    }
  }
}

#[tokio::test]
async fn failed_remote_stops_do_not_prevent_other_connectors_recovering() {
  let mut station = charging_station(OcppVersion::V1_6, 1);
  trigger_status_for(&mut station, "TriggerMessage", 1).await;
  fill_backlog(&mut station, 1);
  // Keep one end or its rollback outstanding while the older work drains.
  // The idle connector must still recover.
  station.stop_transaction(1, None, true, true).unwrap();
  let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
  for _ in 0..3 * MIN_STATUS_BUDGET {
    station.try_send_next(&mut write).await.unwrap();
    let OcppFrame::Call {
      message_id, action, ..
    } = read_ocpp_frame(&mut peer).await
    else {
      panic!("expected a stop or status report")
    };
    if action == "StopTransaction" {
      station
        .handle_call_error(&message_id, "GenericError", "")
        .unwrap();
      station.stop_transaction(1, None, true, true).unwrap();
    } else {
      acknowledge_status(&mut station);
    }
    station.update_status_pressure();
    station.admit_waiting_calls();
    if !station.service.suspended {
      break;
    }
  }
  assert_eq!(
    station.status_for_report(2).unwrap(),
    ConnectorStatus::Available
  );
}

#[test]
fn distinct_remote_stops_skip_unrelated_calls_but_adopt_matching_stops() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = charging_fleet(protocol, 32);
    station.stop_transaction(1, None, false, true).unwrap();
    for id in 2..=32 {
      station.stop_transaction(id, None, true, true).unwrap();
    }
    assert_eq!(station.queue.len(), 32);
    assert_eq!(station.waiting_status_triggers.stop_candidates.get(), 0);
    // A duplicate can adopt a queued local stop, or share a remote one.
    assert!(!station.queue[0].committed_stop);
    for id in [1, 32] {
      station.stop_transaction(id, None, true, true).unwrap();
    }
    assert_eq!(station.queue.len(), 32);
    assert!(station.queue.iter().all(|call| call.committed_stop));
    station.begin_call_write("first".into());
    station.stop_transaction(1, None, true, true).unwrap();
    assert_eq!(station.queue.len(), 31);
    check_status_accounting(&station);
  }
}

#[test]
fn failed_remote_stops_cannot_accumulate_rollback_reports() {
  let mut station = charging_fleet(OcppVersion::V1_6, 2);
  fill_backlog(&mut station, 2);
  let initial = station.deferred_statuses.len() + station.queue.len();
  // With two active transactions each retry can arrive while another
  // stop is still ahead of the deferred reports in the one-slot queue.
  for connector in [1, 2] {
    station
      .stop_transaction(connector, None, true, true)
      .unwrap();
  }
  for _ in 0..20 {
    while station.queue[0].action == "StatusNotification" {
      station.begin_call_write("status".into());
      station.handle_call_result("status", &json!({})).unwrap();
      station.admit_waiting_calls();
    }
    let (connector, _) = station.queue[0].context.stop_target().unwrap();
    station.begin_call_write("end".into());
    station
      .handle_call_error("end", "GenericError", "")
      .unwrap();
    station.update_status_pressure();
    station.admit_waiting_calls();
    station
      .stop_transaction(connector, None, true, true)
      .unwrap();
    // Each live transaction may hold one end in addition to old work.
    assert!(
      station.deferred_statuses.len() + station.queue.len() <= initial + 2
    );
  }
}

#[test]
fn only_one_failed_stop_report_per_connector_uses_reserved_capacity() {
  let mut station = charging_station(OcppVersion::V1_6, 1);
  for _ in 0..10 {
    station.enqueue_status_notification(2).unwrap();
  }
  // Both failures precede the write of the first rollback.
  for _ in 0..2 {
    station.stop_transaction(1, None, true, true).unwrap();
    while station.queue[0].action == "StatusNotification" {
      station.begin_call_write("earlier".into());
      acknowledge_status(&mut station);
    }
    station.begin_call_write("stop".into());
    station
      .handle_call_error("stop", "GenericError", "")
      .unwrap();
  }
  let ordinary = MIN_STATUS_BUDGET + 3;
  let reports = station.deferred_statuses.len() + station.queue.len();
  for _ in reports..=ordinary {
    station.enqueue_status_notification(2).unwrap();
  }
  assert!(!station.status_backlog_full());
  station.enqueue_status_notification(2).unwrap();
  assert!(station.status_backlog_full());
  let mut rollbacks = Vec::new();
  while !station.queue.is_empty() {
    if let PendingContext::StatusNotification {
      connector: 1,
      ref report,
      ..
    } = station.queue[0].context
    {
      rollbacks.push(report.sequence);
    }
    station.begin_call_write("report".into());
    acknowledge_status(&mut station);
    station.admit_waiting_calls();
  }
  assert_eq!(rollbacks.len(), 2);
  assert!(rollbacks[0] < rollbacks[1]);
  check_status_accounting(&station);
}

/// Leaves one idle connector beside the transactions that will retry.
fn charging_fleet(protocol: OcppVersion, active: u16) -> Engine {
  let mut station = charging_station(protocol, 1);
  station.resize_connectors(active + 1);
  for id in 2..=active {
    station
      .start_transaction(id, "driver".into(), false, None, true)
      .unwrap();
    station.begin_call_write("start".into());
    let accepted = if protocol == OcppVersion::V1_6 {
      json!({"idTagInfo":{"status":"Accepted"},"transactionId":41 + id})
    } else {
      json!({"idTokenInfo":{"status":"Accepted"}})
    };
    station.handle_call_result("start", &accepted).unwrap();
    drain_statuses(&mut station);
  }
  station
}

/// Keeps every stop outstanding through recovery, including while the
/// restored status waits for its turn behind earlier reports.
async fn check_stop_retries(mut station: Engine, active: u16) {
  let protocol = station.config.protocol;
  let limit = station.config.outbound_queue_limit;
  let mut triggers: std::collections::BTreeSet<_> =
    station.unsent_status_triggers.keys().copied().collect();
  let backlog = !triggers.is_empty();
  let idle = active + 1;
  let count = usize::from(active);
  if backlog {
    for _ in triggers.len()..MIN_STATUS_BUDGET + count + 3 {
      station.enqueue_status_notification(1).unwrap();
    }
    station.update_status_pressure();
    assert!(station.service.suspended);
  }
  for id in 1..=active {
    station.stop_transaction(id, None, true, true).unwrap();
  }
  let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
  let mut observed = Vec::new();
  for _ in 0..4 * MIN_STATUS_BUDGET + 6 * count {
    station.try_send_next(&mut write).await.unwrap();
    // Keep retrying after restoration to catch another suspension.
    if !backlog || observed.len() == 2 {
      assert!(!station.service.suspended);
    }
    assert!(station.queue.len() <= limit + 3 * count);
    let call = &station.pending.as_ref().expect("ready work").call;
    let OcppFrame::Call {
      message_id,
      payload,
      ..
    } = read_ocpp_frame(&mut peer).await
    else {
      panic!("expected a stop or status report")
    };
    if let Some((id, _)) = call.context.stop_target() {
      station
        .handle_call_error(&message_id, "GenericError", "")
        .unwrap();
      station.stop_transaction(id, None, true, true).unwrap();
    } else {
      let (id, status) = if protocol == OcppVersion::V1_6 {
        (&payload["connectorId"], &payload["status"])
      } else {
        (&payload["evseId"], &payload["connectorStatus"])
      };
      if call.triggered_by_csms {
        let target = u16::try_from(id.as_u64().unwrap()).unwrap();
        assert!(triggers.remove(&target));
        let current = station.status_for_report(target).unwrap();
        assert_eq!(status, current.wire_status(protocol).as_str());
        if target == idle {
          assert_eq!(status, "Unavailable");
        }
      } else if id == idle {
        observed.push(status.clone());
      }
      acknowledge_status(&mut station);
    }
  }
  assert!(
    triggers.is_empty(),
    "{protocol:?}, {} missing",
    triggers.len()
  );
  let expected = [json!("Unavailable"), json!("Available")];
  assert_eq!(
    observed,
    if backlog { &expected[..] } else { &[] },
    "{protocol:?}, {active} active"
  );
  assert!(!station.service.suspended);
  check_status_accounting(&station);
  reconnect(&mut station);
  assert!(station.unsent_stop_outcomes.is_empty());
}

#[tokio::test]
async fn concurrent_failed_stops_leave_room_for_recovery() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    // One failed stop report per transaction, plus a provisional
    // Finishing in 1.6, used to fill the entire recovery threshold.
    let boundary = if protocol == OcppVersion::V1_6 {
      250
    } else {
      500
    };
    for active in [2, boundary, boundary + 1, boundary + 2] {
      let mut station = charging_fleet(protocol, active);
      trigger_status_for(&mut station, "TriggerMessage", active + 1).await;
      check_stop_retries(station, active).await;
    }
  }
}

#[tokio::test]
async fn station_trigger_progresses_on_the_connectors_retrying_stops() {
  use crate::ocpp::TriggerMessage_V2_X;

  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1, OcppVersion::V1_6] {
    let active = 501;
    let mut station = charging_fleet(protocol, active);
    station.config.outbound_queue_limit = MIN_STATUS_BUDGET;
    let legacy = protocol == OcppVersion::V1_6;
    let response = if legacy {
      station.trigger_message_v1_6_standard(
        TriggerMessage_V1_6::StatusNotification,
        None,
      )
    } else {
      station
        .trigger_message_v2_x(TriggerMessage_V2_X::StatusNotification, None)
    };
    assert_eq!(response.unwrap(), ResponseStatus::Accepted);
    assert_eq!(
      station.unsent_status_triggers.len(),
      station.connectors.len() + usize::from(legacy)
    );
    check_stop_retries(station, active).await;
  }
}

#[tokio::test]
async fn a_stop_retry_cannot_starve_a_live_sample_under_sibling_traffic() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for (active, depth, limit) in [(1, 3, 1), (1, 4, 1), (2, 12, 1), (2, 12, 6)]
    {
      let mut station = charging_fleet(protocol, active);
      station.config.outbound_queue_limit = limit;
      let idle = active + 1;
      let mut expected = std::collections::VecDeque::new();
      let change = |station: &mut Engine| {
        let free = station.status_for_report(idle).unwrap()
          == ConnectorStatus::Available;
        let kind = if free { "Inoperative" } else { "Operative" };
        assert_eq!(
          change_availability(station, idle, kind),
          ResponseStatus::Accepted
        );
        if free { "Unavailable" } else { "Available" }
      };
      let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
      station.stop_transaction(1, None, true, true).unwrap();
      station.try_send_next(&mut write).await.unwrap();
      trigger_status_for(&mut station, "TriggerMessage", 1).await;
      for _ in 0..depth {
        expected.push_back(change(&mut station));
      }
      for id in 2..=active {
        station.stop_transaction(id, None, true, true).unwrap();
      }
      let mut sampled = false;
      let mut retried = false;
      let mut outcomes = 0;
      for _ in 0..8 * depth {
        let OcppFrame::Call {
          message_id,
          payload,
          ..
        } = read_ocpp_frame(&mut peer).await
        else {
          panic!("expected a stop or status report")
        };
        let call = &station.pending.as_ref().unwrap().call;
        let retry = call.context.stop_target();
        if let Some((id, _)) = retry {
          if sampled && id == 1 {
            retried = true;
            break;
          }
          if id == 1 {
            outcomes += 1;
          }
          station
            .handle_call_error(&message_id, "GenericError", "")
            .unwrap();
        } else {
          let id = if protocol == OcppVersion::V1_6 {
            &payload["connectorId"]
          } else {
            &payload["evseId"]
          };
          if call.triggered_by_csms {
            assert_eq!(id, 1);
            assert_eq!(outcomes, 0);
            let current = station.status_for_report(1).unwrap();
            assert_eq!(
              status_value(&payload),
              current.wire_status(protocol).as_str()
            );
            sampled = true;
          } else if id == 1 {
            outcomes -= 1;
          } else if id == idle {
            assert_eq!(status_value(&payload), expected.pop_front().unwrap());
            expected.push_back(change(&mut station));
          }
          acknowledge_status(&mut station);
        }
        station.try_send_next(&mut write).await.unwrap();
        assert!(station.pending.is_some());
        // Retry while the next call is already on the wire.
        if let Some((id, _)) = retry {
          station.stop_transaction(id, None, true, true).unwrap();
        }
        assert!(station.queue.len() <= limit + 3 * usize::from(active));
        check_status_accounting(&station);
      }
      assert!(
        sampled && retried,
        "{protocol:?}, {active} active, depth={depth}, limit={limit}"
      );
    }
  }
}

/// Exercises the real selection and transmission paths.
async fn write_next(station: &mut Engine) -> (String, Value) {
  let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
  while matches!(
    station.try_send_next(&mut write).await.unwrap(),
    crate::simulator::NextSend::Immediate
  ) {}
  assert!(station.pending.is_some(), "expected a write");
  let OcppFrame::Call {
    action, payload, ..
  } = read_ocpp_frame(&mut peer).await
  else {
    panic!("expected an outbound request")
  };
  check_status_accounting(station);
  (action, payload)
}

#[tokio::test]
async fn a_stop_retry_cannot_reverse_another_connectors_history() {
  for (limit, starting) in [(3, true), (8, true), (3, false), (8, false)] {
    let active = if starting { 1 } else { 2 };
    let mut station = charging_fleet(OcppVersion::V1_6, active);
    station.config.outbound_queue_limit = limit;
    station.set_connector_status(1, "Faulted", true).unwrap();
    drain_statuses(&mut station);
    station.stop_transaction(1, None, false, true).unwrap();
    station.begin_call_write("first".into());
    trigger_status_for(&mut station, "TriggerMessage", 1).await;
    station.stop_transaction(1, None, false, true).unwrap();
    // Exercise both a deferred change and one that already has a slot.
    if starting {
      station
        .start_transaction(2, "driver".into(), false, None, true)
        .unwrap();
    } else {
      station.stop_transaction(2, None, false, true).unwrap();
    }
    station.set_connector_status(2, "Faulted", true).unwrap();
    station
      .handle_call_error("first", "GenericError", "")
      .unwrap();

    let mut history = Vec::new();
    let mut sampled = false;
    let mut stopped = false;
    while !station.queue.is_empty() {
      let (action, payload) = write_next(&mut station).await;
      let pending = station.pending.as_ref().unwrap();
      let reply = match action.as_str() {
        "StartTransaction" => {
          json!({"idTagInfo":{"status":"Accepted"},"transactionId":43})
        }
        "StopTransaction" => {
          stopped |= payload["transactionId"] == 42;
          json!({})
        }
        "StatusNotification" => {
          if payload["connectorId"] == 2 {
            history.push(payload["status"].clone());
          } else {
            assert_eq!(payload["connectorId"], 1);
            assert_eq!(payload["status"], "Faulted");
            sampled |= pending.call.triggered_by_csms;
          }
          json!({})
        }
        _ => panic!("unexpected {action}"),
      };
      let id = pending.message_id.clone();
      station.handle_call_result(&id, &reply).unwrap();
      station.admit_waiting_calls();
    }
    assert!(stopped && sampled);
    let earlier = if starting { "Charging" } else { "Finishing" };
    assert_eq!(history, [earlier, "Faulted"], "{limit}");
    assert_eq!(
      station.status_for_report(2).unwrap(),
      ConnectorStatus::Faulted
    );
    check_status_accounting(&station);
  }
}

#[tokio::test]
async fn repeat_boot_preserves_a_recovered_correction_until_its_first_write() {
  for protocol in v2_x_protocols() {
    for changed in [false, true] {
      let mut station = charging_station(protocol, 1);
      station.config.outbound_queue_limit = 5;
      station.reserve_connector(2, 7).unwrap();
      drain_statuses(&mut station);
      station.set_connector_status(2, "Preparing", false).unwrap();
      station.cancel_reservation(7).unwrap();
      station.stop_transaction(1, None, true, true).unwrap();
      reconnect(&mut station);
      let release = write_status(&mut station).await;
      assert_eq!(release["evseId"], 2);
      assert_eq!(release["connectorStatus"], "Available");
      station.request_boot(true).unwrap();
      acknowledge_status(&mut station);
      for attempt in 0..2 {
        assert_eq!(write_next(&mut station).await.0, "BootNotification");
        if changed && attempt == 1 {
          station.set_connector_status(2, "Faulted", true).unwrap();
        }
        let id = station.pending.as_ref().unwrap().message_id.clone();
        station
          .handle_call_result(
            &id,
            &json!({
              "status":"Accepted", "interval":0, "currentTime":now_timestamp()
            }),
          )
          .unwrap();
        if attempt == 0 {
          station.request_boot(true).unwrap();
        }
      }
      let mut order = Vec::new();
      while !station.queue.is_empty() {
        let (action, payload) = write_next(&mut station).await;
        if action == "TransactionEvent" {
          order.push(payload["eventType"].clone());
        } else if payload["evseId"] == 2 {
          order.push(payload["connectorStatus"].clone());
        }
        let id = station.pending.as_ref().unwrap().message_id.clone();
        station.handle_call_result(&id, &json!({})).unwrap();
        station.admit_waiting_calls();
      }
      let expected = if changed {
        ["Ended", "Faulted"]
      } else {
        ["Occupied", "Ended"]
      };
      assert_eq!(order, expected, "{protocol:?}");
      check_status_accounting(&station);
    }
  }
}

#[tokio::test]
async fn a_stop_only_promotes_a_sample_waiting_behind_it() {
  for protocol in v2_x_protocols() {
    let mut station = charging_fleet(protocol, 2);
    station.config.outbound_queue_limit = 10;
    for id in [2, 1, 3] {
      trigger_status_for(&mut station, "TriggerMessage", id).await;
      station.enqueue_status_notification(id).unwrap();
    }
    station.stop_transaction(1, None, true, true).unwrap();
    for id in [2, 1, 3] {
      let status = write_status(&mut station).await;
      assert_eq!(status["evseId"], id);
      assert!(!station.pending.as_ref().unwrap().call.triggered_by_csms);
      acknowledge_status(&mut station);
    }
    // The first stop needs the sample for EVSE 1. The second stop
    // already follows its sample, which must stay before the heartbeat.
    station.enqueue_heartbeat();
    station.stop_transaction(2, None, true, true).unwrap();
    assert_eq!(write_status(&mut station).await["evseId"], 1);
    acknowledge_status(&mut station);
    let (action, end) = write_next(&mut station).await;
    assert_eq!(action, "TransactionEvent");
    assert_eq!(end["evse"]["id"], 1);
    let id = station.pending.as_ref().unwrap().message_id.clone();
    station.handle_call_result(&id, &json!({})).unwrap();
    for target in [2, 3] {
      assert_eq!(write_status(&mut station).await["evseId"], target);
      assert!(station.pending.as_ref().unwrap().call.triggered_by_csms);
      acknowledge_status(&mut station);
    }
    assert_eq!(write_next(&mut station).await.0, "Heartbeat");
    assert!(station.unsent_status_triggers.is_empty());
    check_status_accounting(&station);
  }
}

#[tokio::test]
async fn renewed_sibling_stops_cannot_starve_a_waiting_sample() {
  let mut station = charging_fleet(OcppVersion::V1_6, 3);
  station.config.outbound_queue_limit = 8;
  // A fault hides Finishing. Every failed stop therefore creates a new
  // observation behind the next sibling's provisional change.
  station.set_connector_status(1, "Faulted", true).unwrap();
  drain_statuses(&mut station);
  station.stop_transaction(1, None, false, true).unwrap();
  assert_eq!(write_next(&mut station).await.0, "StopTransaction");
  trigger_status_for(&mut station, "TriggerMessage", 1).await;
  for id in [1, 2, 1] {
    station.stop_transaction(id, None, false, true).unwrap();
  }
  let mut siblings = [3, 2].into_iter().cycle();
  let mut last = 0;
  for attempt in 0..64 {
    let pending = station.pending.as_ref().unwrap();
    if let Some((id, _)) = pending.call.context.stop_target() {
      let message = pending.message_id.clone();
      if id == 1 && attempt != 0 {
        let sibling = siblings.next().unwrap();
        station
          .stop_transaction(sibling, None, false, true)
          .unwrap();
        if let Err(error) = station.stop_transaction(1, None, false, true) {
          assert!(station.trigger_protected(1), "{error}");
        }
      }
      station
        .handle_call_error(&message, "GenericError", "")
        .unwrap();
    } else {
      acknowledge_status(&mut station);
    }
    let (_, payload) = write_next(&mut station).await;
    assert!(!station.service.suspended);
    let call = &station.pending.as_ref().unwrap().call;
    if call.triggered_by_csms {
      assert_eq!(payload["connectorId"], 1);
      assert_eq!(payload["status"], "Faulted");
      assert!(!station.unsent_stop_outcomes.contains_key(&1));
      acknowledge_status(&mut station);
      station.stop_transaction(1, None, false, true).unwrap();
      return;
    }
    if let PendingContext::StatusNotification { ref report, .. } = call.context
    {
      assert!(report.sequence > last, "captured history reversed");
      last = report.sequence;
    }
  }
  panic!("the live sample never reached the wire during stop retries");
}

#[tokio::test]
async fn newer_changes_cannot_starve_a_sample_reserved_for_a_retry() {
  for (limit, retries) in [(4, 2), (3, 1), (5, 2), (5, 3)] {
    for target in [1, 2] {
      let mut station = charging_station(OcppVersion::V1_6, 1);
      station.config.outbound_queue_limit = limit;
      station.stop_transaction(1, None, false, true).unwrap();
      assert_eq!(write_next(&mut station).await.0, "StopTransaction");
      trigger_status_for(&mut station, "TriggerMessage", 1).await;
      for _ in 0..retries {
        station.stop_transaction(1, None, false, true).unwrap();
      }
      let mut sampled = false;
      let mut fault = true;
      for _ in 0..48 {
        let pending = station.pending.as_ref().unwrap();
        if pending.call.context.stop_target().is_some() {
          if sampled {
            break;
          }
          let id = pending.message_id.clone();
          station.handle_call_error(&id, "GenericError", "").unwrap();
          if station.has_outbound_queue_capacity(1)
            && let Err(error) = station.stop_transaction(1, None, false, true)
          {
            assert!(station.trigger_protected(1), "{error}");
          }
        } else {
          acknowledge_status(&mut station);
          if sampled {
            station.stop_transaction(1, None, true, true).unwrap();
          }
          let normal = if target == 1 { "Charging" } else { "Available" };
          let status = if fault { "Faulted" } else { normal };
          if !sampled
            && station.has_outbound_queue_capacity(1)
            && !station.unsent_stop_outcomes.contains_key(&1)
          {
            match station.set_connector_status(target, status, true) {
              Ok(()) => fault = !fault,
              Err(error) => {
                assert!(station.trigger_protected(target), "{error}");
              }
            }
          }
        }
        let (action, payload) = write_next(&mut station).await;
        if station.pending.as_ref().unwrap().call.triggered_by_csms {
          assert_eq!(action, "StatusNotification");
          assert_eq!(payload["connectorId"], 1);
          assert_eq!(
            status_value(&payload),
            station.status_for_report(1).unwrap().as_str()
          );
          assert!(!sampled);
          sampled = true;
        }
        assert!(station.queue.len() <= limit);
      }
      assert!(sampled, "limit={limit}, retries={retries}, target={target}");
      assert!(
        station
          .pending
          .as_ref()
          .unwrap()
          .call
          .context
          .stop_target()
          .is_some()
      );
      assert!(station.unsent_status_triggers.is_empty());
    }
  }
}

#[tokio::test]
async fn queued_stop_retries_cannot_hold_later_samples_indefinitely() {
  // Vary whether the second sample is still queued when the first yields.
  for fault_after in [1, 2] {
    let mut station = charging_station(OcppVersion::V1_6, 1);
    station.config.outbound_queue_limit = 10;
    for sample in 1..=2 {
      let trigger = TriggerMessage_V1_6::StatusNotification;
      assert_eq!(
        station
          .trigger_message_v1_6_standard(trigger, Some(1))
          .unwrap(),
        ResponseStatus::Accepted
      );
      if sample == fault_after {
        station.set_connector_status(1, "Faulted", true).unwrap();
      }
    }
    for _ in 0..2 {
      station.stop_transaction(1, None, false, true).unwrap();
    }
    let mut samples = 0;
    for _ in 0..16 {
      let (action, payload) = write_next(&mut station).await;
      if action == "StopTransaction" {
        let id = station.pending.as_ref().unwrap().message_id.clone();
        station.handle_call_error(&id, "GenericError", "").unwrap();
        station.stop_transaction(1, None, false, true).unwrap();
      } else {
        assert_eq!(status_value(&payload), "Faulted");
        if station.pending.as_ref().unwrap().call.triggered_by_csms {
          samples += 1;
        }
        acknowledge_status(&mut station);
      }
      if samples == 2 {
        break;
      }
    }
    assert_eq!(samples, 2, "fault after sample {fault_after}");
    check_status_accounting(&station);
  }
}

#[tokio::test]
async fn withdrawing_dependent_stops_releases_the_waiting_sample() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = registered_station_for(protocol);
    trigger_status_for(&mut station, "TriggerMessage", 1).await;
    station
      .start_transaction(1, "driver".into(), false, None, true)
      .unwrap();
    station.stop_transaction(1, None, false, true).unwrap();
    if protocol == OcppVersion::V1_6 {
      station.stop_transaction(1, None, false, true).unwrap();
    }
    let (action, _) = write_next(&mut station).await;
    assert!(matches!(
      action.as_str(),
      "StartTransaction" | "TransactionEvent"
    ));
    assert_eq!(station.waiting_status_triggers.len(), 1);
    let id = station.pending.as_ref().unwrap().message_id.clone();
    station.handle_call_error(&id, "GenericError", "").unwrap();
    check_status_accounting(&station);
    let mut samples = 0;
    for _ in 0..4 {
      station.admit_waiting_calls();
      if station.queue.is_empty() {
        break;
      }
      let report = write_status(&mut station).await;
      if station.pending.as_ref().unwrap().call.triggered_by_csms {
        assert_eq!(status_value(&report), "Available");
        samples += 1;
      }
      acknowledge_status(&mut station);
    }
    assert_eq!(samples, 1, "{protocol:?}");
    assert!(station.unsent_status_triggers.is_empty());
    check_status_accounting(&station);
  }
}

#[tokio::test]
async fn a_queued_retry_waits_for_its_live_sample_and_still_stops() {
  for disconnect in [false, true] {
    let mut station = charging_station(OcppVersion::V1_6, 1);
    trigger_status_for(&mut station, "TriggerMessage", 1).await;
    station.stop_transaction(1, None, true, true).unwrap();
    let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
    station.try_send_next(&mut write).await.unwrap();
    let OcppFrame::Call {
      message_id, action, ..
    } = read_ocpp_frame(&mut peer).await
    else {
      panic!("expected stop")
    };
    assert_eq!(action, "StopTransaction");
    station
      .handle_call_error(&message_id, "GenericError", "")
      .unwrap();
    for _ in 0..2 {
      station.stop_transaction(1, None, true, true).unwrap();
    }
    for live in [false, true] {
      assert_eq!(write_status(&mut station).await["status"], "Charging");
      assert_eq!(
        station.pending.as_ref().unwrap().call.triggered_by_csms,
        live
      );
      acknowledge_status(&mut station);
    }
    if disconnect {
      reconnect(&mut station);
      station.admit_waiting_calls();
    }
    assert_eq!(station.queue.len(), 1);
    assert_eq!(station.queue[0].action, "StopTransaction");
    station.begin_call_write("retry".into());
    assert_eq!(
      station.status_for_report(1).unwrap(),
      ConnectorStatus::Finishing
    );
    station.handle_call_result("retry", &json!({})).unwrap();
    assert_eq!(write_status(&mut station).await["status"], "Finishing");
    acknowledge_status(&mut station);
    assert!(station.connectors[&1].transaction.is_none());
    check_status_accounting(&station);
  }
}

#[tokio::test(start_paused = true)]
async fn only_unwritten_remote_stops_survive_repeated_reconnects() {
  use super::transport::BlockedSink::{FullOnSend, NotReady, StalledFlush};

  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = charging_station(protocol, 1);
    station.enqueue_heartbeat();
    station.stop_transaction(1, None, true, true).unwrap();
    let mut end = station.queue.back().unwrap().payload.clone();
    if protocol != OcppVersion::V1_6 {
      end["offline"] = true.into();
    }
    station.handle_disconnect("stop queued behind heartbeat");
    for mut sink in [NotReady, FullOnSend, StalledFlush] {
      resume_registration(&mut station);
      assert_eq!(station.queue.len(), 1, "{protocol:?}");
      assert_eq!(station.queue[0].payload, end);
      station.stop_transaction(1, None, true, true).unwrap();
      assert_eq!(station.queue.len(), 1);
      assert!(station.send_next_or_disconnect(&mut sink).await.is_none());
      check_status_accounting(&station);
    }
    // The final attempt reached the transport before the flush stalled.
    resume_registration(&mut station);
    station.admit_waiting_calls();
    let tx = station.connectors[&1].transaction.as_ref().unwrap();
    assert_eq!(tx.stop, crate::simulator::types::StopState::Uncertain);
    assert!(!station.transaction_end_pending(1, tx.local_id));
    check_status_accounting(&station);
  }
}

#[test]
fn retained_samples_wait_for_registration_after_a_queue_limit_reduction() {
  use crate::ocpp::TriggerMessage_V2_X;

  for protocol in v2_x_protocols() {
    let mut station = charging_station(protocol, 1);
    station.config.outbound_queue_limit = 3;
    for _ in 0..3 {
      assert_eq!(
        station
          .trigger_message_v2_x(TriggerMessage_V2_X::TransactionEvent, Some(1))
          .unwrap(),
        ResponseStatus::Accepted
      );
    }
    station.stop_transaction(1, None, true, true).unwrap();
    station.handle_disconnect("all transaction events unwritten");
    station.config.outbound_queue_limit = 1;
    station.config.firmware = "changed".into();
    resume_registration(&mut station);
    station.begin_call_write("boot".into());
    station
      .handle_call_result(
        "boot",
        &json!({
          "status": "Pending", "interval": 10, "currentTime": now_timestamp()
        }),
      )
      .unwrap();
    // A trigger from a previous connection cannot bypass registration.
    assert!(station.take_next_call().is_none());
    station.handle_disconnect("still pending");
    station.boot_retry_after = None;
    super::boot::accept_registration(&mut station);
    // The smaller limit preserves previously admitted work without
    // permitting new ordinary calls or duplicating an accepted stop.
    for _ in 0..3 {
      station.enqueue_heartbeat();
      station.stop_transaction(1, None, true, true).unwrap();
      assert_eq!(station.queue.len(), 4);
      reconnect(&mut station);
    }
    for seq in 2..=5 {
      let event = sampled_payload(&station, &station.queue[0]);
      assert_eq!(event["seqNo"], seq);
      assert_eq!(event["offline"], true);
      let reason = if seq == 5 { "RemoteStop" } else { "Trigger" };
      assert_eq!(event["triggerReason"], reason);
      station.begin_call_write("event".into());
      station.handle_call_result("event", &json!({})).unwrap();
      station.admit_waiting_calls();
    }
    assert!(station.connectors[&1].transaction.is_none());
    check_status_accounting(&station);
  }
}

#[tokio::test]
async fn reconnect_keeps_a_release_between_earlier_and_later_stops() {
  for protocol in v2_x_protocols() {
    let mut station = charging_fleet(protocol, 2);
    station.reserve_connector(3, 7).unwrap();
    drain_statuses(&mut station);
    station.stop_transaction(1, None, true, true).unwrap();
    station.cancel_reservation(7).unwrap();
    station.stop_transaction(2, None, true, true).unwrap();
    for _ in 0..3 {
      reconnect(&mut station);
      assert_eq!(station.queue.front().unwrap().payload["evse"]["id"], 1);
      assert_eq!(station.unsent_release_count, 1);
    }
    station.begin_call_write("first".into());
    station
      .handle_call_error("first", "GenericError", "")
      .unwrap();
    station.stop_transaction(1, None, true, true).unwrap();
    reconnect(&mut station);
    let release = write_status(&mut station).await;
    assert_eq!(release["evseId"], 3);
    assert_eq!(release["connectorStatus"], "Available");
    assert_eq!(station.unsent_release_count, 0);
    reconnect(&mut station);
    for id in [2, 1] {
      assert_eq!(station.queue[0].payload["evse"]["id"], id);
      station.begin_call_write("end".into());
      station.handle_call_result("end", &json!({})).unwrap();
      station.admit_waiting_calls();
    }
    check_status_accounting(&station);
  }
}

#[tokio::test]
async fn a_later_release_cannot_move_a_correction_behind_a_stop() {
  for protocol in v2_x_protocols() {
    let mut station = charging_station(protocol, 1);
    station.resize_connectors(3);
    station.reserve_connector(2, 12).unwrap();
    station.reserve_connector(3, 13).unwrap();
    drain_statuses(&mut station);
    station.set_connector_status(2, "Preparing", false).unwrap();
    station.cancel_reservation(12).unwrap();
    let release = write_status(&mut station).await;
    assert_eq!(release["evseId"], 2);
    assert_eq!(release["connectorStatus"], "Available");
    acknowledge_status(&mut station);
    station.stop_transaction(1, None, true, true).unwrap();
    station.cancel_reservation(13).unwrap();
    for _ in 0..3 {
      reconnect(&mut station);
    }
    let correction = write_status(&mut station).await;
    assert_eq!(correction["evseId"], 2);
    assert_eq!(correction["connectorStatus"], "Occupied");
    // Losing its reply cannot let the same sample repeatedly pass a
    // release that still needs its first write.
    reconnect(&mut station);
    assert_eq!(station.queue[0].payload["eventType"], "Ended");
    station.begin_call_write("end".into());
    station.handle_call_result("end", &json!({})).unwrap();
    let next = write_status(&mut station).await;
    assert_eq!(next["evseId"], 3);
    assert_eq!(next["connectorStatus"], "Available");
    acknowledge_status(&mut station);
    assert_eq!(station.unsent_release_count, 0);
    check_status_accounting(&station);
  }
}

#[tokio::test]
async fn an_admitted_correction_keeps_its_turn_only_while_current() {
  for protocol in v2_x_protocols() {
    for changed in [false, true] {
      let mut station = charging_fleet(protocol, 2);
      station.reserve_connector(3, 7).unwrap();
      drain_statuses(&mut station);
      station.set_connector_status(3, "Preparing", false).unwrap();
      station.cancel_reservation(7).unwrap();
      assert_eq!(
        write_status(&mut station).await["connectorStatus"],
        "Available"
      );
      acknowledge_status(&mut station);
      for id in 1..=2 {
        station.stop_transaction(id, None, true, true).unwrap();
      }
      station.handle_disconnect("correction ahead of both stops");
      if changed {
        station.set_connector_status(3, "Faulted", false).unwrap();
      }
      resume_registration(&mut station);
      reconnect(&mut station);
      if changed {
        // A new occurrence has no claim on the old correction's turn.
        for id in 1..=2 {
          assert_eq!(station.queue[0].payload["evse"]["id"], id);
          station.begin_call_write("end".into());
          station.handle_call_result("end", &json!({})).unwrap();
          station.admit_waiting_calls();
        }
      }
      let current = write_status(&mut station).await;
      assert_eq!(current["evseId"], 3);
      assert_eq!(
        current["connectorStatus"],
        if changed { "Faulted" } else { "Occupied" }
      );
      acknowledge_status(&mut station);
      assert!(!station.unwritten_statuses.contains_key(&3));
    }
  }
}

#[tokio::test(start_paused = true)]
async fn full_refresh_keeps_an_admitted_correction_before_a_remote_stop() {
  for (protocol, boot) in [
    (OcppVersion::V2_0_1, false),
    (OcppVersion::V2_0_1, true),
    (OcppVersion::V2_1, true),
  ] {
    for changed in [false, true] {
      let mut station = charging_station(protocol, 1);
      if !boot {
        station
          .set_local_configuration("OfflineThreshold", "10")
          .unwrap();
      }
      station.reserve_connector(2, 7).unwrap();
      drain_statuses(&mut station);
      station.set_connector_status(2, "Preparing", false).unwrap();
      station.cancel_reservation(7).unwrap();
      assert_eq!(
        write_status(&mut station).await["connectorStatus"],
        "Available"
      );
      acknowledge_status(&mut station);
      station.stop_transaction(1, None, true, true).unwrap();
      for attempt in 0..3 {
        station.handle_disconnect("correction still unwritten");
        let superseded = changed && attempt == 2;
        if superseded {
          station.set_connector_status(2, "Faulted", false).unwrap();
        }
        if boot {
          station.config.firmware = format!("changed-{attempt}");
          resume_registration(&mut station);
          assert_eq!(station.queue[0].action, "BootNotification");
          station.handle_disconnect("boot interrupted");
          super::boot::accept_registration(&mut station);
        } else {
          tokio::time::advance(Duration::from_secs(11)).await;
          resume_registration(&mut station);
        }
        assert_eq!(
          station.queue[0].action,
          if superseded {
            "TransactionEvent"
          } else {
            "StatusNotification"
          },
          "{protocol:?} boot={boot}"
        );
      }
      if !changed {
        let current = write_status(&mut station).await;
        assert_eq!(current["evseId"], 2);
        assert_eq!(current["connectorStatus"], "Occupied");
        acknowledge_status(&mut station);
      }
      assert_eq!(station.queue[0].payload["eventType"], "Ended");
      station.begin_call_write("end".into());
      station.handle_call_result("end", &json!({})).unwrap();
      station.admit_waiting_calls();
      let mut statuses = Vec::new();
      while !station.queue.is_empty() {
        let report = write_status(&mut station).await;
        if report["evseId"] == 2 {
          statuses.push(report["connectorStatus"].clone());
        }
        acknowledge_status(&mut station);
      }
      assert_eq!(statuses, vec![json!("Faulted"); usize::from(changed)]);
      check_status_accounting(&station);
    }
  }
}

#[test]
fn an_accepted_stop_preserves_other_evses_transaction_events() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = charging_fleet(protocol, 2);
    station.config.outbound_queue_limit = 4;
    let energy = Measurand::EnergyActiveImportRegister;
    station.send_meter_value(2, energy, true).unwrap();
    station.send_meter_value(1, energy, true).unwrap();
    station.stop_transaction(1, None, true, true).unwrap();
    if protocol == OcppVersion::V1_6 {
      // This connector reading is outside the transaction interval.
      station.send_meter_value(1, energy, true).unwrap();
    }
    reconnect(&mut station);
    if protocol != OcppVersion::V1_6 {
      let other = station.remove_queued_call(0).unwrap();
      assert_eq!(other.payload["evse"]["id"], 2);
      assert_eq!(other.payload["offline"], true);
      assert_eq!(other.payload["seqNo"], 2);
    }
    let sample = station.queue[0].context.transaction_target().unwrap();
    assert_eq!(sample.0, 1);
    assert_eq!(station.queue[1].context.stop_target(), Some(sample));
    assert!(
      station
        .queue
        .iter()
        .skip(2)
        .all(|call| call.action == "StatusNotification")
    );
    station.send_meter_value(2, energy, true).unwrap();
    if protocol != OcppVersion::V1_6 {
      assert_eq!(station.queue.back().unwrap().payload["seqNo"], 3);
    }
  }
}

#[test]
fn a_retained_stop_waits_for_registration_even_with_a_one_slot_queue() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = charging_station(protocol, 1);
    station.stop_transaction(1, None, true, true).unwrap();
    station.handle_disconnect("stop unwritten");
    station.config.firmware = "new".into();
    resume_registration(&mut station);
    assert_eq!(station.queue[0].action, "BootNotification");
    station.begin_call_write("boot".into());
    station
      .handle_call_result(
        "boot",
        &json!({
          "status": "Pending", "interval": 10, "currentTime": now_timestamp()
        }),
      )
      .unwrap();
    assert!(station.take_next_call().is_none());
    station.handle_disconnect("stop still gated");
    station.boot_retry_after = None;
    super::boot::accept_registration(&mut station);
    assert!(station.queue[0].context.stop_target().is_some());
    station.begin_call_write("end".into());
    station.handle_call_result("end", &json!({})).unwrap();
    assert!(station.connectors[&1].transaction.is_none());
    check_status_accounting(&station);
  }
}

#[tokio::test]
async fn a_retained_stop_does_not_replay_a_provisional_finishing() {
  for accepted in [false, true] {
    let mut station = charging_station(OcppVersion::V1_6, 1);
    station.config.outbound_queue_limit = 3;
    // Only the first local attempt is adopted by the CSMS.
    station.stop_transaction(1, None, false, true).unwrap();
    station.stop_transaction(1, None, false, true).unwrap();
    station.stop_transaction(1, None, true, true).unwrap();
    reconnect(&mut station);
    assert_eq!(station.queue.len(), 1);
    station.begin_call_write("end".into());
    let status = if accepted {
      station.handle_call_result("end", &json!({})).unwrap();
      "Finishing"
    } else {
      station
        .handle_call_error("end", "GenericError", "")
        .unwrap();
      "Charging"
    };
    assert_eq!(write_status(&mut station).await["status"], status);
    acknowledge_status(&mut station);
    assert!(station.queue.is_empty());
    assert!(station.deferred_statuses.is_empty());
    check_status_accounting(&station);
  }
}

#[tokio::test]
async fn failed_stops_alone_cannot_suspend_idle_connectors() {
  check_stop_retries(charging_fleet(OcppVersion::V1_6, 1040), 1040).await;
}

#[test]
fn remote_end_cannot_consume_a_remote_authorization_slot() {
  let mut station = charging_station(OcppVersion::V1_6, 1);
  station
    .enqueue_remote_start_authorize_v1_6(2, "second".into(), None)
    .unwrap();
  station.begin_call_write("auth".into());
  for _ in 0..3 {
    station.stop_transaction(1, None, true, true).unwrap();
  }
  assert_eq!(station.queue.len(), 1);
  station
    .handle_call_result("auth", &json!({"idTagInfo":{"status":"Accepted"}}))
    .unwrap();
  assert_eq!(station.queue.len(), 2);
  assert_eq!(station.queue[0].action, "StopTransaction");
  assert_eq!(station.queue[1].action, "StartTransaction");
}

#[test]
fn reconnect_cannot_drop_or_overcommit_retained_releases() {
  let mut station = registered_station_for(OcppVersion::V2_0_1);
  let mut target =
    SimulatorConnectionConfig::from_config(station.config.clone()).unwrap();
  target.connectors = 1;
  station.reserve_connector(2, 42).unwrap();
  station.cancel_reservation(42).unwrap();
  station.handle_disconnect("release pending on removed EVSE");
  assert!(station.validate_connection_target(&target).is_err());

  let mut station = registered_station_for(OcppVersion::V2_0_1);
  station.resize_connectors(1002);
  for id in 1..=1001 {
    station.reserve_connector(1, id).unwrap();
    station.cancel_reservation(id).unwrap();
  }
  station.reserve_connector(2, 1002).unwrap();
  station.handle_disconnect("releases pending on surviving EVSE");
  assert_eq!(station.deferred_statuses.len(), 1001);
  assert!(station.validate_connection_target(&target).is_err());
  // Keeping EVSE 2 requires space for its future cancellation as well.
  target.connectors = 1001;
  assert!(station.validate_connection_target(&target).is_err());
  target.connectors = 1002;
  station.validate_connection_target(&target).unwrap();
  target.connectors = 2;
  target.outbound_queue_limit = 0;
  station.validate_connection_target(&target).unwrap();
}

#[test]
fn an_accepted_end_preserves_an_unwritten_start() {
  for protocol in v2_x_protocols() {
    let mut station = registered_station_for(protocol);
    station
      .start_transaction(1, "driver".into(), true, Some(42), true)
      .unwrap();
    station.stop_transaction(1, None, true, true).unwrap();
    station.config.outbound_queue_limit = 1;
    for _ in 0..2 {
      reconnect(&mut station);
      station.admit_waiting_calls();
      assert_eq!(station.queue[0].payload["eventType"], "Started");
      assert_eq!(station.queue[0].payload["offline"], true);
      assert_eq!(station.queue[0].payload["seqNo"], 1);
    }
    station.begin_call_write("start".into());
    station
      .handle_call_result(
        "start",
        &json!({"idTokenInfo":{"status":"Accepted"}}),
      )
      .unwrap();
    station.admit_waiting_calls();
    assert_eq!(station.queue[0].payload["eventType"], "Ended");
    assert_eq!(station.queue[0].payload["seqNo"], 2);
    station.begin_call_write("end".into());
    station.handle_call_result("end", &json!({})).unwrap();
    assert!(station.connectors[&1].transaction.is_none());
    check_status_accounting(&station);
  }
}

/// Disconnects after accepting a remote start for an existing transaction.
async fn retained_remote_start(protocol: OcppVersion) -> Engine {
  let mut station = registered_station_for(protocol);
  let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
  super::boot::start_online_transaction(&mut station, &mut write).await;
  let _ = read_ocpp_frame(&mut peer).await;
  station
    .handle_incoming_call(
      &mut write,
      "remote",
      "RequestStartTransaction",
      json!({
        "evseId": 1,
        "remoteStartId": 42,
        "idToken": {"idToken": "driver", "type": "Central"}
      }),
    )
    .await
    .unwrap();
  let _ = read_ocpp_frame(&mut peer).await;
  station.handle_disconnect("accepted start still queued");
  assert_eq!(station.retained_calls.len(), 1);
  station
}

/// Holds retained events outside the outbound queue during registration.
fn reconnect_pending(station: &mut Engine) {
  station.config.firmware = "changed".into();
  resume_registration(station);
  station.begin_call_write("boot".into());
  station
    .handle_call_result(
      "boot",
      &json!({
        "status": "Pending", "interval": 10, "currentTime": now_timestamp()
      }),
    )
    .unwrap();
}

#[test]
fn a_retained_start_blocks_only_trigger_batches_that_include_it() {
  use crate::ocpp::TriggerMessage_V2_X::TransactionEvent;

  for protocol in v2_x_protocols() {
    let mut station = charging_station(protocol, 1);
    station.config.outbound_queue_limit = 8;
    station
      .set_connector_status(1, "SuspendedEV", true)
      .unwrap();
    station
      .start_transaction(2, "remote".into(), true, Some(42), true)
      .unwrap();
    station
      .set_connector_status(2, "SuspendedEV", true)
      .unwrap();
    station.handle_disconnect("before sending the remote start");
    reconnect_pending(&mut station);
    // EVSE 1 has only an update. EVSE 2 has a start and an update.
    assert_eq!(station.retained_calls.len(), 3);
    for target in [Some(2), None] {
      assert_eq!(
        station
          .trigger_message_v2_x(TransactionEvent, target)
          .unwrap(),
        ResponseStatus::Rejected
      );
      assert!(station.queue.is_empty());
    }
    assert_eq!(
      station
        .trigger_message_v2_x(TransactionEvent, Some(1))
        .unwrap(),
      ResponseStatus::Accepted
    );
    let (_, mut trigger) = station.take_next_call().unwrap();
    station.prepare_transaction_write(&mut trigger).unwrap();
    assert_eq!(trigger.payload["evse"]["id"], 1);
    assert_eq!(trigger.payload["seqNo"], 3);
    assert_eq!(trigger.payload["triggerReason"], "Trigger");
  }
}

#[tokio::test]
async fn a_pending_trigger_preserves_the_retained_remote_start_order() {
  use crate::ocpp::TriggerMessage_V2_X;

  for protocol in v2_x_protocols() {
    let mut station = retained_remote_start(protocol).await;
    station.config.outbound_queue_limit = 2;
    reconnect_pending(&mut station);
    for expected in [ResponseStatus::Accepted, ResponseStatus::Rejected] {
      assert_eq!(
        station
          .trigger_message_v2_x(TriggerMessage_V2_X::TransactionEvent, Some(1))
          .unwrap(),
        expected
      );
    }
    assert!(station.take_next_call().is_none());
    assert_eq!(
      station
        .trigger_message_v2_x(TriggerMessage_V2_X::BootNotification, None)
        .unwrap(),
      ResponseStatus::Accepted
    );
    let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
    station.try_send_next(&mut write).await.unwrap();
    let OcppFrame::Call {
      message_id, action, ..
    } = read_ocpp_frame(&mut peer).await
    else {
      panic!("expected a boot retry")
    };
    assert_eq!(action, "BootNotification");
    station
      .handle_call_result(
        &message_id,
        &json!({
          "status": "Accepted", "interval": 0, "currentTime": now_timestamp()
        }),
      )
      .unwrap();
    for (seq, reason) in [(2, "RemoteStart"), (3, "Trigger")] {
      station.try_send_next(&mut write).await.unwrap();
      let OcppFrame::Call {
        message_id,
        payload,
        ..
      } = read_ocpp_frame(&mut peer).await
      else {
        panic!("expected a transaction update")
      };
      assert_eq!(payload["seqNo"], seq);
      assert_eq!(payload["triggerReason"], reason);
      station.handle_call_result(&message_id, &json!({})).unwrap();
    }
    check_status_accounting(&station);
  }
}

#[tokio::test]
async fn remote_end_cannot_overtake_a_retained_start_after_reconnect() {
  for protocol in v2_x_protocols() {
    let mut station = retained_remote_start(protocol).await;
    station.connected = true;
    station.config.outbound_queue_limit = 1;
    station.enqueue_heartbeat();
    station.stop_transaction(1, None, true, true).unwrap();
    assert_eq!(station.queue[1].payload["triggerReason"], "RemoteStart");
    assert_eq!(station.queue[2].payload["eventType"], "Ended");
    assert!(
      station.queue[2].payload["seqNo"].as_u64().unwrap()
        > station.queue[1].payload["seqNo"].as_u64().unwrap()
    );
    assert!(station.retained_calls.is_empty());
    let update = station.queue[1].payload.clone();
    let mut end = station.queue[2].payload.clone();
    end["offline"] = true.into();
    for _ in 0..2 {
      reconnect(&mut station);
      station.admit_waiting_calls();
      assert_eq!(station.queue[0].payload, update);
      station.stop_transaction(1, None, true, true).unwrap();
    }
    station.begin_call_write("update".into());
    reconnect(&mut station);
    station.admit_waiting_calls();
    assert_eq!(station.queue[0].payload, end);
  }
}

#[tokio::test]
async fn a_remote_end_only_restores_its_missing_predecessors() {
  for protocol in v2_x_protocols() {
    for target in [2, 3] {
      let mut station = registered_station_for(protocol);
      station.resize_connectors(4);
      for id in 1..=4 {
        station
          .start_transaction(id, "driver".into(), false, None, true)
          .unwrap();
        station.begin_call_write("start".into());
        station.handle_disconnect("lost start response");
        station.connected = true;
        station.disconnected_at = None;
      }
      let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
      for id in 1..=4 {
        station
          .handle_incoming_call(
            &mut write,
            &format!("start-{id}"),
            "RequestStartTransaction",
            json!({
              "evseId": id, "remoteStartId": id,
              "idToken": {"idToken":"driver","type":"Central"}
            }),
          )
          .await
          .unwrap();
        let OcppFrame::CallResult { payload, .. } =
          read_ocpp_frame(&mut peer).await
        else {
          panic!("expected a remote start response")
        };
        assert_eq!(payload["status"], "Accepted");
      }
      station.handle_disconnect("lost connection before updates");
      assert_eq!(station.retained_calls.len(), 4);
      station.connected = true;
      station.config.outbound_queue_limit = 1;
      station.admit_waiting_calls();
      station.begin_call_write("first".into());
      station.admit_waiting_calls();
      assert_eq!(station.retained_calls.len(), 2);

      // EVSE 2 already has a slot. EVSE 3 still needs one. Neither
      // stop should pull EVSE 4 ahead of the end.
      station.stop_transaction(target, None, true, true).unwrap();
      let events: Vec<_> = station
        .queue
        .iter()
        .map(|call| {
          (
            call.payload["evse"]["id"].as_u64().unwrap(),
            call.payload["eventType"].as_str().unwrap(),
          )
        })
        .collect();
      let mut expected: Vec<_> =
        (2..=u64::from(target)).map(|id| (id, "Updated")).collect();
      expected.push((target.into(), "Ended"));
      assert_eq!(events, expected);
      assert_eq!(station.retained_calls.len(), usize::from(4 - target));
    }
  }
}

#[test]
fn pressure_recovers_once_without_starting_another_outage() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = registered_station_for(protocol);
    station.config.outbound_queue_limit = 1;
    fill_backlog(&mut station, 1);
    assert_eq!(
      station.status_for_report(2).unwrap(),
      ConnectorStatus::Unavailable
    );
    let mut changes = Vec::new();
    while !station.queue.is_empty() {
      let payload = &station.queue[0].payload;
      let (id, status) = if protocol == OcppVersion::V1_6 {
        ("connectorId", "status")
      } else {
        ("evseId", "connectorStatus")
      };
      if payload[id] == 2 {
        changes.push(payload[status].clone());
      }
      station.begin_call_write("status".into());
      station.handle_call_result("status", &json!({})).unwrap();
      station.update_status_pressure();
      station.admit_waiting_calls();
      assert!(changes.len() <= 2);
    }
    assert_eq!(changes, [json!("Unavailable"), json!("Available")]);
    assert!(!station.status_backlog_full());
    assert_eq!(
      station.reserve_connector(2, 7).unwrap(),
      ResponseStatus::Accepted
    );
  }
}

/// Resumes the same accepted registration after a short interruption.
fn reconnect(station: &mut Engine) {
  station.handle_disconnect("interrupted report");
  resume_registration(station);
}

fn resume_registration(station: &mut Engine) {
  station.begin_session().unwrap();
  check_status_accounting(station);
}

/// Runs the real writer, including any superseded reports it skips.
async fn write_status(station: &mut Engine) -> Value {
  let (action, payload) = write_next(station).await;
  assert_eq!(action, "StatusNotification");
  payload
}

fn acknowledge_status(station: &mut Engine) {
  let id = station.pending.as_ref().unwrap().message_id.clone();
  station.handle_call_result(&id, &json!({})).unwrap();
}

#[test]
fn initial_registration_alone_creates_no_outage_correction() {
  let mut station = simulator_for_tests_with_protocol(OcppVersion::V2_1);
  super::boot::accept_registration(&mut station);
  // The only value the CSMS could have seen was the actual availability.
  station.begin_call_write("available".into());
  station.handle_disconnect("lost status response");
  station.set_connector_status(1, "Faulted", false).unwrap();
  resume_registration(&mut station);
  assert!(station.queue.is_empty());
  assert!(station.deferred_statuses.is_empty());
}

/// Changes EVSE 1 while registration already restricts idle EVSE 2.
fn registering_station_with_backlog(changes: usize) -> Engine {
  let mut station = simulator_for_tests_with_protocol(OcppVersion::V2_1);
  station.config.outbound_queue_limit = 1;
  station.begin_session().unwrap();
  station.begin_call_write("boot".into());
  for i in 0..changes {
    let status = if i % 2 == 0 { "Faulted" } else { "Available" };
    station.set_connector_status(1, status, true).unwrap();
    station.update_status_pressure();
  }
  assert_eq!(station.service.suspended, changes > MIN_STATUS_BUDGET + 2);
  station
}

#[tokio::test]
async fn registration_pressure_alone_creates_no_outage_correction_in_2_1() {
  for changes in MIN_STATUS_BUDGET + 1..=MIN_STATUS_BUDGET + 3 {
    for acknowledged in [true, false] {
      let mut station = registering_station_with_backlog(changes);
      station.handle_disconnect("no status reached the CSMS");

      super::boot::accept_registration(&mut station);
      assert_eq!(write_status(&mut station).await["evseId"], 1);
      acknowledge_status(&mut station);
      let report = write_status(&mut station).await;
      assert_eq!(report["evseId"], 2);
      assert_eq!(report["connectorStatus"], "Available");
      if acknowledged {
        acknowledge_status(&mut station);
      }
      station.handle_disconnect("after the baseline write");
      station.set_connector_status(2, "Faulted", false).unwrap();
      resume_registration(&mut station);
      assert!(
        station.queue.is_empty(),
        "{changes} changes, ack={acknowledged}"
      );
      assert!(station.deferred_statuses.is_empty());
    }
  }
}

#[tokio::test]
async fn registration_under_pressure_does_not_expose_an_unwritten_outage() {
  let mut station = registering_station_with_backlog(MIN_STATUS_BUDGET + 3);
  station
    .handle_call_result(
      "boot",
      &json!({
        "status":"Accepted", "interval":0, "currentTime":now_timestamp()
      }),
    )
    .unwrap();
  assert!(station.service.suspended);
  assert_eq!(write_status(&mut station).await["evseId"], 1);
  station.handle_disconnect("EVSE 2 baseline still gated by earlier work");
  station.set_connector_status(2, "Faulted", false).unwrap();
  resume_registration(&mut station);
  assert!(station.queue.is_empty());
  assert!(station.deferred_statuses.is_empty());
}

#[tokio::test]
async fn unwritten_suspension_cannot_create_offline_replay_in_2_1() {
  for (baseline_written, recover) in
    [(false, false), (true, false), (false, true)]
  {
    // Earlier work keeps the writer on EVSE 1 until pressure subsides.
    let changes = if recover { MIN_STATUS_BUDGET - 2 } else { 0 };
    let mut station = registering_station_with_backlog(changes);
    station
      .handle_call_result(
        "boot",
        &json!({
          "status":"Accepted", "interval":0, "currentTime":now_timestamp()
        }),
      )
      .unwrap();
    assert_eq!(write_status(&mut station).await["evseId"], 1);
    if baseline_written {
      acknowledge_status(&mut station);
      let report = write_status(&mut station).await;
      assert_eq!(report["evseId"], 2);
      assert_eq!(report["connectorStatus"], "Available");
    }
    assert!(!station.service.suspended);
    for i in 0..MIN_STATUS_BUDGET + 4 {
      let status = if i % 2 == 0 { "Faulted" } else { "Available" };
      station.set_connector_status(1, status, true).unwrap();
      station.update_status_pressure();
      if station.service.suspended {
        break;
      }
    }
    assert!(station.service.suspended);
    if recover {
      while station.service.suspended {
        acknowledge_status(&mut station);
        assert_eq!(write_status(&mut station).await["evseId"], 1);
      }
    }
    station.handle_disconnect("EVSE 2 outage never written");
    station.set_connector_status(2, "Faulted", false).unwrap();
    resume_registration(&mut station);
    while !station.queue.is_empty() {
      assert_eq!(
        write_status(&mut station).await["evseId"],
        1,
        "baseline_written={baseline_written}, recover={recover}"
      );
      acknowledge_status(&mut station);
    }
    check_status_accounting(&station);
  }
}

#[tokio::test]
async fn a_baseline_written_during_suspension_repairs_only_stale_values() {
  for occupied in [false, true] {
    let mut station = simulator_for_tests_with_protocol(OcppVersion::V2_1);
    station.config.outbound_queue_limit = 1;
    super::boot::accept_registration(&mut station);
    assert_eq!(write_status(&mut station).await["evseId"], 1);
    if occupied {
      station.set_connector_status(2, "Preparing", true).unwrap();
    }
    fill_backlog(&mut station, 1);
    acknowledge_status(&mut station);
    let report = write_status(&mut station).await;
    assert_eq!(report["evseId"], 2);
    assert_eq!(report["connectorStatus"], "Available");
    station.handle_disconnect("only EVSE 2's baseline reached the CSMS");
    station.set_connector_status(2, "Faulted", false).unwrap();
    resume_registration(&mut station);
    if occupied {
      let correction = write_status(&mut station).await;
      assert_eq!(correction["evseId"], 2);
      assert_eq!(correction["connectorStatus"], "Faulted");
      acknowledge_status(&mut station);
    }
    assert!(station.queue.is_empty());
    assert!(station.deferred_statuses.is_empty());
  }
}

#[tokio::test]
async fn a_masked_administrative_outage_survives_without_a_baseline_in_2_1() {
  let mut station = simulator_for_tests_with_protocol(OcppVersion::V2_1);
  station.config.outbound_queue_limit = 1;
  super::boot::accept_registration(&mut station);
  assert_eq!(write_status(&mut station).await["evseId"], 1);
  fill_backlog(&mut station, 1);
  assert_eq!(
    change_availability(&mut station, 2, "Inoperative"),
    ResponseStatus::Accepted
  );
  reconnect(&mut station);
  reconnect(&mut station);
  let report = write_status(&mut station).await;
  assert_eq!(report["evseId"], 2);
  assert_eq!(report["connectorStatus"], "Unavailable");
  acknowledge_status(&mut station);
  reconnect(&mut station);
  assert!(station.queue.is_empty());
  assert!(station.deferred_statuses.is_empty());
}

#[tokio::test]
async fn registration_preserves_masked_availability_at_every_scope() {
  for protocol in v2_x_protocols() {
    for pressure in [true, false] {
      for request in [
        json!({"operationalStatus":"Inoperative"}),
        json!({"operationalStatus":"Inoperative","evse":{"id":2}}),
        json!({
          "operationalStatus":"Inoperative","evse":{"id":2,"connectorId":1}
        }),
      ] {
        let mut station = registered_station_for(protocol);
        station.handle_disconnect("new firmware");
        station.config.firmware = "new".into();
        station.config.outbound_queue_limit = 1;
        station.begin_session().unwrap();
        station.begin_call_write("boot".into());
        station
          .handle_call_result(
            "boot",
            &json!({
              "status":"Pending", "interval":600, "currentTime":now_timestamp()
            }),
          )
          .unwrap();
        if pressure {
          for i in 0..MIN_STATUS_BUDGET + 3 {
            let status = if i % 2 == 0 { "Faulted" } else { "Available" };
            station.set_connector_status(1, status, true).unwrap();
            station.update_status_pressure();
          }
        }
        assert_eq!(station.service.suspended, pressure);
        assert_eq!(
          station.status_for_report(2).unwrap(),
          ConnectorStatus::Unavailable
        );
        assert_eq!(
          station.change_availability_v2_x(&request).unwrap(),
          ResponseStatus::Accepted
        );
        assert!(station.queue_boot_with_registration_state().unwrap());
        station.begin_call_write("retry".into());
        station
          .handle_call_result(
            "retry",
            &json!({
              "status":"Accepted","interval":0,"currentTime":now_timestamp()
            }),
          )
          .unwrap();
        // Lose the baseline before the restriction on EVSE 2 is written.
        reconnect(&mut station);
        reconnect(&mut station);
        let mut seen = 0;
        while !station.queue.is_empty() {
          let report = write_status(&mut station).await;
          if report["evseId"] == 2 {
            assert_eq!(status_value(&report), "Unavailable");
            seen += 1;
          }
          acknowledge_status(&mut station);
          station.admit_waiting_calls();
        }
        assert_eq!(seen, 1, "{protocol:?}, pressure={pressure}, {request}");
        reconnect(&mut station);
        assert!(station.queue.is_empty());
        assert!(station.deferred_statuses.is_empty());
      }
    }
  }
}

#[tokio::test]
async fn only_an_exposed_registration_outage_needs_correction_in_2_1() {
  for exposed in [true, false] {
    let mut station = registered_station_for(OcppVersion::V2_1);
    station
      .set_connector_status(2, "Unavailable", true)
      .unwrap();
    assert_eq!(
      write_status(&mut station).await["connectorStatus"],
      "Unavailable"
    );
    acknowledge_status(&mut station);
    station.handle_disconnect("offline restoration");
    station.set_connector_status(2, "Available", false).unwrap();
    station.config.firmware = "new".into();
    station.begin_session().unwrap();
    station.begin_call_write("boot".into());
    if exposed {
      station
        .handle_call_result(
          "boot",
          &json!({
            "status":"Pending", "interval":600, "currentTime":now_timestamp()
          }),
        )
        .unwrap();
      trigger_status_for(&mut station, "TriggerMessage", 2).await;
      let report = write_status(&mut station).await;
      assert_eq!(report["connectorStatus"], "Unavailable");
      acknowledge_status(&mut station);
      assert!(station.queue_boot_with_registration_state().unwrap());
      station.begin_call_write("boot".into());
    }
    station
      .handle_call_result(
        "boot",
        &json!({
          "status":"Accepted", "interval":0, "currentTime":now_timestamp()
        }),
      )
      .unwrap();
    assert_eq!(write_status(&mut station).await["evseId"], 1);
    station.handle_disconnect("before EVSE 2 baseline");
    station.set_connector_status(2, "Occupied", false).unwrap();
    resume_registration(&mut station);
    if exposed {
      let correction = write_status(&mut station).await;
      assert_eq!(correction["evseId"], 2);
      assert_eq!(correction["connectorStatus"], "Occupied");
      acknowledge_status(&mut station);
    }
    assert!(station.queue.is_empty(), "exposed={exposed}");
    assert!(station.deferred_statuses.is_empty());
  }
}

#[tokio::test]
async fn masked_registration_outage_survives_until_recovery_in_2_1() {
  for ack_at in 0..=2 {
    let mut station = simulator_for_tests_with_protocol(OcppVersion::V2_1);
    station.begin_session().unwrap();
    station.begin_call_write("boot".into());
    station
      .handle_call_result(
        "boot",
        &json!({
          "status":"Pending", "interval":600, "currentTime":now_timestamp()
        }),
      )
      .unwrap();
    trigger_status_for(&mut station, "TriggerMessage", 2).await;
    let outage = write_status(&mut station).await;
    assert_eq!(outage["connectorStatus"], "Unavailable");
    for (i, status) in ["Inoperative", "Operative"].into_iter().enumerate() {
      if ack_at == i {
        acknowledge_status(&mut station);
      }
      let response = station
        .change_availability_v2_x(&json!({
          "evse":{"id":2}, "operationalStatus":status
        }))
        .unwrap();
      assert_eq!(response, ResponseStatus::Accepted);
    }
    if ack_at == 2 {
      acknowledge_status(&mut station);
    }
    assert!(station.queue_boot_with_registration_state().unwrap());
    station.begin_call_write("retry".into());
    station
      .handle_call_result(
        "retry",
        &json!({
          "status":"Accepted", "interval":0, "currentTime":now_timestamp()
        }),
      )
      .unwrap();
    assert_eq!(write_status(&mut station).await["evseId"], 1);
    // Interrupt the baseline and then the first recovery attempt.
    for _ in 0..2 {
      reconnect(&mut station);
      let report = write_status(&mut station).await;
      assert_eq!(report["evseId"], 2);
      assert_eq!(report["connectorStatus"], "Available");
    }
    acknowledge_status(&mut station);
    reconnect(&mut station);
    assert!(station.queue.is_empty());
  }
}

#[tokio::test]
async fn reconnect_suspension_reports_a_masked_outage_after_releases() {
  for protocol in v2_x_protocols() {
    for (interrupted, added) in [(true, true), (true, false), (false, false)] {
      let mut station = registered_station_for(protocol);
      if added {
        station.resize_connectors(1);
      }
      // Pressure first takes effect on the new connection.
      station.config.outbound_queue_limit = 0;
      for id in 0..MIN_STATUS_BUDGET {
        let id = i64::try_from(id).unwrap();
        assert_eq!(
          station.reserve_connector(1, id).unwrap(),
          ResponseStatus::Accepted
        );
        station.cancel_reservation(id).unwrap();
      }
      station.handle_disconnect("retain releases");
      station.resize_connectors(2);
      station.config.outbound_queue_limit = 1;
      resume_registration(&mut station);
      assert_eq!(
        station.status_for_report(2).unwrap(),
        ConnectorStatus::Unavailable
      );
      let decision = station
        .change_availability_v2_x(&json!({
          "evse":{"id":2}, "operationalStatus":"Inoperative"
        }))
        .unwrap();
      assert_eq!(decision, ResponseStatus::Accepted);

      for n in 0..MIN_STATUS_BUDGET {
        let report = write_status(&mut station).await;
        assert_eq!(report["evseId"], 1);
        assert_eq!(report["connectorStatus"], "Available");
        acknowledge_status(&mut station);
        if interrupted && n == 0 {
          // No pressure on the next connection. The outage still applies.
          reconnect(&mut station);
          assert!(!station.status_backlog_full());
          reconnect(&mut station);
        }
      }
      let mut statuses = Vec::new();
      while !station.queue.is_empty() || !station.deferred_statuses.is_empty() {
        let report = write_status(&mut station).await;
        if report["evseId"] == 2 {
          statuses.push(report["connectorStatus"].clone());
        }
        acknowledge_status(&mut station);
      }
      assert_eq!(
        statuses,
        [json!("Unavailable")],
        "{protocol:?} interrupted={interrupted} added={added}"
      );
      reconnect(&mut station);
      assert!(station.queue.is_empty());
      assert_eq!(
        station.reserve_connector(2, 7).unwrap(),
        ResponseStatus::Unavailable
      );
    }
  }
}

#[tokio::test]
async fn interrupted_suspension_preserves_release_corrections_in_2_0_1() {
  for limit in [1, 2] {
    let mut station = registered_station_for(OcppVersion::V2_0_1);
    station.resize_connectors(1000);
    for id in 3..=1000 {
      station.reserve_connector(id, id.into()).unwrap();
    }
    drain_statuses(&mut station);
    station.config.outbound_queue_limit = limit;
    for id in [1, 2] {
      station.reserve_connector(id, id.into()).unwrap();
      station.update_status_pressure();
      station.cancel_reservation(id.into()).unwrap();
      station.update_status_pressure();
    }
    assert!(station.service.suspended);
    // Only the original releases reach the wire. An unobserved outage
    // must not turn their repairs into independent offline changes.
    for id in [1, 2] {
      reconnect(&mut station);
      let release = write_status(&mut station).await;
      assert_eq!(release["evseId"], id);
      assert_eq!(release["connectorStatus"], "Available");
    }
    let response = station
      .change_availability_v2_x(&json!({
        "evse":{"id":1}, "operationalStatus":"Inoperative"
      }))
      .unwrap();
    assert_eq!(response, ResponseStatus::Accepted);
    acknowledge_status(&mut station);
    let report = write_status(&mut station).await;
    assert_eq!(report["evseId"], 1);
    assert_eq!(report["connectorStatus"], "Unavailable");
    acknowledge_status(&mut station);
    assert!(station.queue.is_empty());
    assert!(station.deferred_statuses.is_empty());
    reconnect(&mut station);
    assert!(station.queue.is_empty());
    assert!(station.deferred_statuses.is_empty());
  }
}

#[tokio::test]
async fn a_resampled_release_stays_replaceable_after_two_reconnects() {
  let mut station = registered_station_for(OcppVersion::V2_0_1);
  station.config.outbound_queue_limit = 2;
  station.reserve_connector(1, 1).unwrap();
  assert_eq!(
    write_status(&mut station).await["connectorStatus"],
    "Reserved"
  );
  acknowledge_status(&mut station);
  station.cancel_reservation(1).unwrap();
  assert_eq!(
    write_status(&mut station).await["connectorStatus"],
    "Available"
  );
  station.reserve_connector(2, 2).unwrap();
  station.cancel_reservation(2).unwrap();

  // EVSE 1's repair moves behind EVSE 2's unsent release. Neither
  // release is acknowledged before the next interruption.
  for _ in 0..2 {
    reconnect(&mut station);
    let status = write_status(&mut station).await;
    assert_eq!(status["evseId"], 2);
    assert_eq!(status["connectorStatus"], "Available");
  }
  station
    .change_availability_v2_x(&json!({
      "evse": {"id": 1}, "operationalStatus": "Inoperative"
    }))
    .unwrap();
  acknowledge_status(&mut station);
  let status = write_status(&mut station).await;
  assert_eq!(status["evseId"], 1);
  assert_eq!(status["connectorStatus"], "Unavailable");
}

#[tokio::test]
async fn a_reported_suspension_needs_a_confirmed_restoration() {
  for protocol in v2_x_protocols() {
    for replacement in [false, true] {
      let mut station = registered_station_for(protocol);
      station.config.outbound_queue_limit = 1;
      station.boot_registration_status = BootRegistrationStatus::Pending;
      fill_backlog(&mut station, 1);
      trigger_status_for(&mut station, "TriggerMessage", 2).await;
      let outage = write_status(&mut station).await;
      assert_eq!(outage["evseId"], 2);
      assert_eq!(outage["connectorStatus"], "Unavailable");
      acknowledge_status(&mut station);
      station
        .apply_call_result_context(
          &PendingContext::Boot,
          &json!({"status": "Accepted"}),
        )
        .unwrap();
      while station.status_backlog_full() {
        assert_eq!(write_status(&mut station).await["evseId"], 1);
        acknowledge_status(&mut station);
      }
      assert_eq!(
        station.status_for_report(2).unwrap(),
        ConnectorStatus::Available
      );
      // Lose the restoration first before sending and then after writing.
      // A replacement booking can supersede the unconfirmed restoration.
      for attempt in 0..2 {
        reconnect(&mut station);
        let mut report = write_status(&mut station).await;
        if report["evseId"] == 1 {
          acknowledge_status(&mut station);
          report = write_status(&mut station).await;
        }
        assert_eq!(report["evseId"], 2);
        let expected = if replacement && attempt == 1 {
          "Reserved"
        } else {
          "Available"
        };
        assert_eq!(report["connectorStatus"], expected);
        if replacement && attempt == 0 {
          assert_eq!(
            station.reserve_connector(2, 42).unwrap(),
            ResponseStatus::Accepted
          );
        }
      }
      acknowledge_status(&mut station);
      reconnect(&mut station);
      assert!(station.queue.is_empty());
      assert!(station.deferred_statuses.is_empty());
    }
  }
}

/// Starts offline operation before the temporary outage has drained.
async fn disconnect_during_suspension(
  protocol: OcppVersion,
  reported: bool,
) -> Engine {
  let mut station = registered_station_for(protocol);
  station.config.outbound_queue_limit = 1;
  if reported {
    // The last confirmation is Unavailable. The subsequent restoration
    // and suspension have not reached the wire at disconnect.
    station
      .set_connector_status(2, "Unavailable", true)
      .unwrap();
    let _ = write_status(&mut station).await;
    acknowledge_status(&mut station);
    station.set_connector_status(2, "Available", true).unwrap();
  }
  fill_backlog(&mut station, 1);
  station.handle_disconnect("service still suspended");
  station
}

#[tokio::test]
async fn offline_changes_start_from_the_restored_status() {
  for (reported, status) in [(false, "Available"), (true, "Unavailable")] {
    let mut station =
      disconnect_during_suspension(OcppVersion::V2_0_1, reported).await;
    station.set_connector_status(2, status, false).unwrap();
    resume_registration(&mut station);
    if reported {
      let report = write_status(&mut station).await;
      assert_eq!(report["evseId"], 2);
      assert_eq!(report["connectorStatus"], "Unavailable");
      acknowledge_status(&mut station);
    }
    assert!(station.queue.is_empty());
    assert!(station.deferred_statuses.is_empty());
  }
}

#[tokio::test]
async fn disconnect_restoration_precedes_later_offline_faults() {
  let mut station = disconnect_during_suspension(OcppVersion::V1_6, true).await;
  station.set_connector_status(1, "Faulted", false).unwrap();
  resume_registration(&mut station);
  for (id, status) in [(2, "Available"), (1, "Faulted")] {
    let report = write_status(&mut station).await;
    assert_eq!(report["connectorId"], id);
    assert_eq!(report["status"], status);
    acknowledge_status(&mut station);
  }
}

#[tokio::test]
async fn masked_availability_changes_preserve_the_restoration() {
  for ack_first in [false, true] {
    let mut station = charging_station(OcppVersion::V2_1, 1);
    station.boot_registration_status = BootRegistrationStatus::Pending;
    fill_backlog(&mut station, 1);
    trigger_status_for(&mut station, "TriggerMessage", 2).await;
    let report = write_status(&mut station).await;
    assert_eq!(report["connectorStatus"], "Unavailable");
    if ack_first {
      acknowledge_status(&mut station);
    }
    let before = station.deferred_statuses.len();
    let change = |station: &mut Engine, status| {
      station
        .change_availability_v2_x(&json!({"operationalStatus": status}))
        .unwrap()
    };
    assert_eq!(
      change(&mut station, "Inoperative"),
      ResponseStatus::Scheduled
    );
    if !ack_first {
      acknowledge_status(&mut station);
    }
    assert_eq!(change(&mut station, "Operative"), ResponseStatus::Accepted);
    assert_eq!(station.deferred_statuses.len(), before);
    station
      .apply_call_result_context(
        &PendingContext::Boot,
        &json!({"status":"Accepted"}),
      )
      .unwrap();
    while station.status_backlog_full() {
      assert_eq!(write_status(&mut station).await["evseId"], 1);
      acknowledge_status(&mut station);
    }
    reconnect(&mut station);
    let restored = write_status(&mut station).await;
    assert_eq!(restored["evseId"], 2);
    assert_eq!(restored["connectorStatus"], "Available");
    acknowledge_status(&mut station);
    reconnect(&mut station);
    assert!(station.queue.is_empty());
  }
}

#[tokio::test]
async fn a_confirmed_administrative_outage_outlasts_suspension_in_2_1() {
  for write_first in [true, false] {
    let mut station = charging_station(OcppVersion::V2_1, 1);
    assert_eq!(
      change_availability(&mut station, 2, "Inoperative"),
      ResponseStatus::Accepted
    );
    if !write_first {
      fill_backlog(&mut station, 1);
    }
    let report = write_status(&mut station).await;
    assert_eq!(report["evseId"], 2);
    assert_eq!(report["connectorStatus"], "Unavailable");
    if write_first {
      fill_backlog(&mut station, 1);
    }
    acknowledge_status(&mut station);
    station.admit_waiting_calls();
    drain_statuses(&mut station);
    assert!(!station.service.suspended);
    assert_eq!(
      change_availability(&mut station, 2, "Operative"),
      ResponseStatus::Accepted
    );
    station.handle_disconnect("restoration not written");
    station.set_connector_status(2, "Faulted", false).unwrap();
    resume_registration(&mut station);
    assert!(station.queue.is_empty(), "write first = {write_first}");
    assert!(station.deferred_statuses.is_empty());
  }
}

#[tokio::test]
async fn an_unconfirmed_outage_can_become_temporary_after_the_write() {
  let mut station = charging_station(OcppVersion::V2_1, 1);
  station
    .change_availability_v2_x(&json!({"operationalStatus":"Inoperative"}))
    .unwrap();
  fill_backlog(&mut station, 1);
  let report = write_status(&mut station).await;
  assert_eq!(report["evseId"], 2);
  assert_eq!(report["connectorStatus"], "Unavailable");
  // Service pressure keeps the EVSE unavailable after the CSMS lifts
  // the administrative outage. The first write might have arrived.
  station
    .change_availability_v2_x(&json!({"operationalStatus":"Operative"}))
    .unwrap();
  reconnect(&mut station);
  let restored = write_status(&mut station).await;
  assert_eq!(restored["evseId"], 2);
  assert_eq!(restored["connectorStatus"], "Available");
}

#[tokio::test]
async fn a_remote_start_can_reuse_a_queued_start_under_pressure() {
  for protocol in v2_x_protocols() {
    let mut station = registered_station_for(protocol);
    station.config.outbound_queue_limit = 1;
    station
      .start_transaction(1, "driver".into(), false, None, true)
      .unwrap();
    let original = station.queue[0].payload.clone();
    fill_backlog(&mut station, 2);
    let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
    station
      .handle_incoming_call(
        &mut write,
        "remote",
        "RequestStartTransaction",
        json!({
          "evseId": 1, "remoteStartId": 42,
          "idToken": {"idToken": "remote", "type": "Central"}
        }),
      )
      .await
      .unwrap();
    let OcppFrame::CallResult { payload, .. } =
      read_ocpp_frame(&mut peer).await
    else {
      panic!("expected a remote start response")
    };
    assert_eq!(payload["status"], "Accepted");
    assert_eq!(
      payload["transactionId"],
      original["transactionInfo"]["transactionId"]
    );
    assert_eq!(station.queue.len(), 1);
    let event = &station.queue[0].payload;
    assert_eq!(event["eventType"], "Started");
    assert_eq!(event["triggerReason"], "RemoteStart");
    assert_eq!(event["transactionInfo"]["remoteStartId"], 42);
    assert_eq!(event["idToken"]["idToken"], "remote");
    assert_eq!(event["seqNo"], original["seqNo"]);
  }
}

#[tokio::test]
async fn a_waiting_trigger_keeps_its_place_behind_its_queued_change() {
  let mut station = registered_station_for(OcppVersion::V1_6);
  station.config.outbound_queue_limit = 2;
  trigger_status_for(&mut station, "TriggerMessage", 0).await;
  for id in [2, 2, 0] {
    station.enqueue_status_notification(id).unwrap();
  }
  assert_eq!(write_status(&mut station).await["connectorId"], 2);
  // This report arrived after the trigger yielded. Its own change is
  // already ahead in the queue when the trigger regains a slot.
  station.enqueue_status_notification(1).unwrap();
  for id in [2, 0, 0, 1] {
    acknowledge_status(&mut station);
    assert_eq!(write_status(&mut station).await["connectorId"], id);
  }
}

#[tokio::test]
async fn a_reserved_stop_slot_respects_an_earlier_ready_trigger() {
  for target in [0, 1] {
    let mut station = charging_station(OcppVersion::V1_6, 1);
    trigger_status_for(&mut station, "TriggerMessage", target).await;
    // The trigger yields to its own change. A second report fills the
    // ordinary slot while the first waits for its acknowledgment.
    station.enqueue_status_notification(target).unwrap();
    station.enqueue_status_notification(2).unwrap();
    assert_eq!(write_status(&mut station).await["connectorId"], target);
    assert_eq!(station.waiting_status_triggers.len(), 1);
    fill_backlog(&mut station, 2);
    station.stop_transaction(1, None, true, true).unwrap();
    acknowledge_status(&mut station);
    assert_eq!(write_status(&mut station).await["connectorId"], 2);
    acknowledge_status(&mut station);
    assert_eq!(write_status(&mut station).await["connectorId"], target);
    assert!(station.pending.as_ref().unwrap().call.triggered_by_csms);
    check_status_accounting(&station);
  }
}

#[test]
fn release_count_follows_first_writes_and_target_changes() {
  for protocol in v2_x_protocols() {
    let mut station = registered_station_for(protocol);
    station.config.outbound_queue_limit = 1;
    let check = |station: &Engine, expected| {
      assert_eq!(station.unsent_release_count, expected);
      check_status_accounting(station);
    };
    for id in 1..=3 {
      station.reserve_connector(1, id).unwrap();
      station.cancel_reservation(id).unwrap();
    }
    check(&station, 3);
    reconnect(&mut station);
    check(&station, 3);
    station.begin_call_write("first".into());
    check(&station, 2);
    reconnect(&mut station);
    check(&station, 2);
    station.begin_call_write("second".into());
    acknowledge_status(&mut station);
    station.admit_waiting_calls();
    check(&station, 1);
    station.handle_disconnect("new identity");
    let mut target =
      SimulatorConnectionConfig::from_config(station.config.clone()).unwrap();
    target.cp_id = "other".into();
    station.apply_connection_config(target);
    check(&station, 0);
  }
}

/// Times only the scheduler. Connection setup and filling the backlog
/// are independent of the cost of checking pressure before each write.
fn check_drain_cost(setup: impl Fn(&mut Engine, usize), small: usize) {
  let drain = |count| {
    let mut station = registered_station_for(OcppVersion::V2_0_1);
    setup(&mut station, count);
    let start = std::time::Instant::now();
    while !station.queue.is_empty() {
      station.update_status_pressure();
      station.begin_call_write("next".into());
      station.handle_call_result("next", &json!({})).unwrap();
      station.admit_waiting_calls();
    }
    let elapsed = start.elapsed();
    check_status_accounting(&station);
    assert!(station.deferred_statuses.is_empty());
    elapsed
  };
  let large = small * 4;
  let first = drain(small);
  let second = drain(large);
  eprintln!("Drain cost for {small} = {first:?}, {large} = {second:?}");
  assert!(second < first * 10);
}

/// Interleaves captured changes and stops behind a station-wide trigger.
fn mixed_stop_fleet(
  protocol: OcppVersion,
  count: u16,
  limit: usize,
  group: u16,
  reverse: bool,
) -> Engine {
  use crate::ocpp::TriggerMessage_V2_X;

  let mut station = charging_fleet(protocol, count);
  station.resize_connectors(count);
  let legacy = protocol == OcppVersion::V1_6;
  station.config.outbound_queue_limit = limit + usize::from(legacy);
  let response = if legacy {
    station.trigger_message_v1_6_standard(
      TriggerMessage_V1_6::StatusNotification,
      None,
    )
  } else {
    station.trigger_message_v2_x(TriggerMessage_V2_X::StatusNotification, None)
  };
  assert_eq!(response.unwrap(), ResponseStatus::Accepted);
  for first in (1..=count).step_by(usize::from(group)) {
    let last = (first + group - 1).min(count);
    for id in first..=last {
      station.set_connector_status(id, "Faulted", true).unwrap();
    }
    for index in first..=last {
      let id = if reverse {
        last - (index - first)
      } else {
        index
      };
      station.stop_transaction(id, None, true, true).unwrap();
    }
  }
  station
}

/// Exercises both waiting and readmitted samples through the real writer.
async fn drain_mixed_stops(
  protocol: OcppVersion,
  count: u16,
  limit: usize,
  group: u16,
  reverse: bool,
) -> Duration {
  let mut station = mixed_stop_fleet(protocol, count, limit, group, reverse);
  let legacy = protocol == OcppVersion::V1_6;
  if legacy {
    assert_eq!(write_status(&mut station).await["connectorId"], 0);
    acknowledge_status(&mut station);
  }
  check_status_accounting(&station);
  let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
  let mut elapsed = Duration::ZERO;
  let mut faults = Vec::new();
  let mut live = std::collections::BTreeSet::new();
  let mut suspensions = Vec::new();
  let mut stops = Vec::new();
  let mut waited = false;
  for _ in 0..5 * usize::from(count) {
    if station.queue.is_empty() {
      break;
    }
    let start = std::time::Instant::now();
    station.try_send_next(&mut write).await.unwrap();
    elapsed += start.elapsed();
    let pending = station.pending.as_ref().expect("progress while draining");
    let OcppFrame::Call {
      payload,
      message_id,
      ..
    } = read_ocpp_frame(&mut peer).await
    else {
      panic!("expected a report or stop")
    };
    if let Some((id, _)) = pending.call.context.stop_target() {
      // With a full queue a stop can precede its own deferred fault.
      // Once the fault is written, the live sample must get its turn.
      if faults.len() >= usize::from(id) {
        assert!(live.contains(&id), "stop overtook ready sample on {id}");
      }
      stops.push(id);
    } else if pending.call.context.is_charging_change() {
      assert_eq!(payload["transactionInfo"]["chargingState"], "SuspendedEVSE");
      suspensions
        .push(u16::try_from(payload["evse"]["id"].as_u64().unwrap()).unwrap());
    } else {
      let key = if legacy { "connectorId" } else { "evseId" };
      let id = u16::try_from(payload[key].as_u64().unwrap()).unwrap();
      assert_eq!(status_value(&payload), "Faulted");
      if pending.call.triggered_by_csms {
        assert!(faults.len() >= usize::from(id));
        assert!(live.insert(id));
      } else if faults.len() < usize::from(id) {
        faults.push(id);
      }
    }
    waited |= !station.waiting_status_triggers.is_empty();
    if count <= 16 {
      check_status_accounting(&station);
    }
    station.handle_call_result(&message_id, &json!({})).unwrap();
    station.admit_waiting_calls();
    if count <= 16 {
      check_status_accounting(&station);
    }
  }
  if limit == usize::from(count) {
    assert!(waited);
  }
  assert!(faults.into_iter().eq(1..=count));
  assert!(live.into_iter().eq(1..=count));
  if !legacy {
    assert!(suspensions.into_iter().eq(1..=count));
  }
  if reverse {
    for chunk in stops.chunks_mut(usize::from(group)) {
      chunk.reverse();
    }
  }
  assert!(stops.into_iter().eq(1..=count));
  assert!(station.queue.is_empty());
  assert!(station.deferred_statuses.is_empty());
  assert!(station.unsent_status_triggers.is_empty());
  check_status_accounting(&station);
  let examined = station.waiting_status_triggers.candidates;
  // Selection may reserve a target, take it at a stop, or return it
  // for ordinary admission. Each pass must do bounded work per target.
  assert!(
    examined <= 4 * usize::from(count),
    "{protocol:?} {count} targets, {limit} slots, group={group}, \
     reverse={reverse}, examined {examined}"
  );
  elapsed
}

#[tokio::test]
async fn repeated_targets_keep_global_order_after_yielding_together() {
  use crate::ocpp::TriggerMessage_V2_X;

  let targets = [2, 1, 2, 2, 1, 1];
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = registered_station_for(protocol);
    station.config.outbound_queue_limit = targets.len();
    for id in targets {
      let response = if protocol == OcppVersion::V1_6 {
        station.trigger_message_v1_6_standard(
          TriggerMessage_V1_6::StatusNotification,
          Some(id),
        )
      } else {
        station.trigger_message_v2_x(
          TriggerMessage_V2_X::StatusNotification,
          Some(id),
        )
      };
      assert_eq!(response.unwrap(), ResponseStatus::Accepted);
    }
    for id in 1..=2 {
      station.set_connector_status(id, "Faulted", true).unwrap();
    }
    for (i, id) in [1, 2].into_iter().chain(targets).enumerate() {
      let status = write_status(&mut station).await;
      let key = if protocol == OcppVersion::V1_6 {
        "connectorId"
      } else {
        "evseId"
      };
      assert_eq!(status[key], id);
      assert_eq!(status_value(&status), "Faulted");
      assert_eq!(
        station.pending.as_ref().unwrap().call.triggered_by_csms,
        i >= 2
      );
      acknowledge_status(&mut station);
      check_status_accounting(&station);
    }
    assert!(station.unsent_status_triggers.is_empty());
  }
}

#[tokio::test]
async fn mixed_stops_preserve_faults_and_live_samples_at_capacity() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for group in [1, 4, 16] {
      for limit in [16, 24, 48] {
        for reverse in [true, false] {
          drain_mixed_stops(protocol, 16, limit, group, reverse).await;
        }
      }
    }
  }
}

#[tokio::test]
#[ignore = "manual scaling check for waiting triggers and mixed stops"]
async fn mixed_stops_scale_with_waiting_triggers_at_capacity() {
  let protocol = OcppVersion::V2_0_1;
  // With one slot per connector, live triggers take the baseline slots.
  // Each fault and suspension must fit in the remaining status budget.
  let large_count = u16::try_from(MIN_STATUS_BUDGET / 2).unwrap();
  let small_count = large_count / 4;
  for batch in [1, 4, large_count] {
    for slots in [1, 3] {
      for reverse in [false, true] {
        if batch == 1 && reverse {
          continue;
        }
        let drain = |count| {
          drain_mixed_stops(
            protocol,
            count,
            slots * usize::from(count),
            batch.min(count),
            reverse,
          )
        };
        let small = drain(small_count).await;
        let large = drain(large_count).await;
        eprintln!(
          "slots={slots} group={batch} reverse={reverse} \
           {small_count}={small:?} {large_count}={large:?}"
        );
        assert!(large < small * 10);
      }
    }
  }
}

#[tokio::test]
async fn retries_cannot_repeatedly_search_past_an_unresolved_start() {
  let count = 24;
  let sibling = count + 1;
  let mut station = charging_fleet(OcppVersion::V1_6, count);
  station.config.outbound_queue_limit = 4 * usize::from(count);
  // Mask Finishing, so failures create snapshots after the start below.
  for id in 1..=count {
    station.set_connector_status(id, "Faulted", true).unwrap();
  }
  drain_statuses(&mut station);
  for id in 1..=count {
    station.stop_transaction(id, None, false, true).unwrap();
  }
  for id in 1..=count {
    station
      .trigger_message_v1_6_standard(
        TriggerMessage_V1_6::StatusNotification,
        Some(id),
      )
      .unwrap();
  }
  for id in 1..=count {
    station.stop_transaction(id, None, false, true).unwrap();
  }
  station
    .start_transaction(sibling, "driver".into(), false, None, true)
    .unwrap();
  station
    .set_connector_status(sibling, "Faulted", true)
    .unwrap();
  for _ in 0..count {
    station.begin_call_write("stop".into());
    station
      .handle_call_error("stop", "GenericError", "")
      .unwrap();
  }
  for _ in 0..count {
    assert_eq!(write_next(&mut station).await.0, "StopTransaction");
    acknowledge_status(&mut station);
  }
  assert_eq!(write_next(&mut station).await.0, "StartTransaction");
  let id = station.pending.as_ref().unwrap().message_id.clone();
  station
    .handle_call_result(
      &id,
      &json!({"transactionId":100, "idTagInfo":{"status":"Accepted"}}),
    )
    .unwrap();
  let mut history = Vec::new();
  while !station.queue.is_empty() {
    let report = write_status(&mut station).await;
    if report["connectorId"] == sibling {
      history.push(report["status"].clone());
    }
    acknowledge_status(&mut station);
  }
  assert_eq!(history, [json!("Charging"), json!("Faulted")]);
  assert!(station.unsent_status_triggers.is_empty());
  let work = station.status_selection_work;
  assert!(work <= 16 * usize::from(count), "selection work={work}");
}

#[tokio::test]
async fn deferred_outcomes_do_not_rescan_a_full_queue() {
  let small = drain_deferred_outcomes(16, None).await;
  let large = drain_deferred_outcomes(64, None).await;
  assert!(large <= 5 * small, "selection work={small} -> {large}");
}

#[tokio::test]
async fn deferred_reports_cannot_pass_a_provisional_stop() {
  for admission in [None, Some(1), Some(4)] {
    drain_across_provisional_stop(admission).await;
  }
}

/// A new stop can reserve two earlier reports or straddle the
/// provisional change. Only the earlier reports can pass the retry.
async fn drain_across_provisional_stop(admission: Option<usize>) {
  let mut station = charging_fleet(OcppVersion::V1_6, 3);
  station.config.outbound_queue_limit = 2;
  station.set_connector_status(1, "Faulted", true).unwrap();
  drain_statuses(&mut station);
  station.stop_transaction(1, None, false, true).unwrap();
  station.begin_call_write("first".into());
  trigger_status_for(&mut station, "TriggerMessage", 1).await;
  station.stop_transaction(1, None, false, true).unwrap();

  // The stop admits two reports and leaves the rest deferred. Its
  // provisional Finishing must precede the subsequent fault.
  for _ in 0..5 {
    station.enqueue_status_notification(4).unwrap();
  }
  station.stop_transaction(2, None, true, true).unwrap();
  station.set_connector_status(2, "Faulted", true).unwrap();
  station
    .handle_call_error("first", "GenericError", "")
    .unwrap();
  for i in 0..5 {
    if admission == Some(i) {
      station.stop_transaction(3, None, true, true).unwrap();
    }
    assert_eq!(write_status(&mut station).await["connectorId"], 4);
    acknowledge_status(&mut station);
  }
  for id in [42, 43] {
    let (action, payload) = write_next(&mut station).await;
    assert_eq!(action, "StopTransaction");
    assert_eq!(payload["transactionId"], id);
    acknowledge_status(&mut station);
  }
  let mut history = Vec::new();
  let mut extra_stop = false;
  while !station.queue.is_empty() {
    let (action, report) = write_next(&mut station).await;
    if action == "StopTransaction" {
      assert_eq!(report["transactionId"], 44);
      assert!(!extra_stop);
      extra_stop = true;
    } else if report["connectorId"] == 2 {
      history.push(report["status"].clone());
    }
    acknowledge_status(&mut station);
  }
  assert_eq!(extra_stop, admission.is_some());
  assert_eq!(history, [json!("Finishing"), json!("Faulted")]);
  assert!(station.unsent_status_triggers.is_empty());
}

#[tokio::test]
async fn newly_admitted_reports_keep_their_place_during_a_deferred_drain() {
  drain_deferred_outcomes(16, Some((1, 16))).await;
}

#[tokio::test]
async fn continuous_remote_stops_do_not_rescan_a_full_queue() {
  // A stop reserves two slots. Cover arrivals that match, exceed and
  // fall below the rate at which those reports reach the wire.
  for schedule in [(1, 2), (0, 2), (1, 1), (1, 3), (1, 4)] {
    let small = drain_deferred_outcomes(16, Some(schedule)).await;
    let large = drain_deferred_outcomes(64, Some(schedule)).await;
    assert!(
      large <= 5 * small,
      "schedule={schedule:?}, work={small} -> {large}"
    );
  }
}

/// A reserved stop takes the slot that the trigger will yield. Every
/// earlier report has to cross the same full queue to precede the retry.
async fn drain_deferred_outcomes(
  limit: usize,
  stops: Option<(usize, usize)>,
) -> usize {
  let extra = stops.map_or(0, |(_, interval)| limit.div_ceil(interval));
  let active = 2 + u16::try_from(extra).unwrap();
  let idle = active + 1;
  let mut station = charging_fleet(OcppVersion::V1_6, active);
  station.config.outbound_queue_limit = limit;
  for id in 1..=active {
    station.set_connector_status(id, "Faulted", true).unwrap();
  }
  drain_statuses(&mut station);
  station.stop_transaction(1, None, false, true).unwrap();
  station.begin_call_write("first".into());
  trigger_status_for(&mut station, "TriggerMessage", 1).await;
  station.stop_transaction(1, None, false, true).unwrap();
  for _ in 2..limit {
    station.enqueue_heartbeat();
  }
  station.stop_transaction(2, None, true, true).unwrap();
  let status = |i| if i % 2 == 0 { "Faulted" } else { "Available" };
  for i in 0..limit {
    station.set_connector_status(idle, status(i), true).unwrap();
  }
  station
    .handle_call_error("first", "GenericError", "")
    .unwrap();
  assert_eq!(station.deferred_statuses.len(), limit + 1);
  let order: Vec<_> = station.deferred_statuses.keys().copied().collect();
  check_status_accounting(&station);
  station.status_selection_work = 0;
  let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
  let mut next_stop = 3;
  for (i, sequence) in order.into_iter().enumerate() {
    if next_stop <= active
      && stops.is_some_and(|(start, step)| {
        i >= start && (i - start).is_multiple_of(step)
      })
    {
      station
        .stop_transaction(next_stop, None, true, true)
        .unwrap();
      next_stop += 1;
    }
    station.try_send_next(&mut write).await.unwrap();
    let OcppFrame::Call {
      action,
      payload: report,
      ..
    } = read_ocpp_frame(&mut peer).await
    else {
      panic!("expected a status report")
    };
    assert_eq!(action, "StatusNotification");
    if limit <= 64 {
      check_status_accounting(&station);
    }
    assert!(station.queue.len() >= limit);
    let call = &station.pending.as_ref().unwrap().call;
    assert!(!call.triggered_by_csms);
    assert!(matches!(
      &call.context,
      PendingContext::StatusNotification { report, .. } if report.sequence == sequence
    ));
    if i < limit {
      assert_eq!(report["connectorId"], idle);
      assert_eq!(report["status"], status(i));
    } else {
      assert_eq!(report["connectorId"], 1);
      assert_eq!(report["status"], "Faulted");
    }
    acknowledge_status(&mut station);
  }
  assert_eq!(write_status(&mut station).await["connectorId"], 1);
  assert!(station.pending.as_ref().unwrap().call.triggered_by_csms);
  acknowledge_status(&mut station);
  let (action, retry) = write_next(&mut station).await;
  assert_eq!(action, "StopTransaction");
  assert_eq!(retry["transactionId"], 42);
  let stops = station
    .queue
    .iter()
    .filter_map(|call| call.context.stop_target().map(|(id, _)| id));
  assert!(stops.eq(2..=active));
  station.status_selection_work
}

#[tokio::test]
async fn retry_selection_keeps_outcomes_and_live_samples_in_order() {
  for reverse in [false, true] {
    for saturated in [false, true] {
      let (_, small) = drain_stop_retries(16, reverse, saturated).await;
      let (_, large) = drain_stop_retries(64, reverse, saturated).await;
      assert!(
        large <= 5 * small,
        "reverse={reverse}, saturated={saturated}, work={small} -> {large}"
      );
    }
  }
}

/// Fails one batch of stops while retries already precede the outcomes.
async fn drain_stop_retries(
  count: u16,
  reverse: bool,
  saturated: bool,
) -> (Duration, usize) {
  let mut station = charging_fleet(OcppVersion::V1_6, count);
  station.resize_connectors(count);
  station.config.outbound_queue_limit = 3 * usize::from(count) + 1;
  for id in 1..=count {
    station.stop_transaction(id, None, false, true).unwrap();
  }
  assert_eq!(
    station
      .trigger_message_v1_6_standard(
        TriggerMessage_V1_6::StatusNotification,
        None
      )
      .unwrap(),
    ResponseStatus::Accepted
  );
  let retry = |id| if reverse { count + 1 - id } else { id };
  for id in 1..=count {
    station
      .stop_transaction(retry(id), None, false, true)
      .unwrap();
  }
  for _ in 0..count {
    station.begin_call_write("stop".into());
    if saturated {
      station.enqueue_heartbeat();
    }
    station
      .handle_call_error("stop", "GenericError", "")
      .unwrap();
  }
  assert_eq!(station.deferred_statuses.is_empty(), !saturated);
  check_status_accounting(&station);
  let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
  let mut elapsed = Duration::ZERO;
  let mut outcomes = 0;
  let mut samples = std::collections::BTreeSet::new();
  let mut retries = 0;
  while !station.queue.is_empty() {
    let start = std::time::Instant::now();
    let (index, mut call) =
      station.take_next_call().expect("eligible retry or sample");
    elapsed += start.elapsed();
    station.prepare_transaction_write(&mut call).unwrap();
    if let Some((id, _)) = call.context.stop_target() {
      retries += 1;
      assert_eq!(id, retry(retries));
      assert!(samples.contains(&id));
    } else if call.action == "StatusNotification" {
      let id =
        u16::try_from(call.payload["connectorId"].as_u64().unwrap()).unwrap();
      if call.triggered_by_csms {
        assert!(samples.insert(id));
        assert!(id <= outcomes);
        assert_eq!(
          status_value(&call.payload),
          station.status_for_report(id).unwrap().as_str()
        );
      } else if station.unsent_stop_outcomes.contains_key(&id) {
        outcomes += 1;
        assert_eq!(id, outcomes);
        assert_eq!(status_value(&call.payload), "Finishing");
      }
    }
    let heartbeat = call.action == "Heartbeat";
    station
      .send_call_frame(&mut write, index, call)
      .await
      .unwrap();
    let _ = read_ocpp_frame(&mut peer).await;
    if heartbeat {
      let id = station.pending.as_ref().unwrap().message_id.clone();
      station
        .handle_call_result(&id, &json!({"currentTime":now_timestamp()}))
        .unwrap();
    } else {
      acknowledge_status(&mut station);
    }
    station.admit_waiting_calls();
    if count <= 32 {
      check_status_accounting(&station);
    }
  }
  assert_eq!(outcomes, count);
  assert_eq!(retries, count);
  assert!(samples.into_iter().eq(0..=count));
  assert!(station.unsent_status_triggers.is_empty());
  assert!(station.unsent_stop_outcomes.is_empty());
  assert!(station.deferred_statuses.is_empty());
  check_status_accounting(&station);
  (elapsed, station.status_selection_work)
}

#[tokio::test]
#[ignore = "manual scaling check for outcomes behind retry batches"]
async fn retry_selection_scales_with_queued_outcomes() {
  for interval in [None, Some((1, 2))] {
    let small = drain_deferred_outcomes(1000, interval).await;
    let large = drain_deferred_outcomes(4000, interval).await;
    eprintln!(
      "Deferred selection interval={interval:?} 1000={small}, 4000={large}"
    );
    assert!(large <= 5 * small);
  }
  for reverse in [false, true] {
    for saturated in [false, true] {
      let (small, first) = drain_stop_retries(500, reverse, saturated).await;
      let (large, second) = drain_stop_retries(2000, reverse, saturated).await;
      eprintln!(
        "Retry selection reverse={reverse} saturated={saturated} \
         500={small:?}/{first} 2000={large:?}/{second}"
      );
      assert!(second <= 5 * first);
      assert!(large < small * 10);
    }
  }
}

#[tokio::test]
#[ignore = "manual scaling check for yielded triggers and queued stops"]
async fn selection_scales_with_stops_before_ready_triggers() {
  use crate::ocpp::TriggerMessage_V2_X;

  async fn drain(count: u16) -> Duration {
    let mut station = charging_fleet(OcppVersion::V2_0_1, count);
    station.config.outbound_queue_limit = 3 * usize::from(count) + 1;
    station.resize_connectors(count);
    assert_eq!(
      station
        .trigger_message_v2_x(TriggerMessage_V2_X::StatusNotification, None)
        .unwrap(),
      ResponseStatus::Accepted
    );
    for id in 1..=count {
      station.enqueue_status_notification(id).unwrap();
    }
    // Match by target even when the stops reverse the trigger order.
    for id in (1..=count).rev() {
      station.stop_transaction(id, None, true, true).unwrap();
    }
    let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
    for _ in 0..count {
      station.try_send_next(&mut write).await.unwrap();
      let _ = read_ocpp_frame(&mut peer).await;
      assert!(!station.pending.as_ref().unwrap().call.triggered_by_csms);
      acknowledge_status(&mut station);
    }
    assert_eq!(station.unsent_status_triggers.len(), usize::from(count));
    let mut elapsed = Duration::ZERO;
    let mut seen = 0;
    while !station.queue.is_empty() {
      let start = std::time::Instant::now();
      let (index, mut call) = station.take_next_call().unwrap();
      elapsed += start.elapsed();
      station.prepare_transaction_write(&mut call).unwrap();
      if call.triggered_by_csms {
        let (id, _) = station.queue[0].context.stop_target().unwrap();
        assert_eq!(call.payload["evseId"], id);
        seen += 1;
      }
      station
        .send_call_frame(&mut write, index, call)
        .await
        .unwrap();
      let _ = read_ocpp_frame(&mut peer).await;
      let id = station.pending.as_ref().unwrap().message_id.clone();
      station.handle_call_result(&id, &json!({})).unwrap();
      station.admit_waiting_calls();
    }
    assert_eq!(seen, usize::from(count));
    check_status_accounting(&station);
    elapsed
  }
  let small = drain(500).await;
  let large = drain(2000).await;
  eprintln!("Trigger selection 500 = {small:?}, 2000 = {large:?}");
  assert!(large < small * 10);
}

#[test]
fn recovery_rechecks_a_waiting_target_when_its_outage_becomes_permanent() {
  use crate::ocpp::TriggerMessage_V2_X;

  for protocol in v2_x_protocols() {
    let mut station = registered_station_for(protocol);
    assert_eq!(
      station
        .trigger_message_v2_x(TriggerMessage_V2_X::StatusNotification, None)
        .unwrap(),
      ResponseStatus::Accepted
    );
    station.set_service_suspended(true);
    for id in 1..=2 {
      station.update_status_pressure();
      assert!(station.service.suspended);
      assert_eq!(
        change_availability(&mut station, id, "Inoperative"),
        ResponseStatus::Accepted
      );
    }
    // Both live samples still await transmission. Reopening no longer
    // changes either one, so neither can keep the station suspended.
    station.update_status_pressure();
    assert!(!station.service.suspended);
    assert_eq!(station.unsent_status_triggers.len(), 2);
    check_status_accounting(&station);
  }
}

#[tokio::test]
#[ignore = "manual scaling check for suspended station-wide triggers"]
async fn recovery_checks_scale_with_waiting_trigger_targets() {
  use crate::ocpp::TriggerMessage_V2_X;

  async fn drain(count: u16, free: u16) -> Duration {
    let mut station = registered_station_for(OcppVersion::V2_0_1);
    station.resize_connectors(count);
    station.config.outbound_queue_limit = usize::from(count) * 2 + 4;
    for id in 1..=count {
      if id != free {
        change_availability(&mut station, id, "Inoperative");
      }
    }
    drain_statuses(&mut station);
    assert_eq!(
      station
        .trigger_message_v2_x(TriggerMessage_V2_X::StatusNotification, None)
        .unwrap(),
      ResponseStatus::Accepted
    );
    station.set_service_suspended(true);
    let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
    let mut elapsed = Duration::ZERO;
    let mut live = 0;
    while !station.unsent_status_triggers.is_empty() {
      let start = std::time::Instant::now();
      station.update_status_pressure();
      elapsed += start.elapsed();
      station.try_send_next(&mut write).await.unwrap();
      let _ = read_ocpp_frame(&mut peer).await;
      let call = &station.pending.as_ref().unwrap().call;
      if call.triggered_by_csms {
        live += 1;
        if call.payload["evseId"] == free {
          assert_eq!(call.payload["connectorStatus"], "Unavailable");
        }
      }
      acknowledge_status(&mut station);
    }
    assert_eq!(live, count);
    station.update_status_pressure();
    assert!(!station.service.suspended);
    elapsed
  }
  for last in [true, false] {
    let small = drain(1000, if last { 1000 } else { 1 }).await;
    let large = drain(4000, if last { 4000 } else { 1 }).await;
    eprintln!(
      "Recovery checks (last={last}) 1000 = {small:?}, 4000 = {large:?}"
    );
    assert!(large < small * 10);
  }
}

#[test]
#[ignore = "manual scaling check for targeted transaction triggers"]
fn targeted_triggers_scale_independently_of_unrelated_history() {
  use crate::ocpp::TriggerMessage_V2_X::TransactionEvent;

  let results = v2_x_protocols().map(|protocol| {
    let elapsed = |count: usize| {
      let mut station = charging_fleet(protocol, 2);
      station.config.outbound_queue_limit = 0;
      station.handle_disconnect("offline");
      for i in 0..count {
        let status = if i % 2 == 0 {
          "SuspendedEV"
        } else {
          "Charging"
        };
        station.set_connector_status(2, status, false).unwrap();
      }
      reconnect_pending(&mut station);
      assert_eq!(station.retained_calls.len(), count);

      // Keep the active queue empty between requests so the only
      // difference is the retained history on the other EVSE.
      let start = std::time::Instant::now();
      for _ in 0..4000 {
        assert_eq!(
          station
            .trigger_message_v2_x(TransactionEvent, Some(1))
            .unwrap(),
          ResponseStatus::Accepted
        );
        station.begin_call_write("trigger".into());
        station.handle_call_result("trigger", &json!({})).unwrap();
      }
      let elapsed = start.elapsed();
      assert_eq!(station.retained_calls.len(), count);
      elapsed
    };
    let empty = elapsed(0);
    let full = elapsed(16_000);
    eprintln!("{protocol:?} targeted triggers (0/16k): {empty:?}/{full:?}");
    (empty, full)
  });
  for (empty, full) in results {
    assert!(full < empty * 5);
  }
}

#[test]
#[ignore = "manual scaling check for charging report admission"]
fn admission_scales_independently_of_provisional_history() {
  let results = v2_x_protocols().map(|protocol| {
    let elapsed = |count: usize| {
      // Both a local suspension and splitting the last tenth of a watt
      // would add a sample. Reject both against the same full backlog.
      let mut station = pending_stop_with_history(protocol, count);
      station.config.outbound_queue_limit = 1;
      let mut target =
        SimulatorConnectionConfig::from_config(station.config.clone()).unwrap();
      target.connectors = 2;
      let start = std::time::Instant::now();
      for _ in 0..1024 {
        assert!(
          station
            .set_connector_status(1, "SuspendedEV", false)
            .is_err()
        );
      }
      let local = start.elapsed();
      let start = std::time::Instant::now();
      for _ in 0..1024 {
        assert_eq!(
          station
            .validate_connection_target(&target)
            .unwrap_err()
            .kind(),
          crate::ErrorKind::QueueFull
        );
      }
      let resize = start.elapsed();
      check_status_accounting(&station);
      eprintln!(
        "{protocol:?} {count} samples: {local:?} local, {resize:?} resize"
      );
      (local, resize)
    };
    (elapsed(1002), elapsed(40_002))
  });
  for ((local, resize), (large_local, large_resize)) in results {
    assert!(large_local < local * 5);
    assert!(large_resize < resize * 5);
  }
}

#[test]
#[ignore = "manual scaling check for offline transaction completion"]
fn offline_completion_scales_with_retained_history() {
  for protocol in v2_x_protocols() {
    let elapsed = |count: u16| {
      let mut station = charging_fleet(protocol, count);
      station.config.outbound_queue_limit = 0;
      station.handle_disconnect("offline");
      for id in 1..=count {
        station
          .set_connector_status(id, "SuspendedEV", false)
          .unwrap();
      }
      let start = std::time::Instant::now();
      for id in 1..=count {
        station.stop_transaction(id, None, false, false).unwrap();
      }
      let elapsed = start.elapsed();
      assert_eq!(station.active_transactions, 0);
      assert_eq!(station.retained_calls.len(), 2 * usize::from(count));
      check_status_accounting(&station);
      elapsed
    };
    let small = elapsed(2000);
    let medium = elapsed(4000);
    let large = elapsed(8000);
    eprintln!(
      "{protocol:?} offline stops (2k/4k/8k): {small:?}/{medium:?}/{large:?}"
    );
    assert!(large < small * 10);
  }
}

#[test]
#[ignore = "manual scaling check for bulk rollback"]
fn disconnect_scales_with_queued_starts_and_reports() {
  let elapsed = |count: u16| {
    let mut station = charging_station(OcppVersion::V2_0_1, 1);
    station.resize_connectors(count + 1);
    station.config.outbound_queue_limit = 2 * usize::from(count);
    for id in 2..=count + 1 {
      station
        .start_transaction(id, "driver".into(), false, None, true)
        .unwrap();
    }
    for _ in 0..count {
      station.enqueue_status_notification(1).unwrap();
    }
    station.stop_transaction(1, None, true, true).unwrap();
    assert_eq!(station.queue.len(), 2 * usize::from(count) + 1);
    let start = std::time::Instant::now();
    station.handle_disconnect("bulk rollback");
    let elapsed = start.elapsed();
    assert!(
      station
        .connectors
        .range(2..)
        .all(|(_, c)| c.transaction.is_none())
    );
    check_status_accounting(&station);
    resume_registration(&mut station);
    assert!(station.queue[0].committed_stop);
    elapsed
  };
  let small = elapsed(2000);
  let large = elapsed(8000);
  eprintln!("Disconnect cost for 2000 = {small:?}, 8000 = {large:?}");
  assert!(large < small * 10);
}

#[test]
#[ignore = "manual scaling check for large queues"]
fn draining_an_ordinary_queue_scales_linearly() {
  check_drain_cost(
    |station, count| {
      station.config.outbound_queue_limit = count;
      for _ in 0..count {
        station.enqueue_heartbeat();
      }
      assert_eq!(station.queue.len(), count);
    },
    8_000,
  );
}

#[test]
#[ignore = "manual scaling check for mixed traffic"]
fn draining_mixed_traffic_scales_linearly() {
  check_drain_cost(
    |station, count| {
      station.config.outbound_queue_limit = count;
      for _ in 0..count {
        station.enqueue_heartbeat();
      }
      for _ in 0..count {
        station.enqueue_status_notification(1).unwrap();
      }
      assert_eq!(station.deferred_statuses.len(), count);
    },
    4_000,
  );
}

#[test]
#[ignore = "manual scaling check with terminal diagnostics enabled"]
fn terminal_diagnostics_scale_with_baseline_delivery() {
  let drain = |count: u16| {
    let (mut station, mut diagnostics) =
      simulator_for_tests_with_protocol_and_ui(OcppVersion::V2_0_1);
    station.resize_connectors(count);
    station.config.outbound_queue_limit = 1;
    super::boot::accept_registration(&mut station);
    while diagnostics.try_recv().is_ok() {}
    // Every acknowledgment frees the only slot for the next report.
    let start = std::time::Instant::now();
    drain_statuses(&mut station);
    let elapsed = start.elapsed();
    let admissions = std::iter::from_fn(|| diagnostics.try_recv().ok())
      .filter(|event| {
        matches!(event, Diagnostic::RuntimeState(work) if work.queue_depth == 1)
      })
      .count();
    assert!(admissions >= usize::from(count - 1));
    assert!(station.deferred_statuses.is_empty());
    elapsed
  };
  let small = drain(1000);
  let large = drain(4000);
  eprintln!("Terminal baseline for 1000 = {small:?}, 4000 = {large:?}");
  assert!(large < small * 10);
}

#[test]
#[ignore = "manual scaling check for large stations"]
fn draining_a_baseline_scales_linearly() {
  for late_release in [false, true] {
    check_drain_cost(
      |station, count| {
        station.resize_connectors(count.try_into().unwrap());
        station.enqueue_all_status_notifications().unwrap();
        assert_eq!(
          station.queue.len() + station.deferred_statuses.len(),
          count
        );
        if late_release {
          station.reserve_connector(1, 42).unwrap();
          station.cancel_reservation(42).unwrap();
          assert_eq!(station.unsent_release_count, 1);
        }
      },
      2_000,
    );
  }
}
