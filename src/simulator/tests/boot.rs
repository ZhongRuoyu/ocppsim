use tokio::time::Instant;

use crate::ocpp::{OcppFrame, build_call};

use super::ws_lifecycle::{in_memory_ws_pair, read_ocpp_frame};
use super::*;

const TRIGGERS: [(OcppVersion, &str); 4] = [
  (OcppVersion::V1_6, "TriggerMessage"),
  (OcppVersion::V1_6, "ExtendedTriggerMessage"),
  (OcppVersion::V2_0_1, "TriggerMessage"),
  (OcppVersion::V2_1, "TriggerMessage"),
];

#[test]
fn failed_boot_requests_retry_after_backoff() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for failure in [
      "timeout",
      "call-error",
      "invalid-response",
      "unknown-status",
    ] {
      let mut simulator = simulator_for_tests_with_protocol(protocol);
      simulator.connected = true;
      simulator
        .enqueue_boot_with_registration_state()
        .expect("queue initial boot");
      let call = simulator.queue.pop_front().expect("initial boot");
      simulator.pending = Some(PendingCall {
        message_id: "initial-boot".to_string(),
        sent_at: Instant::now()
          .checked_sub(simulator.config.request_timeout)
          .expect("request timeout fits past instant"),
        call,
      });

      match failure {
        "timeout" => simulator.check_pending_timeout(),
        "call-error" => simulator
          .handle_call_error("initial-boot", "InternalError", "Try later")
          .expect("handle failed boot"),
        "invalid-response" => simulator.reject_response("initial-boot"),
        "unknown-status" => simulator
          .handle_call_result("initial-boot", &json!({"status": "Unknown"}))
          .expect("handle an unusable boot decision in permissive mode"),
        _ => unreachable!(),
      }

      assert!(simulator.pending.is_none(), "{protocol:?}: {failure}");
      assert_eq!(
        simulator.boot_registration_status,
        BootRegistrationStatus::Failed
      );
      assert!(!simulator.post_boot_ocpp_requests_allowed());
      assert!(simulator.boot_retry_remaining().is_some());
      simulator.check_boot_retry();
      assert!(simulator.queue.is_empty(), "must respect backoff");

      simulator.boot_retry_after = Some(Instant::now());
      simulator.check_boot_retry();
      assert_eq!(simulator.queue.len(), 1);
      assert_eq!(simulator.queue[0].action, "BootNotification");
      assert_eq!(
        simulator.boot_registration_status,
        BootRegistrationStatus::AwaitingResponse
      );
      simulator.check_boot_retry();
      assert_eq!(simulator.queue.len(), 1, "only one retry may be queued");
    }
  }
}

#[tokio::test(start_paused = true)]
async fn nonaccepted_boot_respects_response_interval() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for status in ["Pending", "Rejected"] {
      for seconds in [60, 172_800] {
        let mut simulator = simulator_for_tests_with_protocol(protocol);
        simulator.connected = true;
        simulator
          .apply_call_result_context(
            &PendingContext::Boot,
            &json!({
              "currentTime": "2026-11-03T00:00:00Z",
              "status": status,
              "interval": seconds,
            }),
          )
          .expect("apply boot response");

        let remaining = simulator.boot_retry_remaining().expect("backoff");
        assert!(remaining > Duration::from_secs(seconds - 1));
        simulator.check_boot_retry();
        simulator
          .handle_common_command(Command::Boot, true)
          .expect("manual boot respects interval");
        assert!(simulator.queue.is_empty());

        tokio::time::advance(Duration::from_secs(seconds)).await;
        simulator.check_boot_retry();
        assert_eq!(simulator.queue.len(), 1);
        assert_eq!(simulator.queue[0].action, "BootNotification");
        if protocol != OcppVersion::V1_6 {
          assert_eq!(simulator.queue[0].payload["reason"], "PowerUp");
        }
      }
    }
  }
}

#[test]
fn zero_boot_interval_uses_backoff_and_trigger_bypasses_it() {
  for protocol in v2_x_protocols() {
    let mut simulator = simulator_for_tests_with_protocol(protocol);
    simulator.connected = true;
    simulator
      .apply_call_result_context(
        &PendingContext::Boot,
        &json!({
          "currentTime": "2026-11-03T00:00:00Z",
          "status": "Pending",
          "interval": 0,
        }),
      )
      .expect("apply boot response");
    assert!(simulator.boot_retry_remaining().is_some());
    simulator.check_boot_retry();
    assert!(simulator.queue.is_empty());

    simulator
      .trigger_message_v2_x(
        crate::ocpp::TriggerMessage_V2_X::BootNotification,
        None,
      )
      .expect("CSMS can request a boot before the interval expires");
    assert_eq!(simulator.queue.len(), 1);
    assert_eq!(simulator.queue[0].action, "BootNotification");
    assert_eq!(simulator.queue[0].payload["reason"], "Triggered");
    assert!(simulator.boot_retry_after.is_none());
    assert_eq!(
      simulator.boot_registration_status,
      BootRegistrationStatus::AwaitingResponse
    );
    // Only a change to station identity should force another registration.
    simulator.boot_registration_status = BootRegistrationStatus::Accepted;
    assert!(!simulator.should_enqueue_boot_on_connect().unwrap());
    simulator.config.firmware.push('1');
    assert!(simulator.should_enqueue_boot_on_connect().unwrap());
  }
}

#[tokio::test(start_paused = true)]
async fn integral_decimal_boot_intervals_set_the_retry_or_heartbeat() {
  for protocol in v2_x_protocols() {
    for (status, interval) in [
      ("Pending", "60.0"),
      ("Rejected", "6e1"),
      ("Accepted", "60.0"),
    ] {
      let mut station = simulator_for_tests_with_protocol(protocol);
      station.connected = true;
      station.enqueue_boot_with_registration_state().unwrap();
      let (mut write, _read, _server_write, _server_read) =
        in_memory_ws_pair().await;
      station.try_send_next(&mut write).await.unwrap();
      let id = &station.pending.as_ref().unwrap().message_id;
      let response = format!(
        r#"[3,"{id}",{{
          "status":"{status}",
          "interval":{interval},
          "currentTime":"2026-11-03T00:00:00Z"
        }}]"#
      );
      station.handle_ws_text(response, &mut write).await.unwrap();
      if status == "Accepted" {
        assert_eq!(station.heartbeat.as_ref().unwrap().seconds, 60);
        assert!(station.boot_retry_remaining().is_none());
      } else {
        assert_eq!(
          station.boot_retry_remaining(),
          Some(Duration::from_secs(60))
        );
        assert!(station.heartbeat.is_none());
      }
    }
  }
}

#[tokio::test(start_paused = true)]
async fn rounded_fractions_cannot_set_a_boot_interval() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for status in ["Accepted", "Pending", "Rejected"] {
      let mut station = simulator_for_tests_with_protocol(protocol);
      station.connected = true;
      station.enqueue_boot_with_registration_state().unwrap();
      let (mut write, _rx, _tx, _read) = in_memory_ws_pair().await;
      station.try_send_next(&mut write).await.unwrap();
      let response = format!(
        r#"[3,"m1",{{"status":"{status}","interval":1.99999999999999999,
          "currentTime":"2026-11-03T00:00:00Z"}}]"#
      );
      station.handle_ws_text(response, &mut write).await.unwrap();
      assert_eq!(
        station.boot_registration_status,
        BootRegistrationStatus::Failed
      );
      assert_eq!(station.boot_retry_remaining(), Some(Duration::from_secs(1)));
      assert!(station.heartbeat.is_none());
    }
  }
}

/// Requests a report and returns the CSMS trigger response.
async fn trigger(
  station: &mut Engine,
  action: &str,
  id: &str,
  requested: &str,
) -> Value {
  let (mut write, _read, _server_write, mut server_read) =
    in_memory_ws_pair().await;
  let payload = json!({"requestedMessage": requested});
  station
    .handle_ws_text(build_call(id, action, &payload), &mut write)
    .await
    .unwrap();
  let OcppFrame::CallResult { payload, .. } =
    read_ocpp_frame(&mut server_read).await
  else {
    panic!("expected trigger response");
  };
  payload
}

/// Requests a boot through the selected trigger action.
async fn trigger_boot(station: &mut Engine, action: &str, id: &str) -> Value {
  trigger(station, action, id, "BootNotification").await
}

#[tokio::test]
async fn triggered_boot_rejects_an_outstanding_boot() {
  for (protocol, action) in TRIGGERS {
    let mut station = simulator_for_tests_with_protocol(protocol);
    station.connected = true;
    station.enqueue_boot_with_registration_state().unwrap();
    let response = trigger_boot(&mut station, action, "queued").await;
    assert_eq!(response["status"], "Rejected");
    assert_eq!(station.queue.len(), 1);

    let (mut write, _read, _server_write, _server_read) =
      in_memory_ws_pair().await;
    station.try_send_next(&mut write).await.unwrap();
    let response = trigger_boot(&mut station, action, "pending").await;
    assert_eq!(response["status"], "Rejected");
    assert!(station.queue.is_empty());
    assert_eq!(
      station.boot_registration_status,
      BootRegistrationStatus::AwaitingResponse
    );
    station.handle_disconnect("boot interrupted");
    assert!(station.last_boot_notification_payload.is_none());
  }
}

#[tokio::test(start_paused = true)]
async fn rejected_v2_x_registration_blocks_calls_until_retry() {
  for protocol in v2_x_protocols() {
    let (mut write, _read, _server_write, mut server_read) =
      in_memory_ws_pair().await;
    let mut station = simulator_for_tests_with_protocol(protocol);
    station.connected = true;
    station.config.outbound_queue_limit = 1;
    station.enqueue_heartbeat();
    station.boot_registration_status = BootRegistrationStatus::Rejected;
    let retry = Instant::now() + Duration::from_secs(60);
    station.boot_retry_after = Some(retry);

    for (action, payload) in [
      (
        "ChangeAvailability",
        json!({"operationalStatus": "Inoperative", "evse": {"id": 1}}),
      ),
      (
        "TriggerMessage",
        json!({"requestedMessage": "BootNotification"}),
      ),
    ] {
      station
        .handle_ws_text(build_call(action, action, &payload), &mut write)
        .await
        .unwrap();
      let response = tokio::time::timeout(
        Duration::from_secs(1),
        read_ocpp_frame(&mut server_read),
      )
      .await
      .expect("OCPP 2.x must answer even after rejection");
      let OcppFrame::CallError {
        message_id, code, ..
      } = response
      else {
        panic!("expected CALLERROR for {action}");
      };
      assert_eq!(message_id, action);
      assert_eq!(code, "SecurityError");
    }

    assert_eq!(station.connectors[&1].status(), ConnectorStatus::Available);
    assert_eq!(
      station.boot_registration_status,
      BootRegistrationStatus::Rejected
    );
    assert_eq!(station.boot_retry_after, Some(retry));
    assert_eq!(station.queue.len(), 1);
    assert_eq!(station.queue[0].action, "Heartbeat");
  }
}

#[tokio::test]
async fn rejected_v2_x_calls_remain_duplicates_after_registration() {
  for protocol in v2_x_protocols() {
    let (mut write, _read, _server_write, mut server_read) =
      in_memory_ws_pair().await;
    let mut station = simulator_for_tests_with_protocol(protocol);
    let call = build_call(
      "replayed",
      "ChangeAvailability",
      &json!({"operationalStatus": "Inoperative", "evse": {"id": 1}}),
    );
    for (status, expected) in [
      (BootRegistrationStatus::Rejected, "SecurityError"),
      (BootRegistrationStatus::Rejected, "SecurityError"),
      (
        BootRegistrationStatus::Accepted,
        "OccurrenceConstraintViolation",
      ),
    ] {
      station.boot_registration_status = status;
      station
        .handle_ws_text(call.clone(), &mut write)
        .await
        .unwrap();
      let OcppFrame::CallError { code, .. } =
        read_ocpp_frame(&mut server_read).await
      else {
        panic!("expected CALLERROR while {status:?}");
      };
      assert_eq!(code, expected);
      assert_eq!(station.connectors[&1].status(), ConnectorStatus::Available);
      assert!(station.queue.is_empty());
    }
  }
}

#[tokio::test]
async fn registered_station_rejects_boot_triggers_only_in_v2_x() {
  for (protocol, action) in TRIGGERS {
    let mut station = simulator_for_tests_with_protocol(protocol);
    station.connected = true;
    station.boot_registration_status = BootRegistrationStatus::Accepted;
    let response = trigger_boot(&mut station, action, "registered").await;
    if protocol == OcppVersion::V1_6 {
      assert_eq!(response["status"], "Accepted");
      assert_eq!(station.queue[0].action, "BootNotification");
      assert!(station.queue[0].payload.get("reason").is_none());
    } else {
      assert_eq!(response["status"], "Rejected");
      assert!(station.queue.is_empty());
      assert!(station.post_boot_ocpp_requests_allowed());
    }
  }
}

#[tokio::test]
async fn triggered_boot_reports_queue_admission() {
  for (protocol, action) in TRIGGERS {
    let mut station = simulator_for_tests_with_protocol(protocol);
    station.connected = true;
    station.config.outbound_queue_limit = 1;
    station.enqueue_heartbeat();

    let response = trigger_boot(&mut station, action, "full").await;
    assert_eq!(response["status"], "Rejected");
    assert_eq!(station.queue.len(), 1);
    assert_eq!(station.queue[0].action, "Heartbeat");
    assert!(!station.queue[0].triggered_by_csms);
    assert!(station.last_boot_notification_payload.is_none());
    assert_eq!(
      station.boot_registration_status,
      BootRegistrationStatus::Accepted
    );

    // A blocked queue reserves space for the boot needed to unblock it.
    station.boot_registration_status = BootRegistrationStatus::Pending;
    station.boot_retry_after = Some(Instant::now() + Duration::from_secs(60));
    let response = trigger_boot(&mut station, action, "retry").await;
    assert_eq!(response["status"], "Accepted");
    assert_eq!(station.queue.len(), 2);
    assert_eq!(station.queue[1].action, "BootNotification");
    assert!(station.queue[1].triggered_by_csms);
    assert!(station.boot_retry_after.is_none());
  }
}

#[tokio::test]
async fn full_queue_rejects_triggered_reports() {
  for (protocol, action) in TRIGGERS {
    let mut station = simulator_for_tests_with_protocol(protocol);
    station.connected = true;
    station.config.outbound_queue_limit = 1;
    station.enqueue_heartbeat();
    for report in [
      "Heartbeat",
      "FirmwareStatusNotification",
      "StatusNotification",
      "MeterValues",
    ] {
      let response = trigger(&mut station, action, report, report).await;
      assert_eq!(response["status"], "Rejected", "{action} {report}");
      assert_eq!(station.queue.len(), 1);
      assert!(!station.queue[0].triggered_by_csms);
    }
  }
}

#[tokio::test]
async fn triggered_connector_reports_require_room_for_the_whole_batch() {
  for (protocol, action) in TRIGGERS {
    for report in ["StatusNotification", "MeterValues"] {
      let mut station = simulator_for_tests_with_protocol(protocol);
      station.connected = true;
      let controller =
        protocol == OcppVersion::V1_6 && report == "StatusNotification";
      let count = 2 + usize::from(controller);
      station.config.outbound_queue_limit = count;
      station.enqueue_heartbeat();
      let response = trigger(&mut station, action, "partial", report).await;
      assert_eq!(response["status"], "Rejected");
      assert_eq!(station.queue.len(), 1);
      assert!(!station.queue[0].triggered_by_csms);
      assert!(station.deferred_statuses.is_empty());

      station.queue.clear();
      let response = trigger(&mut station, action, "fits", report).await;
      assert_eq!(response["status"], "Accepted");
      assert_eq!(station.queue.len(), count);
      for call in &station.queue {
        assert!(call.triggered_by_csms);
        assert_eq!(call.action, report);
      }
      if protocol == OcppVersion::V1_6 {
        let first = u16::from(!controller);
        for (id, call) in (first..=2).zip(&station.queue) {
          assert_eq!(sampled_payload(&station, call)["connectorId"], id);
        }
      }
    }
  }
}

#[tokio::test]
async fn v1_6_status_triggers_select_the_controller_or_a_physical_connector() {
  for action in ["TriggerMessage", "ExtendedTriggerMessage"] {
    let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
    let mut station = simulator_for_tests();
    station.connected = true;
    station.config.strict = true;
    station.config.outbound_queue_limit = 1;
    station.set_connector_status(1, "Faulted", false).unwrap();
    for (id, expected) in [(0, "Available"), (1, "Faulted")] {
      let payload = json!({
        "requestedMessage": "StatusNotification", "connectorId": id
      });
      let frame = build_call(&format!("status-{id}"), action, &payload);
      station.handle_ws_text(frame, &mut write).await.unwrap();
      let OcppFrame::CallResult { payload, .. } =
        read_ocpp_frame(&mut peer).await
      else {
        panic!("expected trigger response");
      };
      assert_eq!(payload["status"], "Accepted");
      assert_eq!(station.queue.len(), 1);
      let call = station.queue.pop_front().unwrap();
      assert!(call.triggered_by_csms);
      assert_eq!(call.action, "StatusNotification");
      assert_eq!(call.payload["connectorId"], id);
      assert_eq!(call.payload["status"], expected);
      assert_schema_valid("schemas/1.6/StatusNotification.json", &call.payload);
    }
  }
}

#[tokio::test]
async fn rejected_transaction_triggers_preserve_sequence_numbers() {
  for protocol in v2_x_protocols() {
    let mut station = simulator_for_tests_with_protocol(protocol);
    station.connected = true;
    for connector in 1..=2 {
      station
        .start_transaction(connector, "driver".into(), false, None, true)
        .unwrap();
    }
    station.queue.clear();
    station.config.outbound_queue_limit = 1;
    let action = "TriggerMessage";
    let report = "TransactionEvent";
    let response = trigger(&mut station, action, "partial", report).await;
    assert_eq!(response["status"], "Rejected");
    assert!(station.queue.is_empty());

    station.config.outbound_queue_limit = 2;
    let response = trigger(&mut station, action, "fits", report).await;
    assert_eq!(response["status"], "Accepted");
    assert_eq!(station.queue.len(), 2);
    for call in &station.queue {
      assert_eq!(sampled_payload(&station, call)["seqNo"], 2);
      assert!(call.triggered_by_csms);
    }
  }
}

#[tokio::test]
async fn pending_registration_sends_only_explicitly_triggered_reports() {
  for (protocol, action) in TRIGGERS {
    let (mut write, _read, _server_write, mut server_read) =
      in_memory_ws_pair().await;
    let mut simulator = simulator_for_tests_with_protocol(protocol);
    simulator.connected = true;
    simulator.config.strict = true;
    simulator.boot_registration_status = BootRegistrationStatus::Pending;
    simulator.enqueue_heartbeat();
    let payload = if protocol == OcppVersion::V1_6 {
      json!({"requestedMessage": "StatusNotification", "connectorId": 1})
    } else {
      json!({
        "requestedMessage": "StatusNotification",
        "evse": {"id": 1, "connectorId": 1},
      })
    };
    simulator
      .handle_ws_text(build_call("trigger", action, &payload), &mut write)
      .await
      .expect("handle CSMS trigger during Pending");
    let OcppFrame::CallResult { payload, .. } =
      read_ocpp_frame(&mut server_read).await
    else {
      panic!("expected trigger response");
    };
    assert_eq!(payload["status"], "Accepted");

    simulator
      .try_send_next(&mut write)
      .await
      .expect("send the triggered report ahead of the local heartbeat");
    assert!(simulator.pending.is_some());
    let OcppFrame::Call {
      action, message_id, ..
    } = read_ocpp_frame(&mut server_read).await
    else {
      panic!("expected triggered report");
    };
    assert_eq!(action, "StatusNotification");
    simulator
      .handle_call_result(&message_id, &json!({}))
      .expect("acknowledge report");
    let next = simulator
      .try_send_next(&mut write)
      .await
      .expect("keep the local heartbeat gated");
    assert_eq!(next, crate::simulator::NextSend::OnEvent);
    assert!(simulator.pending.is_none());
    assert_eq!(simulator.queue.len(), 1);
    assert_eq!(simulator.queue[0].action, "Heartbeat");
    assert!(!simulator.queue[0].triggered_by_csms);
  }
}

#[tokio::test]
async fn a_meter_trigger_waits_only_for_its_own_pending_start() {
  let (mut write, _read, _server_write, _peer) = in_memory_ws_pair().await;
  let mut station = registered_station();
  let response =
    trigger(&mut station, "TriggerMessage", "all", "MeterValues").await;
  assert_eq!(response["status"], "Accepted");
  // The start arrived after the trigger but before its first sample.
  station
    .start_transaction(1, "driver".into(), false, None, true)
    .unwrap();
  station.boot_registration_status = BootRegistrationStatus::Pending;
  station.try_send_next(&mut write).await.unwrap();
  let report = station.pending.as_ref().unwrap();
  assert_eq!(report.call.action, "MeterValues");
  assert_eq!(report.call.payload["connectorId"], 2);
  let id = report.message_id.clone();
  station.handle_call_result(&id, &json!({})).unwrap();
  station.try_send_next(&mut write).await.unwrap();
  assert!(station.pending.is_none());

  station.boot_registration_status = BootRegistrationStatus::Accepted;
  station.try_send_next(&mut write).await.unwrap();
  let start = station.pending.as_ref().unwrap();
  assert_eq!(start.call.action, "StartTransaction");
  let id = start.message_id.clone();
  station
    .handle_call_result(
      &id,
      &json!({"transactionId":42, "idTagInfo":{"status":"Accepted"}}),
    )
    .unwrap();
  station.try_send_next(&mut write).await.unwrap();
  let report = &station.pending.as_ref().unwrap().call;
  assert_eq!(report.action, "MeterValues");
  assert_eq!(report.payload["connectorId"], 1);
  assert_eq!(report.payload["transactionId"], 42);
}

#[tokio::test]
async fn triggered_transaction_events_still_obey_registration_state() {
  for protocol in v2_x_protocols() {
    let (mut write, _read, _server_write, _server_read) =
      in_memory_ws_pair().await;
    let mut simulator = simulator_for_tests_with_protocol(protocol);
    start_online_transaction(&mut simulator, &mut write).await;
    simulator.boot_registration_status = BootRegistrationStatus::Pending;
    simulator
      .trigger_message_v2_x(
        crate::ocpp::TriggerMessage_V2_X::TransactionEvent,
        Some(1),
      )
      .expect("trigger transaction event");
    assert!(simulator.queued_call_allowed(&simulator.queue[0]));

    for status in [
      BootRegistrationStatus::Rejected,
      BootRegistrationStatus::AwaitingResponse,
    ] {
      simulator.boot_registration_status = status;
      assert!(!simulator.queued_call_allowed(&simulator.queue[0]));
    }
  }
}

/// Sends trigger 3 while registration holds back sample 2.
async fn triggered_update_ahead_of_sample(protocol: OcppVersion) -> Engine {
  let (mut write, _read, _server_write, mut server_read) =
    in_memory_ws_pair().await;
  let mut simulator = simulator_for_tests_with_protocol(protocol);
  start_online_transaction(&mut simulator, &mut write).await;
  let OcppFrame::Call { payload, .. } = read_ocpp_frame(&mut server_read).await
  else {
    panic!("expected a transaction start");
  };
  assert_eq!(payload["eventType"], "Started");
  let energy = Measurand::EnergyActiveImportRegister;
  simulator.send_meter_value(1, energy, true).unwrap();
  simulator.boot_registration_status = BootRegistrationStatus::Pending;
  let status = simulator
    .trigger_message_v2_x(
      crate::ocpp::TriggerMessage_V2_X::TransactionEvent,
      Some(1),
    )
    .unwrap();
  assert_eq!(status, ResponseStatus::Accepted);

  // Pending registration lets the CSMS-triggered event pass the first update.
  simulator.try_send_next(&mut write).await.unwrap();
  assert!(simulator.pending.is_some());
  let OcppFrame::Call { payload, .. } = read_ocpp_frame(&mut server_read).await
  else {
    panic!("expected a triggered TransactionEvent");
  };
  assert_eq!(payload["triggerReason"], "Trigger");
  assert_eq!(payload["seqNo"], 3);
  assert_eq!(simulator.queue[0].payload["seqNo"], 2);

  simulator
}

#[tokio::test]
async fn disconnect_preserves_a_triggered_event_that_passed_a_queued_update() {
  let mut simulator = triggered_update_ahead_of_sample(OcppVersion::V2_1).await;
  simulator.handle_disconnect("Disconnected.");
  simulator.connected = true;
  simulator.boot_registration_status = BootRegistrationStatus::Accepted;
  simulator
    .send_meter_value(1, Measurand::EnergyActiveImportRegister, true)
    .unwrap();
  assert_eq!(simulator.queue[0].payload["seqNo"], 4);
}

#[tokio::test]
async fn replaying_a_remote_start_cannot_reuse_a_triggered_sequence() {
  for protocol in v2_x_protocols() {
    let (mut write, _read, _server_write, mut server_read) =
      in_memory_ws_pair().await;
    let mut station = triggered_update_ahead_of_sample(protocol).await;
    let id = station.pending.as_ref().unwrap().message_id.clone();
    station.handle_call_result(&id, &json!({})).unwrap();

    // The remote start takes the unsent sample's slot before disconnect.
    station.boot_registration_status = BootRegistrationStatus::Accepted;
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
      read_ocpp_frame(&mut server_read).await
    else {
      panic!("expected a remote start response");
    };
    assert_eq!(payload["status"], "Accepted");
    station.handle_disconnect("Remote start still queued.");
    station.connected = true;
    station.try_send_next(&mut write).await.unwrap();
    let replay = station.pending.as_ref().unwrap();
    assert_eq!(replay.call.payload["triggerReason"], "RemoteStart");
    assert_eq!(replay.call.payload["seqNo"], 2);
    station.stop_transaction(1, None, false, true).unwrap();
    assert_eq!(station.queue[0].payload["eventType"], "Ended");
    assert_eq!(station.queue[0].payload["seqNo"], 4);
  }
}

pub(super) async fn start_online_transaction(
  simulator: &mut Engine,
  write: &mut impl crate::simulator::WsMessageSink,
) {
  simulator.connected = true;
  simulator
    .start_transaction(1, "TOKEN".into(), false, None, true)
    .unwrap();
  simulator.try_send_next(write).await.unwrap();
  // The start reached the wire but its credential is still unconfirmed.
  simulator.handle_disconnect("Lost the start response.");
  simulator.connected = true;
}

#[tokio::test]
async fn registration_requires_a_valid_boot_response_in_both_modes() {
  for strict in [false, true] {
    for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1]
    {
      let mut station = simulator_for_tests_with_protocol(protocol);
      station.config.strict = strict;
      station.connected = true;
      station.enqueue_boot_with_registration_state().unwrap();
      let (mut write, _read, _server_write, _server_read) =
        in_memory_ws_pair().await;
      station.try_send_next(&mut write).await.unwrap();
      let id = station.pending.as_ref().unwrap().message_id.clone();
      let payload = json!({"status":"Accepted","interval":30});
      station
        .handle_ws_text(json!([3, id, payload]).to_string(), &mut write)
        .await
        .unwrap();
      assert_eq!(
        station.boot_registration_status,
        BootRegistrationStatus::Failed
      );
      assert!(station.boot_retry_remaining().is_some());
    }
  }
}

#[test]
fn a_full_blocked_queue_admits_one_boot_retry() {
  let mut station = simulator_for_tests();
  station.connected = true;
  station.config.outbound_queue_limit = 1;
  station.boot_registration_status = BootRegistrationStatus::Pending;
  station.enqueue_heartbeat();
  station.check_boot_retry();
  assert_eq!(station.queue.len(), 2);
  station.enqueue_boot_with_registration_state().unwrap();
  assert_eq!(station.queue.len(), 2);
  assert_eq!(station.queue[1].action, "BootNotification");
}

#[tokio::test]
async fn a_full_boot_retry_reports_every_connector_as_space_opens() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    let (mut write, _read, _server_write, mut peer) = in_memory_ws_pair().await;
    station.connected = true;
    station.config.outbound_queue_limit = 1;
    station.boot_registration_status = BootRegistrationStatus::Pending;
    station.enqueue_heartbeat();
    station.check_boot_retry();
    station.try_send_next(&mut write).await.unwrap();
    assert!(station.pending.is_some());
    let OcppFrame::Call {
      action, message_id, ..
    } = read_ocpp_frame(&mut peer).await
    else {
      panic!("expected boot retry");
    };
    assert_eq!(action, "BootNotification");
    station
      .handle_call_result(
        &message_id,
        &json!({
          "status": "Accepted", "interval": 3600, "currentTime": now_timestamp()
        }),
      )
      .unwrap();

    let first = u16::from(protocol != OcppVersion::V1_6);
    let id = if first == 0 { "connectorId" } else { "evseId" };
    for expected in std::iter::once(None).chain((first..=2).map(Some)) {
      assert_eq!(station.queue.len(), 1);
      station.try_send_next(&mut write).await.unwrap();
      let OcppFrame::Call {
        action,
        message_id,
        payload,
      } = read_ocpp_frame(&mut peer).await
      else {
        panic!("expected a queued request");
      };
      let reply = if let Some(connector) = expected {
        assert_eq!(action, "StatusNotification");
        assert_eq!(payload[id], connector);
        json!({})
      } else {
        assert_eq!(action, "Heartbeat");
        json!({"currentTime": now_timestamp()})
      };
      station.handle_call_result(&message_id, &reply).unwrap();
    }
    assert!(station.queue.is_empty());
    assert!(station.deferred_statuses.is_empty());
  }
}

#[test]
fn replay_preserves_offline_transitions_across_a_second_disconnect() {
  let mut station = registered_station();
  station.handle_disconnect("offline");
  station
    .start_transaction(2, "driver".into(), false, None, false)
    .unwrap();
  // Give the first change a distinguishable timestamp without a clock delay.
  let then = "2026-01-01T00:00:00Z";
  station.latest_statuses.get_mut(&2).unwrap().timestamp = then.into();
  station.set_connector_status(1, "Preparing", false).unwrap();
  // Occupied also maps to Charging. The controller returns to its last ACK.
  station.set_connector_status(2, "Occupied", false).unwrap();
  station
    .set_connector_status(0, "Unavailable", false)
    .unwrap();
  station.set_connector_status(0, "Available", false).unwrap();

  station.config.outbound_queue_limit = 1;
  for _ in 0..2 {
    station.connected = true;
    station.enqueue_unreported_statuses(Duration::ZERO).unwrap();
    let first = &station.queue[0].payload;
    assert_eq!(first["connectorId"], 2);
    assert_eq!(first["status"], "Charging");
    assert_eq!(first["timestamp"], then);
    assert_eq!(station.deferred_statuses.len(), 1);
    station.handle_disconnect("replay interrupted");
  }
}

#[test]
fn deferred_statuses_keep_the_order_of_the_surviving_changes() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    station.connected = true;
    station.config.outbound_queue_limit = 1;
    station.enqueue_heartbeat();
    for (id, status) in [(1, "Preparing"), (2, "Faulted"), (1, "Unavailable")] {
      station.set_connector_status(id, status, true).unwrap();
    }
    station.set_connector_status(2, "Faulted", true).unwrap();
    assert_eq!(station.queue.pop_front().unwrap().action, "Heartbeat");
    let (target, field) = if protocol == OcppVersion::V1_6 {
      ("connectorId", "status")
    } else {
      ("evseId", "connectorStatus")
    };
    for (id, status) in [(2, "Faulted"), (1, "Unavailable")] {
      station.enqueue_deferred_status_notifications();
      let report = station.queue.pop_front().unwrap();
      assert_eq!(report.payload[target], id);
      assert_eq!(report.payload[field], status);
    }
    assert!(station.deferred_statuses.is_empty());
  }
}

#[test]
fn automatic_status_reports_coalesce_only_while_out_of_space() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    station.config.outbound_queue_limit = 1;
    let (id, status) = if protocol == OcppVersion::V1_6 {
      ("connectorId", "status")
    } else {
      ("evseId", "connectorStatus")
    };
    for target in ["Inoperative", "Operative"] {
      let result = if protocol == OcppVersion::V1_6 {
        station
          .change_availability_v1_6(&json!({"connectorId": 0, "type": target}))
      } else {
        station.change_availability_v2_x(&json!({"operationalStatus": target}))
      };
      assert_eq!(result.unwrap(), ResponseStatus::Accepted);
      assert_eq!(station.queue.len(), 1);
    }
    let first = u16::from(protocol != OcppVersion::V1_6);
    let deferred = (first..=2).map(|id| (id, "Available"));
    for (connector, expected) in
      std::iter::once((first, "Unavailable")).chain(deferred)
    {
      station.enqueue_deferred_status_notifications();
      assert_eq!(station.queue.len(), 1);
      let report = station.queue.pop_front().unwrap();
      assert_eq!(report.payload[id], connector);
      assert_eq!(report.payload[status], expected);
      assert!(!report.triggered_by_csms);
    }
    assert!(station.deferred_statuses.is_empty());

    station.enqueue_all_status_notifications().unwrap();
    assert!(!station.deferred_statuses.is_empty());
    station.handle_disconnect("test disconnect");
    assert!(station.deferred_statuses.is_empty());
  }
}

#[test]
fn offline_threshold_is_exceeded_only_after_the_configured_duration() {
  for seconds in [0, 300] {
    let mut station = registered_station_for(OcppVersion::V2_0_1);
    if seconds == 0 {
      station
        .set_local_configuration("OfflineThreshold", "0")
        .unwrap();
    }
    let threshold = Duration::from_secs(seconds);
    station.enqueue_unreported_statuses(threshold).unwrap();
    assert!(station.queue.is_empty());
    station
      .enqueue_unreported_statuses(threshold + Duration::from_millis(1))
      .unwrap();
    assert_eq!(station.queue.len(), 2);
  }
}

#[tokio::test]
async fn offline_changes_start_from_the_status_at_disconnect() {
  for sent in [false, true] {
    let mut station = registered_station_for(OcppVersion::V2_0_1);
    station
      .start_transaction(1, "driver".into(), false, None, true)
      .unwrap();
    if sent {
      let (mut write, _rx, _tx, _peer) = in_memory_ws_pair().await;
      station.try_send_next(&mut write).await.unwrap();
    }
    station.handle_disconnect("lost connection during start");
    // An unsent start rolls back before offline operation begins. A sent
    // start leaves the EVSE occupied even without a status report yet.
    assert_eq!(station.connectors[&1].transaction.is_some(), sent);
    station.set_connector_status(1, "Available", false).unwrap();
    station.connected = true;
    station.enqueue_unreported_statuses(Duration::ZERO).unwrap();
    assert_eq!(station.queue.len(), usize::from(sent));
    if sent {
      assert_eq!(station.queue[0].payload["connectorStatus"], "Available");
    }
  }
}

/// Starts with a fully acknowledged registration, including the controller.
pub(super) fn registered_station() -> Engine {
  registered_station_for(OcppVersion::V1_6)
}

/// Acknowledges every initial status for the selected version.
pub(super) fn registered_station_for(protocol: OcppVersion) -> Engine {
  let mut station = simulator_for_tests_with_protocol(protocol);
  station.connected = true;
  station.enqueue_all_status_notifications().unwrap();
  while let Some(call) = station.queue.pop_front() {
    station
      .apply_call_result_context(&call.context, &json!({}))
      .unwrap();
  }
  station
}

#[tokio::test]
async fn stop_confirmation_cannot_reorder_unacknowledged_changes() {
  for full in [false, true] {
    let mut station = registered_station();
    station
      .start_transaction(1, "driver".into(), false, None, true)
      .unwrap();
    station.queue.clear();
    station.set_v1_6_transaction_id(1, 1, 42).unwrap();
    station.stop_transaction(1, None, false, true).unwrap();
    let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
    station.try_send_next(&mut write).await.unwrap();
    let OcppFrame::Call { message_id, .. } = read_ocpp_frame(&mut peer).await
    else {
      panic!("expected a stop")
    };
    if full {
      station.config.outbound_queue_limit = 1;
      station.enqueue_heartbeat();
    }
    station.set_connector_status(1, "Faulted", true).unwrap();
    let then = "2024-01-01T00:00:00Z";
    station.latest_statuses.get_mut(&1).unwrap().timestamp = then.into();
    station
      .set_connector_status(2, "Unavailable", true)
      .unwrap();
    station.handle_call_result(&message_id, &json!({})).unwrap();
    if full {
      assert_eq!(station.queue.pop_front().unwrap().action, "Heartbeat");
    } else {
      station.try_send_next(&mut write).await.unwrap();
      let OcppFrame::Call { payload, .. } = read_ocpp_frame(&mut peer).await
      else {
        panic!("expected a status")
      };
      assert_eq!(payload["status"], "Faulted");
      station.handle_disconnect("lost status acknowledgment");
      station.connected = true;
      station.enqueue_unreported_statuses(Duration::ZERO).unwrap();
    }
    for (id, status) in [(1, "Faulted"), (2, "Unavailable")] {
      station.try_send_next(&mut write).await.unwrap();
      let OcppFrame::Call {
        message_id,
        payload,
        ..
      } = read_ocpp_frame(&mut peer).await
      else {
        panic!("expected a report")
      };
      assert_eq!(payload["connectorId"], id, "full={full}");
      assert_eq!(payload["status"], status);
      if id == 1 {
        assert_eq!(payload["timestamp"], then);
      }
      station.handle_call_result(&message_id, &json!({})).unwrap();
    }
    assert!(station.queue.is_empty());
    assert!(station.deferred_statuses.is_empty());
  }
}

#[test]
fn fresh_reports_do_not_move_a_transition_or_survive_a_fresh_boot() {
  use crate::ocpp::TriggerMessage_V1_6;
  let mut station = registered_station();
  station.set_connector_status(0, "Faulted", true).unwrap();
  let then = "2024-01-01T00:00:00Z";
  station.latest_statuses.get_mut(&0).unwrap().timestamp = then.into();
  station.set_connector_status(2, "Charging", true).unwrap();
  station
    .set_connector_status(1, "Unavailable", true)
    .unwrap();
  station.set_connector_status(2, "Occupied", true).unwrap();
  station
    .trigger_message_v1_6_standard(
      TriggerMessage_V1_6::StatusNotification,
      Some(0),
    )
    .unwrap();
  let triggered = station.queue.back().unwrap();
  assert!(triggered.triggered_by_csms);
  assert_ne!(triggered.payload["timestamp"], then);
  station.handle_disconnect("replay");
  station.connected = true;
  station.enqueue_unreported_statuses(Duration::ZERO).unwrap();
  assert_eq!(station.queue[0].payload["timestamp"], then);
  assert_eq!(station.queue[1].payload["connectorId"], 2);
  assert_eq!(station.queue[1].payload["status"], "Charging");
  station.handle_disconnect("fresh boot");
  station.connected = true;
  station.enqueue_all_status_notifications().unwrap();
  assert_ne!(station.queue[0].payload["timestamp"], then);
  assert_eq!(station.queue[1].payload["connectorId"], 1);
  assert_eq!(station.queue.len(), 3);
}

#[test]
fn acknowledging_an_older_status_does_not_lose_a_reversal() {
  let mut station = registered_station();
  station.set_connector_status(1, "Faulted", true).unwrap();
  let older = station.queue.pop_front().unwrap();
  station
    .set_connector_status(0, "Unavailable", true)
    .unwrap();
  station.set_connector_status(1, "Available", true).unwrap();
  station
    .apply_call_result_context(&older.context, &json!({}))
    .unwrap();
  station.handle_disconnect("reversal not sent");
  station.connected = true;
  station.enqueue_unreported_statuses(Duration::ZERO).unwrap();
  assert_eq!(station.queue[0].payload["connectorId"], 0);
  assert_eq!(station.queue[1].payload["connectorId"], 1);
  assert_eq!(station.queue[1].payload["status"], "Available");
  assert_eq!(station.queue.len(), 2);
}
