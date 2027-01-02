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
async fn boot_retry_bounds_follow_the_protocol_integer_range() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for (interval, valid) in [
      (i64::from(i32::MAX), true),
      (i64::from(i32::MAX) + 1, protocol == OcppVersion::V1_6),
    ] {
      let mut station = simulator_for_tests_with_protocol(protocol);
      station.connected = true;
      station.enqueue_boot_with_registration_state().unwrap();
      let (mut write, _rx, _tx, _read) = in_memory_ws_pair().await;
      station.try_send_next(&mut write).await.unwrap();
      let response = format!(
        r#"[3,"m1",{{"status":"Pending","interval":{interval},
          "currentTime":"2026-11-03T00:00:00Z"}}]"#
      );
      station.handle_ws_text(response, &mut write).await.unwrap();
      let (status, seconds) = if valid {
        (BootRegistrationStatus::Pending, 2_147_483_647)
      } else {
        (BootRegistrationStatus::Failed, 1)
      };
      assert_eq!(station.boot_registration_status, status);
      assert_eq!(
        station.boot_retry_remaining(),
        Some(Duration::from_secs(seconds))
      );
    }
  }
}

#[tokio::test(start_paused = true)]
async fn fractional_seconds_cannot_set_a_boot_interval() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for status in ["Accepted", "Pending", "Rejected"] {
      let mut station = simulator_for_tests_with_protocol(protocol);
      station.connected = true;
      station.enqueue_boot_with_registration_state().unwrap();
      let (mut write, _rx, _tx, _read) = in_memory_ws_pair().await;
      station.try_send_next(&mut write).await.unwrap();
      let response = format!(
        r#"[3,"m1",{{"status":"{status}","interval":1.9999999999999998,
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
  send_trigger(station, action, id, json!({"requestedMessage": requested}))
    .await
}

async fn send_trigger(
  station: &mut Engine,
  action: &str,
  id: &str,
  payload: Value,
) -> Value {
  let (mut write, _read, _server_write, mut server_read) =
    in_memory_ws_pair().await;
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

pub(super) async fn trigger_status_for(
  station: &mut Engine,
  action: &str,
  id: u16,
) {
  let payload = if station.config.protocol == OcppVersion::V1_6 {
    json!({"requestedMessage":"StatusNotification","connectorId":id})
  } else {
    json!({"requestedMessage":"StatusNotification",
           "evse":{"id":id,"connectorId":1}})
  };
  let response =
    send_trigger(station, action, &format!("live-{id}"), payload).await;
  assert_eq!(response["status"], "Accepted");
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
async fn boot_triggers_preserve_pending_remote_authorization() {
  for action in ["TriggerMessage", "ExtendedTriggerMessage"] {
    let mut station = registered_station_for(OcppVersion::V1_6);
    station
      .enqueue_remote_start_authorize_v1_6(1, "driver".into(), None)
      .unwrap();
    for id in ["queued", "in-flight"] {
      let response = trigger_boot(&mut station, action, id).await;
      assert_eq!(response["status"], "Rejected");
      assert!(station.post_boot_ocpp_requests_allowed());
      if id == "queued" {
        station.begin_call_write("auth".into());
      }
    }
    station
      .handle_call_result("auth", &json!({"idTagInfo":{"status":"Accepted"}}))
      .unwrap();
    assert_eq!(station.queue.len(), 1);
    assert_eq!(station.queue[0].action, "StartTransaction");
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
      let payload = sampled_payload(&station, &call);
      assert_eq!(payload["connectorId"], id);
      assert_eq!(payload["status"], expected);
      assert_schema_valid("schemas/1.6/StatusNotification.json", &payload);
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

/// Checks captured and live reports on the wire, with heartbeats as
/// markers for unrelated traffic.
async fn check_status_order(
  station: &mut Engine,
  reports: impl IntoIterator<Item = Option<(u16, &'static str, bool)>>,
) {
  let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
  let (target, field) = if station.config.protocol == OcppVersion::V1_6 {
    ("connectorId", "status")
  } else {
    ("evseId", "connectorStatus")
  };
  for report in reports {
    station.try_send_next(&mut write).await.unwrap();
    assert!(station.pending.is_some(), "expected a write for {report:?}");
    let OcppFrame::Call {
      action,
      payload,
      message_id,
      ..
    } = read_ocpp_frame(&mut peer).await
    else {
      panic!("expected a CALL");
    };
    let Some((id, expected, live)) = report else {
      assert_eq!(action, "Heartbeat");
      station
        .handle_call_result(
          &message_id,
          &json!({"currentTime":now_timestamp()}),
        )
        .unwrap();
      continue;
    };
    assert_eq!(action, "StatusNotification");
    assert_eq!(payload[target], id);
    assert_eq!(payload[field], expected);
    assert_eq!(
      station.pending.as_ref().unwrap().call.triggered_by_csms,
      live
    );
    station.handle_call_result(&message_id, &json!({})).unwrap();
  }
  assert!(station.queue.is_empty());
  assert!(station.waiting_status_triggers.is_empty());
  assert!(station.deferred_statuses.is_empty());
}

#[tokio::test]
async fn live_status_batches_preserve_changes_and_unrelated_call_order() {
  for (protocol, action) in TRIGGERS {
    let mut station = registered_station_for(protocol);
    let response =
      trigger(&mut station, action, "live", "StatusNotification").await;
    assert_eq!(response["status"], "Accepted");
    station.enqueue_heartbeat();
    let first = u16::from(protocol != OcppVersion::V1_6);
    station
      .set_connector_status(first, "Faulted", true)
      .unwrap();
    station
      .set_connector_status(first, "Unavailable", true)
      .unwrap();

    // Ready targets keep their places before the heartbeat. Only the
    // first target has to wait for both changes behind the heartbeat.
    let ready = (first + 1..=2).map(|id| Some((id, "Available", true)));
    check_status_order(
      &mut station,
      ready.chain([
        None,
        Some((first, "Faulted", false)),
        Some((first, "Unavailable", false)),
        Some((first, "Unavailable", true)),
      ]),
    )
    .await;
  }
}

#[tokio::test]
async fn a_busy_connector_cannot_delay_another_status_target() {
  for (protocol, action) in TRIGGERS {
    for (batch, slots, both_blocked) in [
      (false, 2, false),
      (false, 3, false),
      (false, 2, true),
      (true, 2, false),
      (true, 3, false),
      (true, 2, true),
    ] {
      let mut station = registered_station_for(protocol);
      let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
      let legacy = protocol == OcppVersion::V1_6;
      let controller = batch && legacy;
      station.config.outbound_queue_limit = slots + usize::from(controller);
      if batch {
        let response =
          trigger(&mut station, action, "all", "StatusNotification").await;
        assert_eq!(response["status"], "Accepted");
      } else {
        for id in [1, 2] {
          trigger_status_for(&mut station, action, id).await;
        }
      }
      // Replenishing connector 1's work must only delay its own sample.
      let target = if legacy { "connectorId" } else { "evseId" };
      let mut expected = Vec::new();
      if controller {
        expected.push((0, true));
      }
      if both_blocked {
        // Both targets must first yield their slots to captured reports.
        station.enqueue_status_notification(2).unwrap();
        expected.extend([(2, false), (1, false)]);
      }
      station.enqueue_status_notification(1).unwrap();
      expected.extend([(2, true), (1, false), (1, false), (1, true)]);
      for (id, live) in expected {
        station.try_send_next(&mut write).await.unwrap();
        let OcppFrame::Call {
          payload,
          message_id,
          ..
        } = read_ocpp_frame(&mut peer).await
        else {
          panic!("expected status");
        };
        assert_eq!(payload[target], id);
        assert_eq!(
          station.pending.as_ref().unwrap().call.triggered_by_csms,
          live
        );
        if id == 2 {
          station.enqueue_status_notification(1).unwrap();
        }
        station.handle_call_result(&message_id, &json!({})).unwrap();
      }
      assert!(station.queue.is_empty());
    }
  }
}

#[tokio::test]
async fn a_trigger_behind_its_own_change_keeps_its_place() {
  for (protocol, action) in TRIGGERS {
    for (slots, boot) in [(4, false), (8, false), (4, true), (8, true)] {
      let mut station = registered_station_for(protocol);
      station.config.outbound_queue_limit = slots;
      trigger_status_for(&mut station, action, 1).await;
      station.set_connector_status(2, "Faulted", true).unwrap();
      if boot {
        station.boot_registration_status =
          BootRegistrationStatus::AwaitingResponse;
        station
          .set_connector_status(1, "Unavailable", true)
          .unwrap();
      }
      trigger_status_for(&mut station, action, 2).await;
      let response = trigger(&mut station, action, "beat", "Heartbeat").await;
      assert_eq!(response["status"], "Accepted");
      if boot {
        station
          .apply_call_result_context(
            &PendingContext::Boot,
            &json!({"status":"Accepted"}),
          )
          .unwrap();
      } else {
        station
          .set_connector_status(1, "Unavailable", true)
          .unwrap();
      }

      // Only the first request would pass its own change. The second
      // must retain its position ahead of the heartbeat.
      let mut reports = vec![
        Some((2, "Faulted", false)),
        Some((2, "Faulted", true)),
        None,
        Some((1, "Unavailable", false)),
      ];
      if boot && protocol == OcppVersion::V1_6 {
        reports.push(Some((0, "Available", false)));
      }
      reports.push(Some((1, "Unavailable", true)));
      check_status_order(&mut station, reports).await;
    }
  }
}

#[tokio::test]
async fn boot_keeps_a_trigger_behind_an_intervening_status_report() {
  for (protocol, action) in TRIGGERS {
    for slots in [3, 8] {
      let mut station = registered_station_for(protocol);
      station.config.outbound_queue_limit = slots;
      station
        .start_transaction(2, "driver".into(), false, None, true)
        .unwrap();
      station.begin_call_write("start".into());
      station.set_connector_status(1, "Faulted", true).unwrap();
      station.enqueue_boot_with_registration_state().unwrap();
      let legacy = protocol == OcppVersion::V1_6;
      let response = if legacy {
        json!({"transactionId":42, "idTagInfo":{"status":"Accepted"}})
      } else {
        json!({"idTokenInfo":{"status":"Accepted"}})
      };
      station.handle_call_result("start", &response).unwrap();

      let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
      station.try_send_next(&mut write).await.unwrap();
      let OcppFrame::Call {
        message_id,
        action: boot,
        ..
      } = read_ocpp_frame(&mut peer).await
      else {
        panic!("expected a boot")
      };
      assert_eq!(boot, "BootNotification");
      trigger_status_for(&mut station, action, 2).await;
      let response = trigger(&mut station, action, "beat", "Heartbeat").await;
      assert_eq!(response["status"], "Accepted");
      station
        .handle_call_result(&message_id, &json!({"status":"Accepted"}))
        .unwrap();

      // The start is deferred, but it must precede the queued fault.
      // A trigger behind the fault already follows the start.
      let active = if legacy { "Charging" } else { "Occupied" };
      let mut reports = vec![
        Some((2, active, false)),
        Some((1, "Faulted", false)),
        Some((2, active, true)),
        None,
      ];
      if legacy {
        reports.push(Some((0, "Available", false)));
      }
      check_status_order(&mut station, reports).await;
    }
  }
}

#[tokio::test]
async fn live_status_follows_an_already_captured_sample_for_the_same_target() {
  use crate::ocpp::TriggerMessage_V2_X;

  for (refresh, starting) in [(false, false), (true, false), (false, true)] {
    let mut station = registered_station_for(OcppVersion::V2_1);
    station.config.outbound_queue_limit = 1;
    // A start can predate the request while its reply arrives later.
    let start = starting.then(|| {
      station
        .start_transaction(1, "driver".into(), false, None, true)
        .unwrap();
      station.queue.pop_front().unwrap()
    });
    if refresh {
      station.boot_registration_status =
        BootRegistrationStatus::AwaitingResponse;
    }
    station
      .trigger_message_v2_x(TriggerMessage_V2_X::StatusNotification, Some(1))
      .unwrap();
    if refresh {
      station
        .apply_call_result_context(
          &PendingContext::Boot,
          &json!({"status":"Accepted"}),
        )
        .unwrap();
    } else if let Some(start) = start {
      station
        .apply_call_result_context(
          &start.context,
          &json!({"idTokenInfo":{"status":"Accepted"}}),
        )
        .unwrap();
    } else {
      station.enqueue_status_notification(1).unwrap();
    }
    let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
    let mut sampled = Vec::new();
    while !station.queue.is_empty() {
      station.try_send_next(&mut write).await.unwrap();
      let OcppFrame::Call {
        payload,
        message_id,
        ..
      } = read_ocpp_frame(&mut peer).await
      else {
        panic!("expected status");
      };
      if payload["evseId"] == 1 {
        sampled.push(station.pending.as_ref().unwrap().call.triggered_by_csms);
      }
      station.handle_call_result(&message_id, &json!({})).unwrap();
    }
    assert_eq!(sampled, [false, true], "refresh={refresh} start={starting}");
  }
}

#[test]
fn yielding_status_triggers_preserves_interleaved_meter_requests() {
  use crate::ocpp::TriggerMessage_V1_6::{MeterValues, StatusNotification};

  let (mut station, mut diagnostics) =
    simulator_for_tests_with_protocol_and_ui(OcppVersion::V1_6);
  station.connected = true;
  for id in [2, 1] {
    for request in [StatusNotification, MeterValues] {
      station
        .trigger_message_v1_6_standard(request, Some(id))
        .unwrap();
    }
  }
  for id in [1, 2] {
    station
      .start_transaction(id, "driver".into(), false, None, true)
      .unwrap();
  }
  // Both types of trigger must wait. Only the status requests yield
  // their slots, in their original order.
  let (_, next) = station.take_next_call().unwrap();
  assert!(matches!(
    next.context,
    PendingContext::StartTxV1_6 { connector: 1, .. }
  ));
  station.emit_snapshot();
  let Diagnostic::Snapshot(_, work) =
    std::iter::from_fn(|| diagnostics.try_recv().ok())
      .last()
      .unwrap()
  else {
    panic!("expected a snapshot");
  };
  assert_eq!(work.deferred_statuses, 2);
  assert_eq!(work.queue_depth, 3);
  for id in [2, 1] {
    assert!(matches!(
      station.queue.pop_front().unwrap().context,
      PendingContext::TriggeredMeterValues { connector } if connector == id
    ));
    let &(order, target) = station.waiting_status_triggers.front().unwrap();
    assert_eq!(target, id);
    assert_eq!(station.waiting_status_triggers.take_for(id), Some(order));
  }
}

#[test]
fn replacing_a_deferred_refresh_changes_the_terminal_work_summary() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let (mut station, mut diagnostics) =
      simulator_for_tests_with_protocol_and_ui(protocol);
    station.connected = true;
    station.config.outbound_queue_limit = 1;
    station.enqueue_all_status_notifications().unwrap();
    let mut next_work = || {
      loop {
        if let Diagnostic::RuntimeState(work) = diagnostics.try_recv().unwrap()
        {
          break work;
        }
      }
    };
    let initial = next_work();
    // Connector 2 is waiting for the only slot in every protocol.
    station.set_connector_status(2, "Faulted", true).unwrap();
    let replaced = next_work();
    assert_eq!(initial.queue_depth, 1);
    assert_eq!(replaced.queue_depth, 1);
    assert_eq!(initial.deferred_statuses, replaced.deferred_statuses);
    assert_ne!(initial, replaced);
    station.emit_diagnostic_work();
    assert_eq!(next_work(), replaced);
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
async fn disconnect_preserves_the_sample_a_trigger_passed() {
  for protocol in v2_x_protocols() {
    let mut simulator = triggered_update_ahead_of_sample(protocol).await;
    let mut sample = simulator.queue[0].payload.clone();
    sample["offline"] = true.into();
    simulator.handle_disconnect("Disconnected.");
    simulator.connected = true;
    simulator.boot_registration_status = BootRegistrationStatus::Accepted;
    simulator.admit_waiting_calls();
    simulator
      .send_meter_value(1, Measurand::EnergyActiveImportRegister, true)
      .unwrap();
    assert_eq!(simulator.queue[0].payload, sample);
    assert_eq!(simulator.queue[1].payload["seqNo"], 4);
  }
}

#[tokio::test]
async fn replaying_a_remote_start_cannot_reuse_a_triggered_sequence() {
  for protocol in v2_x_protocols() {
    let (mut write, _read, _server_write, mut server_read) =
      in_memory_ws_pair().await;
    let mut station = triggered_update_ahead_of_sample(protocol).await;
    let id = station.pending.as_ref().unwrap().message_id.clone();
    station.handle_call_result(&id, &json!({})).unwrap();

    // The credential is sent first without taking the sample's number.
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
    assert_eq!(replay.call.payload["seqNo"], 4);
    station.stop_transaction(1, None, false, true).unwrap();
    assert_eq!(station.queue[0].payload["eventType"], "Updated");
    assert_eq!(station.queue[0].payload["offline"], true);
    assert_eq!(station.queue[0].payload["seqNo"], 2);
    assert_eq!(station.queue[1].payload["eventType"], "Ended");
    assert_eq!(station.queue[1].payload["seqNo"], 5);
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
fn only_2_0_1_replays_an_unacknowledged_return_to_the_same_value() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for acknowledge_first in [false, true] {
      let mut station = registered_station_for(protocol);
      station.set_connector_status(1, "Available", true).unwrap();
      station.begin_call_write("earlier".into());
      for acknowledge in [acknowledge_first, !acknowledge_first] {
        if acknowledge {
          station.handle_call_result("earlier", &json!({})).unwrap();
        } else {
          station.set_connector_status(1, "Faulted", true).unwrap();
          station.set_connector_status(1, "Available", true).unwrap();
        }
      }
      let repair = "2026-01-01T00:00:00Z";
      station.latest_statuses.get_mut(&1).unwrap().timestamp = repair.into();
      station.handle_disconnect("repair not written");
      station.connected = true;
      station.disconnected_at = None;
      station.enqueue_unreported_statuses(Duration::ZERO).unwrap();
      // If the earlier report was already confirmed, both subsequent
      // changes stayed unsent and the CSMS still knows the current value.
      if protocol == OcppVersion::V2_0_1 && !acknowledge_first {
        assert_eq!(station.queue.len(), 1);
        assert_eq!(station.queue[0].payload["connectorStatus"], "Available");
        assert_eq!(station.queue[0].payload["timestamp"], repair);
        station.begin_call_write("repair".into());
        station.handle_call_result("repair", &json!({})).unwrap();
        station.handle_disconnect("repair confirmed");
        station.connected = true;
        station.disconnected_at = None;
        station.enqueue_unreported_statuses(Duration::ZERO).unwrap();
      }
      assert!(station.queue.is_empty(), "{protocol:?}");
    }
  }
}

#[test]
fn an_unsent_start_cannot_leave_the_baseline_ahead_of_the_restored_release() {
  let mut station = registered_station_for(OcppVersion::V2_0_1);
  station.resize_connectors(1);
  station.reserve_connector(1, 42).unwrap();
  station.begin_call_write("reserved".into());
  station.handle_call_result("reserved", &json!({})).unwrap();
  station.cancel_reservation(42).unwrap();
  let release = station.queue[0].payload.clone();
  station
    .start_transaction(1, "driver".into(), false, None, true)
    .unwrap();
  // Registration selects the provisional occupancy before disconnect
  // rolls it back. The original release now covers the baseline again.
  station.enqueue_all_status_notifications().unwrap();
  station.handle_disconnect("unsent start");
  station.connected = true;
  station.disconnected_at = None;
  station.enqueue_unreported_statuses(Duration::ZERO).unwrap();
  assert_eq!(station.queue[0].payload, release);
  station.begin_call_write("release".into());
  station.handle_call_result("release", &json!({})).unwrap();
  station.handle_disconnect("release confirmed");
  station.connected = true;
  station.disconnected_at = None;
  station.enqueue_unreported_statuses(Duration::ZERO).unwrap();
  assert!(station.queue.is_empty());
}

#[test]
fn rollback_checks_which_occurrence_was_acknowledged_after_boot() {
  let mut station = registered_station();
  station.resize_connectors(1);
  station.set_connector_status(1, "Preparing", true).unwrap();
  station.begin_call_write("plug".into());
  station.handle_call_result("plug", &json!({})).unwrap();
  for status in ["Available", "Preparing", "Available"] {
    station.set_connector_status(1, status, true).unwrap();
  }
  let unplug = "2026-01-01T00:00:00Z";
  station.latest_statuses.get_mut(&1).unwrap().timestamp = unplug.into();
  station
    .start_transaction(1, "driver".into(), false, None, true)
    .unwrap();
  station.stop_transaction(1, None, false, true).unwrap();
  station.enqueue_all_status_notifications().unwrap();
  station.begin_call_write("first unplug".into());
  station
    .handle_call_result("first unplug", &json!({}))
    .unwrap();

  // Both requests unwind. Confirming the first Available after boot
  // cannot cover the second, even though the wire values are identical.
  station.handle_disconnect("unsent start and stop");
  station.connected = true;
  station.disconnected_at = None;
  station.enqueue_unreported_statuses(Duration::ZERO).unwrap();
  assert_eq!(station.queue.len(), 2);
  assert_eq!(station.queue[0].payload["connectorId"], 1);
  assert_eq!(station.queue[0].payload["status"], "Available");
  assert_eq!(station.queue[0].payload["timestamp"], unplug);
  assert_eq!(station.queue[1].payload["connectorId"], 0);
}

#[test]
fn rollback_cannot_restore_history_before_an_intervening_repair() {
  use crate::ConnectorCondition::{Faulted, Normal};
  use crate::simulator::connector::ConnectorChange;

  let mut station = registered_station_for(OcppVersion::V2_0_1);
  station.resize_connectors(1);
  station.set_connector_status(1, "Preparing", true).unwrap();
  station.begin_call_write("plug".into());
  station.handle_call_result("plug", &json!({})).unwrap();
  station.set_connector_status(1, "Available", true).unwrap();
  station
    .start_transaction(1, "driver".into(), false, None, true)
    .unwrap();
  for condition in [Faulted, Normal] {
    station
      .change_connector(1, ConnectorChange::Condition(condition), true)
      .unwrap();
  }
  // Registration selected the repair, a later occurrence than the start.
  station.enqueue_all_status_notifications().unwrap();
  station.begin_call_write("unplug".into());
  station.handle_call_result("unplug", &json!({})).unwrap();
  station.handle_disconnect("unsent start");
  station.connected = true;
  station.disconnected_at = None;
  station.enqueue_unreported_statuses(Duration::ZERO).unwrap();
  assert_eq!(station.queue[0].payload["connectorStatus"], "Available");
  station.begin_call_write("restored".into());
  station.handle_call_result("restored", &json!({})).unwrap();
  station.handle_disconnect("confirmed");
  station.connected = true;
  station.disconnected_at = None;
  station.enqueue_unreported_statuses(Duration::ZERO).unwrap();
  assert!(station.queue.is_empty());
}

#[test]
fn offline_changes_become_fixed_at_admission_even_after_a_release() {
  for limit in [1, 2] {
    let mut station = registered_station_for(OcppVersion::V2_0_1);
    station.reserve_connector(1, 42).unwrap();
    station.begin_call_write("reserved".into());
    station.handle_call_result("reserved", &json!({})).unwrap();
    station.cancel_reservation(42).unwrap();
    station.handle_disconnect("unsent release");
    station.set_connector_status(2, "Faulted", false).unwrap();
    station.set_connector_status(1, "Preparing", false).unwrap();

    station.config.outbound_queue_limit = limit;
    station.connected = true;
    station.disconnected_at = None;
    station.enqueue_unreported_statuses(Duration::ZERO).unwrap();
    station.begin_call_write("release".into());
    station.enqueue_deferred_status_notifications();
    // EVSE 2 occupies the first slot. With only one slot the offline
    // occupancy is still deferred and the outage can replace it.
    station
      .change_availability_v2_x(&json!({
        "evse": {"id": 1, "connectorId": 1},
        "operationalStatus": "Inoperative"
      }))
      .unwrap();
    station.handle_call_result("release", &json!({})).unwrap();
    for status in ["Faulted", "Occupied", "Unavailable"] {
      if status == "Occupied" && limit == 1 {
        continue;
      }
      station.enqueue_deferred_status_notifications();
      assert_eq!(station.queue[0].payload["connectorStatus"], status);
      station.begin_call_write(status.into());
      station.handle_call_result(status, &json!({})).unwrap();
    }
    assert!(station.deferred_statuses.is_empty());
    assert!(station.queue.is_empty());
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
fn deferred_statuses_keep_every_wire_change_in_order() {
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
    let first = if protocol == OcppVersion::V1_6 {
      "Preparing"
    } else {
      "Occupied"
    };
    for (id, status) in [(1, first), (2, "Faulted"), (1, "Unavailable")] {
      station.enqueue_deferred_status_notifications();
      let report = station.queue.pop_front().unwrap();
      assert_eq!(report.payload[target], id);
      assert_eq!(report.payload[field], status);
    }
    assert!(station.deferred_statuses.is_empty());
  }
}

#[test]
fn registration_replaces_only_refreshes_and_keeps_wire_changes() {
  for protocol in v2_x_protocols() {
    let mut station = registered_station_for(protocol);
    station.enqueue_all_status_notifications().unwrap();
    station.set_connector_status(1, "Faulted", true).unwrap();
    station.boot_registration_status = BootRegistrationStatus::Pending;
    station.set_connector_status(1, "Available", true).unwrap();
    for status in ["Preparing", "Charging", "Available"] {
      station.set_connector_status(2, status, true).unwrap();
    }
    station.enqueue_deferred_status_notifications();
    assert_eq!(station.queue.len(), 3);
    station
      .apply_call_result_context(
        &PendingContext::Boot,
        &json!({"status":"Accepted"}),
      )
      .unwrap();

    // The two old boot reports expire. Preparing and Charging describe
    // the same occupancy. The final transitions also cover the new boot.
    for (id, status) in [
      (1, "Faulted"),
      (1, "Available"),
      (2, "Occupied"),
      (2, "Available"),
    ] {
      let report = station.queue.pop_front().unwrap();
      assert_eq!(report.payload["evseId"], id);
      assert_eq!(report.payload["connectorStatus"], status);
    }
    assert!(station.queue.is_empty());
    assert!(station.deferred_statuses.is_empty());
  }
}

#[test]
fn controller_outages_keep_reservation_changes_during_registration() {
  let mut station = registered_station();
  station.boot_registration_status = BootRegistrationStatus::Pending;
  assert_eq!(
    station.reserve_connector(1, 42).unwrap(),
    ResponseStatus::Accepted
  );
  station.set_connector_status(0, "Faulted", true).unwrap();
  station.set_connector_status(0, "Available", true).unwrap();
  assert_eq!(
    station.reserve_connector(1, 43).unwrap(),
    ResponseStatus::Accepted
  );
  assert!(station.queue.is_empty());
  station
    .apply_call_result_context(
      &PendingContext::Boot,
      &json!({"status":"Accepted"}),
    )
    .unwrap();
  for (id, status) in [
    (1, "Reserved"),
    (0, "Faulted"),
    (1, "Available"),
    (0, "Available"),
    (1, "Reserved"),
    (2, "Available"),
  ] {
    let report = station.queue.pop_front().unwrap();
    assert_eq!(report.payload["connectorId"], id);
    assert_eq!(report.payload["status"], status);
  }
  assert!(station.queue.is_empty());
}

#[test]
fn required_availability_transitions_survive_a_full_queue() {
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
    for (connector, expected) in ["Unavailable", "Available"]
      .into_iter()
      .flat_map(|value| (first..=2).map(move |id| (id, value)))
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

/// Samples a status during registration and leaves its reply outstanding.
async fn sample_pending_status(station: &mut Engine, expected: &str) -> String {
  let payload = json!({"requestedMessage":"StatusNotification",
                       "evse":{"id":1,"connectorId":1}});
  let id = uuid::Uuid::new_v4().to_string();
  let reply = send_trigger(station, "TriggerMessage", &id, payload).await;
  assert_eq!(reply["status"], "Accepted");
  let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
  station.try_send_next(&mut write).await.unwrap();
  let OcppFrame::Call {
    message_id,
    payload,
    ..
  } = read_ocpp_frame(&mut peer).await
  else {
    panic!("expected triggered status");
  };
  assert_eq!(payload["connectorStatus"], expected);
  message_id
}

/// Accepts registration but loses the connection before sending the start.
fn interrupt_registered_start(station: &mut Engine) {
  station
    .apply_call_result_context(
      &PendingContext::Boot,
      &json!({"status":"Accepted"}),
    )
    .unwrap();
  station.handle_disconnect("lost before start");
  station.connected = true;
  station.disconnected_at = None;
  station.reconcile_reconnected_statuses();
  station.enqueue_unreported_statuses(Duration::ZERO).unwrap();
  assert!(station.deferred_statuses.is_empty());
}

#[tokio::test]
async fn a_withdrawn_live_occupancy_needs_its_own_correction_after_release() {
  let mut station = registered_station_for(OcppVersion::V2_1);
  station.reserve_connector(1, 42).unwrap();
  station.begin_call_write("reserved".into());
  station.handle_call_result("reserved", &json!({})).unwrap();
  station.cancel_reservation(42).unwrap();
  station.begin_call_write("release".into());
  station
    .start_transaction(1, "driver".into(), false, None, true)
    .unwrap();
  station.handle_call_result("release", &json!({})).unwrap();

  // Registration allows a live sample before the start reaches the wire.
  station.boot_registration_status = BootRegistrationStatus::Pending;
  let occupied = sample_pending_status(&mut station, "Occupied").await;
  station.handle_call_result(&occupied, &json!({})).unwrap();
  interrupt_registered_start(&mut station);
  station
    .set_connector_status(1, "Unavailable", true)
    .unwrap();
  check_status_order(
    &mut station,
    [
      Some((1, "Available", false)),
      Some((1, "Unavailable", false)),
    ],
  )
  .await;
}

#[tokio::test]
async fn a_live_fault_preserves_an_earlier_match_until_start_resolution() {
  use crate::ConnectorPhase::SuspendedEv;
  use crate::simulator::connector::ConnectorChange;

  for established in [false, true] {
    let mut station = registered_station_for(OcppVersion::V2_1);
    station.set_connector_status(1, "Occupied", true).unwrap();
    station.set_connector_status(1, "Available", true).unwrap();
    station
      .start_transaction(1, "driver".into(), false, None, true)
      .unwrap();
    station.begin_call_write("history".into());
    station.handle_call_result("history", &json!({})).unwrap();

    station.boot_registration_status = BootRegistrationStatus::Pending;
    station.set_connector_status(1, "Faulted", true).unwrap();
    let fault = sample_pending_status(&mut station, "Faulted").await;
    station
      .handle_call_error(&fault, "GenericError", "")
      .unwrap();
    // Only a later physical input can establish the earlier occupancy.
    if established {
      station
        .change_connector(1, ConnectorChange::Phase(SuspendedEv), true)
        .unwrap();
    }
    interrupt_registered_start(&mut station);
    if !established {
      let report = station.queue.pop_front().unwrap();
      assert_eq!(report.payload["connectorStatus"], "Faulted");
    }
    assert!(station.queue.is_empty());
  }
}

#[tokio::test]
async fn a_newer_confirmation_supersedes_a_provisional_sample() {
  for confirm_first in [false, true] {
    let mut station = registered_station_for(OcppVersion::V2_1);
    station
      .start_transaction(1, "driver".into(), false, None, true)
      .unwrap();
    station.boot_registration_status = BootRegistrationStatus::Pending;
    let occupied = sample_pending_status(&mut station, "Occupied").await;
    station.handle_call_result(&occupied, &json!({})).unwrap();
    station.set_connector_status(1, "Faulted", true).unwrap();
    let fault = sample_pending_status(&mut station, "Faulted").await;
    for confirm in [confirm_first, !confirm_first] {
      if confirm {
        station.handle_call_result(&fault, &json!({})).unwrap();
      } else {
        station.set_connector_status(1, "Occupied", true).unwrap();
      }
    }
    interrupt_registered_start(&mut station);
    assert!(station.queue.is_empty());
  }
}

#[tokio::test]
async fn a_new_sample_can_confirm_an_independent_occupancy() {
  for confirm_replacement in [false, true] {
    let mut station = registered_station_for(OcppVersion::V2_1);
    station
      .start_transaction(1, "driver".into(), false, None, true)
      .unwrap();
    station.boot_registration_status = BootRegistrationStatus::Pending;
    let first = sample_pending_status(&mut station, "Occupied").await;
    station
      .handle_call_error(&first, "GenericError", "")
      .unwrap();
    for phase in ["Available", "Preparing"] {
      station.set_connector_status(1, phase, true).unwrap();
    }
    // Both samples said Occupied, but only the first depended on the start.
    let second = sample_pending_status(&mut station, "Occupied").await;
    station.set_connector_status(1, "Faulted", true).unwrap();
    if confirm_replacement {
      station.handle_call_result(&second, &json!({})).unwrap();
    } else {
      station
        .handle_call_error(&second, "GenericError", "")
        .unwrap();
    }
    interrupt_registered_start(&mut station);
    if !confirm_replacement {
      let report = station.queue.pop_front().unwrap();
      assert_eq!(report.payload["connectorStatus"], "Faulted");
    }
    assert!(station.queue.is_empty());
  }
}

#[tokio::test]
async fn a_pending_trigger_can_expose_a_start_before_its_rollback() {
  let replug = &["Available", "Preparing"][..];
  for (before, after, correction) in [
    (&[][..], &[][..], Some("Available")),
    (&[], &["Faulted"], Some("Faulted")),
    (&[], &["SuspendedEV", "Faulted"], None),
    (&[], &["Available", "Preparing", "Faulted"], None),
    (replug, &["Faulted"], None),
  ] {
    let mut station = registered_station_for(OcppVersion::V2_1);
    station
      .start_transaction(1, "driver".into(), false, None, true)
      .unwrap();
    station.boot_registration_status = BootRegistrationStatus::Pending;
    for status in before {
      station.set_connector_status(1, status, true).unwrap();
    }
    let message_id = sample_pending_status(&mut station, "Occupied").await;
    station.handle_call_result(&message_id, &json!({})).unwrap();
    for status in after {
      station.set_connector_status(1, status, true).unwrap();
    }
    interrupt_registered_start(&mut station);
    if let Some(expected) = correction {
      let report = station.queue.pop_front().unwrap();
      assert_eq!(report.payload["connectorStatus"], expected);
    }
    assert!(station.queue.is_empty(), "{before:?} then {after:?}");
  }
}

#[test]
fn a_repeat_of_the_same_wire_value_keeps_the_confirmation() {
  let mut station = registered_station_for(OcppVersion::V2_1);
  station.set_connector_status(1, "Preparing", true).unwrap();
  station.begin_call_write("occupied".into());
  station.handle_call_result("occupied", &json!({})).unwrap();

  // Finishing and Preparing are both Occupied on the wire. The second
  // report is already historical when sent, then the EV reconnects.
  station.set_connector_status(1, "Finishing", true).unwrap();
  station.set_connector_status(1, "Available", true).unwrap();
  station.begin_call_write("repeat".into());
  station.set_connector_status(1, "Preparing", true).unwrap();
  station.handle_disconnect("lost repeated report");
  station.set_connector_status(1, "Faulted", false).unwrap();
  station.connected = true;
  station.disconnected_at = None;
  station.reconcile_reconnected_statuses();
  station.enqueue_unreported_statuses(Duration::ZERO).unwrap();
  assert!(station.queue.is_empty());
}

#[test]
fn a_settled_correction_cannot_replay_unrelated_offline_changes() {
  for acknowledge_first in [false, true] {
    let mut station = registered_station_for(OcppVersion::V2_1);
    station.set_connector_status(1, "Occupied", true).unwrap();
    station.set_connector_status(1, "Available", true).unwrap();
    station.begin_call_write("history".into());
    // Physical occupancy and confirmation can arrive in either order.
    for acknowledge in [acknowledge_first, !acknowledge_first] {
      if acknowledge {
        station.handle_call_result("history", &json!({})).unwrap();
      } else {
        station.set_connector_status(1, "Preparing", true).unwrap();
      }
    }
    station.handle_disconnect("discard queued changes");
    station.set_connector_status(1, "Available", false).unwrap();
    station.connected = true;
    station.disconnected_at = None;
    station.enqueue_unreported_statuses(Duration::ZERO).unwrap();
    assert!(station.queue.is_empty());

    // Rolling back a later start cannot revive the old exposure either.
    station
      .start_transaction(1, "retry".into(), false, None, true)
      .unwrap();
    station.handle_disconnect("discard unsent start");
    station.connected = true;
    station.disconnected_at = None;
    station.enqueue_unreported_statuses(Duration::ZERO).unwrap();
    assert!(station.queue.is_empty());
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
    assert_eq!(station.queue.len(), 2 * usize::from(sent));
    if sent {
      let event = &station.queue[0].payload;
      assert_eq!(event["transactionInfo"]["chargingState"], "Idle");
      assert_eq!(event["offline"], true);
      assert_eq!(station.queue[1].payload["connectorStatus"], "Available");
    }
  }
}

/// Starts with a fully acknowledged registration, including the controller.
pub(super) fn registered_station() -> Engine {
  registered_station_for(OcppVersion::V1_6)
}

/// Starts a registered station for the selected version.
pub(super) fn registered_station_for(protocol: OcppVersion) -> Engine {
  let mut station = simulator_for_tests_with_protocol(protocol);
  register_station(&mut station);
  station
}

/// Completes registration and acknowledges every initial status.
pub(super) fn register_station(station: &mut Engine) {
  accept_registration(station);
  while !station.queue.is_empty() {
    station.begin_call_write("initial".into());
    station.handle_call_result("initial", &json!({})).unwrap();
  }
}

/// Accepts registration and leaves the initial reports outstanding.
pub(super) fn accept_registration(station: &mut Engine) {
  station.begin_session().unwrap();
  station.begin_call_write("registration".into());
  station
    .handle_call_result(
      "registration",
      &json!({
        "status":"Accepted", "interval":0, "currentTime":now_timestamp()
      }),
    )
    .unwrap();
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
    // Make a replay from current state distinguishable from the report
    // already captured while the queue was full.
    let original = station.latest_statuses[&1].timestamp.clone();
    let replay = "2024-01-01T00:00:00Z";
    station.latest_statuses.get_mut(&1).unwrap().timestamp = replay.into();
    station
      .set_connector_status(2, "Unavailable", true)
      .unwrap();
    station.handle_call_result(&message_id, &json!({})).unwrap();
    if full {
      assert_eq!(station.queue.pop_front().unwrap().action, "Heartbeat");
    }
    station.try_send_next(&mut write).await.unwrap();
    let OcppFrame::Call {
      message_id,
      payload,
      ..
    } = read_ocpp_frame(&mut peer).await
    else {
      panic!("expected the confirmed stop")
    };
    assert_eq!(payload["status"], "Finishing");
    station.handle_call_result(&message_id, &json!({})).unwrap();
    if !full {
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
        assert_eq!(payload["timestamp"], if full { &original } else { replay });
      }
      station.handle_call_result(&message_id, &json!({})).unwrap();
    }
    assert!(station.queue.is_empty());
    assert!(station.deferred_statuses.is_empty());
  }
}

#[test]
fn automatic_reports_distinguish_an_unreported_change_from_a_repeat() {
  for protocol in v2_x_protocols() {
    for (full, reconnect) in [(false, false), (true, false), (true, true)] {
      let mut station = registered_station_for(protocol);
      station
        .start_transaction(1, "driver".into(), false, None, true)
        .unwrap();
      let start = station.queue.pop_front().unwrap();
      // The local change precedes its first report. A boot queued before
      // the reply must preserve that change, including its original time.
      let then = "2024-01-01T00:00:00Z";
      let replay = "2025-01-01T00:00:00Z";
      station.latest_statuses.get_mut(&1).unwrap().timestamp = replay.into();
      let tx = station.transaction_mut(1, 1).unwrap();
      tx.start_status.as_mut().unwrap().change.report.timestamp = then.into();
      station.boot_registration_status =
        BootRegistrationStatus::AwaitingResponse;
      station
        .apply_call_result_context(
          &start.context,
          &json!({"idTokenInfo":{"status":"Accepted"}}),
        )
        .unwrap();
      station
        .apply_call_result_context(
          &PendingContext::Boot,
          &json!({"status":"Accepted"}),
        )
        .unwrap();
      let occupied = station.queue.pop_front().unwrap();
      assert_eq!(occupied.payload["timestamp"], then);
      assert_eq!(occupied.payload["connectorStatus"], "Occupied");
      station
        .apply_call_result_context(&occupied.context, &json!({}))
        .unwrap();
      let other = station.queue.pop_front().unwrap();
      assert_eq!(other.payload["evseId"], 2);
      station
        .apply_call_result_context(&other.context, &json!({}))
        .unwrap();
      assert!(station.queue.is_empty());
      if reconnect {
        station.handle_disconnect("resume registration");
        station.connected = true;
        station.enqueue_unreported_statuses(Duration::ZERO).unwrap();
        assert!(station.queue.is_empty());
      }
      station.stop_transaction(1, None, false, true).unwrap();
      let stop = station.queue.pop_front().unwrap();
      if full {
        station.config.outbound_queue_limit = 1;
        station.enqueue_heartbeat();
      }
      station
        .apply_call_result_context(&stop.context, &json!({}))
        .unwrap();
      if full {
        assert_eq!(station.queue.pop_front().unwrap().action, "Heartbeat");
        station.enqueue_deferred_status_notifications();
      }
      let report = station.queue.pop_front().unwrap();
      assert_eq!(report.payload["connectorStatus"], "Occupied");
      assert_ne!(report.payload["timestamp"], then);
      assert_ne!(report.payload["timestamp"], replay);
      assert_eq!(station.latest_statuses[&1].timestamp, replay);
    }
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
  assert_ne!(sampled_payload(&station, triggered)["timestamp"], then);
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

  // A short reconnect must replay the interrupted baseline without
  // resurrecting timestamps or ordering from the previous registration.
  let baseline = station.queue[0].payload["timestamp"].clone();
  station.handle_disconnect("interrupted fresh boot");
  station.connected = true;
  station.enqueue_unreported_statuses(Duration::ZERO).unwrap();
  assert_eq!(station.queue[0].payload["timestamp"], baseline);
  for (id, call) in station.queue.iter().enumerate() {
    assert_eq!(call.payload["connectorId"], id);
  }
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
