use std::time::Duration;
use tokio::time::Instant;

use serde_json::json;

use super::*;
use crate::simulator::types::{Authorization, StopState};

fn apply_test_limit(station: &mut Engine, limit: Option<f64>) {
  let status = if let Some(limit) = limit {
    station
      .apply_set_charging_profile(
        1,
        &json!({
          "chargingSchedulePeriod": [{"limit": limit}]
        }),
      )
      .unwrap()
  } else {
    station.clear_charging_profiles_matching(Some(1), |_| true)
  };
  assert_eq!(status, ResponseStatus::Accepted);
}

#[test]
fn local_start_logs_redacted_id_token() {
  let (mut simulator, mut ui_rx) =
    simulator_for_tests_with_protocol_and_ui(OcppVersion::V1_6);

  simulator
    .start_transaction(1, "SECRET-TOKEN".to_string(), false, None, false)
    .expect("start should succeed");

  let messages = drain_log_messages(&mut ui_rx);
  assert!(
    messages
      .iter()
      .all(|message| !message.contains("SECRET-TOKEN")),
    "ID token appeared in logs: {messages:?}"
  );
  assert!(
    messages
      .iter()
      .any(|message| message.contains("<redacted>")),
    "redacted marker missing from logs: {messages:?}"
  );
}

#[test]
fn authorize_result_logs_redacted_id_token() {
  let (mut simulator, mut ui_rx) =
    simulator_for_tests_with_protocol_and_ui(OcppVersion::V1_6);
  simulator
    .enqueue_authorize("SECRET-TOKEN".to_string())
    .expect("authorize should validate");
  let authorize_call = simulator.queue.pop_front().expect("queued authorize");
  simulator.pending = Some(PendingCall {
    message_id: "auth-ack".to_string(),
    sent_at: Instant::now(),
    call: authorize_call,
  });

  simulator
    .handle_call_result(
      "auth-ack",
      &json!({
        "idTagInfo": { "status": "Accepted" }
      }),
    )
    .expect("authorization acknowledgement should apply");

  let messages = drain_log_messages(&mut ui_rx);
  assert!(
    messages
      .iter()
      .all(|message| !message.contains("SECRET-TOKEN")),
    "ID token appeared in logs: {messages:?}"
  );
  assert!(
    messages
      .iter()
      .any(|message| message.contains("<redacted>")),
    "redacted marker missing from logs: {messages:?}"
  );
}

#[test]
fn start_rollback_preserves_explicit_connector_status() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    station.set_connector_status(1, "Preparing", false).unwrap();
    for connector in 1..=2 {
      station
        .start_transaction(connector, "driver".into(), false, None, true)
        .unwrap();
    }
    station
      .set_connector_status(2, "Unavailable", false)
      .unwrap();
    station.handle_disconnect("unsent starts");
    assert_eq!(station.connectors[&1].status(), ConnectorStatus::Preparing);
    assert_eq!(
      station.connectors[&2].status(),
      ConnectorStatus::Unavailable
    );

    station
      .start_transaction(1, "driver".into(), false, None, true)
      .unwrap();
    station.pending = Some(PendingCall {
      message_id: "start".into(),
      sent_at: Instant::now(),
      call: station.queue.pop_front().unwrap(),
    });
    station.set_connector_status(1, "Faulted", true).unwrap();
    station.stop_transaction(1, None, false, true).unwrap();
    station.reject_response("start");
    assert!(station.connectors[&1].transaction.is_none());
    assert_status_history(&station, &[ConnectorStatus::Faulted; 2]);
    assert!(station.validate_start_connector(1).is_err());
  }
}

#[test]
fn canceling_a_start_preserves_both_established_indications() {
  use ConnectorStatus::{Charging, Faulted, Finishing};

  let mut station = super::boot::registered_station();
  station
    .start_transaction(1, "driver".into(), false, None, true)
    .unwrap();
  station.begin_call_write("start".into());
  // The independent phases preserve Charging and Finishing on the wire
  // even though cancellation withdraws both transaction calls.
  station.set_connector_status(1, "Occupied", true).unwrap();
  station.stop_transaction(1, None, false, true).unwrap();
  station.set_connector_status(1, "Finishing", true).unwrap();
  let tx = station.transaction_mut(1, 1).unwrap();
  let start = "2024-01-01T00:00:00Z";
  let stop = "2024-01-01T00:00:01Z";
  tx.start_status.as_mut().unwrap().change.report.timestamp = start.into();
  tx.stop_status.as_mut().unwrap().change.report.timestamp = stop.into();
  station.set_connector_status(1, "Faulted", true).unwrap();
  station.reject_response("start");
  assert!(station.connectors[&1].transaction.is_none());
  assert_status_history(
    &station,
    &[Charging, Charging, Finishing, Finishing, Faulted],
  );
  assert_eq!(station.queue[0].payload["timestamp"], start);
  assert_eq!(station.queue[2].payload["timestamp"], stop);
}

#[test]
fn a_later_return_to_the_same_phase_cannot_validate_a_failed_call() {
  use ConnectorStatus::{Available, Charging, Finishing, SuspendedEvse};

  let mut station = super::boot::registered_station();
  station
    .start_transaction(1, "driver".into(), false, None, true)
    .unwrap();
  station.begin_call_write("start".into());
  apply_test_limit(&mut station, Some(0.0));
  station.set_connector_status(1, "Charging", true).unwrap();
  station.reject_response("start");
  assert_status_history(&station, &[SuspendedEvse, Charging, Charging]);

  let mut station = pending_stop(OcppVersion::V1_6, None);
  station.set_connector_status(1, "Available", true).unwrap();
  station.set_connector_status(1, "Finishing", true).unwrap();
  station
    .handle_call_error("stop", "GenericError", "")
    .unwrap();
  assert_status_history(&station, &[Available, Finishing, Finishing]);
}

#[test]
fn an_uncertain_stop_preserves_history_under_a_fault() {
  use ConnectorStatus::{Faulted, Finishing};

  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for prior_status in
      [Some(Faulted), Some(ConnectorStatus::SuspendedEvse), None]
    {
      let mut station = pending_stop(protocol, prior_status);
      if prior_status != Some(Faulted) {
        station.set_connector_status(1, "Faulted", true).unwrap();
      }
      station.reject_response("stop");

      assert!(station.connectors[&1].transaction.is_some());
      let expected: &[_] = match prior_status {
        Some(Faulted) => &[Faulted],
        None if protocol == OcppVersion::V1_6 => &[Finishing, Faulted],
        _ => &[Faulted, Faulted],
      };
      assert_status_history(&station, expected);
    }
  }
}

#[test]
fn out_of_service_status_survives_stops_and_denied_starts() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for status in [ConnectorStatus::Faulted, ConnectorStatus::Unavailable] {
      let mut station = pending_stop(protocol, Some(status));
      station.handle_call_result("stop", &json!({})).unwrap();
      assert_status_history(&station, &[status]);
      assert!(station.connectors[&1].transaction.is_none());

      for queued in [false, true] {
        let mut station = simulator_for_tests_with_protocol(protocol);
        station
          .start_transaction(1, "driver".into(), false, None, true)
          .unwrap();
        station.pending = Some(PendingCall {
          message_id: "start".into(),
          sent_at: Instant::now(),
          call: station.queue.pop_front().unwrap(),
        });
        let then = "2024-01-01T00:00:00Z";
        let tx = station.transaction_mut(1, 1).unwrap();
        tx.start_status.as_mut().unwrap().change.report.timestamp = then.into();
        if queued {
          station.stop_transaction(1, None, false, true).unwrap();
        }
        station
          .set_connector_status(1, status.as_str(), true)
          .unwrap();
        let denied = if protocol == OcppVersion::V1_6 {
          json!({"transactionId":42, "idTagInfo":{"status":"Invalid"}})
        } else {
          json!({"idTokenInfo":{"status":"Invalid"}})
        };
        station.handle_call_result("start", &denied).unwrap();
        assert_eq!(station.connectors[&1].status(), status);
        let legacy = protocol == OcppVersion::V1_6;
        let field = if legacy { "status" } else { "connectorStatus" };
        let mut reports = Vec::new();
        while let Some(call) = station.queue.pop_front() {
          if call.action == "StatusNotification" {
            if reports.is_empty() && !legacy {
              assert_eq!(call.payload["timestamp"], then);
            }
            reports.push(call.payload[field].clone());
          }
          station
            .apply_call_result_context(&call.context, &json!({}))
            .unwrap();
        }
        let current = status.as_str();
        let first = match (legacy, queued) {
          (true, true) => "Finishing",
          (true, false) => current,
          (false, _) => "Occupied",
        };
        assert_eq!(reports, [first, current, current]);
        assert_eq!(station.connectors[&1].status(), status);
        assert!(station.connectors[&1].transaction.is_none());
      }
    }
  }
}

#[test]
fn denial_supersedes_charging_overrides_even_with_a_queued_stop() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for failure in ["unsent", "disconnect", "error", "timeout", "invalid"] {
      let mut station = simulator_for_tests_with_protocol(protocol);
      station
        .start_transaction(1, "driver".into(), false, None, true)
        .unwrap();
      station.pending = Some(PendingCall {
        message_id: "start".into(),
        sent_at: Instant::now(),
        call: station.queue.pop_front().unwrap(),
      });
      station.stop_transaction(1, None, false, true).unwrap();
      let legacy = protocol == OcppVersion::V1_6;
      let tx = station.transaction_mut(1, 1).unwrap();
      let change = if legacy {
        tx.stop_status.as_mut()
      } else {
        tx.start_status.as_mut()
      };
      let then = "2025-12-31T23:59:59Z";
      change.unwrap().change.report.timestamp = then.into();
      let (status, denied) = if legacy {
        (
          "Charging",
          json!({"transactionId":42,"idTagInfo":{"status":"Invalid"}}),
        )
      } else {
        ("Occupied", json!({"idTokenInfo":{"status":"Invalid"}}))
      };
      station.set_connector_status(1, status, true).unwrap();
      // Give the queued observation a distinct time even if the stop
      // fails in the same second. A denial must not rewrite history.
      let earlier = station.queue.back_mut().unwrap();
      earlier.payload["timestamp"] = json!("2026-01-01T00:00:00Z");
      let original = earlier.payload.clone();
      station.handle_call_result("start", &denied).unwrap();
      let state = &station.connectors[&1];
      assert_eq!(state.status(), ConnectorStatus::Finishing);
      assert_eq!(
        state.transaction.as_ref().unwrap().authorization,
        Authorization::Denied
      );

      if failure == "unsent" {
        station.handle_disconnect("unsent stop");
      } else {
        station.pending = Some(PendingCall {
          message_id: "stop".into(),
          sent_at: Instant::now(),
          call: station.queue.pop_front().unwrap(),
        });
        match failure {
          "disconnect" => station.handle_disconnect("stop reply lost"),
          "error" => station
            .handle_call_error("stop", "GenericError", "")
            .unwrap(),
          "invalid" => station.reject_response("stop"),
          _ => {
            station.config.request_timeout = Duration::ZERO;
            station.check_pending_timeout();
          }
        }
      }
      for status in ["Charging", "Occupied"] {
        assert!(station.set_connector_status(1, status, false).is_err());
        if !legacy && failure == "unsent" {
          assert_eq!(
            station.connectors[&1].status(),
            ConnectorStatus::Finishing
          );
          assert_deauthorized_end(protocol, &station.retained_calls[0].payload);
        } else {
          assert_deauthorized_transaction(&station);
        }
      }
      if failure == "error" {
        // The change observed at denial preceded the assignment.
        let first = station.queue.pop_front().unwrap();
        assert_eq!(first.payload["timestamp"], then);
        if legacy {
          assert_eq!(first.payload["status"], "Finishing");
        } else {
          assert_eq!(first.payload["connectorStatus"], "Occupied");
        }
        assert_eq!(station.queue.front().unwrap().payload, original);
        assert_triggered_state(&mut station, "SuspendedEVSE");
      }
      station.set_connector_status(1, "Faulted", false).unwrap();
      assert_eq!(station.connectors[&1].status(), ConnectorStatus::Faulted);
    }
  }
}

/// Checks the connector or charging state reported to the CSMS on request.
fn assert_triggered_state(station: &mut Engine, expected: &str) {
  use crate::ocpp::{TriggerMessage_V1_6, TriggerMessage_V2_X};

  let (response, field) = if station.config.protocol == OcppVersion::V1_6 {
    (
      station.trigger_message_v1_6_standard(
        TriggerMessage_V1_6::StatusNotification,
        Some(1),
      ),
      "/status",
    )
  } else {
    (
      station
        .trigger_message_v2_x(TriggerMessage_V2_X::TransactionEvent, Some(1)),
      "/transactionInfo/chargingState",
    )
  };
  assert_eq!(response.unwrap(), ResponseStatus::Accepted);
  let report = station.queue.back().unwrap();
  assert!(report.triggered_by_csms);
  let payload = sampled_payload(station, report);
  assert_eq!(payload.pointer(field).unwrap(), expected);
}

#[test]
fn charging_state_tracks_the_ev_under_a_status_override() {
  use crate::simulator::connector::ConnectorChange::{Condition, Phase};
  use crate::{ConnectorCondition, ConnectorPhase};

  for protocol in v2_x_protocols() {
    for (status, connected) in [
      (ConnectorStatus::Faulted, "SuspendedEVSE"),
      (ConnectorStatus::Unavailable, "SuspendedEVSE"),
      // Simulating a reservation does not interrupt an active transfer.
      (ConnectorStatus::Reserved, "Charging"),
    ] {
      let mut station =
        pending_v2_x_authorization(protocol, TxEventType::Started);
      station
        .handle_call_result(
          "authorization",
          &json!({"idTokenInfo": {"status": "Accepted"}}),
        )
        .unwrap();
      station
        .set_connector_status(1, status.as_str(), false)
        .unwrap();
      assert_triggered_state(&mut station, connected);

      // A physical change can leave the reported connector status intact.
      station
        .change_connector(1, Phase(ConnectorPhase::Available), false)
        .unwrap();
      assert_eq!(station.connectors[&1].status(), status);
      assert_triggered_state(&mut station, "Idle");
      station
        .change_connector(1, Phase(ConnectorPhase::Occupied), false)
        .unwrap();
      assert_triggered_state(&mut station, connected);

      // Restoring local service cannot lift a charging limit.
      apply_test_limit(&mut station, Some(0.0));
      station
        .change_connector(1, Condition(ConnectorCondition::Normal), false)
        .unwrap();
      assert_triggered_state(&mut station, "SuspendedEVSE");
      apply_test_limit(&mut station, None);
      assert_triggered_state(&mut station, "Charging");
    }
  }
}

#[test]
fn a_failed_start_rolls_back_the_phase_even_under_a_fault() {
  use crate::simulator::connector::ConnectorChange;
  use crate::{ConnectorCondition, ConnectorPhase};

  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    station.set_connector_status(1, "Preparing", false).unwrap();
    station
      .start_transaction(1, "driver".into(), false, None, true)
      .unwrap();
    station.set_connector_status(1, "Faulted", false).unwrap();
    station.handle_disconnect("unsent start");
    let state = &station.connectors[&1];
    assert!(state.transaction.is_none());
    assert_eq!(state.status(), ConnectorStatus::Faulted);
    assert_eq!(state.phase(), ConnectorPhase::Preparing);
    station
      .change_connector(
        1,
        ConnectorChange::Condition(ConnectorCondition::Normal),
        false,
      )
      .unwrap();
    assert_eq!(station.connectors[&1].status(), ConnectorStatus::Preparing);
    assert_eq!(
      station.reserve_connector(1, 42).unwrap(),
      ResponseStatus::Occupied
    );
  }
}

#[test]
fn start_rollback_preserves_a_real_phase_change_under_later_limits() {
  use crate::ConnectorPhase;
  use crate::simulator::connector::ConnectorChange;

  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    station
      .start_transaction(1, "driver".into(), false, None, true)
      .unwrap();
    station
      .change_connector(
        1,
        ConnectorChange::Phase(ConnectorPhase::SuspendedEvse),
        false,
      )
      .unwrap();
    apply_test_limit(&mut station, Some(16.0));
    assert_ne!(
      station.connectors[&1].phase(),
      ConnectorPhase::SuspendedEvse
    );
    station.handle_disconnect("unsent start");
    assert_eq!(
      station.connectors[&1].phase(),
      ConnectorPhase::SuspendedEvse
    );
  }
}

#[test]
fn stop_delivery_cannot_reoccupy_a_released_connector() {
  use crate::ConnectorCondition;
  use crate::simulator::connector::ConnectorChange;

  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for uncertain in [false, true] {
      for outage_before_retry in [false, true] {
        let mut station = pending_stop(protocol, None);
        station.set_connector_status(1, "Available", false).unwrap();
        if uncertain {
          station.reject_response("stop");
        } else {
          station
            .handle_call_error("stop", "GenericError", "")
            .unwrap();
        }
        let report = station.queue.pop_front().unwrap();
        assert_eq!(report.action, "StatusNotification");
        let field = if protocol == OcppVersion::V1_6 {
          "status"
        } else {
          "connectorStatus"
        };
        assert_eq!(report.payload[field], "Available");
        let outage = |station: &mut Engine| {
          station
            .set_connector_status(1, "Unavailable", false)
            .unwrap();
        };
        if outage_before_retry {
          outage(&mut station);
        }
        station.stop_transaction(1, None, false, true).unwrap();
        if !outage_before_retry {
          outage(&mut station);
        }
        let retry = station.queue.pop_front().unwrap();
        station
          .apply_call_result_context(&retry.context, &json!({}))
          .unwrap();
        assert!(station.connectors[&1].transaction.is_none());
        assert_eq!(
          station.connectors[&1].status(),
          ConnectorStatus::Unavailable
        );
        station
          .change_connector(
            1,
            ConnectorChange::Condition(ConnectorCondition::Normal),
            false,
          )
          .unwrap();
        station.validate_start_connector(1).unwrap();
        assert_eq!(
          station.reserve_connector(1, 42).unwrap(),
          ResponseStatus::Accepted
        );
      }
    }
  }
}

#[test]
fn a_duplicate_stop_preserves_an_explicit_release() {
  let mut station = pending_stop(OcppVersion::V1_6, None);
  station.set_connector_status(1, "Available", false).unwrap();
  station.stop_transaction(1, None, false, true).unwrap();
  assert_eq!(station.connectors[&1].status(), ConnectorStatus::Available);
  station.handle_call_result("stop", &json!({})).unwrap();
  station.validate_start_connector(1).unwrap();
}

#[tokio::test(start_paused = true)]
async fn obsolete_stops_allow_input_and_resume_without_a_tick() {
  use crate::simulator::events::Publisher;
  use crate::simulator::handle_connected_loop_step as step;
  use crate::{ErrorKind, SimulatorHandle};
  use tokio::net::TcpListener;
  use tokio::time::interval_at;

  let mut station = pending_stop(OcppVersion::V1_6, None);
  station.connected = true;
  station.config.outbound_queue_limit = 2;
  for _ in 0..2 {
    station.stop_transaction(1, None, false, true).unwrap();
  }
  // The first stop succeeds. Its status report needs a slot still
  // occupied by a retry that can no longer be sent.
  station.handle_call_result("stop", &json!({})).unwrap();
  assert_eq!(station.deferred_statuses.len(), 1);

  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let (socket, _peer) = super::connection::initial_connection(&listener).await;
  let mut io = Some(socket);
  let (commands, mut rx) = mpsc::unbounded_channel();
  let now = Instant::now();
  let period = Duration::from_secs(1);
  let mut tick = interval_at(now + period, period);

  // Service a ready command between discards. A new operation must not
  // use the first freed slot to overtake the stop's waiting status.
  let (publisher, observations, _) = Publisher::new(OcppVersion::V1_6);
  station.initialize_observations(publisher);
  let (interrupt, _) = tokio::sync::watch::channel(None);
  let handle = SimulatorHandle::new(commands, interrupt, observations);
  let mut fault = handle
    .set_connector_status(1, ConnectorStatus::Faulted)
    .unwrap();
  assert!(step(&mut station, &mut rx, &mut tick, &mut io).await);
  assert!(rx.is_empty());
  assert_eq!(station.queue.front().unwrap().action, "StopTransaction");
  assert_eq!(station.queue.back().unwrap().payload["status"], "Finishing");
  assert_eq!(fault.wait().await.unwrap_err().kind(), ErrorKind::QueueFull);
  assert!(station.pending.is_none());

  // With no more input, the last discard must wake the writer itself.
  assert!(step(&mut station, &mut rx, &mut tick, &mut io).await);
  assert_eq!(Instant::now(), now);
  assert!(step(&mut station, &mut rx, &mut tick, &mut io).await);
  let call = &station.pending.as_ref().unwrap().call;
  assert_eq!(call.action, "StatusNotification");
  assert_eq!(call.payload["connectorId"], 1);
  assert_eq!(call.payload["status"], "Finishing");
  assert!(station.queue.is_empty());
  assert!(Instant::now() > now, "a sent call must wait for input");
}

#[test]
fn explicit_finishing_supersedes_stop_rollback() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = pending_stop(protocol, None);
    station.set_connector_status(1, "Finishing", false).unwrap();
    station.reject_response("stop");
    assert_eq!(station.connectors[&1].status(), ConnectorStatus::Finishing);
  }
}

#[test]
fn stop_acknowledgment_preserves_newer_connector_status() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for status in [
      ConnectorStatus::Faulted,
      ConnectorStatus::Unavailable,
      ConnectorStatus::Available,
    ] {
      let mut station = pending_stop(protocol, None);
      station
        .set_connector_status(1, status.as_str(), true)
        .unwrap();
      station.handle_call_result("stop", &json!({})).unwrap();

      assert!(station.connectors[&1].transaction.is_none());
      let first = if protocol == OcppVersion::V1_6 {
        ConnectorStatus::Finishing
      } else {
        status
      };
      assert_status_history(&station, &[first, status]);
    }
  }
}

/// Prepares a stop awaiting its CSMS response on connector 1.
fn pending_stop(
  protocol: OcppVersion,
  prior_status: Option<ConnectorStatus>,
) -> Engine {
  let mut station = simulator_for_tests_with_protocol(protocol);
  station
    .start_transaction(1, "driver".into(), false, None, true)
    .unwrap();
  station.begin_call_write("start".into());
  let accepted = if protocol == OcppVersion::V1_6 {
    json!({"transactionId":42, "idTagInfo":{"status":"Accepted"}})
  } else {
    json!({"idTokenInfo":{"status":"Accepted"}})
  };
  station.handle_call_result("start", &accepted).unwrap();
  station.begin_call_write("initial".into());
  station.handle_call_result("initial", &json!({})).unwrap();
  if let Some(status) = prior_status {
    station
      .set_connector_status(1, status.as_str(), false)
      .unwrap();
  }
  station.stop_transaction(1, None, false, true).unwrap();
  station.begin_call_write("stop".into());
  station
}

/// Checks local state separately from the history leading up to it.
fn assert_status_history(station: &Engine, expected: &[ConnectorStatus]) {
  assert_eq!(station.connectors[&1].status(), *expected.last().unwrap());
  let field = if station.config.protocol == OcppVersion::V1_6 {
    "status"
  } else {
    "connectorStatus"
  };
  assert_eq!(station.queue.len(), expected.len());
  for (call, status) in station.queue.iter().zip(expected) {
    assert_eq!(call.payload[field], status.as_str());
  }
}

#[test]
fn disconnect_restores_only_unsent_stops() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut simulator = simulator_for_tests_with_protocol(protocol);
    for connector in 1..=2 {
      simulator
        .start_transaction(connector, "TOKEN".into(), false, None, true)
        .unwrap();
      if protocol == OcppVersion::V1_6 {
        simulator
          .set_v1_6_transaction_id(
            connector,
            connector.into(),
            connector.into(),
          )
          .unwrap();
      }
    }
    simulator.queue.clear();

    simulator.stop_transaction(1, None, false, true).unwrap();
    simulator.pending = Some(PendingCall {
      message_id: "sent-stop".into(),
      sent_at: Instant::now(),
      call: simulator.queue.pop_front().unwrap(),
    });
    simulator
      .set_connector_status(2, "SuspendedEV", false)
      .unwrap();
    simulator.stop_transaction(2, None, false, true).unwrap();
    if protocol == OcppVersion::V1_6 {
      // A second queued stop cannot undo the first one's attempted write.
      simulator.stop_transaction(1, None, false, true).unwrap();
    }
    assert_eq!(
      simulator.connectors[&2].status(),
      ConnectorStatus::Finishing
    );
    simulator.handle_disconnect("connection lost");
    assert_eq!(
      simulator.connectors[&1].status(),
      ConnectorStatus::Finishing
    );
    assert_eq!(
      simulator.connectors[&2].status(),
      ConnectorStatus::SuspendedEv
    );
    assert_eq!(
      simulator.connectors[&2]
        .transaction
        .as_ref()
        .unwrap()
        .local_id,
      2
    );
    assert!(simulator.queue.is_empty());

    // An explicit status change after queueing also survives disconnect.
    simulator.stop_transaction(2, None, false, true).unwrap();
    simulator.set_connector_status(2, "Faulted", false).unwrap();
    simulator.handle_disconnect("connection lost");
    assert_eq!(simulator.connectors[&2].status(), ConnectorStatus::Faulted);
  }
}

#[test]
fn an_uncertain_stop_keeps_only_a_still_effective_occurrence() {
  for invalid in [false, true] {
    for suspended in [false, true] {
      let prior = suspended.then_some(ConnectorStatus::SuspendedEvse);
      let mut station = pending_stop(OcppVersion::V1_6, prior);
      let then = "2024-01-01T00:00:00Z";
      let tx = station.transaction_mut(1, 1).unwrap();
      tx.stop_status.as_mut().unwrap().change.report.timestamp = then.into();
      if invalid {
        station.reject_response("stop");
      } else {
        station.config.request_timeout = Duration::ZERO;
        station.check_pending_timeout();
      }
      let report = station.queue.pop_front().unwrap();
      if suspended {
        // Uncertainty reveals the underlying charging restriction.
        assert_eq!(report.payload["status"], "SuspendedEVSE");
        assert_ne!(report.payload["timestamp"], then);
      } else {
        assert_eq!(report.payload["status"], "Finishing");
        assert_eq!(report.payload["timestamp"], then);
      }
      assert!(station.queue.is_empty());
      station.stop_transaction(1, None, false, true).unwrap();
      let retry = station.queue.pop_front().unwrap();
      station
        .apply_call_result_context(&retry.context, &json!({}))
        .unwrap();
      assert_eq!(station.queue.len(), 1);
      // A successful retry changes SuspendedEVSE to Finishing. If the
      // connector was already Finishing, boot still owes a fresh report.
      station.enqueue_all_status_notifications().unwrap();
      let fresh = station.queue.pop_front().unwrap();
      assert_eq!(fresh.payload["status"], "Finishing");
      assert_ne!(fresh.payload["timestamp"], then);
      let refresh = station
        .queue
        .iter()
        .any(|call| call.payload["connectorId"] == 1);
      assert_eq!(refresh, !suspended);
    }
  }
}

#[test]
fn stop_timeouts_keep_the_session_for_retry_without_resuming_charging() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = pending_stop(protocol, None);
    station.config.request_timeout = Duration::ZERO;
    station.check_pending_timeout();
    assert!(station.pending.is_none());
    assert_eq!(station.connectors[&1].status(), ConnectorStatus::Finishing);
    let tx = station.connectors[&1].transaction.as_ref().unwrap();
    assert_eq!(tx.local_id, 1);
    let report = queued_payload(&station, "StatusNotification");
    if protocol == OcppVersion::V1_6 {
      assert_eq!(report["status"], "Finishing");
    } else {
      assert_eq!(report["connectorStatus"], "Occupied");
    }
    station.queue.clear();
    station.stop_transaction(1, None, true, true).unwrap();
    let retry = station.queue.pop_front().unwrap();
    station
      .apply_call_result_context(&retry.context, &json!({}))
      .unwrap();
    assert!(station.connectors[&1].transaction.is_none());
  }
}

#[test]
fn v1_6_meter_samples_resume_using_the_id_after_stop_rollback() {
  let mut station = pending_stop(OcppVersion::V1_6, None);
  station
    .send_meter_value(1, Measurand::EnergyActiveImportRegister, true)
    .unwrap();
  station.enqueue_triggered_meter_values(1).unwrap();
  station
    .handle_call_error("stop", "GenericError", "")
    .unwrap();
  // Only the local sample was captured while the stop was outstanding.
  assert!(station.queue[0].payload.get("transactionId").is_none());
  let triggered = sampled_payload(&station, &station.queue[1]);
  assert_eq!(triggered["transactionId"], 42);
}

#[test]
fn v1_6_samples_wait_for_the_last_stop_to_fail_before_reusing_the_id() {
  use ConnectorStatus::{Charging, Faulted};

  for (prior, override_status, expected) in [
    (None, None, Charging),
    (Some(Faulted), None, Faulted),
    (None, Some(Faulted), Faulted),
  ] {
    let mut station = pending_stop(OcppVersion::V1_6, prior);
    station.stop_transaction(1, None, false, true).unwrap();
    if let Some(status) = override_status {
      station
        .set_connector_status(1, status.as_str(), true)
        .unwrap();
    }
    station
      .handle_call_error("stop", "GenericError", "")
      .unwrap();
    station.enqueue_triggered_meter_values(1).unwrap();
    let sample = queued_payload(&station, "MeterValues");
    assert!(sample.get("transactionId").is_none());

    station.pending = Some(PendingCall {
      message_id: "retry".into(),
      sent_at: Instant::now(),
      call: station.queue.pop_front().unwrap(),
    });
    station
      .handle_call_error("retry", "GenericError", "")
      .unwrap();
    assert_eq!(station.connectors[&1].status(), expected);
    let sample = queued_payload(&station, "MeterValues");
    assert_eq!(sample["transactionId"], 42);
  }
}

#[tokio::test]
async fn a_definitive_first_stop_error_still_restores_the_previous_status() {
  use super::ws_lifecycle::in_memory_ws_pair;

  // Only 2.x limits the description to 255 characters, regardless of bytes.
  for (protocol, code, length) in [
    (OcppVersion::V1_6, "FormationViolation", 256),
    (OcppVersion::V2_0_1, "FormatViolation", 255),
    (OcppVersion::V2_1, "RpcFrameworkError", 255),
  ] {
    let (mut write, _read, _server_write, _server_read) =
      in_memory_ws_pair().await;
    let mut station =
      pending_stop(protocol, Some(ConnectorStatus::SuspendedEv));
    // A malformed error for a different call cannot make this stop uncertain.
    let other = json!([4, "other", "Unknown", "", null]);
    station
      .handle_ws_text(other.to_string(), &mut write)
      .await
      .unwrap();
    if protocol == OcppVersion::V2_1 {
      let correction = json!([5, "stop", "Unknown", "", null]);
      station
        .handle_ws_text(correction.to_string(), &mut write)
        .await
        .unwrap();
    }
    assert!(station.pending.is_some());
    let description = "\u{10437}".repeat(length);
    let reply = json!([
      4, "stop", code, description, {"reason": "invalid request"}
    ]);
    station
      .handle_ws_text(reply.to_string(), &mut write)
      .await
      .unwrap();
    assert!(station.pending.is_none());
    assert_eq!(
      station.connectors[&1].status(),
      ConnectorStatus::SuspendedEv
    );
  }
}

#[tokio::test]
async fn invalid_stop_replies_are_uncertain_even_without_a_receipt() {
  use super::ws_lifecycle::in_memory_ws_pair;

  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let wrong_code = if protocol == OcppVersion::V1_6 {
      "FormatViolation"
    } else {
      "FormationViolation"
    };
    let mut frames = vec![
      json!([3, "stop", {"extension": true}]),
      json!([3, "stop"]),
      json!([4, "stop", "GenericError"]),
      json!([4, "stop", "GenericError", "", null]),
      json!([4, "stop", "genericerror", "", {}]),
      json!([4, "stop", wrong_code, "", {}]),
    ];
    if protocol != OcppVersion::V1_6 {
      let description = "\u{10437}".repeat(256);
      frames.push(json!([4, "stop", "GenericError", description, {}]));
    }
    for frame in frames {
      let (mut write, _read, _server_write, _server_read) =
        in_memory_ws_pair().await;
      let mut station = pending_stop(protocol, None);
      station
        .handle_ws_text(json!([3, "other"]).to_string(), &mut write)
        .await
        .unwrap();
      assert!(station.pending.is_some());
      station
        .handle_ws_text(frame.to_string(), &mut write)
        .await
        .unwrap();
      assert!(station.pending.is_none());
      let state = &station.connectors[&1];
      assert_eq!(state.status(), ConnectorStatus::Finishing);
      assert_eq!(
        state.transaction.as_ref().unwrap().stop,
        StopState::Uncertain
      );
    }
  }
}

#[test]
fn failed_retries_cannot_undo_a_stop_with_an_unknown_outcome() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for failure in ["unsent", "error", "invalid", "timeout"] {
      let mut station = pending_stop(protocol, None);
      station.handle_disconnect("lost stop reply");
      station.connected = true;
      station.stop_transaction(1, None, false, true).unwrap();
      if failure == "unsent" {
        station.handle_disconnect("unsent retry");
      } else {
        station.pending = Some(PendingCall {
          message_id: "retry".into(),
          sent_at: Instant::now(),
          call: station.queue.pop_front().unwrap(),
        });
        match failure {
          "error" => station
            .handle_call_error("retry", "GenericError", "")
            .unwrap(),
          "invalid" => station.reject_response("retry"),
          _ => {
            station.config.request_timeout = Duration::ZERO;
            station.check_pending_timeout();
          }
        }
      }
      for limit in [Some(0.0), None] {
        apply_test_limit(&mut station, limit);
        assert_eq!(station.connectors[&1].status(), ConnectorStatus::Finishing);
      }
      station.set_connector_status(1, "Faulted", false).unwrap();
      station.stop_transaction(1, None, true, true).unwrap();
      station.handle_disconnect("fault during another retry");
      assert_eq!(station.connectors[&1].status(), ConnectorStatus::Faulted);
      assert!(station.connectors[&1].transaction.is_some());
    }
  }
}

#[test]
fn stop_ack_enqueues_scheduled_v1_6_status() {
  let mut simulator = simulator_for_tests();
  simulator
    .start_transaction(1, "TOKEN".to_string(), false, None, false)
    .expect("start should succeed");
  simulator
    .set_v1_6_transaction_id(1, 1, 123)
    .expect("assign CSMS transaction ID");
  assert_eq!(
    simulator
      .change_availability_v1_6(&json!({
        "connectorId": 1,
        "type": "Inoperative"
      }))
      .expect("change availability"),
    ResponseStatus::Scheduled
  );
  simulator
    .stop_transaction(1, Some("Local"), false, true)
    .expect("stop should enqueue");
  assert!(
    !simulator
      .queue
      .iter()
      .any(|call| { call.action == "StatusNotification" })
  );

  let stop = simulator.queue.pop_front().unwrap();
  assert_eq!(stop.action, "StopTransaction");
  simulator
    .apply_call_result_context(&stop.context, &json!({}))
    .expect("stop acknowledgement should apply");

  assert_status_history(
    &simulator,
    &[ConnectorStatus::Finishing, ConnectorStatus::Unavailable],
  );
}

#[test]
fn end_ack_enqueues_scheduled_v2_x_status() {
  for_each_v2_x_simulator(|_, mut simulator| {
    simulator
      .start_transaction(1, "TOKEN".to_string(), false, None, true)
      .expect("start should succeed");
    simulator.queue.clear();
    assert_eq!(
      simulator
        .change_availability_v2_x(&json!({
          "operationalStatus": "Inoperative",
          "evse": { "id": 1 }
        }))
        .expect("change availability"),
      ResponseStatus::Scheduled
    );
    simulator
      .stop_transaction(1, Some("Local"), false, true)
      .expect("stop should enqueue");
    assert!(
      !simulator
        .queue
        .iter()
        .any(|call| { call.action == "StatusNotification" })
    );

    let context = simulator
      .queue
      .iter()
      .find(|call| matches!(call.context, PendingContext::TxEvent { .. }))
      .map(|call| call.context.clone())
      .expect("queued transaction event");
    simulator
      .apply_call_result_context(&context, &json!({}))
      .expect("end acknowledgement should apply");

    let status_payload = queued_payload(&simulator, "StatusNotification");
    assert_eq!(status_payload["connectorStatus"], json!("Unavailable"));
  });
}

#[test]
fn stop_transaction_v1_6_remote_reason_is_preserved() {
  let mut simulator = simulator_for_tests();
  simulator
    .start_transaction(1, "TOKEN".to_string(), false, None, true)
    .expect("start should succeed");
  simulator
    .set_v1_6_transaction_id(1, 1, 123)
    .expect("assign CSMS transaction ID");
  simulator.queue.clear();

  simulator
    .stop_transaction(1, Some("Remote"), false, true)
    .expect("stop should enqueue");

  let payload = queued_payload(&simulator, "StopTransaction");
  assert_eq!(payload["reason"], json!("Remote"));
}

#[test]
fn explicit_end_causes_use_their_own_triggers_and_ordinary_slots() {
  for protocol in v2_x_protocols() {
    let schema =
      schema_path(v2_x_schema_dir(protocol), "TransactionEventRequest.json");
    let mut cases = vec![
      ("Local", "StopAuthorized", "EVConnected"),
      ("DeAuthorized", "Deauthorized", "EVConnected"),
      ("Remote", "RemoteStop", "EVConnected"),
      ("GroundFault", "AbnormalCondition", "EVConnected"),
      ("OvercurrentFault", "AbnormalCondition", "EVConnected"),
      ("ImmediateReset", "ResetCommand", "EVConnected"),
      ("TimeLimitReached", "TimeLimitReached", "EVConnected"),
      ("EnergyLimitReached", "EnergyLimitReached", "EVConnected"),
      ("EVDisconnected", "EVCommunicationLost", "Idle"),
      ("Timeout", "EVConnectTimeout", "Idle"),
    ];
    if protocol == OcppVersion::V2_1 {
      cases.push(("LocalOutOfCredit", "CostLimitReached", "EVConnected"));
      cases.push(("SOCLimitReached", "SoCLimitReached", "EVConnected"));
      cases.push((
        "ReqEnergyTransferRejected",
        "AbnormalCondition",
        "EVConnected",
      ));
    } else {
      cases.push(("LocalOutOfCredit", "StopAuthorized", "EVConnected"));
    }
    for (reason, trigger, state) in cases {
      let mut station = simulator_for_tests_with_protocol(protocol);
      station.config.outbound_queue_limit = 1;
      station
        .start_transaction(1, "driver".into(), false, None, true)
        .unwrap();
      // A reason supplied by the operator never reserves the capacity of
      // a real CSMS request. Refusal must leave the vehicle connected.
      assert!(
        station
          .stop_transaction(1, Some(reason), false, true)
          .is_err()
      );
      assert_eq!(station.connectors[&1].charging_state(), "Charging");
      station.queue.clear();
      station
        .stop_transaction(1, Some(reason), false, true)
        .unwrap();
      let event = queued_payload(&station, "TransactionEvent");
      assert_eq!(event["eventType"], "Ended");
      assert_eq!(event["triggerReason"], trigger);
      assert_eq!(event["transactionInfo"]["stoppedReason"], reason);
      assert_eq!(event["transactionInfo"]["chargingState"], state);
      assert!(!station.queue[0].committed_stop);
      assert_eq!(station.queued_charging_changes, 0);
      assert_schema_valid(&schema, &event);
    }
  }
}

#[test]
fn start_transaction_v1_6_full_queue_does_not_mutate_state() {
  let mut simulator = simulator_for_tests();
  simulator.config.outbound_queue_limit = 1;
  simulator.enqueue_heartbeat();
  let next_tx_id = simulator.next_tx_id;

  let error = simulator
    .start_transaction(1, "TOKEN".to_string(), false, None, true)
    .expect_err("start should fail when the queue is full");

  assert!(error.to_string().contains("StartTransaction"));
  assert_eq!(simulator.next_tx_id, next_tx_id);
  assert!(
    simulator
      .connectors
      .get(&1)
      .and_then(|state| state.transaction.as_ref())
      .is_none()
  );
  assert_eq!(
    simulator
      .connectors
      .get(&1)
      .map(|state| state.status().as_str()),
    Some("Available")
  );
  assert_eq!(
    simulator.queue.front().map(|call| call.action.as_str()),
    Some("Heartbeat")
  );
}

#[test]
fn start_transaction_v2_x_full_queue_does_not_mutate_state() {
  for_each_v2_x_simulator(|_, mut simulator| {
    simulator.config.outbound_queue_limit = 1;
    simulator.enqueue_heartbeat();
    let next_tx_id = simulator.next_tx_id;

    let error = simulator
      .start_transaction(1, "TOKEN".to_string(), false, None, true)
      .expect_err("start should fail when the queue is full");

    assert!(error.to_string().contains("TransactionEvent"));
    assert_eq!(simulator.next_tx_id, next_tx_id);
    assert!(
      simulator
        .connectors
        .get(&1)
        .and_then(|state| state.transaction.as_ref())
        .is_none()
    );
    assert_eq!(
      simulator
        .connectors
        .get(&1)
        .map(|state| state.status().as_str()),
      Some("Available")
    );
    assert_eq!(
      simulator.queue.front().map(|call| call.action.as_str()),
      Some("Heartbeat")
    );
  });
}

#[test]
fn stop_transaction_full_queue_keeps_transaction_active() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut simulator = simulator_for_tests_with_protocol(protocol);
    simulator
      .start_transaction(1, "TOKEN".to_string(), false, None, true)
      .expect("start should succeed");
    simulator.queue.clear();
    simulator.config.outbound_queue_limit = 1;
    simulator.enqueue_heartbeat();

    let error = simulator
      .stop_transaction(1, Some("Local"), false, true)
      .expect_err("stop should fail when the queue is full");

    assert!(
      error
        .to_string()
        .contains(if protocol == OcppVersion::V1_6 {
          "StopTransaction"
        } else {
          "TransactionEvent"
        })
    );
    assert!(
      simulator
        .connectors
        .get(&1)
        .and_then(|state| state.transaction.as_ref())
        .is_some()
    );
    assert_eq!(
      simulator
        .connectors
        .get(&1)
        .map(|state| state.status().as_str()),
      Some(if protocol == OcppVersion::V1_6 {
        "Charging"
      } else {
        "Occupied"
      })
    );
  }
}

#[test]
fn start_transaction_v1_6_ack_stores_remote_transaction_id() {
  let mut simulator = simulator_for_tests();
  simulator
    .start_transaction(1, "TOKEN".to_string(), false, None, true)
    .expect("start should enqueue");
  let start_call = simulator
    .queue
    .iter()
    .find(|call| call.action == "StartTransaction")
    .expect("queued start")
    .clone();
  simulator.queue.clear();
  simulator.pending = Some(PendingCall {
    message_id: "start-ack".to_string(),
    sent_at: Instant::now(),
    call: start_call,
  });

  simulator
    .handle_call_result(
      "start-ack",
      &json!({
        "idTagInfo": { "status": "Accepted" },
        "transactionId": 1234
      }),
    )
    .expect("start acknowledgement should apply");

  assert!(simulator.pending.is_none());
  assert_eq!(
    simulator
      .connectors
      .get(&1)
      .and_then(|state| state.transaction.as_ref())
      .and_then(|tx| tx.v1_6_transaction_id.assigned()),
    Some(1234)
  );
  let status_payload = queued_payload(&simulator, "StatusNotification");
  assert_eq!(status_payload["status"], json!("Charging"));
}

#[test]
fn remote_start_authorization_acceptance_starts_v1_6_transaction() {
  let mut simulator = simulator_for_tests();
  simulator
    .enqueue_remote_start_authorize_v1_6(1, "TOKEN".to_string(), None)
    .expect("authorize should enqueue");
  let authorize_call = simulator.queue.pop_front().expect("queued authorize");
  simulator.pending = Some(PendingCall {
    message_id: "auth-ack".to_string(),
    sent_at: Instant::now(),
    call: authorize_call,
  });

  simulator
    .handle_call_result(
      "auth-ack",
      &json!({
        "idTagInfo": { "status": "Accepted" }
      }),
    )
    .expect("authorization acknowledgement should apply");

  assert!(simulator.pending.is_none());
  assert!(
    simulator
      .connectors
      .get(&1)
      .and_then(|state| state.transaction.as_ref())
      .is_some()
  );
  assert!(
    simulator
      .queue
      .iter()
      .any(|call| call.action == "StartTransaction")
  );
}

#[test]
fn remote_start_authorization_invalid_profile_does_not_start_v1_6() {
  let mut simulator = simulator_for_tests();
  let invalid_profile = json!({
    "chargingProfileId": 1,
    "chargingProfilePurpose": "TxProfile",
    "chargingProfileKind": "Absolute",
    "chargingSchedule": {
      "chargingRateUnit": "A",
      "chargingSchedulePeriod": [{ "startPeriod": 0 }]
    }
  });
  assert!(
    simulator
      .enqueue_remote_start_authorize_v1_6(
        1,
        "TOKEN".into(),
        Some(&invalid_profile)
      )
      .is_err()
  );

  assert!(simulator.pending.is_none());
  assert!(simulator.queue.is_empty());
  assert_no_charging_profiles(&simulator);
  assert!(
    simulator
      .connectors
      .values()
      .all(|connector| connector.transaction.is_none())
  );
}

#[test]
fn remote_start_authorization_concurrent_tx_does_not_start_v1_6() {
  let mut simulator = simulator_for_tests();
  simulator
    .enqueue_remote_start_authorize_v1_6(1, "TOKEN".to_string(), None)
    .expect("authorize should enqueue");
  let authorize_call = simulator.queue.pop_front().expect("queued authorize");
  simulator.pending = Some(PendingCall {
    message_id: "auth-concurrent".to_string(),
    sent_at: Instant::now(),
    call: authorize_call,
  });

  simulator
    .handle_call_result(
      "auth-concurrent",
      &json!({
        "idTagInfo": { "status": "ConcurrentTx" }
      }),
    )
    .expect("authorization acknowledgement should apply");

  assert!(simulator.pending.is_none());
  assert!(
    simulator
      .connectors
      .get(&1)
      .and_then(|state| state.transaction.as_ref())
      .is_none()
  );
  assert!(
    !simulator
      .queue
      .iter()
      .any(|call| call.action == "StartTransaction")
  );
}

#[test]
fn transaction_event_start_error_rolls_back_v2_x_local_state() {
  for_each_v2_x_simulator(|_, mut simulator| {
    simulator
      .start_transaction(1, "TOKEN".to_string(), false, None, true)
      .expect("start should enqueue");
    let start_call = simulator
      .queue
      .iter()
      .find(|call| {
        matches!(
          call.context,
          PendingContext::TxEvent {
            event_type: TxEventType::Started,
            ..
          }
        )
      })
      .expect("queued start event")
      .clone();
    simulator.queue.clear();
    simulator.pending = Some(PendingCall {
      message_id: "event-error".to_string(),
      sent_at: Instant::now(),
      call: start_call,
    });

    simulator
      .handle_call_error("event-error", "InternalError", "boom")
      .expect("start error should roll back");

    assert!(simulator.pending.is_none());
    assert!(
      simulator
        .connectors
        .get(&1)
        .and_then(|state| state.transaction.as_ref())
        .is_none()
    );
    let status_payload = queued_payload(&simulator, "StatusNotification");
    assert_eq!(status_payload["connectorStatus"], json!("Available"));
  });
}

#[test]
fn transaction_event_rejection_deauthorizes_v2_x_transaction() {
  for_each_v2_x_simulator(|_, mut simulator| {
    simulator
      .start_transaction(1, "TOKEN".to_string(), false, None, true)
      .expect("start should enqueue");
    let start_call = simulator
      .queue
      .iter()
      .find(|call| {
        matches!(
          call.context,
          PendingContext::TxEvent {
            event_type: TxEventType::Started,
            ..
          }
        )
      })
      .expect("queued start event")
      .clone();
    simulator.queue.clear();
    simulator.pending = Some(PendingCall {
      message_id: "event-rejected".to_string(),
      sent_at: Instant::now(),
      call: start_call,
    });

    simulator
      .handle_call_result(
        "event-rejected",
        &json!({
          "idTokenInfo": { "status": "Blocked" }
        }),
      )
      .expect("start rejection should deauthorize");

    assert!(simulator.pending.is_none());
    assert_eq!(
      simulator
        .connectors
        .get(&1)
        .map(|state| state.status().as_str()),
      Some("Finishing")
    );
    let payload = queued_payload(&simulator, "TransactionEvent");
    assert_eq!(payload["eventType"], json!("Ended"));
    assert_eq!(payload["triggerReason"], json!("Deauthorized"));
    assert_eq!(
      payload["transactionInfo"]["stoppedReason"],
      json!("DeAuthorized")
    );
  });
}

#[test]
fn v2_x_multi_connector_transactions_progress_independently() {
  for_each_v2_x_simulator(|_, mut simulator| {
    simulator
      .start_transaction(1, "TOKEN-1".to_string(), false, None, true)
      .expect("first start should succeed");
    simulator
      .start_transaction(2, "TOKEN-2".to_string(), false, None, true)
      .expect("second start should succeed");
    simulator.queue.clear();

    simulator
      .set_meter_value(1, MeterReading::energy(1200))
      .expect("set meter");
    simulator
      .send_meter_value(1, Measurand::EnergyActiveImportRegister, true)
      .expect("meter update should enqueue");
    let update_payload = queued_payload(&simulator, "TransactionEvent");
    assert_eq!(update_payload["eventType"], json!("Updated"));
    assert_eq!(update_payload["evse"]["id"], json!(1));
    simulator.queue.clear();

    simulator
      .stop_transaction(1, Some("Local"), false, true)
      .expect("first stop should enqueue");
    let first_end_context = simulator
      .queue
      .iter()
      .find(|call| {
        matches!(
          call.context,
          PendingContext::TxEvent {
            connector: 1,
            event_type: TxEventType::Ended,
            ..
          }
        )
      })
      .map(|call| call.context.clone())
      .expect("first end context");
    simulator
      .apply_call_result_context(&first_end_context, &json!({}))
      .expect("first end ack should apply");
    assert!(
      simulator
        .connectors
        .get(&1)
        .and_then(|state| state.transaction.as_ref())
        .is_none()
    );
    assert!(
      simulator
        .connectors
        .get(&2)
        .and_then(|state| state.transaction.as_ref())
        .is_some()
    );
    assert_eq!(
      simulator
        .connectors
        .get(&2)
        .map(|state| state.status().as_str()),
      Some("Occupied")
    );

    simulator.queue.clear();
    simulator
      .stop_transaction(2, Some("Local"), false, true)
      .expect("second stop should enqueue");
    let second_end_context = simulator
      .queue
      .iter()
      .find(|call| {
        matches!(
          call.context,
          PendingContext::TxEvent {
            connector: 2,
            event_type: TxEventType::Ended,
            ..
          }
        )
      })
      .map(|call| call.context.clone())
      .expect("second end context");
    simulator
      .apply_call_result_context(&second_end_context, &json!({}))
      .expect("second end ack should apply");
    assert!(
      simulator
        .connectors
        .values()
        .all(|state| state.transaction.is_none())
    );
  });
}

#[test]
fn stop_transaction_v2_x_queues_ended_transaction_event() {
  for_each_v2_x_simulator(|protocol, mut simulator| {
    let schema =
      schema_path(v2_x_schema_dir(protocol), "TransactionEventRequest.json");
    simulator
      .start_transaction(1, "TOKEN".to_string(), false, None, true)
      .expect("start should succeed");
    simulator.queue.clear();

    simulator
      .stop_transaction(1, Some("Local"), false, true)
      .expect("stop should succeed");

    let payload = queued_payload(&simulator, "TransactionEvent");
    assert_eq!(payload["eventType"], json!("Ended"));
    assert_schema_valid(&schema, &payload);
    assert!(
      simulator
        .connectors
        .get(&1)
        .and_then(|connector| connector.transaction.as_ref())
        .is_some()
    );

    let context = simulator
      .queue
      .iter()
      .find(|call| call.action == "TransactionEvent")
      .map(|call| call.context.clone())
      .expect("transaction event context");
    simulator
      .apply_call_result_context(&context, &json!({}))
      .expect("apply acknowledgement");
    assert!(
      simulator
        .connectors
        .get(&1)
        .and_then(|connector| connector.transaction.as_ref())
        .is_none()
    );
  });
}

#[test]
fn v1_6_start_failure_discards_dependent_stops() {
  for failure in ["timeout", "error", "invalid", "missing-id"] {
    let mut simulator = simulator_for_tests();
    simulator.config.request_timeout = Duration::ZERO;
    simulator
      .start_transaction(1, "TOKEN".to_string(), false, None, true)
      .expect("queue start");
    simulator.pending = Some(PendingCall {
      message_id: "start".to_string(),
      sent_at: Instant::now(),
      call: simulator.queue.pop_front().expect("queued start"),
    });
    simulator
      .stop_transaction(1, Some("Local"), false, true)
      .expect("defer stop until start response");

    match failure {
      "timeout" => simulator.check_pending_timeout(),
      "error" => simulator
        .handle_call_error("start", "InternalError", "temporary failure")
        .expect("handle start error"),
      "invalid" => simulator.reject_response("start"),
      "missing-id" => simulator
        .handle_call_result(
          "start",
          &json!({ "idTagInfo": { "status": "Accepted" } }),
        )
        .expect("handle malformed start response"),
      _ => unreachable!(),
    }

    assert!(simulator.connectors[&1].transaction.is_none(), "{failure}");
    assert!(
      simulator
        .queue
        .iter()
        .all(|call| call.action != "StopTransaction"),
      "stale stop remains after {failure}"
    );
  }
}

#[test]
fn v1_6_stop_cannot_report_an_offline_only_transaction() {
  let mut simulator = simulator_for_tests();
  simulator
    .start_transaction(1, "TOKEN".to_string(), false, None, false)
    .expect("start offline");
  simulator
    .stop_transaction(1, Some("Local"), false, true)
    .expect_err("unreported transaction has no CSMS ID");
  assert!(simulator.queue.is_empty());
  assert_eq!(simulator.connectors[&1].status(), ConnectorStatus::Charging);
}

#[test]
fn v1_6_denied_start_updates_every_queued_stop() {
  let mut station = simulator_for_tests();
  station
    .start_transaction(1, "driver".into(), false, None, true)
    .unwrap();
  station.pending = Some(PendingCall {
    message_id: "start".into(),
    sent_at: Instant::now(),
    call: station.queue.pop_front().unwrap(),
  });
  station.stop_transaction(1, None, false, true).unwrap();
  station.stop_transaction(1, None, false, true).unwrap();
  let retry = station.queue[1].payload.clone();
  station
    .handle_call_result(
      "start",
      &json!({"transactionId": 42, "idTagInfo": {"status": "Blocked"}}),
    )
    .unwrap();

  let mut first = station.queue.pop_front().unwrap();
  station.prepare_transaction_write(&mut first).unwrap();
  assert_eq!(first.payload["reason"], "DeAuthorized");
  station.pending = Some(PendingCall {
    message_id: "first".into(),
    sent_at: Instant::now(),
    call: first,
  });
  station
    .handle_call_error("first", "InternalError", "retry")
    .unwrap();

  let mut second = station.queue.pop_front().unwrap();
  station.prepare_transaction_write(&mut second).unwrap();
  assert_eq!(second.payload["reason"], "DeAuthorized");
  assert_eq!(second.payload["transactionId"], 42);
  assert_eq!(second.payload["timestamp"], retry["timestamp"]);
  assert_eq!(second.payload["meterStop"], retry["meterStop"]);
}

#[test]
fn v1_6_denial_distinguishes_initial_and_new_suspensions() {
  for suspended_at_start in [true, false] {
    let mut station = super::boot::registered_station();
    station.config.outbound_queue_limit = 1;
    if suspended_at_start {
      apply_test_limit(&mut station, Some(0.0));
    }
    station
      .start_transaction(1, "driver".into(), false, None, true)
      .unwrap();
    let then = "2024-01-01T00:00:00Z";
    let tx = station.transaction_mut(1, 1).unwrap();
    tx.start_status.as_mut().unwrap().change.report.timestamp = then.into();
    station.begin_call_write("start".into());

    // Block the automatic stop and change another connector before denial.
    station.enqueue_heartbeat();
    station
      .set_connector_status(2, "Unavailable", true)
      .unwrap();
    station
      .handle_call_result(
        "start",
        &json!({"transactionId":42, "idTagInfo":{"status":"Blocked"}}),
      )
      .unwrap();
    assert_eq!(station.queue.pop_front().unwrap().action, "Heartbeat");

    let mut expected = [(1, "SuspendedEVSE"), (2, "Unavailable")];
    if !suspended_at_start {
      expected.reverse();
    }
    for (id, status) in expected {
      station.admit_waiting_calls();
      let (_, call) = station.take_next_call().unwrap();
      assert_eq!(call.payload["connectorId"], id);
      assert_eq!(call.payload["status"], status);
      if id == 1 {
        assert_eq!(call.payload["timestamp"] == then, suspended_at_start);
      }
    }
    assert!(station.deferred_statuses.is_empty());
  }
}

#[test]
fn v1_6_denied_start_stays_suspended_after_stop_failure() {
  for full_queue in [false, true] {
    for failure in ["timeout", "error"] {
      let mut simulator = simulator_for_tests();
      simulator.config.request_timeout = Duration::ZERO;
      simulator
        .start_transaction(1, "TOKEN".to_string(), false, None, true)
        .expect("queue start");
      simulator.pending = Some(PendingCall {
        message_id: "start".to_string(),
        sent_at: Instant::now(),
        call: simulator.queue.pop_front().expect("queued start"),
      });
      if full_queue {
        simulator.config.outbound_queue_limit = 1;
        simulator.enqueue_heartbeat();
      }
      let response = json!({
        "transactionId": 123,
        "idTagInfo": { "status": "Invalid" }
      });
      assert_schema_valid(
        "schemas/1.6/StartTransactionResponse.json",
        &response,
      );
      let result = simulator.handle_call_result("start", &response);
      if full_queue {
        result.expect("queue pressure must not fail valid response handling");
        assert_eq!(simulator.queue.front().unwrap().action, "Heartbeat");
        assert_eq!(
          simulator.connectors[&1].status(),
          ConnectorStatus::SuspendedEvse
        );
        simulator.queue.clear();
        simulator
          .stop_transaction(1, None, false, true)
          .expect("retry deauthorized stop after queue drains");
      } else {
        result.expect("queue automatic stop");
      }
      let stop = simulator.queue.pop_front().expect("queued stop");
      assert_eq!(stop.payload["reason"], json!("DeAuthorized"));
      assert_eq!(stop.payload["transactionId"], json!(123));
      simulator.pending = Some(PendingCall {
        message_id: "stop".to_string(),
        sent_at: Instant::now(),
        call: stop,
      });
      if failure == "timeout" {
        simulator.check_pending_timeout();
      } else {
        simulator
          .handle_call_error("stop", "InternalError", "retry")
          .expect("handle stop error");
      }
      assert_eq!(
        simulator.connectors[&1].status(),
        ConnectorStatus::SuspendedEvse
      );
      assert_eq!(
        simulator.connectors[&1]
          .transaction
          .as_ref()
          .unwrap()
          .authorization,
        Authorization::Denied
      );
      apply_test_limit(&mut simulator, Some(7000.0));
      assert_eq!(
        simulator.connectors[&1].status(),
        ConnectorStatus::SuspendedEvse
      );
    }
  }
}

#[test]
fn v2_x_deauthorization_survives_end_failures() {
  for protocol in v2_x_protocols() {
    for event_type in [TxEventType::Started, TxEventType::Updated] {
      for failure in ["timeout", "error", "invalid"] {
        let mut simulator = pending_v2_x_authorization(protocol, event_type);
        simulator.connected = true;
        simulator.config.request_timeout = Duration::ZERO;
        simulator
          .handle_call_result(
            "authorization",
            &json!({ "idTokenInfo": { "status": "Blocked" } }),
          )
          .expect("deauthorize transaction");
        let end = simulator.queue.pop_front().expect("automatic end");
        assert_deauthorized_end(protocol, &end.payload);
        simulator.pending = Some(PendingCall {
          message_id: "end".to_string(),
          sent_at: Instant::now(),
          call: end,
        });
        match failure {
          "timeout" => simulator.check_pending_timeout(),
          "error" => simulator
            .handle_call_error("end", "InternalError", "retry")
            .expect("handle end error"),
          "invalid" => simulator.reject_response("end"),
          _ => unreachable!(),
        }
        assert!(simulator.pending.is_none());
        assert_deauthorized_transaction(&simulator);

        for limit in [Some(7000.0), None] {
          apply_test_limit(&mut simulator, limit);
          assert_deauthorized_transaction(&simulator);
        }
        assert_eq!(
          simulator.queued_charging_changes,
          usize::from(failure == "error")
        );
        while simulator.remove_queued_call(0).is_some() {}
        simulator
          .stop_transaction(1, Some("Remote"), true, true)
          .expect("retry retains deauthorization reason");
        let retry = simulator.queue.pop_front().expect("retried end");
        assert_deauthorized_end(protocol, &retry.payload);
        simulator.pending = Some(PendingCall {
          message_id: "retry".to_string(),
          sent_at: Instant::now(),
          call: retry,
        });
        simulator
          .handle_call_result("retry", &json!({}))
          .expect("complete deauthorized transaction");
        assert!(simulator.connectors[&1].transaction.is_none());
      }
    }
  }
}

#[test]
fn v2_x_deauthorization_reuses_queued_end_snapshot() {
  for protocol in v2_x_protocols() {
    for event_type in [TxEventType::Started, TxEventType::Updated] {
      let mut simulator = pending_v2_x_authorization(protocol, event_type);
      simulator
        .set_meter_value(1, MeterReading::energy(1234))
        .expect("set stop reading");
      simulator
        .stop_transaction(1, None, false, true)
        .expect("queue local end");
      let mut expected = simulator.queue[0].payload.clone();
      expected["triggerReason"] = json!("Deauthorized");
      expected["transactionInfo"]["stoppedReason"] = json!("DeAuthorized");
      expected["transactionInfo"]["chargingState"] = json!("EVConnected");
      simulator
        .set_meter_value(1, MeterReading::energy(5678))
        .expect("change current reading");
      simulator.config.outbound_queue_limit = 1;
      simulator
        .handle_call_result(
          "authorization",
          &json!({ "idTokenInfo": { "status": "Blocked" } }),
        )
        .expect("reuse end even when queue is full");

      assert_eq!(simulator.queue.len(), 1);
      assert_eq!(simulator.queue[0].payload, expected);
      assert_deauthorized_end(protocol, &expected);
      let state = &simulator.connectors[&1];
      assert_eq!(
        state.transaction.as_ref().unwrap().authorization,
        Authorization::Denied
      );
      assert_eq!(state.status(), ConnectorStatus::Finishing);
      simulator.handle_disconnect("connection lost before the end was sent");
      assert_eq!(
        simulator.connectors[&1].status(),
        ConnectorStatus::Finishing
      );
      expected["offline"] = true.into();
      assert_eq!(simulator.retained_calls[0].payload, expected);
    }
  }
}

#[tokio::test]
async fn v2_x_deauthorization_keeps_connection_when_queue_full() {
  use super::ws_lifecycle::{in_memory_ws_pair, read_ocpp_frame};

  for protocol in v2_x_protocols() {
    let mut simulator =
      pending_v2_x_authorization(protocol, TxEventType::Started);
    simulator.connected = true;
    simulator.config.strict = true;
    simulator.config.outbound_queue_limit = 1;
    simulator.enqueue_heartbeat();
    let transaction = simulator.transaction_mut(1, 1).unwrap();
    let seq_no = transaction.seq_no;
    let then = "2024-01-01T00:00:00Z";
    transaction
      .start_status
      .as_mut()
      .unwrap()
      .change
      .report
      .timestamp = then.into();
    let (mut write, _read, _server_write, mut server_read) =
      in_memory_ws_pair().await;
    let response = crate::ocpp::build_call_result(
      "authorization",
      &json!({ "idTokenInfo": { "status": "Blocked" } }),
    );
    simulator
      .handle_ws_text(response, &mut write)
      .await
      .expect("valid rejection must not disconnect on queue pressure");
    assert_eq!(
      simulator.connectors[&1].status(),
      ConnectorStatus::Finishing
    );
    assert_eq!(simulator.queue[1].payload["seqNo"], seq_no + 1);
    simulator
      .try_send_next(&mut write)
      .await
      .expect("queue drains");
    let crate::ocpp::OcppFrame::Call {
      message_id, action, ..
    } = read_ocpp_frame(&mut server_read).await
    else {
      panic!("expected queued heartbeat");
    };
    assert_eq!(action, "Heartbeat");
    simulator
      .handle_ws_text(
        crate::ocpp::build_call_result(
          &message_id,
          &json!({ "currentTime": now_timestamp() }),
        ),
        &mut write,
      )
      .await
      .expect("connection still handles responses");
    simulator.try_send_next(&mut write).await.unwrap();
    let crate::ocpp::OcppFrame::Call {
      message_id,
      action,
      payload,
      ..
    } = read_ocpp_frame(&mut server_read).await
    else {
      panic!("expected the mandatory end");
    };
    assert_eq!(action, "TransactionEvent");
    assert_deauthorized_end(protocol, &payload);
    simulator
      .handle_call_result(&message_id, &json!({}))
      .unwrap();
    simulator.try_send_next(&mut write).await.unwrap();
    let crate::ocpp::OcppFrame::Call {
      message_id,
      action,
      payload,
      ..
    } = read_ocpp_frame(&mut server_read).await
    else {
      panic!("expected retained occupancy");
    };
    assert_eq!(action, "StatusNotification");
    assert_eq!(payload["connectorStatus"], "Occupied");
    assert_eq!(payload["timestamp"], then);
    simulator
      .handle_call_result(&message_id, &json!({}))
      .unwrap();
    assert!(simulator.connectors[&1].transaction.is_none());
  }
}

#[tokio::test]
async fn v2_x_deauthorization_cannot_be_revived_by_late_authorization() {
  use super::ws_lifecycle::{in_memory_ws_pair, read_ocpp_frame};

  for protocol in v2_x_protocols() {
    let mut simulator =
      pending_v2_x_authorization(protocol, TxEventType::Updated);
    let context = simulator.pending.as_ref().unwrap().call.context.clone();
    simulator
      .handle_call_result(
        "authorization",
        &json!({ "idTokenInfo": { "status": "Blocked" } }),
      )
      .expect("revoke previously accepted authorization");
    simulator
      .apply_call_result_context(
        &context,
        &json!({ "idTokenInfo": { "status": "Accepted" } }),
      )
      .expect("process an older authorization response");
    simulator.queue.clear();
    let (mut write, _read, _server_write, mut server_read) =
      in_memory_ws_pair().await;
    simulator
      .handle_incoming_call(
        &mut write,
        "remote-start",
        "RequestStartTransaction",
        json!({
          "evseId": 1,
          "remoteStartId": 42,
          "idToken": { "idToken": "NEW-TOKEN", "type": "Central" }
        }),
      )
      .await
      .expect("respond to remote start");
    let crate::ocpp::OcppFrame::CallResult { payload, .. } =
      read_ocpp_frame(&mut server_read).await
    else {
      panic!("expected remote start response");
    };
    assert_eq!(payload["status"], json!("Rejected"));
    let transaction = simulator.connectors[&1].transaction.as_ref().unwrap();
    assert_eq!(transaction.authorization, Authorization::Denied);
    assert_eq!(transaction.id_token, "TOKEN");
    assert!(simulator.queue.is_empty());
  }
}

/// Queues a response-bearing event for initial or previously accepted auth.
fn pending_v2_x_authorization(
  protocol: OcppVersion,
  event_type: TxEventType,
) -> Engine {
  let mut simulator = simulator_for_tests_with_protocol(protocol);
  simulator
    .start_transaction(1, "TOKEN".to_string(), false, None, true)
    .expect("queue start");
  if event_type == TxEventType::Updated {
    let context = simulator.queue.pop_front().unwrap().context;
    simulator
      .apply_call_result_context(
        &context,
        &json!({ "idTokenInfo": { "status": "Accepted" } }),
      )
      .expect("authorize initial start");
    simulator.queue.clear();
    simulator
      .send_meter_value(1, Measurand::EnergyActiveImportRegister, true)
      .expect("queue update");
  }
  simulator.pending = Some(PendingCall {
    message_id: "authorization".to_string(),
    sent_at: Instant::now(),
    call: simulator.queue.pop_front().expect("queued event"),
  });
  simulator
}

fn assert_deauthorized_transaction(simulator: &Engine) {
  let state = &simulator.connectors[&1];
  let transaction = state.transaction.as_ref().expect("retained transaction");
  assert_eq!(transaction.authorization, Authorization::Denied);
  assert_eq!(state.status(), ConnectorStatus::SuspendedEvse);
}

fn assert_deauthorized_end(protocol: OcppVersion, payload: &Value) {
  assert_eq!(payload["eventType"], json!("Ended"));
  assert_eq!(payload["triggerReason"], json!("Deauthorized"));
  assert_eq!(payload["transactionInfo"]["chargingState"], "EVConnected");
  assert_eq!(
    payload["transactionInfo"]["stoppedReason"],
    json!("DeAuthorized")
  );
  assert_schema_valid(
    &schema_path(v2_x_schema_dir(protocol), "TransactionEventRequest.json"),
    payload,
  );
}

#[test]
fn restarted_stations_use_distinct_wire_transaction_ids() {
  for protocol in v2_x_protocols() {
    let start = || {
      let mut station = simulator_for_tests_with_protocol(protocol);
      station
        .start_transaction(1, "driver".into(), false, None, true)
        .unwrap();
      let payload = queued_payload(&station, "TransactionEvent");
      uuid::Uuid::parse_str(
        payload["transactionInfo"]["transactionId"]
          .as_str()
          .unwrap(),
      )
      .unwrap()
    };
    assert_ne!(start(), start());
  }
}

#[test]
fn queued_samples_follow_their_start_and_unsent_starts_roll_back() {
  let mut station = simulator_for_tests();
  station
    .start_transaction(1, "driver".into(), false, None, true)
    .unwrap();
  station
    .send_meter_value(1, Measurand::EnergyActiveImportRegister, true)
    .unwrap();
  station.enqueue_triggered_meter_values(1).unwrap();
  assert!(!station.queued_call_allowed(&station.queue[1]));
  assert!(!station.queued_call_allowed(&station.queue[2]));
  station.set_v1_6_transaction_id(1, 1, 42).unwrap();
  assert_eq!(station.queue[1].payload["transactionId"], 42);
  assert!(station.queued_call_allowed(&station.queue[2]));
  let triggered = sampled_payload(&station, &station.queue[2]);
  assert_eq!(triggered["transactionId"], 42);

  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    station
      .start_transaction(1, "driver".into(), false, None, true)
      .unwrap();
    station.handle_disconnect("disconnected before writing");
    assert!(station.connectors[&1].transaction.is_none());
  }
}
