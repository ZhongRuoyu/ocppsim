use serde_json::json;

use super::ws_lifecycle::{in_memory_ws_pair, read_ocpp_frame};
use super::*;
use crate::ocpp::{ChargingRateUnit, OcppFrame};

#[test]
fn set_charging_profile_v1_6_updates_transaction_status() {
  let mut simulator = simulator_for_tests();
  simulator
    .start_transaction(1, "TOKEN".to_string(), false, None, false)
    .expect("start should succeed");
  let suspend_payload = json!({
    "connectorId": 1,
    "csChargingProfiles": {
      "chargingSchedule": {
        "chargingSchedulePeriod": [
          { "startPeriod": 0, "limit": 0 }
        ]
      }
    }
  });
  let resume_payload = json!({
    "connectorId": 1,
    "csChargingProfiles": {
      "chargingSchedule": {
        "chargingSchedulePeriod": [
          { "startPeriod": 0, "limit": 16 }
        ]
      }
    }
  });

  let suspend_status = simulator
    .set_charging_profile_v1_6(&suspend_payload)
    .expect("suspend profile should parse");
  assert_eq!(suspend_status, ResponseStatus::Accepted);
  assert_eq!(
    simulator
      .connectors
      .get(&1)
      .map(|item| item.status().as_str()),
    Some("SuspendedEVSE")
  );

  let resume_status = simulator
    .set_charging_profile_v1_6(&resume_payload)
    .expect("resume profile should parse");
  assert_eq!(resume_status, ResponseStatus::Accepted);
  assert_eq!(
    simulator
      .connectors
      .get(&1)
      .map(|item| item.status().as_str()),
    Some("Charging")
  );
}

#[test]
fn a_blocked_writer_preserves_start_and_profile_transitions() {
  let mut station = simulator_for_tests();
  station.connected = true;
  station.config.outbound_queue_limit = 1;
  station
    .start_transaction(1, "driver".into(), false, None, true)
    .unwrap();
  let start = station.queue.pop_front().unwrap();
  station.enqueue_heartbeat();
  station
    .apply_call_result_context(
      &start.context,
      &json!({
        "transactionId":42, "idTagInfo":{"status":"Accepted"}
      }),
    )
    .unwrap();
  for limit in [0.0, 16.0] {
    let profile =
      profile_with_limit(OcppVersion::V1_6, "TxDefaultProfile", 1, "W", limit);
    assert_eq!(
      station.apply_set_charging_profile(1, &profile).unwrap(),
      ResponseStatus::Accepted
    );
  }
  assert_eq!(station.queue.pop_front().unwrap().action, "Heartbeat");
  for expected in ["Charging", "SuspendedEVSE", "Charging"] {
    station.enqueue_deferred_status_notifications();
    let call = station.queue.pop_front().unwrap();
    assert_eq!(call.payload["status"], expected);
  }
  assert!(station.deferred_statuses.is_empty());
}

#[test]
fn set_charging_profile_v2_x_updates_transaction_status() {
  for_each_v2_x_simulator(|_, mut simulator| {
    simulator
      .start_transaction(1, "TOKEN".to_string(), false, None, false)
      .expect("start should succeed");
    let suspend_payload = json!({
      "evseId": 1,
      "chargingProfile": {
        "chargingSchedule": [
          {
            "chargingSchedulePeriod": [
              { "startPeriod": 0, "limit": 0 }
            ]
          }
        ]
      }
    });
    let resume_payload = json!({
      "evseId": 1,
      "chargingProfile": {
        "chargingSchedule": [
          {
            "chargingSchedulePeriod": [
              { "startPeriod": 0, "limit": 16 }
            ]
          }
        ]
      }
    });

    let suspend_status = simulator
      .set_charging_profile_v2_x(&suspend_payload)
      .expect("suspend profile should parse");
    assert_eq!(suspend_status["status"], "Accepted");
    assert_eq!(
      simulator
        .connectors
        .get(&1)
        .map(|item| item.status().as_str()),
      Some("SuspendedEVSE")
    );

    let resume_status = simulator
      .set_charging_profile_v2_x(&resume_payload)
      .expect("resume profile should parse");
    assert_eq!(resume_status["status"], "Accepted");
    assert_eq!(
      simulator
        .connectors
        .get(&1)
        .map(|item| item.status().as_str()),
      Some("Occupied")
    );
  });
}

#[test]
fn get_composite_schedule_v1_6_uses_profile_limit() {
  let mut simulator = simulator_for_tests();
  let schedule_payload = json!({ "connectorId": 1, "duration": 60 });
  let before = simulator
    .get_composite_schedule_v1_6(&schedule_payload)
    .expect("schedule request should parse");
  assert_eq!(before["status"], json!(ResponseStatus::Rejected.as_str()));

  let set_payload = json!({
    "connectorId": 1,
    "csChargingProfiles": {
      "chargingSchedule": {
        "chargingSchedulePeriod": [
          { "startPeriod": 0, "limit": 12.5 }
        ]
      }
    }
  });
  assert_eq!(
    simulator
      .set_charging_profile_v1_6(&set_payload)
      .expect("profile should parse"),
    ResponseStatus::Accepted
  );

  let after = simulator
    .get_composite_schedule_v1_6(&schedule_payload)
    .expect("schedule request should parse");
  assert_eq!(
    after["chargingSchedule"]["chargingSchedulePeriod"][0]["limit"],
    json!(12.5)
  );
}

#[test]
fn get_composite_schedule_v1_6_rejects_invalid_unit() {
  let simulator = simulator_for_tests();
  let error = simulator
    .get_composite_schedule_v1_6(&json!({
      "connectorId": 1,
      "duration": 60,
      "chargingRateUnit": "Wh",
    }))
    .expect_err("invalid unit should reject");

  assert!(
    error
      .to_string()
      .contains("chargingRateUnit must be A or W")
  );
}

#[test]
fn clear_profile_distinguishes_station_connector_and_omitted_targets() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    let clear = |station: &mut Engine, target: Option<u16>, level: i64| {
      let mut criteria = json!({"stackLevel": level});
      if protocol == OcppVersion::V1_6 {
        if let Some(id) = target {
          criteria["connectorId"] = json!(id);
        }
        station.clear_charging_profile_v1_6(&criteria).unwrap()
      } else {
        if let Some(id) = target {
          criteria["evseId"] = json!(id);
        }
        station
          .clear_charging_profile_v2_x(&json!({
            "chargingProfileCriteria": criteria
          }))
          .unwrap()
      }
    };
    let profile = zero_limit_profile(protocol);
    for id in 1..=2 {
      station
        .start_transaction(id, "driver".into(), false, None, false)
        .unwrap();
    }
    station.apply_set_charging_profile(1, &profile).unwrap();
    assert_eq!(clear(&mut station, Some(0), 0), ResponseStatus::Unknown);
    assert_eq!(
      station.connectors[&1].status(),
      ConnectorStatus::SuspendedEvse
    );

    station.apply_set_charging_profile(0, &profile).unwrap();
    assert_eq!(clear(&mut station, Some(1), 0), ResponseStatus::Unknown);
    let mut remote = profile.clone();
    remote[if protocol == OcppVersion::V1_6 {
      "chargingProfileId"
    } else {
      "id"
    }] = json!(2);
    remote["chargingProfilePurpose"] = json!("TxProfile");
    install_remote_profile(&mut station, &remote);
    assert_eq!(clear(&mut station, Some(0), 1), ResponseStatus::Unknown);
    assert_eq!(clear(&mut station, Some(0), 0), ResponseStatus::Accepted);
    assert_eq!(
      station.connector_profile(1).map(|stored| stored.limit),
      Some(0.0)
    );
    assert_eq!(
      station.connectors[&1].status(),
      ConnectorStatus::SuspendedEvse
    );
    assert!(station.connector_profile(2).is_none());
    assert_eq!(
      station.connectors[&2].status(),
      if protocol == OcppVersion::V1_6 {
        ConnectorStatus::Charging
      } else {
        ConnectorStatus::Occupied
      }
    );
    assert_eq!(clear(&mut station, Some(0), 0), ResponseStatus::Unknown);
    assert_eq!(clear(&mut station, Some(1), 0), ResponseStatus::Accepted);

    station.apply_set_charging_profile(0, &profile).unwrap();
    station.apply_set_charging_profile(2, &profile).unwrap();
    assert_eq!(clear(&mut station, None, 0), ResponseStatus::Accepted);
    assert_no_charging_profiles(&station);
  }
}

#[test]
fn clear_profile_matches_inferred_purpose_and_stack_level() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    station
      .start_transaction(1, "driver".into(), false, None, false)
      .unwrap();
    let initial_status = station.connectors[&1].status();
    for field in ["chargingProfilePurpose", "stackLevel"] {
      let mut profile = zero_limit_profile(protocol);
      let value = profile.as_object_mut().unwrap().remove(field).unwrap();
      assert_eq!(
        station.apply_set_charging_profile(1, &profile).unwrap(),
        ResponseStatus::Accepted
      );
      assert_eq!(
        station.connectors[&1].status(),
        ConnectorStatus::SuspendedEvse
      );
      let criteria = json!({(field): value});
      let result = if protocol == OcppVersion::V1_6 {
        station.clear_charging_profile_v1_6(&criteria)
      } else {
        station.clear_charging_profile_v2_x(
          &json!({"chargingProfileCriteria":criteria}),
        )
      };
      assert_eq!(
        result.unwrap(),
        ResponseStatus::Accepted,
        "{protocol:?}: {field}"
      );
      assert!(composite_schedule(&station, 1, None).is_none());
      assert_eq!(station.connectors[&1].status(), initial_status);
    }
  }
}

#[test]
fn clear_charging_profile_v1_6_honors_connector_filter() {
  let mut simulator = simulator_for_tests();
  assert_eq!(
    simulator
      .set_charging_profile_v1_6(&json!({
        "connectorId": 1,
        "csChargingProfiles": {
          "chargingProfileId": 10,
          "chargingSchedule": {
            "chargingSchedulePeriod": [
              { "startPeriod": 0, "limit": 6.0 }
            ]
          }
        }
      }))
      .expect("profile should parse"),
    ResponseStatus::Accepted
  );
  assert_eq!(
    simulator
      .set_charging_profile_v1_6(&json!({
        "connectorId": 2,
        "csChargingProfiles": {
          "chargingProfileId": 20,
          "chargingSchedule": {
            "chargingSchedulePeriod": [
              { "startPeriod": 0, "limit": 10.0 }
            ]
          }
        }
      }))
      .expect("profile should parse"),
    ResponseStatus::Accepted
  );

  assert_eq!(
    simulator
      .clear_charging_profile_v1_6(&json!({ "connectorId": 1 }))
      .expect("clear request should parse"),
    ResponseStatus::Accepted
  );
  assert!(simulator.connector_profile(1).is_none());
  assert!(simulator.connector_profile(2).is_some());
}

#[test]
fn clear_charging_profile_v1_6_selects_by_id_before_other_filters() {
  let mut station = simulator_for_tests();
  let mut profile = zero_limit_profile(OcppVersion::V1_6);
  for id in 1..=2 {
    profile["chargingProfileId"] = json!(id);
    station.apply_set_charging_profile(id, &profile).unwrap();
  }
  let clear = |station: &mut Engine, id| {
    station
      .clear_charging_profile_v1_6(&json!({
        "id": id, "connectorId": 0, "stackLevel": 42,
        "chargingProfilePurpose": "ChargePointMaxProfile"
      }))
      .unwrap()
  };
  assert_eq!(clear(&mut station, 3), ResponseStatus::Unknown);
  assert_eq!(clear(&mut station, 1), ResponseStatus::Accepted);
  assert_eq!(clear(&mut station, 1), ResponseStatus::Unknown);
  assert_eq!(clear(&mut station, 2), ResponseStatus::Accepted);
}

#[test]
fn clear_charging_profile_v1_6_honors_purpose_and_stack_filters() {
  let mut simulator = simulator_for_tests();
  simulator
    .start_transaction(1, "driver".into(), false, None, false)
    .unwrap();
  assert_eq!(
    simulator
      .set_charging_profile_v1_6(&json!({
        "connectorId": 1,
        "csChargingProfiles": {
          "chargingProfileId": 10,
          "chargingProfilePurpose": "TxProfile",
          "stackLevel": 2,
          "chargingSchedule": {
            "chargingSchedulePeriod": [
              { "startPeriod": 0, "limit": 6.0 }
            ]
          }
        }
      }))
      .expect("profile should parse"),
    ResponseStatus::Accepted
  );

  assert_eq!(
    simulator
      .clear_charging_profile_v1_6(&json!({
        "chargingProfilePurpose": "ChargePointMaxProfile",
        "stackLevel": 2
      }))
      .expect("clear request should parse"),
    ResponseStatus::Unknown
  );
  assert!(simulator.connector_profile(1).is_some());

  assert_eq!(
    simulator
      .clear_charging_profile_v1_6(&json!({
        "chargingProfilePurpose": "TxProfile",
        "stackLevel": 2
      }))
      .expect("clear request should parse"),
    ResponseStatus::Accepted
  );
  assert!(simulator.connector_profile(1).is_none());
}

#[test]
fn get_composite_schedule_v2_x_uses_profile_limit() {
  for_each_v2_x_simulator(|_, mut simulator| {
    let schedule_payload = json!({ "evseId": 1, "duration": 60 });
    let before = simulator
      .get_composite_schedule_v2_x(&schedule_payload)
      .expect("schedule request should parse");
    assert_eq!(before["status"], json!(ResponseStatus::Rejected.as_str()));

    let set_payload = json!({
      "evseId": 1,
      "chargingProfile": {
        "chargingSchedule": [
          {
            "chargingSchedulePeriod": [
              { "startPeriod": 0, "limit": 8.0 }
            ]
          }
        ]
      }
    });
    assert_eq!(
      simulator
        .set_charging_profile_v2_x(&set_payload)
        .expect("profile should parse")["status"],
      "Accepted"
    );

    let after = simulator
      .get_composite_schedule_v2_x(&schedule_payload)
      .expect("schedule request should parse");
    assert_eq!(
      after["schedule"]["chargingSchedulePeriod"][0]["limit"],
      json!(8.0)
    );
  });
}

#[test]
fn clear_charging_profile_v2_x_honors_profile_filter() {
  for_each_v2_x_simulator(|_, mut simulator| {
    assert_eq!(
      simulator
        .set_charging_profile_v2_x(&json!({
          "evseId": 1,
          "chargingProfile": {
            "id": 10,
            "chargingSchedule": [
              {
                "chargingSchedulePeriod": [
                  { "startPeriod": 0, "limit": 6.0 }
                ]
              }
            ]
          }
        }))
        .expect("profile should parse")["status"],
      "Accepted"
    );
    assert_eq!(
      simulator
        .clear_charging_profile_v2_x(&json!({
          "chargingProfileId": 99
        }))
        .expect("clear request should parse"),
      ResponseStatus::Unknown
    );
    assert!(simulator.connector_profile(1).is_some());

    assert_eq!(
      simulator
        .clear_charging_profile_v2_x(&json!({
          "chargingProfileId": 10
        }))
        .expect("clear request should parse"),
      ResponseStatus::Accepted
    );
    assert!(simulator.connector_profile(1).is_none());
  });
}

#[test]
fn clear_charging_profile_v2_x_selects_by_id_before_criteria() {
  for protocol in v2_x_protocols() {
    let mut station = simulator_for_tests_with_protocol(protocol);
    let mut profile = zero_limit_profile(protocol);
    for id in 1..=2 {
      profile["id"] = json!(id);
      station.apply_set_charging_profile(id, &profile).unwrap();
    }
    let clear = |station: &mut Engine, id, criteria| {
      let request = json!({
        "chargingProfileId": id, "chargingProfileCriteria": criteria
      });
      assert_schema_valid(
        &schema_path(
          v2_x_schema_dir(protocol),
          "ClearChargingProfileRequest.json",
        ),
        &request,
      );
      station.clear_charging_profile_v2_x(&request).unwrap()
    };
    // An unknown ID cannot fall back to criteria matching another profile.
    assert_eq!(
      clear(&mut station, 3, json!({"evseId": 2})),
      ResponseStatus::Unknown
    );
    assert_eq!(
      clear(&mut station, 1, json!({"evseId": 0})),
      ResponseStatus::Accepted
    );
    assert!(station.composite_schedule_limit(1, None).is_none());
    assert!(station.composite_schedule_limit(2, None).is_some());
    let conflicting = json!({
      "evseId": 1, "stackLevel": 42, "chargingProfilePurpose": "TxProfile"
    });
    assert_eq!(
      clear(&mut station, 2, conflicting),
      ResponseStatus::Accepted
    );
    assert!(station.composite_schedule_limit(2, None).is_none());
  }
}

#[test]
fn clear_charging_profile_v2_x_honors_criteria_filters() {
  for_each_v2_x_simulator(|_, mut simulator| {
    simulator
      .start_transaction(2, "driver".into(), false, None, false)
      .unwrap();
    let id = simulator.active_transaction_uid(2).unwrap();
    assert_eq!(
      simulator
        .set_charging_profile_v2_x(&json!({
          "evseId": 2,
          "chargingProfile": {
            "id": 20,
            "transactionId": id,
            "chargingProfilePurpose": "TxProfile",
            "stackLevel": 3,
            "chargingSchedule": [
              {
                "chargingSchedulePeriod": [
                  { "startPeriod": 0, "limit": 10.0 }
                ]
              }
            ]
          }
        }))
        .expect("profile should parse")["status"],
      "Accepted"
    );

    assert_eq!(
      simulator
        .clear_charging_profile_v2_x(&json!({
          "chargingProfileCriteria": {
            "evseId": 1,
            "chargingProfilePurpose": "TxProfile",
            "stackLevel": 3
          }
        }))
        .expect("clear request should parse"),
      ResponseStatus::Unknown
    );
    assert!(simulator.connector_profile(2).is_some());

    assert_eq!(
      simulator
        .clear_charging_profile_v2_x(&json!({
          "chargingProfileCriteria": {
            "evseId": 2,
            "chargingProfilePurpose": "TxProfile",
            "stackLevel": 3
          }
        }))
        .expect("clear request should parse"),
      ResponseStatus::Accepted
    );
    assert!(simulator.connector_profile(2).is_none());
  });
}

#[test]
fn composite_schedule_preserves_profile_units() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for (unit, other_unit) in [("A", "W"), ("W", "A")] {
      let mut simulator = simulator_for_tests_with_protocol(protocol);
      let schedule = json!({
        "id": 1,
        "chargingRateUnit": unit,
        "chargingSchedulePeriod": [{"startPeriod": 0, "limit": 16}]
      });
      let profile = if protocol == OcppVersion::V1_6 {
        json!({"chargingSchedule": schedule})
      } else {
        json!({"chargingSchedule": [schedule]})
      };
      simulator.apply_set_charging_profile(1, &profile).unwrap();

      for requested_unit in [None, Some(unit), Some(other_unit)] {
        let schedule = composite_schedule(&simulator, 1, requested_unit);
        if requested_unit == Some(other_unit) {
          assert!(schedule.is_none());
        } else {
          let schedule = schedule.unwrap();
          assert_eq!(schedule["chargingRateUnit"], unit);
          assert_eq!(schedule["chargingSchedulePeriod"][0]["limit"], 16.0);
        }
      }
    }
  }
}

#[test]
fn non_finite_limits_cannot_replace_a_suspending_profile() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    let original = zero_limit_profile(protocol);
    station.apply_set_charging_profile(1, &original).unwrap();
    station
      .start_transaction(1, "TOKEN".into(), false, None, false)
      .unwrap();
    let stored = station.connector_profile(1).unwrap().clone();
    let mut profile = original.clone();
    let path = if protocol == OcppVersion::V1_6 {
      "/chargingSchedule/chargingSchedulePeriod/0/limit"
    } else {
      "/chargingSchedule/0/chargingSchedulePeriod/0/limit"
    };
    for limit in [
      json!("NaN"),
      json!("inf"),
      json!("-Infinity"),
      json!("1e999"),
    ]
    .into_iter()
    .chain(serde_json::from_str::<Value>("1e999").ok())
    {
      *profile.pointer_mut(path).unwrap() = limit;
      assert!(station.apply_set_charging_profile(0, &profile).is_err());
      assert_eq!(station.connector_profile(1), Some(&stored));
      assert_eq!(
        station.connectors[&1].status(),
        ConnectorStatus::SuspendedEvse
      );
      assert_eq!(
        station.connector_profile(1).map(|stored| stored.limit),
        Some(0.0)
      );
      assert_eq!(
        station.connector_profile(2).map(|stored| stored.limit),
        None
      );
      assert!(station.queue.is_empty());
    }
    let response = if protocol == OcppVersion::V1_6 {
      station
        .get_composite_schedule_v1_6(&json!({
          "connectorId": 1, "duration": 60
        }))
        .unwrap()
    } else {
      station
        .get_composite_schedule_v2_x(&json!({
          "evseId": 1, "duration": 60
        }))
        .unwrap()
    };
    assert_eq!(response["status"], "Accepted");
    let key = if protocol == OcppVersion::V1_6 {
      "chargingSchedule"
    } else {
      "schedule"
    };
    assert_eq!(response[key]["chargingSchedulePeriod"][0]["limit"], 0.0);
    *profile.pointer_mut(path).unwrap() = json!("1.65e1");
    station.apply_set_charging_profile(1, &profile).unwrap();
    assert_eq!(
      station.connector_profile(1).map(|stored| stored.limit),
      Some(16.5)
    );
  }
}

#[test]
fn invalid_profile_unit_is_rejected_before_mutation() {
  for_each_v2_x_simulator(|_, mut simulator| {
    let profile = json!({
      "chargingSchedule": [{
        "chargingRateUnit": "Wh",
        "chargingSchedulePeriod": [{"startPeriod": 0, "limit": 16}]
      }]
    });
    assert!(simulator.apply_set_charging_profile(1, &profile).is_err());
    assert_no_charging_profiles(&simulator);
    assert!(simulator.connector_profile(1).is_none());
  });
}

/// Checks changes between charging and suspension on connector 1.
/// Only OCPP 1.6 distinguishes these phases in a status notification.
fn assert_profile_reports(station: &Engine, expected: &str) {
  if station.config.protocol == OcppVersion::V1_6 {
    assert_eq!(station.queue.len(), 1);
    let report = &station.queue[0];
    assert_eq!(report.action, "StatusNotification");
    assert_eq!(report.payload["connectorId"], 1);
    assert_eq!(report.payload["status"], expected);
  } else if station.connectors[&1]
    .transaction
    .as_ref()
    .unwrap()
    .started_online
  {
    assert_eq!(station.queue.len(), 1);
    let report = &station.queue[0];
    assert_eq!(report.action, "TransactionEvent");
    assert_eq!(report.payload["triggerReason"], "ChargingStateChanged");
    assert_eq!(report.payload["transactionInfo"]["chargingState"], expected);
    assert_schema_valid(
      &schema_path(
        v2_x_schema_dir(station.config.protocol),
        "TransactionEventRequest.json",
      ),
      &report.payload,
    );
  } else {
    assert!(station.queue.is_empty());
  }
  assert!(station.deferred_statuses.is_empty());
}

#[test]
fn stored_zero_profile_suspends_subsequent_transaction_start() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for remote_start in [false, true] {
      let mut simulator = simulator_for_tests_with_protocol(protocol);
      simulator.connected = true;
      simulator
        .apply_set_charging_profile(1, &zero_limit_profile(protocol))
        .unwrap();
      assert_eq!(
        simulator.connectors[&1].status(),
        ConnectorStatus::Available
      );
      simulator
        .start_transaction(1, "TOKEN".into(), remote_start, None, true)
        .unwrap();
      assert_eq!(
        simulator.connectors[&1].status(),
        ConnectorStatus::SuspendedEvse
      );

      let start = simulator.remove_queued_call(0).unwrap();
      if protocol != OcppVersion::V1_6 {
        assert_eq!(
          start.payload["transactionInfo"]["chargingState"],
          "SuspendedEVSE"
        );
      }
      let context = start.context;
      let response = if protocol == OcppVersion::V1_6 {
        json!({"transactionId": 42, "idTagInfo": {"status": "Accepted"}})
      } else {
        json!({"idTokenInfo": {"status": "Accepted"}})
      };
      simulator
        .apply_call_result_context(&context, &response)
        .unwrap();
      let report = simulator.remove_queued_call(0).unwrap();
      assert_eq!(report.action, "StatusNotification");
      if protocol == OcppVersion::V1_6 {
        assert_eq!(report.payload["status"], "SuspendedEVSE");
      } else {
        assert_eq!(report.payload["connectorStatus"], "Occupied");
      }

      assert_eq!(
        simulator.clear_charging_profiles_matching(Some(1), |_| true),
        ResponseStatus::Accepted
      );
      let expected = if protocol == OcppVersion::V1_6 {
        ConnectorStatus::Charging
      } else {
        ConnectorStatus::Occupied
      };
      assert_eq!(simulator.connectors[&1].status(), expected);
      assert!(simulator.connectors[&1].transaction.is_some());
      assert_profile_reports(&simulator, "Charging");
    }
  }
}

#[test]
fn limits_preserve_non_charging_states() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for status in [
      ConnectorStatus::Faulted,
      ConnectorStatus::Unavailable,
      ConnectorStatus::SuspendedEv,
    ] {
      let mut station = simulator_for_tests_with_protocol(protocol);
      station
        .start_transaction(1, "driver".into(), false, None, true)
        .unwrap();
      station
        .set_connector_status(1, status.as_str(), false)
        .unwrap();
      station
        .apply_set_charging_profile(1, &zero_limit_profile(protocol))
        .unwrap();
      assert_eq!(station.connectors[&1].status(), status);
      station.clear_charging_profiles_matching(Some(1), |_| true);
      assert_eq!(station.connectors[&1].status(), status);
      assert_eq!(station.queue.len(), 1);
    }
  }
}

#[test]
fn a_hidden_profile_change_updates_the_snapshot_without_a_report() {
  use crate::ConnectorPhase;
  use crate::simulator::events::Publisher;

  let mut station = simulator_for_tests();
  station.connected = true;
  station
    .start_transaction(1, "driver".into(), false, None, false)
    .unwrap();
  station.set_connector_status(1, "Faulted", false).unwrap();
  let (publisher, observations, _) = Publisher::new(OcppVersion::V1_6);
  station.initialize_observations(publisher);
  let profile = zero_limit_profile(OcppVersion::V1_6);
  station.apply_set_charging_profile(1, &profile).unwrap();
  let snapshot = observations.snapshot();
  assert_eq!(snapshot.connectors[&1].status, ConnectorStatus::Faulted);
  assert_eq!(snapshot.connectors[&1].phase, ConnectorPhase::SuspendedEvse);
  assert!(station.queue.is_empty());
}

#[test]
fn profile_changes_during_stop_apply_only_on_rollback() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for clear in [false, true] {
      let mut station = simulator_for_tests_with_protocol(protocol);
      let profile = zero_limit_profile(protocol);
      if clear {
        station.apply_set_charging_profile(1, &profile).unwrap();
      }
      station
        .start_transaction(1, "driver".into(), false, None, true)
        .unwrap();
      station.queue.clear();
      if protocol == OcppVersion::V1_6 {
        station.set_v1_6_transaction_id(1, 1, 42).unwrap();
      }
      station.stop_transaction(1, None, false, true).unwrap();
      station
        .set_meter_value(1, MeterReading::energy(100))
        .unwrap();
      if clear {
        station.clear_charging_profiles_matching(Some(1), |_| true);
      } else {
        station.apply_set_charging_profile(1, &profile).unwrap();
      }
      assert_eq!(station.connectors[&1].status(), ConnectorStatus::Finishing);
      assert_eq!(station.queue.len(), 1);
      station
        .set_meter_value(1, MeterReading::energy(200))
        .unwrap();
      station.handle_disconnect("unsent stop");
      if protocol != OcppVersion::V1_6 {
        let event = &station.retained_calls[0].payload;
        let state = if clear { "Charging" } else { "SuspendedEVSE" };
        assert_eq!(event["transactionInfo"]["chargingState"], state);
        assert_eq!(event["meterValue"][0]["sampledValue"][0]["value"], 100);
        assert_eq!(event["offline"], true);
      }
      let expected = if !clear {
        ConnectorStatus::SuspendedEvse
      } else if protocol == OcppVersion::V1_6 {
        ConnectorStatus::Charging
      } else {
        ConnectorStatus::Occupied
      };
      assert_eq!(station.connectors[&1].status(), expected);
    }
  }
}

#[test]
fn zero_limit_remains_effective_after_stop_failure() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for failure in ["timeout", "error"] {
      let mut simulator = simulator_for_tests_with_protocol(protocol);
      simulator
        .apply_set_charging_profile(1, &zero_limit_profile(protocol))
        .unwrap();
      simulator
        .start_transaction(1, "TOKEN".to_string(), false, None, true)
        .unwrap();
      let context = simulator.queue.pop_front().unwrap().context;
      let response = if protocol == OcppVersion::V1_6 {
        json!({"transactionId": 42, "idTagInfo": {"status": "Accepted"}})
      } else {
        json!({"idTokenInfo": {"status": "Accepted"}})
      };
      simulator
        .apply_call_result_context(&context, &response)
        .unwrap();
      simulator.queue.clear();
      simulator.stop_transaction(1, None, false, true).unwrap();
      simulator.pending = Some(PendingCall {
        message_id: "stop".to_string(),
        sent_at: tokio::time::Instant::now(),
        call: simulator.queue.pop_front().unwrap(),
      });
      if failure == "timeout" {
        simulator.config.request_timeout = Duration::ZERO;
        simulator.check_pending_timeout();
      } else {
        simulator
          .handle_call_error("stop", "InternalError", "retry")
          .unwrap();
      }
      assert_eq!(
        simulator.connectors[&1].status(),
        ConnectorStatus::SuspendedEvse
      );
      assert!(simulator.connectors[&1].transaction.is_some());
    }
  }
}

fn install_remote_profile(station: &mut Engine, value: &Value) {
  let profile = station
    .remote_start_profile(1, Some(value))
    .unwrap()
    .unwrap();
  station.install_profile(profile);
}

fn transaction_profile(protocol: OcppVersion) -> Value {
  let mut profile = zero_limit_profile(protocol);
  profile["chargingProfilePurpose"] = json!("TxProfile");
  profile
}

async fn request_remote_start(station: &mut Engine, profile: Value) {
  let protocol = station.config.protocol;
  let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
  let (action, mut request) = if protocol == OcppVersion::V1_6 {
    (
      "RemoteStartTransaction",
      json!({"connectorId":1, "idTag":"first"}),
    )
  } else {
    (
      "RequestStartTransaction",
      json!({
        "evseId":1, "remoteStartId":42,
        "idToken":{"idToken":"first","type":"Central"}
      }),
    )
  };
  request["chargingProfile"] = profile;
  station
    .handle_incoming_call(&mut write, "remote", action, request)
    .await
    .unwrap();
  let OcppFrame::CallResult { payload, .. } = read_ocpp_frame(&mut peer).await
  else {
    panic!("expected a remote-start response");
  };
  assert_eq!(payload["status"], "Accepted");
  if protocol == OcppVersion::V1_6 && station.authorize_remote_tx_requests() {
    station.try_send_next(&mut write).await.unwrap();
    let OcppFrame::Call {
      message_id, action, ..
    } = read_ocpp_frame(&mut peer).await
    else {
      panic!("expected authorization")
    };
    assert_eq!(action, "Authorize");
    station
      .handle_call_result(
        &message_id,
        &json!({"idTagInfo":{"status":"Accepted"}}),
      )
      .unwrap();
  }
}

#[tokio::test]
async fn remote_start_publishes_only_the_overridden_phase() {
  use crate::EventKind;
  use crate::simulator::events::Publisher;

  for (protocol, authorize) in [
    (OcppVersion::V1_6, true),
    (OcppVersion::V1_6, false),
    (OcppVersion::V2_0_1, false),
    (OcppVersion::V2_1, false),
  ] {
    for (default, limit) in [(16.0, 0.0), (0.0, 16.0)] {
      let mut station = simulator_for_tests_with_protocol(protocol);
      station.connected = true;
      station.config.strict = true;
      if protocol == OcppVersion::V1_6 && !authorize {
        station
          .set_local_configuration("AuthorizeRemoteTxRequests", "false")
          .unwrap();
      }
      let base =
        profile_with_limit(protocol, "TxDefaultProfile", 2, "W", default);
      station.apply_set_charging_profile(1, &base).unwrap();
      let (publisher, observations, mut events) = Publisher::new(protocol);
      station.initialize_observations(publisher);
      let profile = profile_with_limit(protocol, "TxProfile", 1, "W", limit);
      request_remote_start(&mut station, profile).await;
      let (snapshot, count) = observations.snapshot_with_sequence();
      let expected = if limit == 0.0 {
        crate::ConnectorStatus::SuspendedEvse
      } else if protocol == OcppVersion::V1_6 {
        crate::ConnectorStatus::Charging
      } else {
        crate::ConnectorStatus::Occupied
      };
      assert_eq!(snapshot.connectors[&1].status, expected);
      let mut phases = Vec::new();
      for _ in 0..count {
        if let EventKind::ConnectorChanged {
          connector: 1,
          state: Some(state),
          ..
        } = events.recv().await.unwrap().kind
        {
          assert!(state.transaction.is_some());
          phases.push(state.status);
        }
      }
      assert_eq!(phases, [expected]);

      // The default phase is also invisible to the CSMS, even if it
      // differs on the wire from the override.
      let start = station.queue.pop_front().unwrap();
      assert!(station.queue.is_empty());
      let (response, field, wire) = if protocol == OcppVersion::V1_6 {
        (
          json!({"transactionId":42,"idTagInfo":{"status":"Accepted"}}),
          "status",
          expected.as_str(),
        )
      } else {
        (json!({}), "connectorStatus", "Occupied")
      };
      station
        .apply_call_result_context(&start.context, &response)
        .unwrap();
      assert_eq!(station.queue.len(), 1);
      assert_eq!(station.queue[0].payload[field], wire);
    }
  }
}

#[tokio::test]
async fn remote_start_limits_expire_on_cancellation_or_a_confirmed_stop() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for outcome in ["unsent", "rejected", "stopped", "failed", "uncertain"] {
      let with_default = matches!(outcome, "rejected" | "failed");
      let mut station = simulator_for_tests_with_protocol(protocol);
      station.connected = true;
      station.config.strict = true;
      if with_default {
        let base =
          profile_with_limit(protocol, "TxDefaultProfile", 2, "A", 16.0);
        station.apply_set_charging_profile(1, &base).unwrap();
      }
      request_remote_start(&mut station, transaction_profile(protocol)).await;
      assert_eq!(
        station.connectors[&1].status(),
        ConnectorStatus::SuspendedEvse
      );
      match outcome {
        "unsent" => {
          station.handle_disconnect("before sending the start");
          if protocol != OcppVersion::V1_6 {
            // The accepted 2.x start still owns its transaction profile.
            assert_eq!(
              station.composite_schedule_limit(1, None),
              Some((0.0, ChargingRateUnit::W))
            );
            station.stop_transaction(1, None, false, false).unwrap();
          }
        }
        "rejected" => {
          station.pending = Some(PendingCall {
            message_id: "start".into(),
            sent_at: tokio::time::Instant::now(),
            call: station.queue.pop_front().unwrap(),
          });
          station
            .handle_call_error("start", "GenericError", "")
            .unwrap();
        }
        "stopped" | "failed" | "uncertain" => {
          let start = station.queue.pop_front().unwrap();
          let response = if protocol == OcppVersion::V1_6 {
            json!({"transactionId":42,"idTagInfo":{"status":"Accepted"}})
          } else {
            json!({"idTokenInfo":{"status":"Accepted"}})
          };
          station
            .apply_call_result_context(&start.context, &response)
            .unwrap();
          station.queue.clear();
          station.stop_transaction(1, None, false, true).unwrap();
          if outcome != "stopped" {
            station.pending = Some(PendingCall {
              message_id: "stop".into(),
              sent_at: tokio::time::Instant::now(),
              call: station.queue.pop_front().unwrap(),
            });
            if outcome == "failed" {
              station
                .handle_call_error("stop", "GenericError", "")
                .unwrap();
              station.queue.clear();
            } else {
              station.handle_disconnect("lost the stop response");
              station.connected = true;
            }
            assert_eq!(
              station.composite_schedule_limit(1, None),
              Some((0.0, ChargingRateUnit::W))
            );
            station.stop_transaction(1, None, false, true).unwrap();
          }
          let stop = station.queue.pop_front().unwrap();
          station
            .apply_call_result_context(&stop.context, &json!({}))
            .unwrap();
        }
        _ => unreachable!(),
      }
      assert!(station.connectors[&1].transaction.is_none());
      assert_eq!(
        station.composite_schedule_limit(1, None),
        with_default.then_some((16.0, ChargingRateUnit::A))
      );
      station.set_connector_status(1, "Available", false).unwrap();
      station
        .start_transaction(1, "next".into(), false, None, false)
        .unwrap();
      assert_ne!(
        station.connectors[&1].status(),
        ConnectorStatus::SuspendedEvse
      );
    }
  }
}

#[test]
fn set_transaction_profiles_require_a_matching_session() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    let mut profile = transaction_profile(protocol);
    assert_eq!(
      station.apply_set_charging_profile(1, &profile).unwrap(),
      ResponseStatus::Rejected
    );
    station
      .start_transaction(1, "driver".into(), false, None, false)
      .unwrap();
    if protocol == OcppVersion::V1_6 {
      station.set_v1_6_transaction_id(1, 1, 42).unwrap();
      profile["transactionId"] = json!(43);
    } else {
      assert_eq!(
        station.apply_set_charging_profile(1, &profile).unwrap(),
        ResponseStatus::Rejected
      );
      profile["transactionId"] = json!("other");
    }
    assert_eq!(
      station.apply_set_charging_profile(1, &profile).unwrap(),
      ResponseStatus::Rejected
    );
    profile["transactionId"] = if protocol == OcppVersion::V1_6 {
      json!(42.0)
    } else {
      let id = "abcd1234-4321-4321-8abc-0123456789ab";
      station.transaction_mut(1, 1).unwrap().transaction_uid = id.to_owned();
      let upper = id.to_ascii_uppercase();
      assert_eq!(station.find_transaction_by_uid(&upper), Some(1));
      json!(upper)
    };
    for id in [0, 2] {
      assert_eq!(
        station.apply_set_charging_profile(id, &profile).unwrap(),
        ResponseStatus::Rejected
      );
    }
    for purpose in ["txprofile", "Unknown"] {
      let mut unsupported = profile.clone();
      unsupported.as_object_mut().unwrap().remove("transactionId");
      unsupported["chargingProfilePurpose"] = json!(purpose);
      assert_eq!(
        station.apply_set_charging_profile(1, &unsupported).unwrap(),
        ResponseStatus::Rejected
      );
    }
    assert_no_charging_profiles(&station);
    assert_eq!(
      station.apply_set_charging_profile(1, &profile).unwrap(),
      ResponseStatus::Accepted
    );
    assert_eq!(
      station.connectors[&1].status(),
      ConnectorStatus::SuspendedEvse
    );
    station.stop_transaction(1, None, false, false).unwrap();
    assert_no_charging_profiles(&station);
  }
}

#[test]
fn temporary_limits_reveal_only_the_latest_uncleared_default() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for clear in ["neither", "default", "temporary", "both"] {
      let mut station = simulator_for_tests_with_protocol(protocol);
      let default = |limit| {
        json!({
          "chargingProfilePurpose":"TxDefaultProfile", "chargingRateUnit":"A",
          "chargingSchedulePeriod":[{"limit":limit}]
        })
      };
      station.apply_set_charging_profile(0, &default(6)).unwrap();
      station
        .start_transaction(1, "first".into(), false, None, false)
        .unwrap();
      let profile = transaction_profile(protocol);
      install_remote_profile(&mut station, &profile);
      station.apply_set_charging_profile(0, &default(16)).unwrap();
      let latest = Some((16.0, ChargingRateUnit::A));
      let temporary = Some((0.0, ChargingRateUnit::W));
      assert_eq!(station.composite_schedule_limit(1, None), temporary);
      assert_eq!(station.composite_schedule_limit(2, None), latest);
      if clear != "neither" {
        let target = match clear {
          "default" => Some(0),
          "temporary" => Some(1),
          _ => None,
        };
        assert_eq!(
          station.clear_charging_profiles_matching(target, |_| true),
          ResponseStatus::Accepted
        );
      }
      let current = match clear {
        "temporary" => latest,
        "both" => None,
        _ => temporary,
      };
      assert_eq!(station.composite_schedule_limit(1, None), current);
      station.stop_transaction(1, None, false, false).unwrap();
      let expected = if matches!(clear, "default" | "both") {
        None
      } else {
        latest
      };
      assert_eq!(station.composite_schedule_limit(1, None), expected);
    }
  }
}

#[test]
fn reinstalling_an_effective_zero_limit_reconciles_the_local_phase() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for target in [0, 1] {
      let mut station = simulator_for_tests_with_protocol(protocol);
      let zero = zero_limit_profile(protocol);
      station.apply_set_charging_profile(target, &zero).unwrap();
      station
        .start_transaction(1, "driver".into(), false, None, false)
        .unwrap();
      station.set_connector_status(1, "Occupied", false).unwrap();
      station.connected = true;
      assert_eq!(
        station.apply_set_charging_profile(target, &zero).unwrap(),
        ResponseStatus::Accepted
      );
      assert_eq!(
        station.connectors[&1].status(),
        ConnectorStatus::SuspendedEvse
      );
      assert_profile_reports(&station, "SuspendedEVSE");
      station.apply_set_charging_profile(target, &zero).unwrap();
      assert_profile_reports(&station, "SuspendedEVSE");
    }
  }
}

#[test]
fn clearing_a_transaction_profile_reapplies_an_equal_default() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    let zero = zero_limit_profile(protocol);
    station.apply_set_charging_profile(0, &zero).unwrap();
    for id in 1..=2 {
      station
        .start_transaction(id, "driver".into(), false, None, false)
        .unwrap();
    }
    let temporary = profile_with_limit(protocol, "TxProfile", 2, "W", 0.0);
    install_remote_profile(&mut station, &temporary);
    for id in 1..=2 {
      station.set_connector_status(id, "Charging", false).unwrap();
    }
    station.connected = true;
    let status = if protocol == OcppVersion::V1_6 {
      station
        .clear_charging_profile_v1_6(&json!({"id": 2}))
        .unwrap()
    } else {
      station
        .clear_charging_profile_v2_x(&json!({"chargingProfileId": 2}))
        .unwrap()
    };
    assert_eq!(status, ResponseStatus::Accepted);
    assert_eq!(
      station.composite_schedule_limit(1, None),
      Some((0.0, ChargingRateUnit::W))
    );
    assert_eq!(
      station.connectors[&1].status(),
      ConnectorStatus::SuspendedEvse
    );
    assert_eq!(station.connectors[&2].status(), ConnectorStatus::Charging);
    assert_profile_reports(&station, "SuspendedEVSE");
  }
}

#[test]
fn station_defaults_follow_topology_and_respect_evse_scope() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    let zero = zero_limit_profile(protocol);
    let mut local =
      profile_with_limit(protocol, "TxDefaultProfile", 2, "W", 16.0);
    station.apply_set_charging_profile(0, &zero).unwrap();
    station.apply_connection_config(resized_station(protocol, 3));
    assert_eq!(station.connector_profile(3).unwrap().limit, 0.0);

    if protocol != OcppVersion::V1_6 {
      assert_eq!(
        station.apply_set_charging_profile(3, &local).unwrap(),
        ResponseStatus::Rejected
      );
      assert_eq!(station.connector_profile(3).unwrap().limit, 0.0);
      local["stackLevel"] = json!(1);
    }
    assert_eq!(
      station.apply_set_charging_profile(3, &local).unwrap(),
      ResponseStatus::Accepted
    );
    assert_eq!(station.connector_profile(3).unwrap().limit, 16.0);
    if protocol != OcppVersion::V1_6 {
      let mut clash = zero.clone();
      clash["stackLevel"] = json!(1);
      assert_eq!(
        station.apply_set_charging_profile(0, &clash).unwrap(),
        ResponseStatus::Rejected
      );
      assert_eq!(station.connector_profile(2).unwrap().limit, 0.0);
    }
    assert_eq!(
      station.clear_charging_profiles_matching(Some(3), |_| true),
      ResponseStatus::Accepted
    );
    assert_eq!(station.connector_profile(3).unwrap().limit, 0.0);
  }
}

#[test]
fn unsupported_purposes_preserve_the_default_and_active_phase() {
  for_each_v2_x_simulator(|protocol, mut station| {
    let zero = zero_limit_profile(protocol);
    station.apply_set_charging_profile(1, &zero).unwrap();
    station
      .start_transaction(1, "driver".into(), false, None, false)
      .unwrap();
    for purpose in [
      "PriorityCharging",
      "LocalGeneration",
      "ChargingStationExternalConstraints",
    ] {
      let mut profile = zero.clone();
      profile["chargingProfilePurpose"] = json!(purpose);
      profile["chargingSchedule"][0]["chargingSchedulePeriod"][0]["limit"] =
        json!(16);
      let status = station
        .set_charging_profile_v2_x(&json!({
          "evseId": 1, "chargingProfile": profile
        }))
        .unwrap();
      assert_eq!(status["status"], "Rejected");
      assert_eq!(station.connector_profile(1).unwrap().limit, 0.0);
      assert_eq!(
        station.connectors[&1].status(),
        ConnectorStatus::SuspendedEvse
      );
    }
  });
}

/// Sends a profile through schema validation, dispatch, and response encoding.
async fn profile_response(
  station: &mut Engine,
  action: &str,
  request: Value,
) -> Value {
  let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
  station
    .handle_incoming_call(&mut write, "profile", action, request)
    .await
    .unwrap();
  let OcppFrame::CallResult { payload, .. } = read_ocpp_frame(&mut peer).await
  else {
    panic!("expected a {action} response");
  };
  assert_schema_valid(
    &schema_path(
      v2_x_schema_dir(station.config.protocol),
      &format!("{action}Response.json"),
    ),
    &payload,
  );
  payload
}

#[tokio::test]
async fn unsupported_schedules_cannot_replace_a_station_limit() {
  let protocol = OcppVersion::V2_1;
  let mut station = simulator_for_tests_with_protocol(protocol);
  station.connected = true;
  let cap =
    profile_with_limit(protocol, "ChargingStationMaxProfile", 7, "W", 0.0);
  station.apply_set_charging_profile(0, &cap).unwrap();
  station
    .start_transaction(2, "driver".into(), false, None, true)
    .unwrap();
  let base = profile_with_limit(protocol, "TxDefaultProfile", 7, "W", 1600.0);

  for strict in [true, false] {
    station.config.strict = strict;
    for (level, key, value, reason) in [
      (
        "profile",
        "chargingProfileKind",
        json!("Dynamic"),
        "UnsupportedKind",
      ),
      ("profile", "dynUpdateInterval", json!(0), "InvalidProfile"),
      (
        "profile",
        "dynUpdateTime",
        json!(now_timestamp()),
        "InvalidProfile",
      ),
      ("schedule", "useLocalTime", json!(true), "InvalidSchedule"),
      ("schedule", "randomizedDelay", json!(1), "InvalidSchedule"),
      (
        "schedule",
        "limitAtSoC",
        json!({"soc": 80, "limit": 0}),
        "InvalidSchedule",
      ),
      ("period", "evseSleep", json!(true), "InvalidSchedule"),
      (
        "period",
        "operationMode",
        json!("ExternalLimits"),
        "InvalidOperationMode",
      ),
      ("period", "limit_L2", json!(0), "PhaseConflict"),
      ("period", "limit_L3", json!(0), "PhaseConflict"),
    ] {
      let mut profile = base.clone();
      let field = match level {
        "profile" => &mut profile,
        "schedule" => &mut profile["chargingSchedule"][0],
        _ => &mut profile["chargingSchedule"][0]["chargingSchedulePeriod"][0],
      };
      field[key] = value;
      let response = profile_response(
        &mut station,
        "SetChargingProfile",
        json!({"evseId": 1, "chargingProfile":profile}),
      )
      .await;
      assert_eq!(response["status"], "Rejected", "{key}");
      assert_eq!(response["statusInfo"]["reasonCode"], reason, "{key}");
      assert_eq!(
        station.connectors[&2].status(),
        ConnectorStatus::SuspendedEvse
      );
      assert_eq!(
        station.composite_schedule_limit(0, None),
        Some((0.0, ChargingRateUnit::W))
      );
      assert!(station.default_profiles.is_empty());
      assert_eq!(station.queue.len(), 1);
    }
  }
}

#[tokio::test]
async fn unsupported_later_periods_and_schedules_cannot_start_or_rebind() {
  let protocol = OcppVersion::V2_1;
  let mut station = simulator_for_tests_with_protocol(protocol);
  station.connected = true;
  station.config.strict = true;
  let mut later_period = transaction_profile(protocol);
  later_period["chargingSchedule"][0]["chargingSchedulePeriod"]
    .as_array_mut()
    .unwrap()
    .push(json!({"startPeriod": 60, "limit": 5, "evseSleep": true}));
  let mut later_schedule = transaction_profile(protocol);
  let mut second = later_schedule["chargingSchedule"][0].clone();
  second["id"] = json!(2);
  second["useLocalTime"] = json!(true);
  later_schedule["chargingSchedule"]
    .as_array_mut()
    .unwrap()
    .push(second);
  let mut invalid = vec![later_period, later_schedule];
  let mut negative = transaction_profile(protocol);
  negative["chargingSchedule"][0]["chargingSchedulePeriod"]
    .as_array_mut()
    .unwrap()
    .push(json!({"startPeriod": 60, "limit": -1}));
  invalid.push(negative);
  let mut offset = transaction_profile(protocol);
  offset["chargingSchedule"][0]["chargingSchedulePeriod"][0]["startPeriod"] =
    json!(1);
  invalid.push(offset);
  for phase in ["new", "queued", "sent"] {
    if phase == "queued" {
      station
        .start_transaction(1, "local".into(), false, None, true)
        .unwrap();
    } else if phase == "sent" {
      let (mut write, _rx, _tx, _peer) = in_memory_ws_pair().await;
      station.try_send_next(&mut write).await.unwrap();
      assert!(station.pending.is_some());
    }
    let before = station.queue.front().map(|call| call.payload.clone());
    for profile in &invalid {
      let request = json!({
        "evseId": 1, "remoteStartId": 4,
        "idToken": {"idToken":"other", "type":"Central"},
        "chargingProfile":profile
      });
      let result =
        profile_response(&mut station, "RequestStartTransaction", request)
          .await;
      assert_eq!(result, json!({"status":"Rejected"}));
      assert_eq!(station.queue.len(), usize::from(phase == "queued"));
      assert_eq!(
        station.queue.front().map(|call| &call.payload),
        before.as_ref()
      );
      let state = &station.connectors[&1];
      assert_eq!(state.transaction.is_some(), phase != "new");
      if let Some(tx) = &state.transaction {
        assert_eq!(tx.id_token, "local");
        assert_eq!(tx.remote_start_id, None);
        assert_eq!(tx.seq_no, 1);
      }
      assert_no_charging_profiles(&station);
    }
  }
}

#[tokio::test]
async fn disabled_schedule_options_preserve_ordinary_charging() {
  let protocol = OcppVersion::V2_1;
  let mut station = simulator_for_tests_with_protocol(protocol);
  station.config.strict = true;
  station.connected = true;
  let mut profile =
    profile_with_limit(protocol, "TxDefaultProfile", 1, "A", 16.0);
  let schedule = &mut profile["chargingSchedule"][0];
  schedule["useLocalTime"] = json!(false);
  schedule["randomizedDelay"] = json!(0.0);
  let period = &mut schedule["chargingSchedulePeriod"][0];
  period["operationMode"] = json!("ChargingOnly");
  period["evseSleep"] = json!(false);
  let result = profile_response(
    &mut station,
    "SetChargingProfile",
    json!({"evseId": 1, "chargingProfile": profile}),
  )
  .await;
  assert_eq!(result, json!({"status": "Accepted"}));
  profile["id"] = json!(2);
  profile["chargingProfilePurpose"] = json!("TxProfile");
  request_remote_start(&mut station, profile).await;
  assert_eq!(station.connectors[&1].status(), ConnectorStatus::Occupied);
  assert_eq!(
    station.composite_schedule_limit(1, None),
    Some((16.0, ChargingRateUnit::A))
  );
}

#[test]
fn permissive_profile_shapes_still_check_schedule_capabilities() {
  let mut station = simulator_for_tests_with_protocol(OcppVersion::V2_1);
  let schedule = json!({
    "chargingSchedulePeriod": [{"limit": 5}], "randomizedDelay": 1
  });
  for profile in [schedule.clone(), json!({"chargingSchedule": schedule})] {
    assert!(station.remote_start_profile(1, Some(&profile)).is_err());
    assert_eq!(
      station.apply_set_charging_profile(1, &profile).unwrap(),
      ResponseStatus::Rejected
    );
    assert_no_charging_profiles(&station);
  }
}

#[test]
fn grid_schedules_sum_the_effective_limits_in_one_unit() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    let profile = |id, unit, limit| {
      profile_with_limit(protocol, "TxDefaultProfile", id, unit, limit)
    };
    station
      .apply_set_charging_profile(1, &profile(1, "A", 0.1))
      .unwrap();
    assert!(composite_schedule(&station, 0, None).is_none());
    station
      .apply_set_charging_profile(2, &profile(2, "W", 0.2))
      .unwrap();
    assert!(composite_schedule(&station, 0, None).is_none());
    station
      .apply_set_charging_profile(2, &profile(2, "A", 16.0))
      .unwrap();
    station
      .start_transaction(1, "driver".into(), false, None, false)
      .unwrap();
    let max = profile_with_limit(
      protocol,
      protocol.station_maximum_purpose(),
      3,
      "A",
      0.4,
    );
    station.apply_set_charging_profile(0, &max).unwrap();
    assert!(composite_schedule(&station, 0, Some("W")).is_none());
    let grid = composite_schedule(&station, 0, None).unwrap();
    assert_eq!(grid["chargingRateUnit"], "A");
    assert_eq!(grid["chargingSchedulePeriod"][0]["limit"], 0.3);
  }
}

#[test]
fn suspended_legacy_limits_do_not_offset_grid_consumption() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    for (id, limit) in [(1, -5.0), (2, 10.0)] {
      let profile = profile_with_limit(
        protocol,
        "TxDefaultProfile",
        i64::from(id),
        "W",
        limit,
      );
      station.apply_set_charging_profile(id, &profile).unwrap();
      station
        .start_transaction(id, "driver".into(), false, None, false)
        .unwrap();
    }
    assert_eq!(
      station.connectors[&1].status(),
      ConnectorStatus::SuspendedEvse
    );
    for limit in [-5.0, -0.1, 0.0, 0.1] {
      let edited =
        profile_with_limit(protocol, "TxDefaultProfile", 1, "W", limit);
      station.apply_set_charging_profile(1, &edited).unwrap();
      let grid = composite_schedule(&station, 0, Some("W")).unwrap();
      assert_eq!(
        grid["chargingSchedulePeriod"][0]["limit"],
        10.0 + limit.max(0.0)
      );
    }
  }
}

#[test]
fn station_shares_round_down_from_the_stored_limit() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    station
      .start_transaction(1, "driver".into(), false, None, false)
      .unwrap();
    let mut cap = profile_with_limit(
      protocol,
      protocol.station_maximum_purpose(),
      1,
      "A",
      0.2,
    );
    let path = if protocol == OcppVersion::V1_6 {
      "/chargingSchedule/chargingSchedulePeriod/0/limit"
    } else {
      "/chargingSchedule/0/chargingSchedulePeriod/0/limit"
    };
    for (text, share) in [
      ("0.19999999999999998", 0.0),
      ("0.199999999999999999", 0.1),
      ("0.2", 0.1),
      ("1.3999999999999997", 0.6),
      ("1.7999999999999998", 0.8),
      ("1.8", 0.9),
      ("0.9999999999999999", 0.4),
      ("14e-1", 0.7),
      ("199999999999999980e-18", 0.0),
      ("2.000000000000000001e-1", 0.1),
    ] {
      for value in [serde_json::from_str(text).unwrap(), json!(text)] {
        *cap.pointer_mut(path).unwrap() = value;
        assert_eq!(
          station.apply_set_charging_profile(0, &cap).unwrap(),
          ResponseStatus::Accepted
        );
        for (id, expected) in [(1, share), (2, share), (0, 2.0 * share)] {
          let schedule = composite_schedule(&station, id, Some("A")).unwrap();
          assert_eq!(
            schedule["chargingSchedulePeriod"][0]["limit"], expected,
            "{text}"
          );
        }
        assert_eq!(
          station.connectors[&1].status() == ConnectorStatus::SuspendedEvse,
          share == 0.0
        );
      }
    }
  }
}

#[test]
fn station_shares_round_down_in_wire_tenths_at_the_supported_bound() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    for (count, limit, expected_share, expected_grid) in [
      // Dividing before scaling would lose a tenth on every connector.
      (3, 0.3, "0.1", "0.3"),
      (9, 1_000_000_000.0, "111111111.1", "999999999.9"),
    ] {
      station.apply_connection_config(resized_station(protocol, count));
      let cap = profile_with_limit(
        protocol,
        protocol.station_maximum_purpose(),
        1,
        "W",
        limit,
      );
      assert_eq!(
        station.apply_set_charging_profile(0, &cap).unwrap(),
        ResponseStatus::Accepted
      );
      for id in 0..=count {
        let schedule = composite_schedule(&station, id, Some("W")).unwrap();
        let expected = if id == 0 {
          expected_grid
        } else {
          expected_share
        };
        let reported = &schedule["chargingSchedulePeriod"][0]["limit"];
        assert_eq!(reported.to_string(), expected);
      }
    }
  }
}

#[test]
fn oversized_limits_cannot_replace_a_profile_or_start_a_transaction() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    let cap = profile_with_limit(
      protocol,
      protocol.station_maximum_purpose(),
      1,
      "A",
      0.0,
    );
    station.apply_set_charging_profile(0, &cap).unwrap();
    let installed = station.station_max_profile.clone();
    let path = if protocol == OcppVersion::V1_6 {
      "/chargingSchedule/chargingSchedulePeriod/0/limit"
    } else {
      "/chargingSchedule/0/chargingSchedulePeriod/0/limit"
    };
    let mut remote = profile_with_limit(protocol, "TxProfile", 2, "A", 1.0);
    assert!(station.remote_start_profile(1, Some(&remote)).is_ok());
    for value in [
      json!(1_000_000_000.0_f64.next_up()),
      json!(4_503_599_627_370_506_i64),
      json!("1000000000000001.07"),
      json!(f64::MAX),
    ] {
      let mut replacement = cap.clone();
      *replacement.pointer_mut(path).unwrap() = value.clone();
      assert_eq!(
        station.apply_set_charging_profile(0, &replacement).unwrap(),
        ResponseStatus::Rejected
      );
      *remote.pointer_mut(path).unwrap() = value;
      assert!(station.remote_start_profile(1, Some(&remote)).is_err());
      assert_eq!(station.station_max_profile, installed);
    }
    let mut local =
      profile_with_limit(protocol, "TxDefaultProfile", 1, "A", 0.0);
    *local.pointer_mut(path).unwrap() = json!("-1000000000.1");
    assert_eq!(
      station.apply_set_charging_profile(1, &local).unwrap(),
      ResponseStatus::Rejected
    );
    assert_eq!(station.station_max_profile, installed);
  }
}

#[test]
fn v2_1_rejects_negative_limits_before_changing_the_schedule() {
  let protocol = OcppVersion::V2_1;
  let mut station = simulator_for_tests_with_protocol(protocol);
  let default = profile_with_limit(protocol, "TxDefaultProfile", 1, "W", 5.0);
  station.apply_set_charging_profile(0, &default).unwrap();
  station
    .start_transaction(1, "driver".into(), false, None, false)
    .unwrap();
  for purpose in ["ChargingStationMaxProfile", "TxDefaultProfile", "TxProfile"]
  {
    let mut invalid = profile_with_limit(protocol, purpose, 1, "W", -5.0);
    let target = if purpose == "TxProfile" {
      assert!(station.remote_start_profile(1, Some(&invalid)).is_err());
      invalid["transactionId"] =
        json!(station.active_transaction_uid(1).unwrap());
      1
    } else {
      0
    };
    assert_eq!(
      station
        .apply_set_charging_profile(target, &invalid)
        .unwrap(),
      ResponseStatus::Rejected
    );
  }
  assert_eq!(
    station.composite_schedule_limit(0, None),
    Some((10.0, ChargingRateUnit::W))
  );
  assert_eq!(station.connectors[&1].status(), ConnectorStatus::Occupied);
  // Keep the remote ID distinct so ownership cannot mask a sign error.
  let mut remote = profile_with_limit(protocol, "TxProfile", 2, "W", 0.0);
  for (limit, valid) in [
    (serde_json::from_str("-1e-300").unwrap(), false),
    (json!("-1e-300"), false),
    (serde_json::from_str("-1e-400").unwrap(), true),
    (json!("-1e-400"), true),
    (json!("-0.000e-400"), true),
  ] {
    remote["chargingSchedule"][0]["chargingSchedulePeriod"][0]["limit"] = limit;
    assert_eq!(
      station.remote_start_profile(1, Some(&remote)).is_ok(),
      valid
    );
  }
}

#[test]
fn v2_1_reports_suspension_for_a_retained_negative_legacy_limit() {
  let legacy = OcppVersion::V2_0_1;
  let mut station = simulator_for_tests_with_protocol(legacy);
  for (target, limit) in [(1, -5.0), (2, 10.0)] {
    let profile =
      profile_with_limit(legacy, "TxDefaultProfile", target.into(), "W", limit);
    assert_eq!(
      station
        .apply_set_charging_profile(target, &profile)
        .unwrap(),
      ResponseStatus::Accepted
    );
  }
  station.apply_connection_config(resized_station(OcppVersion::V2_1, 2));
  for (id, limit) in [(0, 10.0), (1, 0.0), (2, 10.0)] {
    let schedule = composite_schedule(&station, id, Some("W")).unwrap();
    assert_eq!(schedule["chargingSchedulePeriod"][0]["limit"], limit);
  }
}

#[test]
fn retained_limits_use_the_wire_precision_of_the_active_protocol() {
  let mut station = simulator_for_tests_with_protocol(OcppVersion::V2_1);
  for (id, limit) in [(1, 1.25), (2, 0.05)] {
    let profile = profile_with_limit(
      OcppVersion::V2_1,
      "TxDefaultProfile",
      i64::from(id),
      "A",
      limit,
    );
    station.apply_set_charging_profile(id, &profile).unwrap();
  }
  station
    .start_transaction(2, "driver".into(), false, None, false)
    .unwrap();
  for (protocol, limits, status) in [
    (
      OcppVersion::V1_6,
      [1.2, 1.2, 0.0],
      ConnectorStatus::SuspendedEvse,
    ),
    (
      OcppVersion::V2_0_1,
      [1.2, 1.2, 0.0],
      ConnectorStatus::SuspendedEvse,
    ),
    (
      OcppVersion::V2_1,
      [1.3, 1.25, 0.05],
      ConnectorStatus::Occupied,
    ),
  ] {
    station.apply_connection_config(resized_station(protocol, 2));
    assert_eq!(station.connectors[&2].status(), status);
    for (id, expected) in (0..=2).zip(limits) {
      let schedule = composite_schedule(&station, id, Some("A")).unwrap();
      assert_eq!(schedule["chargingSchedulePeriod"][0]["limit"], expected);
    }
  }
}

#[tokio::test]
async fn strict_underflow_can_select_the_station_maximum_for_removal() {
  for protocol in v2_x_protocols() {
    let mut station = simulator_for_tests_with_protocol(protocol);
    station.config.strict = true;
    let cap =
      profile_with_limit(protocol, "ChargingStationMaxProfile", 7, "W", 0.0);
    station.apply_set_charging_profile(0, &cap).unwrap();
    let local = profile_with_limit(protocol, "TxDefaultProfile", 8, "W", 2.0);
    station.apply_set_charging_profile(1, &local).unwrap();
    for id in 1..=2 {
      station
        .start_transaction(id, "driver".into(), false, None, false)
        .unwrap();
      assert_eq!(
        station.connectors[&id].status(),
        ConnectorStatus::SuspendedEvse
      );
    }

    // The decoded criteria select EVSE zero, even in strict mode.
    let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
    let frame = r#"[2,"clear","ClearChargingProfile",{
      "chargingProfileCriteria":{"evseId":1e-400}
    }]"#;
    station
      .handle_ws_text(frame.into(), &mut write)
      .await
      .unwrap();
    assert!(matches!(read_ocpp_frame(&mut peer).await,
      OcppFrame::CallResult { payload, .. } if payload["status"] == "Accepted"
    ));
    assert!(station.station_max_profile.is_none());
    assert_eq!(station.default_profiles[&1].id, Some(8));
    for id in 1..=2 {
      assert_eq!(station.connectors[&id].status(), ConnectorStatus::Occupied);
    }
  }
}

#[test]
fn station_maximum_caps_both_connectors_in_either_installation_order() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let max_purpose = protocol.station_maximum_purpose();
    for max_first in [true, false] {
      let mut station = simulator_for_tests_with_protocol(protocol);
      let maximum = profile_with_limit(protocol, max_purpose, 40, "W", 0.0);
      let default =
        profile_with_limit(protocol, "TxDefaultProfile", 41, "W", 2.0);
      assert_eq!(
        station.apply_set_charging_profile(1, &maximum).unwrap(),
        ResponseStatus::Rejected
      );
      if max_first {
        assert_eq!(
          station.apply_set_charging_profile(0, &maximum).unwrap(),
          ResponseStatus::Accepted
        );
      }
      station.apply_set_charging_profile(0, &default).unwrap();
      for id in 1..=2 {
        station
          .start_transaction(id, "driver".into(), false, None, false)
          .unwrap();
      }
      let temporary =
        profile_with_limit(protocol, "TxProfile", 42, "W", 7000.0);
      install_remote_profile(&mut station, &temporary);
      if !max_first {
        assert_eq!(
          station.apply_set_charging_profile(0, &maximum).unwrap(),
          ResponseStatus::Accepted
        );
      }
      for id in 1..=2 {
        assert_eq!(
          station.composite_schedule_limit(id, None),
          Some((0.0, ChargingRateUnit::W))
        );
        assert_eq!(
          station.connectors[&id].status(),
          ConnectorStatus::SuspendedEvse
        );
      }
      let maximum = profile_with_limit(protocol, max_purpose, 40, "W", 7.3);
      station.apply_set_charging_profile(0, &maximum).unwrap();
      assert_eq!(
        station.composite_schedule_limit(1, None),
        Some((3.6, ChargingRateUnit::W))
      );
      assert_eq!(
        station.composite_schedule_limit(2, None),
        Some((2.0, ChargingRateUnit::W))
      );
      assert_ne!(
        station.connectors[&1].status(),
        ConnectorStatus::SuspendedEvse
      );
      assert_eq!(
        station.clear_charging_profiles_matching(Some(1), |p| p.id == Some(40)),
        ResponseStatus::Unknown
      );
      assert_eq!(
        station.clear_charging_profiles_matching(Some(0), |p| p.id == Some(40)),
        ResponseStatus::Accepted
      );
      assert_eq!(
        station.composite_schedule_limit(1, None),
        Some((7000.0, ChargingRateUnit::W))
      );
      station.stop_transaction(1, None, false, false).unwrap();
      assert_eq!(
        station.composite_schedule_limit(1, None),
        Some((2.0, ChargingRateUnit::W))
      );
    }
  }
}

#[test]
fn a_profile_id_replaces_every_copy_across_scopes() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    let default =
      profile_with_limit(protocol, "TxDefaultProfile", 42, "A", 16.0);
    let mut temporary = profile_with_limit(protocol, "TxProfile", 42, "W", 0.0);
    station
      .start_transaction(1, "driver".into(), false, None, false)
      .unwrap();
    install_remote_profile(&mut station, &temporary);
    station.apply_set_charging_profile(0, &default).unwrap();
    for id in 1..=2 {
      assert_eq!(
        station.composite_schedule_limit(id, None),
        Some((16.0, ChargingRateUnit::A))
      );
    }
    assert!(station.connectors[&1].transaction_profile().is_none());

    if protocol != OcppVersion::V1_6 {
      temporary["transactionId"] =
        station.active_transaction_uid(1).unwrap().into();
    }
    assert_eq!(
      station.apply_set_charging_profile(1, &temporary).unwrap(),
      ResponseStatus::Accepted
    );
    assert_eq!(station.composite_schedule_limit(2, None), None);
    assert_eq!(
      station.connectors[&1].status(),
      ConnectorStatus::SuspendedEvse
    );
    station.stop_transaction(1, None, false, false).unwrap();
    assert_no_charging_profiles(&station);
  }
}

#[test]
fn clear_by_id_finds_hidden_defaults_and_live_transaction_profiles() {
  let protocol = OcppVersion::V1_6;
  let mut station = simulator_for_tests();
  let default = profile_with_limit(protocol, "TxDefaultProfile", 41, "A", 16.0);
  let temporary = profile_with_limit(protocol, "TxProfile", 42, "W", 0.0);
  station.apply_set_charging_profile(1, &default).unwrap();
  station
    .start_transaction(1, "driver".into(), false, None, false)
    .unwrap();
  station.apply_set_charging_profile(1, &temporary).unwrap();
  let clear = |station: &mut Engine, id| {
    station
      .clear_charging_profile_v1_6(
        &json!({"id": id, "connectorId": 0, "stackLevel": 100}),
      )
      .unwrap()
  };
  assert_eq!(clear(&mut station, 41), ResponseStatus::Accepted);
  assert_eq!(
    station.connectors[&1].status(),
    ConnectorStatus::SuspendedEvse
  );
  assert_eq!(clear(&mut station, 42), ResponseStatus::Accepted);
  assert_eq!(station.connectors[&1].status(), ConnectorStatus::Charging);
  assert_no_charging_profiles(&station);
}

#[tokio::test]
async fn clearing_a_pending_profile_keeps_the_authorization() {
  for in_flight in [false, true] {
    for clear in [
      json!({"id":17, "connectorId":0}),
      json!({
        "connectorId":1, "chargingProfilePurpose":"TxProfile", "stackLevel":0
      }),
      json!({}),
    ] {
      let mut station = simulator_for_tests();
      let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
      let profile = if clear.get("id").is_some() {
        profile_with_limit(OcppVersion::V1_6, "TxProfile", 17, "W", 0.0)
      } else {
        // The same criteria apply to inferred purposes and stack levels.
        json!({"chargingProfileId":17, "chargingSchedulePeriod":[{"limit":0}]})
      };
      station
        .enqueue_remote_start_authorize_v1_6(1, "driver".into(), Some(&profile))
        .unwrap();
      if in_flight {
        station.try_send_next(&mut write).await.unwrap();
      }
      for other in [
        json!({"connectorId":0}),
        json!({"connectorId":2}),
        json!({"id":18}),
        json!({"stackLevel":1}),
        json!({"chargingProfilePurpose":"ChargePointMaxProfile"}),
      ] {
        assert_eq!(
          station.clear_charging_profile_v1_6(&other).unwrap(),
          ResponseStatus::Unknown
        );
      }
      assert_eq!(
        station.clear_charging_profile_v1_6(&clear).unwrap(),
        ResponseStatus::Accepted
      );
      assert_eq!(
        station.clear_charging_profile_v1_6(&clear).unwrap(),
        ResponseStatus::Unknown
      );
      assert!(station.remote_start_pending(1));
      station.try_send_next(&mut write).await.unwrap();
      let OcppFrame::Call {
        message_id, action, ..
      } = read_ocpp_frame(&mut peer).await
      else {
        panic!("expected authorization");
      };
      assert_eq!(action, "Authorize");
      station
        .handle_call_result(
          &message_id,
          &json!({"idTagInfo":{"status":"Accepted"}}),
        )
        .unwrap();
      assert_eq!(station.queue.front().unwrap().action, "StartTransaction");
      assert_eq!(station.connectors[&1].status(), ConnectorStatus::Charging);
      assert_no_charging_profiles(&station);
    }
  }
}

#[tokio::test]
async fn station_cap_supersedes_a_remote_profile_awaiting_authorization() {
  let protocol = OcppVersion::V1_6;
  for in_flight in [false, true] {
    let mut station = simulator_for_tests();
    let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
    let temporary = profile_with_limit(protocol, "TxProfile", 17, "A", 16.0);
    station
      .enqueue_remote_start_authorize_v1_6(1, "driver".into(), Some(&temporary))
      .unwrap();
    if in_flight {
      station.try_send_next(&mut write).await.unwrap();
    }
    let cap =
      profile_with_limit(protocol, "ChargePointMaxProfile", 17, "W", 0.0);
    assert_eq!(
      station
        .set_charging_profile_v1_6(&json!({
          "connectorId": 0, "csChargingProfiles": cap
        }))
        .unwrap(),
      ResponseStatus::Accepted
    );
    station.try_send_next(&mut write).await.unwrap();
    let OcppFrame::Call {
      message_id, action, ..
    } = read_ocpp_frame(&mut peer).await
    else {
      panic!("expected an authorization request");
    };
    assert_eq!(action, "Authorize");
    station
      .handle_call_result(
        &message_id,
        &json!({"idTagInfo": {"status": "Accepted"}}),
      )
      .unwrap();
    assert_eq!(station.queue.front().unwrap().action, "StartTransaction");
    assert_eq!(
      station.connectors[&1].status(),
      ConnectorStatus::SuspendedEvse
    );
    assert_eq!(
      station.composite_schedule_limit(0, None),
      Some((0.0, ChargingRateUnit::W))
    );
  }
}

#[test]
fn incompatible_units_preserve_installed_and_pending_profiles() {
  let protocol = OcppVersion::V1_6;
  let mut station = simulator_for_tests();
  let maximum =
    profile_with_limit(protocol, "ChargePointMaxProfile", 40, "W", 0.0);
  let temporary = profile_with_limit(protocol, "TxProfile", 41, "A", 16.0);
  station
    .enqueue_remote_start_authorize_v1_6(1, "driver".into(), Some(&temporary))
    .unwrap();
  assert_eq!(
    station.apply_set_charging_profile(0, &maximum).unwrap(),
    ResponseStatus::Rejected
  );
  station.queue.clear();
  assert_eq!(
    station.apply_set_charging_profile(0, &maximum).unwrap(),
    ResponseStatus::Accepted
  );
  assert!(station.remote_start_profile(1, Some(&temporary)).is_err());
  station
    .start_transaction(1, "local".into(), false, None, false)
    .unwrap();
  assert_eq!(
    station.apply_set_charging_profile(1, &temporary).unwrap(),
    ResponseStatus::Rejected
  );
  assert_eq!(
    station.composite_schedule_limit(1, None),
    Some((0.0, ChargingRateUnit::W))
  );
  let mut replacement = temporary;
  replacement["chargingProfileId"] = json!(40);
  assert_eq!(
    station.apply_set_charging_profile(1, &replacement).unwrap(),
    ResponseStatus::Accepted
  );
  assert_eq!(station.composite_schedule_limit(2, None), None);
  assert_eq!(
    station.composite_schedule_limit(1, None),
    Some((16.0, ChargingRateUnit::A))
  );
}

#[test]
fn resizing_the_station_recalculates_its_charging_budget() {
  let protocol = OcppVersion::V1_6;
  let mut station = simulator_for_tests();
  let maximum =
    profile_with_limit(protocol, "ChargePointMaxProfile", 40, "W", 0.2);
  station.apply_set_charging_profile(0, &maximum).unwrap();
  station
    .start_transaction(1, "driver".into(), false, None, false)
    .unwrap();
  for (count, share, status) in [
    (3, 0.0, ConnectorStatus::SuspendedEvse),
    (2, 0.1, ConnectorStatus::Charging),
  ] {
    station.apply_connection_config(resized_station(protocol, count));
    assert_eq!(station.connectors[&1].status(), status);
    assert_eq!(station.latest_statuses[&1].status, status);
    assert_eq!(
      station.composite_schedule_limit(count, None),
      Some((share, ChargingRateUnit::W))
    );
  }
  station.apply_connection_config(resized_station(OcppVersion::V2_0_1, 2));
  assert_eq!(station.clear_charging_profile_v2_x(&json!({
    "chargingProfileCriteria": {"evseId": 0, "chargingProfilePurpose": "ChargingStationMaxProfile"}
  })).unwrap(), ResponseStatus::Accepted);
  assert_no_charging_profiles(&station);
}

/// Queries the wire schedule and checks its target and response schema.
fn composite_schedule(
  station: &Engine,
  connector: u16,
  unit: Option<&str>,
) -> Option<Value> {
  let protocol = station.config.protocol;
  let mut request = json!({"duration": 60});
  if let Some(unit) = unit {
    request["chargingRateUnit"] = json!(unit);
  }
  let (response, field, id_path, dir) = if protocol == OcppVersion::V1_6 {
    request["connectorId"] = json!(connector);
    (
      station.get_composite_schedule_v1_6(&request).unwrap(),
      "chargingSchedule",
      "/connectorId",
      "schemas/1.6",
    )
  } else {
    request["evseId"] = json!(connector);
    (
      station.get_composite_schedule_v2_x(&request).unwrap(),
      "schedule",
      "/schedule/evseId",
      v2_x_schema_dir(protocol),
    )
  };
  assert_schema_valid(
    &schema_path(dir, "GetCompositeScheduleResponse.json"),
    &response,
  );
  if response["status"] == "Rejected" {
    assert!(response.get(field).is_none());
    return None;
  }
  assert_eq!(response["status"], "Accepted");
  assert_eq!(response.pointer(id_path), Some(&json!(connector)));
  Some(response[field].clone())
}

fn resized_station(
  protocol: OcppVersion,
  connectors: u16,
) -> SimulatorConnectionConfig {
  crate::SimulatorSettings::builder()
    .protocol(protocol)
    .connectors(connectors)
    .connection("ws://localhost", "CP")
    .build()
    .unwrap()
    .connection_config()
    .unwrap()
}

fn zero_limit_profile(protocol: OcppVersion) -> Value {
  profile_with_limit(protocol, "TxDefaultProfile", 1, "W", 0.0)
}

fn profile_with_limit(
  protocol: OcppVersion,
  purpose: &str,
  id: i64,
  unit: &str,
  limit: f64,
) -> Value {
  let mut schedule = json!({
    "startSchedule": "2026-11-03T00:00:00Z",
    "chargingRateUnit": unit,
    "chargingSchedulePeriod": [{"startPeriod": 0, "limit": limit}],
  });
  let mut profile = json!({
    "stackLevel": 0,
    "chargingProfilePurpose": purpose,
    "chargingProfileKind": "Absolute",
  });
  if protocol == OcppVersion::V1_6 {
    profile["chargingProfileId"] = json!(id);
    profile["chargingSchedule"] = schedule;
    assert_schema_valid(
      "schemas/1.6/SetChargingProfile.json",
      &json!({"connectorId": 1, "csChargingProfiles": profile}),
    );
  } else {
    schedule["id"] = json!(1);
    profile["id"] = json!(id);
    profile["chargingSchedule"] = json!([schedule]);
    assert_schema_valid(
      &schema_path(v2_x_schema_dir(protocol), "SetChargingProfileRequest.json"),
      &json!({"evseId": 1, "chargingProfile": profile}),
    );
  }
  profile
}

/// Exercises the wire response and the effect on an unrelated transaction.
async fn reject_replacements(
  protocol: OcppVersion,
  cases: Vec<(Value, &'static str)>,
) {
  use crate::simulator::events::Publisher;
  let mut station = simulator_for_tests_with_protocol(protocol);
  station.connected = true;
  let cap =
    profile_with_limit(protocol, "ChargingStationMaxProfile", 7, "W", 0.0);
  station.apply_set_charging_profile(0, &cap).unwrap();
  station
    .start_transaction(2, "driver".into(), false, None, true)
    .unwrap();
  let (publisher, observations, mut events) = Publisher::new(protocol);
  station.initialize_observations(publisher);
  let before = observations.snapshot();
  let installed = station.station_max_profile.clone();
  let original = station.queue[0].payload.clone();
  for strict in [true, false] {
    station.config.strict = strict;
    for (profile, reason) in &cases {
      let target = u16::from(
        profile["chargingProfilePurpose"] != "ChargingStationMaxProfile",
      );
      let result = profile_response(
        &mut station,
        "SetChargingProfile",
        json!({"evseId": target, "chargingProfile": profile}),
      )
      .await;
      assert_eq!(result["status"], "Rejected", "{profile}");
      assert_eq!(result["statusInfo"]["reasonCode"], *reason, "{profile}");
      assert_eq!(station.station_max_profile, installed);
      assert!(station.default_profiles.is_empty());
      assert_eq!(station.queue.len(), 1);
      assert_eq!(station.queue[0].payload, original);
      assert_eq!(
        station.composite_schedule_limit(2, None),
        Some((0.0, ChargingRateUnit::W))
      );
      assert_eq!(observations.snapshot(), before);
    }
  }
  for _ in 0..observations.snapshot_with_sequence().1 {
    assert!(!matches!(
      events.recv().await.unwrap().kind,
      crate::EventKind::ConnectorChanged { .. }
    ));
  }
}

#[tokio::test]
async fn schedule_relationships_protect_other_evses() {
  for protocol in v2_x_protocols() {
    let base = profile_with_limit(protocol, "TxDefaultProfile", 7, "W", 16.0);
    let mut cases = Vec::new();
    for offsets in [vec![10], vec![0, 0], vec![0, 60, 30]] {
      let mut profile = base.clone();
      profile["chargingSchedule"][0]["chargingSchedulePeriod"] = Value::Array(
        offsets
          .into_iter()
          .map(|offset| json!({"startPeriod":offset, "limit":16}))
          .collect(),
      );
      cases.push((profile, "InvalidSchedule"));
    }
    for kind in ["Absolute", "Recurring", "Relative"] {
      let mut profile = base.clone();
      profile["chargingProfileKind"] = json!(kind);
      if kind != "Relative" {
        profile["chargingSchedule"][0]
          .as_object_mut()
          .unwrap()
          .remove("startSchedule");
      }
      if kind == "Recurring" {
        profile["recurrencyKind"] = json!("Daily");
      }
      cases.push((profile, "InvalidSchedule"));
    }
    let mut phases = base.clone();
    phases["chargingSchedule"][0]["chargingSchedulePeriod"]
      .as_array_mut()
      .unwrap()
      .push(json!({
        "startPeriod":60, "limit":5, "phaseToUse":1, "numberPhases":3
      }));
    cases.push((phases, "InvalidSchedule"));
    let mut maximum = base.clone();
    maximum["chargingProfilePurpose"] = json!("ChargingStationMaxProfile");
    maximum["chargingProfileKind"] = json!("Relative");
    maximum["chargingSchedule"][0]
      .as_object_mut()
      .unwrap()
      .remove("startSchedule");
    cases.push((maximum, "InvalidProfile"));
    let mut multiple = base.clone();
    let mut other = multiple["chargingSchedule"][0].clone();
    other["id"] = json!(2);
    multiple["chargingSchedule"]
      .as_array_mut()
      .unwrap()
      .push(other);
    cases.push((multiple, "InvalidSchedule"));
    let mut window = base;
    window["validFrom"] = json!("2026-01-02T00:00:00Z");
    window["validTo"] = json!("2026-01-01T00:00:00Z");
    cases.push((window, "InvalidProfile"));
    reject_replacements(protocol, cases).await;
  }
}

#[tokio::test]
async fn later_limits_and_setpoints_protect_other_evses() {
  let protocol = OcppVersion::V2_1;
  let base = profile_with_limit(protocol, "TxDefaultProfile", 7, "W", 16.0);
  let mut missing = base.clone();
  missing["chargingSchedule"][0]["chargingSchedulePeriod"]
    .as_array_mut()
    .unwrap()
    .push(json!({"startPeriod":60}));
  let mut cases = vec![(missing, "InvalidSchedule")];
  for (key, number, reason) in [
    ("limit", "-1", "InvalidSchedule"),
    ("limit", "1000000000.1", "InvalidSchedule"),
    ("setpoint", "5.000000000000001", "InvalidSchedule"),
    ("setpoint", "-5000000000000001e-15", "InvalidSchedule"),
    ("dischargeLimit_L2", "-2", "PhaseConflict"),
    ("setpoint_L3", "1", "PhaseConflict"),
    ("setpointReactive_L2", "1", "PhaseConflict"),
  ] {
    let mut profile = base.clone();
    let mut period =
      json!({"startPeriod": 60, "limit": 5, "dischargeLimit": -5});
    period[key] = serde_json::from_str(number).unwrap();
    profile["chargingSchedule"][0]["chargingSchedulePeriod"]
      .as_array_mut()
      .unwrap()
      .push(period);
    cases.push((profile, reason));
  }
  reject_replacements(protocol, cases).await;
}

#[tokio::test]
async fn remote_starts_cannot_displace_a_station_maximum() {
  for (protocol, authorize) in [
    (OcppVersion::V1_6, "true"),
    (OcppVersion::V1_6, "false"),
    (OcppVersion::V2_0_1, "false"),
    (OcppVersion::V2_1, "false"),
  ] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    station.config.strict = true;
    station.connected = true;
    station
      .set_local_configuration("AuthorizeRemoteTxRequests", authorize)
      .unwrap();
    let cap = profile_with_limit(
      protocol,
      protocol.station_maximum_purpose(),
      5,
      "W",
      0.0,
    );
    station.apply_set_charging_profile(0, &cap).unwrap();
    let tx = profile_with_limit(protocol, "TxProfile", 5, "W", 16.0);
    let (action, mut request) = if protocol == OcppVersion::V1_6 {
      (
        "RemoteStartTransaction",
        json!({"connectorId":1, "idTag":"first"}),
      )
    } else {
      (
        "RequestStartTransaction",
        json!({"evseId":1, "remoteStartId":42,
          "idToken":{"idToken":"first","type":"Central"}}),
      )
    };
    request["chargingProfile"] = tx;
    let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
    station
      .handle_incoming_call(&mut write, "remote", action, request)
      .await
      .unwrap();
    let OcppFrame::CallResult { payload, .. } =
      read_ocpp_frame(&mut peer).await
    else {
      panic!("expected a remote start response")
    };
    assert_eq!(payload, json!({"status":"Rejected"}));
    assert!(station.queue.is_empty());
    assert!(station.connectors[&1].transaction.is_none());
    assert_eq!(
      station.composite_schedule_limit(2, None),
      Some((0.0, ChargingRateUnit::W))
    );
  }
}

#[tokio::test]
async fn pending_authorizations_keep_their_profile_ids_until_cleared() {
  let tx = transaction_profile(OcppVersion::V1_6);
  for in_flight in [false, true] {
    let mut station = simulator_for_tests();
    let (mut write, _rx, _tx, mut peer) = in_memory_ws_pair().await;
    station
      .enqueue_remote_start_authorize_v1_6(1, "one".into(), Some(&tx))
      .unwrap();
    if in_flight {
      station.try_send_next(&mut write).await.unwrap();
    }
    assert!(
      station
        .enqueue_remote_start_authorize_v1_6(2, "two".into(), Some(&tx))
        .is_err()
    );
    assert!(!station.remote_start_pending(2));
    assert_eq!(
      station
        .clear_charging_profile_v1_6(&json!({"id": 1}))
        .unwrap(),
      ResponseStatus::Accepted
    );
    station
      .enqueue_remote_start_authorize_v1_6(2, "two".into(), Some(&tx))
      .unwrap();
    station.try_send_next(&mut write).await.unwrap();
    let OcppFrame::Call { message_id, .. } = read_ocpp_frame(&mut peer).await
    else {
      panic!("expected authorization")
    };
    station
      .handle_call_result(
        &message_id,
        &json!({"idTagInfo":{"status":"Accepted"}}),
      )
      .unwrap();
    assert_eq!(station.connectors[&1].status(), ConnectorStatus::Charging);
    assert!(station.connector_profile(1).is_none());
    assert!(station.remote_start_pending(2));
    assert_eq!(
      station
        .clear_charging_profile_v1_6(&json!({"id": 1}))
        .unwrap(),
      ResponseStatus::Accepted
    );
  }
}

#[tokio::test]
async fn remote_rebinding_can_replace_only_its_own_override() {
  for protocol in v2_x_protocols() {
    let mut station = simulator_for_tests_with_protocol(protocol);
    station.connected = true;
    station.config.strict = true;
    let base = profile_with_limit(protocol, "TxDefaultProfile", 8, "W", 16.0);
    station.apply_set_charging_profile(1, &base).unwrap();
    let temporary = transaction_profile(protocol);
    request_remote_start(&mut station, temporary.clone()).await;
    let (mut write, _rx, _tx, _peer) = in_memory_ws_pair().await;
    station.try_send_next(&mut write).await.unwrap();
    let original = station.pending.as_ref().unwrap().call.payload.clone();
    // The initial occupancy belongs to the unanswered start. Queue an
    // independent observation to check that rebinding leaves it intact.
    assert!(station.queue.is_empty());
    station.enqueue_status_notification(1).unwrap();
    let queued = station.queue[0].payload.clone();
    let rebind = |id| {
      let profile = profile_with_limit(protocol, "TxProfile", id, "W", 6.0);
      json!({"evseId":1, "remoteStartId":43,
        "idToken":{"idToken":"second","type":"Central"},
        "chargingProfile":profile})
    };
    let action = "RequestStartTransaction";
    let rejected = profile_response(&mut station, action, rebind(8)).await;
    assert_eq!(rejected, json!({"status":"Rejected"}));
    assert_eq!(station.queue.len(), 1);
    assert_eq!(station.queue[0].payload, queued);
    assert_eq!(station.pending.as_ref().unwrap().call.payload, original);
    let tx = station.connectors[&1].transaction.as_ref().unwrap();
    assert_eq!(tx.remote_start_id, Some(42));
    assert_eq!(tx.credential_generation, 0);
    assert_eq!(
      station.connectors[&1].status(),
      ConnectorStatus::SuspendedEvse
    );
    assert!(station.remote_start_profile(2, Some(&temporary)).is_err());
    let accepted = profile_response(&mut station, action, rebind(1)).await;
    assert_eq!(accepted["status"], "Accepted");
    assert_eq!(station.connectors[&1].status(), ConnectorStatus::Occupied);
    assert_eq!(station.connector_profile(1).unwrap().limit, 6.0);
    assert_eq!(station.default_profiles[&1].id, Some(8));
    assert_eq!(
      station.queue[1].payload["transactionInfo"]["remoteStartId"],
      43
    );
  }
}

#[tokio::test]
async fn valid_periods_allow_exact_decimal_boundaries() {
  let protocol = OcppVersion::V2_1;
  let mut station = simulator_for_tests_with_protocol(protocol);
  station.config.strict = true;
  let mut profile =
    profile_with_limit(protocol, "TxDefaultProfile", 2, "W", 16.0);
  profile["chargingProfileKind"] = json!("Relative");
  let schedule = &mut profile["chargingSchedule"][0];
  schedule.as_object_mut().unwrap().remove("startSchedule");
  schedule["chargingSchedulePeriod"] = serde_json::from_str(
    r#"[
    {"startPeriod":0,"limit":5,"setpoint":500e-2,"dischargeLimit":-5},
    {"startPeriod":1,"limit":5,"setpoint":-0.050e2,"dischargeLimit":-5},
    {"startPeriod":2,"limit":5,"setpoint":4.999999999999999999},
    {"startPeriod":3,"limit":0,"numberPhases":1,"phaseToUse":3}
  ]"#,
  )
  .unwrap();
  let result = profile_response(
    &mut station,
    "SetChargingProfile",
    json!({"evseId":1,"chargingProfile":profile}),
  )
  .await;
  assert_eq!(result, json!({"status":"Accepted"}));
  assert_eq!(
    station.composite_schedule_limit(1, None),
    Some((5.0, ChargingRateUnit::W))
  );
}

#[test]
fn malformed_later_periods_cannot_hide_behind_a_valid_limit() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    let max = profile_with_limit(
      protocol,
      protocol.station_maximum_purpose(),
      7,
      "W",
      0.0,
    );
    station.apply_set_charging_profile(0, &max).unwrap();
    let mut profile =
      profile_with_limit(protocol, "TxDefaultProfile", 7, "W", 16.0);
    let schedule = if protocol == OcppVersion::V1_6 {
      &mut profile["chargingSchedule"]
    } else {
      &mut profile["chargingSchedule"][0]
    };
    schedule["chargingSchedulePeriod"]
      .as_array_mut()
      .unwrap()
      .push(json!({"startPeriod":1,"limit":"NaN"}));
    assert!(station.apply_set_charging_profile(1, &profile).is_err());
    assert_eq!(
      station.composite_schedule_limit(2, None),
      Some((0.0, ChargingRateUnit::W))
    );
    assert!(station.default_profiles.is_empty());
  }
}
