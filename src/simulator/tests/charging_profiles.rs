use serde_json::json;

use super::*;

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
      .map(|item| item.status.display()),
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
      .map(|item| item.status.display()),
    Some("Charging")
  );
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
    assert_eq!(suspend_status, ResponseStatus::Accepted);
    assert_eq!(
      simulator
        .connectors
        .get(&1)
        .map(|item| item.status.display()),
      Some("SuspendedEVSE")
    );

    let resume_status = simulator
      .set_charging_profile_v2_x(&resume_payload)
      .expect("resume profile should parse");
    assert_eq!(resume_status, ResponseStatus::Accepted);
    assert_eq!(
      simulator
        .connectors
        .get(&1)
        .map(|item| item.status.display()),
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
      station.connectors[&1].status,
      ConnectorStatus::SuspendedEvse
    );

    station.apply_set_charging_profile(0, &profile).unwrap();
    assert_eq!(clear(&mut station, Some(1), 0), ResponseStatus::Unknown);
    station
      .apply_remote_start_charging_profile(1, Some(&profile))
      .unwrap();
    assert_eq!(clear(&mut station, Some(0), 1), ResponseStatus::Unknown);
    assert_eq!(clear(&mut station, Some(0), 0), ResponseStatus::Accepted);
    assert_eq!(station.connectors[&1].offered_limit, Some(0.0));
    assert_eq!(
      station.connectors[&1].status,
      ConnectorStatus::SuspendedEvse
    );
    assert!(station.connectors[&2].offered_limit.is_none());
    assert_eq!(
      station.connectors[&2].status,
      station.active_charging_status(2)
    );
    assert_eq!(clear(&mut station, Some(0), 0), ResponseStatus::Unknown);
    assert_eq!(clear(&mut station, Some(1), 0), ResponseStatus::Accepted);

    station.apply_set_charging_profile(0, &profile).unwrap();
    station.apply_set_charging_profile(2, &profile).unwrap();
    assert_eq!(clear(&mut station, None, 0), ResponseStatus::Accepted);
    assert!(station.charging_profiles.is_empty());
    assert!(
      station
        .connectors
        .values()
        .all(|state| state.offered_limit.is_none())
    );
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
  assert!(!simulator.charging_profiles.contains_key(&1));
  assert!(simulator.charging_profiles.contains_key(&2));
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
  assert!(simulator.charging_profiles.contains_key(&1));

  assert_eq!(
    simulator
      .clear_charging_profile_v1_6(&json!({
        "chargingProfilePurpose": "TxProfile",
        "stackLevel": 2
      }))
      .expect("clear request should parse"),
    ResponseStatus::Accepted
  );
  assert!(!simulator.charging_profiles.contains_key(&1));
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
        .expect("profile should parse"),
      ResponseStatus::Accepted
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
        .expect("profile should parse"),
      ResponseStatus::Accepted
    );
    assert_eq!(
      simulator
        .clear_charging_profile_v2_x(&json!({
          "chargingProfileId": 99
        }))
        .expect("clear request should parse"),
      ResponseStatus::Unknown
    );
    assert!(simulator.charging_profiles.contains_key(&1));

    assert_eq!(
      simulator
        .clear_charging_profile_v2_x(&json!({
          "chargingProfileId": 10
        }))
        .expect("clear request should parse"),
      ResponseStatus::Accepted
    );
    assert!(!simulator.charging_profiles.contains_key(&1));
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
    assert_eq!(
      simulator
        .set_charging_profile_v2_x(&json!({
          "evseId": 2,
          "chargingProfile": {
            "id": 20,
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
        .expect("profile should parse"),
      ResponseStatus::Accepted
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
    assert!(simulator.charging_profiles.contains_key(&2));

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
    assert!(!simulator.charging_profiles.contains_key(&2));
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
        let mut request = json!({
          "connectorId": 1,
          "evseId": 1,
          "duration": 60
        });
        if let Some(requested_unit) = requested_unit {
          request["chargingRateUnit"] = json!(requested_unit);
        }
        let response = if protocol == OcppVersion::V1_6 {
          simulator.get_composite_schedule_v1_6(&request).unwrap()
        } else {
          simulator.get_composite_schedule_v2_x(&request).unwrap()
        };
        if requested_unit == Some(other_unit) {
          assert_eq!(response["status"], "Rejected");
          assert!(response.get("schedule").is_none());
          assert!(response.get("chargingSchedule").is_none());
        } else {
          assert_eq!(response["status"], "Accepted");
          let schedule = if protocol == OcppVersion::V1_6 {
            &response["chargingSchedule"]
          } else {
            &response["schedule"]
          };
          assert_eq!(schedule["chargingRateUnit"], unit);
          assert_eq!(schedule["chargingSchedulePeriod"][0]["limit"], 16.0);
        }
        let schema = if protocol == OcppVersion::V1_6 {
          "schemas/1.6/GetCompositeScheduleResponse.json".to_string()
        } else {
          schema_path(
            v2_x_schema_dir(protocol),
            "GetCompositeScheduleResponse.json",
          )
        };
        assert_schema_valid(&schema, &response);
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
      serde_json::from_str("1e999").unwrap(),
    ] {
      *profile.pointer_mut(path).unwrap() = limit;
      assert!(station.apply_set_charging_profile(0, &profile).is_err());
      assert_eq!(station.charging_profiles.len(), 1);
      assert_eq!(station.charging_profiles[&1].payload, original);
      assert_eq!(
        station.connectors[&1].status,
        ConnectorStatus::SuspendedEvse
      );
      assert_eq!(station.connectors[&1].offered_limit, Some(0.0));
      assert_eq!(station.connectors[&2].offered_limit, None);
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
    assert_eq!(station.connectors[&1].offered_limit, Some(16.5));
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
    assert!(simulator.charging_profiles.is_empty());
    assert!(simulator.connectors[&1].offered_limit.is_none());
  });
}

#[test]
fn stored_zero_profile_suspends_subsequent_transaction_start() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for remote_start in [false, true] {
      let mut simulator = simulator_for_tests_with_protocol(protocol);
      simulator
        .apply_set_charging_profile(1, &zero_limit_profile(protocol))
        .unwrap();
      assert_eq!(simulator.connectors[&1].status, ConnectorStatus::Available);
      simulator
        .start_transaction(1, "TOKEN".into(), remote_start, None, true)
        .unwrap();
      assert_eq!(
        simulator.connectors[&1].status,
        ConnectorStatus::SuspendedEvse
      );

      let context = simulator.queue.pop_front().unwrap().context;
      let response = if protocol == OcppVersion::V1_6 {
        json!({"transactionId": 42, "idTagInfo": {"status": "Accepted"}})
      } else {
        json!({"idTokenInfo": {"status": "Accepted"}})
      };
      simulator
        .apply_call_result_context(&context, &response)
        .unwrap();
      let status = queued_payload(&simulator, "StatusNotification");
      if protocol == OcppVersion::V1_6 {
        assert_eq!(status["status"], "SuspendedEVSE");
      } else {
        assert_eq!(status["connectorStatus"], "Occupied");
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
      assert_eq!(simulator.connectors[&1].status, expected);
      assert!(simulator.connectors[&1].transaction.is_some());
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
        .set_connector_status(1, status.display(), false)
        .unwrap();
      station
        .apply_set_charging_profile(1, &zero_limit_profile(protocol))
        .unwrap();
      assert_eq!(station.connectors[&1].status, status);
      station.clear_charging_profiles_matching(Some(1), |_| true);
      assert_eq!(station.connectors[&1].status, status);
      assert_eq!(station.queue.len(), 1);
    }
  }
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
      if clear {
        station.clear_charging_profiles_matching(Some(1), |_| true);
      } else {
        station.apply_set_charging_profile(1, &profile).unwrap();
      }
      assert_eq!(station.connectors[&1].status, ConnectorStatus::Finishing);
      assert_eq!(station.queue.len(), 1);
      station.handle_disconnect("unsent stop");
      let expected = if !clear {
        ConnectorStatus::SuspendedEvse
      } else if protocol == OcppVersion::V1_6 {
        ConnectorStatus::Charging
      } else {
        ConnectorStatus::Occupied
      };
      assert_eq!(station.connectors[&1].status, expected);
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
        simulator.connectors[&1].status,
        ConnectorStatus::SuspendedEvse
      );
      assert!(simulator.connectors[&1].transaction.is_some());
    }
  }
}

fn zero_limit_profile(protocol: OcppVersion) -> Value {
  let mut schedule = json!({
    "startSchedule": "2026-11-03T00:00:00Z",
    "chargingRateUnit": "W",
    "chargingSchedulePeriod": [{"startPeriod": 0, "limit": 0}],
  });
  let mut profile = json!({
    "stackLevel": 0,
    "chargingProfilePurpose": "TxDefaultProfile",
    "chargingProfileKind": "Absolute",
  });
  if protocol == OcppVersion::V1_6 {
    profile["chargingProfileId"] = json!(1);
    profile["chargingSchedule"] = schedule;
    assert_schema_valid(
      "schemas/1.6/SetChargingProfile.json",
      &json!({"connectorId": 1, "csChargingProfiles": profile}),
    );
  } else {
    schedule["id"] = json!(1);
    profile["id"] = json!(1);
    profile["chargingSchedule"] = json!([schedule]);
    assert_schema_valid(
      &schema_path(v2_x_schema_dir(protocol), "SetChargingProfileRequest.json"),
      &json!({"evseId": 1, "chargingProfile": profile}),
    );
  }
  profile
}
