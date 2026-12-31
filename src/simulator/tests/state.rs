use std::time::Duration;
use tokio::time::Instant;

use serde_json::json;

use super::*;

fn connection_config_for_state_tests(
  protocol: OcppVersion,
) -> SimulatorConnectionConfig {
  SimulatorConnectionConfig {
    ocpp_configs: std::collections::BTreeMap::new(),
    config_warnings: Vec::new(),
    profile: None,
    ws_url: "ws://localhost:9000/ocpp".to_string(),
    cp_id: "CP-TEST".to_string(),
    append_cp_id: false,
    connectors: 2,
    protocol,
    vendor: "ocppsim".to_string(),
    model: "test".to_string(),
    firmware: "0.0.0".to_string(),
    trace_frames: false,
    strict: false,
    request_timeout: Duration::from_secs(30),
    heartbeat_seconds: Some(10),
    outbound_queue_limit: 1_000,
    security_event_limit: 1_000,
    security_profile: None,
    basic_auth_password: None,
    ca_cert_path: None,
    client_cert_path: None,
    client_key_path: None,
  }
}

#[test]
fn switching_to_2_x_checks_the_retained_local_list_version() {
  let mut station = simulator_for_tests();
  for version in [i64::from(i32::MIN) - 1, i64::from(i32::MAX) + 1] {
    station.apply_local_list_version(version);
    for protocol in v2_x_protocols() {
      let target = connection_config_for_state_tests(protocol);
      let error = station.validate_connection_target(&target).unwrap_err();
      assert!(error.message().contains("listVersion"));
      assert_eq!(station.local_auth_list_version, version);
    }
    station
      .validate_connection_target(&connection_config_for_state_tests(
        OcppVersion::V1_6,
      ))
      .unwrap();
  }
  for version in [i32::MIN, i32::MAX] {
    station.apply_local_list_version(version.into());
    for protocol in v2_x_protocols() {
      let target = connection_config_for_state_tests(protocol);
      station.validate_connection_target(&target).unwrap();
    }
  }
}

#[test]
fn retained_reservations_must_be_cancelable_under_the_target_settings() {
  use OcppVersion::{V1_6, V2_0_1, V2_1};

  for source in [V1_6, V2_0_1, V2_1] {
    let mut station = simulator_for_tests_with_protocol(source);
    station.config.strict = source != V2_1;
    station.reserve_connector(1, 0).unwrap();
    station.reserve_connector(2, -1).unwrap();
    for (protocol, strict) in [(V1_6, true), (V2_0_1, true), (V2_1, false)] {
      let mut target = connection_config_for_state_tests(protocol);
      target.strict = strict;
      station.validate_connection_target(&target).unwrap();
    }

    let mut target = connection_config_for_state_tests(V2_1);
    target.strict = true;
    let error = station.validate_connection_target(&target).unwrap_err();
    assert!(error.message().contains("reservationId"));
    assert_eq!(station.connectors[&2].reservation_id(), Some(-1));

    // Zero is valid, and the negative ID disappears with its connector.
    target.connectors = 1;
    station.validate_connection_target(&target).unwrap();
    station.apply_connection_config(target);
    assert_eq!(station.connectors[&1].reservation_id(), Some(0));
    assert!(!station.connectors.contains_key(&2));
  }
}

#[test]
fn protocol_switch_checks_hidden_and_transaction_profiles() {
  let large = i64::from(i32::MAX) + 1;
  for (connector, purpose, field) in [
    (0, "ChargePointMaxProfile", "chargingProfileId"),
    (0, "TxDefaultProfile", "stackLevel"),
    (1, "TxDefaultProfile", "chargingProfileId"),
    (1, "TxProfile", "stackLevel"),
  ] {
    let mut station = simulator_for_tests();
    station
      .start_transaction(1, "driver".into(), false, None, false)
      .unwrap();
    let mut profile = json!({
      "chargingProfilePurpose": purpose, "chargingProfileId": 1,
      "stackLevel": 0, "chargingSchedulePeriod": [{"limit": 16}]
    });
    profile[field] = json!(large);
    assert_eq!(
      station
        .apply_set_charging_profile(connector, &profile)
        .unwrap(),
      ResponseStatus::Accepted
    );
    if purpose == "TxDefaultProfile" {
      // A temporary override hides the incompatible default.
      let temporary = json!({
        "chargingProfilePurpose": "TxProfile", "chargingProfileId": 2,
        "chargingSchedulePeriod": [{"limit": 8}]
      });
      assert_eq!(
        station.apply_set_charging_profile(1, &temporary).unwrap(),
        ResponseStatus::Accepted
      );
    }
    for protocol in v2_x_protocols() {
      let target = connection_config_for_state_tests(protocol);
      let error = station.validate_connection_target(&target).unwrap_err();
      assert!(error.message().contains(field), "{error}");
    }
    station.clear_charging_profile_v1_6(&json!({})).unwrap();
    let target = connection_config_for_state_tests(OcppVersion::V2_1);
    station.validate_connection_target(&target).unwrap();
  }
}

#[test]
fn removing_a_connector_ignores_its_discarded_ids() {
  let mut station = simulator_for_tests();
  let large = i64::from(i32::MAX) + 1;
  let profile = json!({
    "chargingProfileId":large, "stackLevel":large,
    "chargingSchedulePeriod":[{"limit":16}]
  });
  assert_eq!(
    station.apply_set_charging_profile(2, &profile).unwrap(),
    ResponseStatus::Accepted
  );
  assert_eq!(
    station.reserve_connector(2, large).unwrap(),
    ResponseStatus::Accepted
  );
  let mut target = connection_config_for_state_tests(OcppVersion::V2_1);
  target.connectors = 1;
  station.validate_connection_target(&target).unwrap();
  station.apply_connection_config(target);
  assert!(!station.connectors.contains_key(&2));
  assert!(!station.default_profiles.contains_key(&2));
}

#[test]
fn offline_threshold_follows_the_active_protocol_in_snapshots() {
  use crate::simulator::events::Publisher;

  let mut station = simulator_for_tests();
  let (publisher, observations, _) = Publisher::new(station.config.protocol);
  station.initialize_observations(publisher);
  let key = ConfigurationKey::OfflineThreshold;
  let mut target = connection_config_for_state_tests(OcppVersion::V2_0_1);
  target.ocpp_configs.insert(key, "45".into());
  station.apply_connection_config(target);
  assert_eq!(
    observations.snapshot().configuration[&key].value.as_deref(),
    Some("45")
  );

  let value = "0".repeat(1000);
  for protocol in [OcppVersion::V2_1, OcppVersion::V1_6] {
    station
      .set_local_configuration(key.as_str(), &value)
      .unwrap();
    let same = connection_config_for_state_tests(OcppVersion::V2_0_1);
    station.validate_connection_target(&same).unwrap();
    station.apply_connection_config(same);
    let snapshot = observations.snapshot();
    let entry = &snapshot.configuration[&key];
    assert_eq!(entry.origin, ConfigurationOrigin::Local);
    assert_eq!(entry.value.as_deref(), Some(value.as_str()));

    let target = connection_config_for_state_tests(protocol);
    station.validate_connection_target(&target).unwrap();
    station.apply_connection_config(target);
    assert!(!observations.snapshot().configuration.contains_key(&key));

    let back = connection_config_for_state_tests(OcppVersion::V2_0_1);
    station.validate_connection_target(&back).unwrap();
    station.apply_connection_config(back);
    let snapshot = observations.snapshot();
    let entry = &snapshot.configuration[&key];
    assert_eq!(entry.origin, ConfigurationOrigin::Default);
    assert_eq!(entry.value.as_deref(), Some("300"));
  }
}

#[test]
fn a_protocol_switch_starts_new_status_history_before_registration() {
  for protocol in v2_x_protocols() {
    for stop in [false, true] {
      let mut station = simulator_for_tests_with_protocol(protocol);
      // The earlier 2.x occurrence covers both phases as Occupied.
      let (first, second) = if stop {
        ("Finishing", "Preparing")
      } else {
        ("Preparing", "Finishing")
      };
      station.set_connector_status(1, first, false).unwrap();
      let old = "2024-01-01T00:00:00Z";
      station.latest_statuses.get_mut(&1).unwrap().timestamp = old.into();
      station.set_connector_status(1, second, false).unwrap();
      if stop {
        station
          .start_transaction(1, "driver".into(), false, None, false)
          .unwrap();
      }
      let mut target = connection_config_for_state_tests(OcppVersion::V1_6);
      target.connectors = 1;
      station.apply_connection_config(target);
      station.connected = true;
      station.boot_registration_status =
        BootRegistrationStatus::AwaitingResponse;
      station.set_connector_status(0, "Faulted", true).unwrap();
      if stop {
        station.stop_transaction(1, None, false, false).unwrap();
      } else {
        station.set_connector_status(1, first, true).unwrap();
      }
      station.boot_registration_status = BootRegistrationStatus::Accepted;
      station.enqueue_all_status_notifications().unwrap();
      // Both changes cover boot exactly once in their new occurrence order.
      assert_eq!(queued_status_connector_ids(&station), [0, 1]);
      assert_eq!(station.queue[0].payload["status"], "Faulted");
      assert_eq!(station.queue[1].payload["status"], first);
      assert_ne!(station.queue[1].payload["timestamp"], old);
    }
  }
}

#[test]
fn reapplying_the_same_protocol_preserves_offline_replay() {
  let mut station = super::boot::registered_station();
  station.handle_disconnect("offline");
  station.set_connector_status(1, "Preparing", false).unwrap();
  let old = "2024-01-01T00:00:00Z";
  station.latest_statuses.get_mut(&1).unwrap().timestamp = old.into();
  station.apply_connection_config(connection_config_for_state_tests(
    OcppVersion::V1_6,
  ));
  station.connected = true;
  station.boot_registration_status = BootRegistrationStatus::Accepted;
  station.enqueue_unreported_statuses(Duration::ZERO).unwrap();
  assert_eq!(queued_status_connector_ids(&station), [1]);
  assert_eq!(station.queue[0].payload["timestamp"], old);
}

#[test]
fn a_correction_belongs_to_one_station_endpoint_and_connector() {
  for target in ["same", "station", "endpoint", "connector", "protocol"] {
    let protocol = OcppVersion::V2_1;
    let mut station = super::boot::registered_station_for(protocol);
    station.set_connector_status(2, "Faulted", true).unwrap();
    station.set_connector_status(2, "Available", true).unwrap();
    station.begin_call_write("history".into());
    station.handle_disconnect("lost acknowledgment");

    let mut config = connection_config_for_state_tests(protocol);
    config.heartbeat_seconds = None;
    match target {
      "same" => {}
      "station" => config.cp_id = "CP-OTHER".into(),
      "endpoint" => config.ws_url = "ws://localhost:9001/ocpp".into(),
      "connector" => config.connectors = 1,
      "protocol" => config.protocol = OcppVersion::V2_0_1,
      _ => unreachable!(),
    }
    station.apply_connection_config(config);
    // Reusing the original IDs must not resurrect the previous evidence.
    let mut original = connection_config_for_state_tests(protocol);
    original.heartbeat_seconds = None;
    station.apply_connection_config(original);
    station.connected = true;
    station.boot_registration_status = BootRegistrationStatus::Accepted;
    station.enqueue_unreported_statuses(Duration::ZERO).unwrap();
    assert_eq!(
      station.queue.len(),
      usize::from(target == "same"),
      "{target}"
    );
  }
}

#[test]
fn offline_transaction_stops_locally_after_switching_protocols() {
  for v2_x in v2_x_protocols() {
    for (start, target) in
      [(v2_x, OcppVersion::V1_6), (OcppVersion::V1_6, v2_x)]
    {
      let mut simulator = simulator_for_tests_with_protocol(start);
      simulator
        .start_transaction(1, "driver".into(), false, None, false)
        .unwrap();
      simulator
        .apply_connection_config(connection_config_for_state_tests(target));
      simulator.connected = true;
      simulator.boot_registration_status = BootRegistrationStatus::Accepted;

      simulator
        .handle_common_command(
          Command::StopTransaction {
            connector: 1,
            expected_local_id: None,
            reason: None,
            require_online: false,
          },
          true,
        )
        .unwrap();
      assert!(simulator.connectors[&1].transaction.is_none());
      assert!(simulator.queue.is_empty());
      simulator.enqueue_deferred_status_notifications();
      if target == OcppVersion::V1_6 {
        assert_eq!(queued_status_connector_ids(&simulator), [1]);
        assert_eq!(simulator.queue[0].payload["status"], "Finishing");
      } else {
        // Both Charging and Finishing are Occupied in OCPP 2.x.
        assert!(simulator.queue.is_empty());
      }
    }
  }
}

#[test]
fn local_stops_report_only_visible_changes_after_registration() {
  for (status, expected) in [
    ("SuspendedEV", "Finishing"),
    ("SuspendedEVSE", "Finishing"),
    ("Unavailable", "Unavailable"),
    ("Faulted", "Faulted"),
  ] {
    for registered in [false, true] {
      let mut station = simulator_for_tests_with_protocol(OcppVersion::V2_1);
      station
        .start_transaction(1, "driver".into(), false, None, false)
        .unwrap();
      station.apply_connection_config(connection_config_for_state_tests(
        OcppVersion::V1_6,
      ));
      station.set_connector_status(1, status, false).unwrap();
      station.connected = true;
      station.boot_registration_status = if registered {
        BootRegistrationStatus::Accepted
      } else {
        BootRegistrationStatus::AwaitingResponse
      };
      station.stop_transaction(1, None, false, false).unwrap();
      assert_eq!(station.connectors[&1].status().as_str(), expected);
      station.enqueue_deferred_status_notifications();
      if !registered {
        assert!(station.queue.is_empty());
        station.boot_registration_status = BootRegistrationStatus::Accepted;
        station.enqueue_deferred_status_notifications();
      }
      if expected == status {
        assert!(station.queue.is_empty());
      } else {
        assert_eq!(queued_status_connector_ids(&station), [1]);
        assert_eq!(station.queue[0].payload["status"], expected);
      }
    }
  }
}

#[tokio::test]
async fn profile_reload_synchronizes_an_overridden_heartbeat() {
  for startup_interval in [None, Some(10)] {
    let mut simulator = simulator_for_tests();
    let mut config = connection_config_for_state_tests(OcppVersion::V1_6);
    config.heartbeat_seconds = startup_interval;
    simulator.apply_connection_config(config.clone());
    simulator
      .apply_call_result_context(
        &PendingContext::Boot,
        &json!({
          "status": "Accepted", "currentTime": now_timestamp(), "interval": 25
        }),
      )
      .unwrap();
    assert_eq!(simulator.heartbeat.as_ref().unwrap().seconds, 25);
    simulator.handle_disconnect("test disconnect");
    simulator.apply_connection_config(config);
    assert_eq!(
      simulator.heartbeat.as_ref().map(|task| task.seconds),
      startup_interval
    );
    let entry = &simulator.configuration[&ConfigurationKey::HeartbeatInterval];
    assert_eq!(entry.value, startup_interval.unwrap_or(30).to_string());
    assert_eq!(
      entry.origin,
      if startup_interval.is_some() {
        ConfigurationOrigin::Local
      } else {
        ConfigurationOrigin::Default
      }
    );
    simulator.stop_heartbeat();
  }
}

#[tokio::test]
async fn profile_reload_preserves_a_manual_pause_for_unchanged_settings() {
  let mut simulator = simulator_for_tests();
  simulator.start_local_heartbeat(20).unwrap();
  simulator.stop_heartbeat();
  simulator.apply_connection_config(connection_config_for_state_tests(
    OcppVersion::V1_6,
  ));
  assert!(simulator.heartbeat.is_none());
  assert_eq!(
    simulator.configuration[&ConfigurationKey::HeartbeatInterval].value,
    "10"
  );
}

#[test]
fn profile_reload_refreshes_derived_organization_defaults() {
  let mut simulator = simulator_for_tests();
  assert!(simulator.set_local_configuration("CpoName", "").is_err());
  let mut config = connection_config_for_state_tests(OcppVersion::V1_6);
  for vendor in ["First vendor", "Second vendor"] {
    config.vendor = vendor.to_string();
    simulator.apply_connection_config(config.clone());
    assert_eq!(simulator.security.cpo_name, vendor);
    assert!(simulator.security.cpo_name_is_derived);
    for key in [
      ConfigurationKey::CpoName,
      ConfigurationKey::OrganizationName,
    ] {
      assert_eq!(simulator.configuration[&key].value, vendor);
      assert_eq!(
        simulator.configuration[&key].origin,
        ConfigurationOrigin::Local
      );
    }
  }
}

#[test]
fn profile_reload_preserves_explicit_organization_names() {
  for origin in [ConfigurationOrigin::Local, ConfigurationOrigin::Csms] {
    for key in [
      ConfigurationKey::CpoName,
      ConfigurationKey::OrganizationName,
    ] {
      for value in ["ocppsim", "Explicit organization"] {
        let mut simulator = simulator_for_tests();
        assert_eq!(
          simulator.set_configuration_value(key, value, origin),
          ResponseStatus::Accepted
        );
        let mut config = connection_config_for_state_tests(OcppVersion::V1_6);
        config.vendor = "New vendor".to_string();
        simulator.apply_connection_config(config);
        assert_eq!(simulator.security.cpo_name, value);
        assert!(!simulator.security.cpo_name_is_derived);
        for alias in [
          ConfigurationKey::CpoName,
          ConfigurationKey::OrganizationName,
        ] {
          assert_eq!(simulator.configuration[&alias].value, value);
          assert_eq!(simulator.configuration[&alias].origin, origin);
        }
      }
    }
  }
}

#[tokio::test]
async fn connection_settings_refresh_only_affected_configuration_origins() {
  let mut simulator = simulator_for_tests();
  for (key, value) in [
    ("HeartbeatInterval", "25"),
    ("AuthorizeRemoteTxRequests", "false"),
    ("CpoName", "CSMS organization"),
    ("AuthorizationKey", "0123456789abcdef0123456789abcdef"),
  ] {
    assert_eq!(
      simulator
        .change_configuration_v1_6(&json!({ "key": key, "value": value }))
        .expect("change configuration"),
      ResponseStatus::Accepted
    );
  }
  let preserved = [
    ConfigurationKey::AuthorizeRemoteTxRequests,
    ConfigurationKey::CpoName,
    ConfigurationKey::OrganizationName,
  ]
  .map(|key| (key, simulator.configuration[&key].clone()));
  for (key, entry) in &preserved {
    assert_eq!(entry.origin, ConfigurationOrigin::Csms, "{key:?}");
  }

  let mut config = connection_config_for_state_tests(OcppVersion::V2_0_1);
  config.heartbeat_seconds = Some(25);
  config.security_profile = Some(1);
  config.basic_auth_password = Some("local-password".to_string());
  simulator.apply_connection_config(config.clone());
  for key in [
    ConfigurationKey::HeartbeatInterval,
    ConfigurationKey::NumberOfConnectors,
    ConfigurationKey::SecurityProfile,
    ConfigurationKey::AuthorizationKey,
    ConfigurationKey::BasicAuthPassword,
  ] {
    assert_eq!(
      simulator.configuration[&key].origin,
      ConfigurationOrigin::Local
    );
  }
  assert_eq!(
    simulator.configuration[&ConfigurationKey::HeartbeatInterval].value,
    "25"
  );

  config.heartbeat_seconds = None;
  config.security_profile = None;
  config.basic_auth_password = None;
  simulator.apply_connection_config(config);
  for key in [
    ConfigurationKey::HeartbeatInterval,
    ConfigurationKey::SecurityProfile,
    ConfigurationKey::AuthorizationKey,
    ConfigurationKey::BasicAuthPassword,
  ] {
    assert_eq!(
      simulator.configuration[&key].origin,
      ConfigurationOrigin::Default
    );
  }
  for (key, entry) in preserved {
    assert_eq!(simulator.configuration[&key], entry);
  }
}

#[tokio::test]
async fn connect_without_target_warns_and_stays_offline() {
  let (mut simulator, mut ui_rx) =
    simulator_for_tests_with_protocol_and_ui(OcppVersion::V1_6);
  simulator.config.ws_url = None;
  simulator.config.cp_id = None;
  let (_cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();

  let outcome = simulator
    .handle_offline_command(Command::Connect(None).into(), &mut cmd_rx)
    .await
    .expect("offline connect should be handled");

  assert!(matches!(outcome, super::super::OfflineOutcome::Continue));
  assert!(!simulator.connected);

  let mut events = Vec::new();
  while let Ok(event) = ui_rx.try_recv() {
    events.push(event);
  }
  assert!(events.iter().any(|event| {
    matches!(
      event,
      Diagnostic::Log {
        level: LogLevel::Warn,
        message,
      } if message.contains("No connection target configured")
    )
  }));
}

#[test]
fn meter_queries_show_local_readings_online_and_offline() {
  for connected in [false, true] {
    let (mut simulator, mut ui_rx) =
      simulator_for_tests_with_protocol_and_ui(OcppVersion::V1_6);
    simulator.connected = connected;
    simulator.boot_registration_status = BootRegistrationStatus::Pending;
    simulator
      .set_meter_value(1, MeterReading::energy(1234))
      .unwrap();
    drain_log_messages(&mut ui_rx);

    simulator
      .handle_common_command(
        Command::GetMeterValue {
          measurand: Measurand::EnergyActiveImportRegister,
          connector: None,
        },
        connected,
      )
      .unwrap();
    assert_eq!(
      drain_log_messages(&mut ui_rx),
      ["Connector 1 meter=1234Wh", "Connector 2 meter=0Wh",]
    );

    simulator
      .handle_common_command(
        Command::GetMeterValue {
          measurand: Measurand::EnergyActiveImportRegister,
          connector: Some(2),
        },
        connected,
      )
      .unwrap();
    assert_eq!(drain_log_messages(&mut ui_rx), ["Connector 2 meter=0Wh"]);

    simulator
      .set_meter_value(1, MeterReading::energy(5678))
      .unwrap();
    drain_log_messages(&mut ui_rx);
    simulator
      .handle_common_command(
        Command::GetMeterValue {
          measurand: Measurand::EnergyActiveImportRegister,
          connector: Some(1),
        },
        connected,
      )
      .unwrap();
    assert_eq!(drain_log_messages(&mut ui_rx), ["Connector 1 meter=5678Wh"]);
    assert_eq!(simulator.connectors[&1].meter_values.energy_wh(), 5678);
    assert_eq!(simulator.connectors[&2].meter_values.energy_wh(), 0);
    assert!(simulator.queue.is_empty());
  }
}

#[test]
fn meter_adjustments_use_the_latest_reading_online_and_offline() {
  for connected in [false, true] {
    let mut simulator = simulator_for_tests();
    simulator.boot_registration_status = BootRegistrationStatus::Pending;
    for (update, expected) in [
      (MeterUpdate::Set(MeterReading::energy(1000)), 1000),
      (
        MeterUpdate::Adjust(
          Measurand::EnergyActiveImportRegister,
          (250).into(),
        ),
        1250,
      ),
      (
        MeterUpdate::Adjust(
          Measurand::EnergyActiveImportRegister,
          (-100).into(),
        ),
        1150,
      ),
      (
        MeterUpdate::Adjust(Measurand::EnergyActiveImportRegister, (0).into()),
        1150,
      ),
      (MeterUpdate::Set(MeterReading::energy(200)), 200),
      (
        MeterUpdate::Adjust(
          Measurand::EnergyActiveImportRegister,
          (-250).into(),
        ),
        -50,
      ),
      (MeterUpdate::Set(MeterReading::energy(0)), 0),
      (
        MeterUpdate::Adjust(
          Measurand::EnergyActiveImportRegister,
          (i64::MIN).into(),
        ),
        i64::MIN,
      ),
    ] {
      simulator
        .handle_common_command(
          Command::UpdateMeterValue {
            connector: 1,
            update,
          },
          connected,
        )
        .unwrap();
      assert_eq!(simulator.connectors[&1].meter_values.energy_wh(), expected);
      assert_eq!(simulator.connectors[&2].meter_values.energy_wh(), 0);
      assert!(simulator.queue.is_empty());
    }
  }
}

fn energy_adjustment(delta: i64) -> MeterUpdate {
  MeterUpdate::Adjust(Measurand::EnergyActiveImportRegister, delta.into())
}

#[test]
fn invalid_meter_adjustments_do_not_mutate_or_send() {
  let mut simulator = simulator_for_tests();
  for (current, delta) in [(i64::MAX, 1), (i64::MIN, -1)] {
    simulator
      .set_meter_value(1, MeterReading::energy(current))
      .unwrap();
    for command in [
      Command::UpdateMeterValue {
        connector: 1,
        update: energy_adjustment(delta),
      },
      Command::SendMeterValue {
        measurand: Measurand::EnergyActiveImportRegister,
        connector: 1,
        update: Some(energy_adjustment(delta)),
      },
    ] {
      let error = simulator.handle_common_command(command, true).unwrap_err();
      assert!(error.to_string().contains("out of range"));
      assert_eq!(simulator.connectors[&1].meter_values.energy_wh(), current);
      assert!(simulator.queue.is_empty());
    }
  }
  assert!(
    simulator
      .update_meter_value(3, energy_adjustment(1))
      .is_err()
  );
}

#[test]
fn send_meter_adjustments_update_even_when_sending_is_unavailable() {
  for connected in [false, true] {
    let mut simulator = simulator_for_tests();
    simulator.boot_registration_status = BootRegistrationStatus::Pending;
    simulator
      .set_meter_value(1, MeterReading::energy(1000))
      .unwrap();
    simulator
      .handle_common_command(
        Command::SendMeterValue {
          measurand: Measurand::EnergyActiveImportRegister,
          connector: 1,
          update: Some(energy_adjustment(250)),
        },
        connected,
      )
      .unwrap();
    assert_eq!(simulator.connectors[&1].meter_values.energy_wh(), 1250);
    assert!(simulator.queue.is_empty());
  }
}

#[test]
fn send_meter_adjustments_send_the_updated_reading_in_each_protocol() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut simulator = simulator_for_tests_with_protocol(protocol);
    simulator
      .set_meter_value(1, MeterReading::energy(1000))
      .unwrap();
    for active in [false, true] {
      if active {
        simulator
          .start_transaction(1, "TOKEN".to_string(), false, None, true)
          .unwrap();
      }
      simulator.queue.clear();
      simulator
        .handle_common_command(
          Command::SendMeterValue {
            measurand: Measurand::EnergyActiveImportRegister,
            connector: 1,
            update: Some(energy_adjustment(250)),
          },
          true,
        )
        .unwrap();
      let action = if active && protocol != OcppVersion::V1_6 {
        "TransactionEvent"
      } else {
        "MeterValues"
      };
      let payload = queued_payload(&simulator, action);
      let expected = if active { 1500 } else { 1250 };
      let value = &payload["meterValue"][0]["sampledValue"][0]["value"];
      if protocol == OcppVersion::V1_6 {
        assert_eq!(value, &json!(expected.to_string()));
      } else {
        assert_eq!(value, &json!(expected));
      }
      assert_eq!(simulator.connectors[&1].meter_values.energy_wh(), expected);
    }
  }
}

#[test]
fn meter_query_rejects_unknown_connectors() {
  let (mut simulator, mut ui_rx) =
    simulator_for_tests_with_protocol_and_ui(OcppVersion::V1_6);
  for connector in [0, 3] {
    let error = simulator
      .handle_common_command(
        Command::GetMeterValue {
          measurand: Measurand::EnergyActiveImportRegister,
          connector: Some(connector),
        },
        false,
      )
      .unwrap_err();
    assert_eq!(
      error.to_string(),
      format!("Connector {connector} does not exist.")
    );
    assert_eq!(drain_log_messages(&mut ui_rx), Vec::<String>::new());
    assert!(simulator.queue.is_empty());
  }
}

#[test]
fn publishing_a_meter_change_reuses_other_connectors_and_configuration() {
  use crate::simulator::events::Publisher;

  let mut simulator = simulator_for_tests();
  let (publisher, observations, _) = Publisher::new(simulator.config.protocol);
  simulator.observations = Some(publisher);
  simulator.publish_state();
  let unchanged_storage = |engine: &Engine| {
    let state = engine.observations.as_ref().unwrap().latest();
    (
      state.connectors[&2].readings.as_ptr(),
      state.configuration[&ConfigurationKey::CpoName]
        .value
        .as_ref()
        .unwrap()
        .as_ptr(),
    )
  };
  let before = unchanged_storage(&simulator);
  simulator
    .set_meter_value(1, MeterReading::energy(42))
    .unwrap();
  simulator.publish_state();
  assert_eq!(unchanged_storage(&simulator), before);
  let snapshot = observations.snapshot();
  assert_eq!(
    snapshot.connectors[&1].readings[0].value().as_i64(),
    Some(42)
  );
  assert_eq!(
    snapshot.connectors[&2].readings[0].value().as_i64(),
    Some(0)
  );
}

#[tokio::test]
async fn a_profile_change_refreshes_connectors_and_preserves_transaction_ids() {
  use crate::simulator::events::Publisher;

  let mut simulator = simulator_for_tests();
  let (publisher, observations, _) = Publisher::new(simulator.config.protocol);
  simulator.observations = Some(publisher);
  simulator
    .start_transaction(1, "tag".to_owned(), false, None, false)
    .unwrap();
  let old = observations.snapshot();
  let mut events = observations.subscribe();
  let mut profile = connection_config_for_state_tests(OcppVersion::V2_1);
  profile.connectors = 1;
  profile.heartbeat_seconds = None;
  assert!(simulator.transaction_conflict(&profile).is_none());
  simulator.apply_connection_config(profile);

  let new = observations.snapshot();
  assert_eq!(old.connectors.len(), 2);
  assert!(
    old.connectors[&1]
      .transaction
      .as_ref()
      .unwrap()
      .transaction_uid
      .is_none()
  );
  assert_eq!(new.connectors.len(), 1);
  assert_eq!(
    new.connectors[&1].transaction,
    old.connectors[&1].transaction
  );
  assert_eq!(
    new.configuration[&ConfigurationKey::NumberOfConnectors]
      .value
      .as_deref(),
    Some("1")
  );
  tokio::time::timeout(Duration::from_secs(1), async {
    while !matches!(
      events.recv().await.unwrap().kind,
      crate::EventKind::ConnectorChanged {
        connector: 2,
        state: None,
        ..
      }
    ) {}
  })
  .await
  .unwrap();
}

#[test]
fn emit_snapshot_redacts_connection_url_secrets() {
  let (mut simulator, mut ui_rx) =
    simulator_for_tests_with_protocol_and_ui(OcppVersion::V1_6);
  simulator.config.ws_url =
    Some("wss://user:secret@example.test/ocpp?token=SECRET".to_string());

  simulator.emit_snapshot();

  let snapshot = loop {
    match ui_rx.try_recv().expect("snapshot event should be emitted") {
      Diagnostic::Snapshot(snapshot, _) => break snapshot,
      Diagnostic::RuntimeState(_) | Diagnostic::Log { .. } => {}
    }
  };
  assert_eq!(
    snapshot.connection_url.as_deref().unwrap(),
    "wss://<redacted>@example.test/ocpp?token=<redacted>"
  );
}

#[test]
fn get_diagnostics_redacts_location_url_secrets_in_logs() {
  let (mut simulator, mut ui_rx) =
    simulator_for_tests_with_protocol_and_ui(OcppVersion::V1_6);
  let payload = json!({
    "location": "https://user:secret@example.test/logs?token=SECRET"
  });

  let _ = simulator
    .get_diagnostics_v1_6(&payload)
    .expect("diagnostics response should be built");

  let messages = drain_log_messages(&mut ui_rx);
  assert!(
    messages
      .iter()
      .all(|message| !message.contains("secret") && !message.contains("SECRET"))
  );
  assert!(messages.iter().any(|message| {
    message.contains("https://<redacted>@example.test/logs")
  }));
}

#[test]
fn trace_frame_redacts_url_secrets_in_string_values() {
  let frame = json!([
    2,
    "m1",
    "GetDiagnostics",
    { "location": "https://user:secret@example.test/logs?token=SECRET" }
  ])
  .to_string();

  let trace = sanitized_trace_frame_text(&frame);

  assert!(!trace.contains("secret"));
  assert!(!trace.contains("SECRET"));
  assert!(trace.contains("https://<redacted>@example.test/logs"));
}

#[test]
fn trace_frame_redacts_token_aliases() {
  let frame = json!([
    3,
    "m1",
    {
      "idTagInfo": {
        "parentIdTag": "PARENT-TOKEN",
        "status": "Accepted"
      },
      "idToken": {
        "additionalInfo": [
          {
            "additionalIdToken": "ADDITIONAL-TOKEN",
            "type": "PaymentBrand"
          }
        ],
        "idToken": "PRIMARY-TOKEN",
        "type": "Central"
      }
    }
  ])
  .to_string();

  let trace = sanitized_trace_frame_text(&frame);

  for token in ["PARENT-TOKEN", "ADDITIONAL-TOKEN", "PRIMARY-TOKEN"] {
    assert!(!trace.contains(token), "{token} appeared in {trace}");
  }
  assert!(trace.contains("\"parentIdTag\":\"<redacted>\""));
  assert!(trace.contains("\"additionalIdToken\":\"<redacted>\""));
  assert!(trace.contains("\"idToken\":\"<redacted>\""));
}

#[test]
fn outbound_queue_limit_drops_new_calls() {
  let (mut simulator, mut ui_rx) =
    simulator_for_tests_with_protocol_and_ui(OcppVersion::V1_6);
  simulator.config.outbound_queue_limit = 1;

  simulator.enqueue_heartbeat();
  simulator
    .enqueue_authorize("TOKEN".to_string())
    .expect("authorize should validate");

  assert_eq!(simulator.queue.len(), 1);
  assert_eq!(
    simulator.queue.front().map(|call| call.action.as_str()),
    Some("Heartbeat")
  );
  let messages = drain_log_messages(&mut ui_rx);
  assert!(messages.iter().any(|message| {
    message.contains("Outbound OCPP queue limit 1 reached")
      && message.contains("Authorize")
  }));
}

#[test]
fn boot_state_is_unchanged_when_queue_is_full() {
  let mut simulator = simulator_for_tests();
  simulator.config.outbound_queue_limit = 1;
  simulator.boot_registration_status = BootRegistrationStatus::Accepted;
  simulator.enqueue_heartbeat();

  let error = simulator
    .enqueue_boot_with_registration_state()
    .expect_err("boot should not enqueue into a full queue");

  assert!(error.to_string().contains("BootNotification"));
  assert_eq!(
    simulator.boot_registration_status,
    BootRegistrationStatus::Accepted
  );
  assert_eq!(
    simulator.queue.front().map(|call| call.action.as_str()),
    Some("Heartbeat")
  );
}

#[test]
fn reconnect_boot_depends_on_registration_and_payload_changes() {
  let mut simulator = simulator_for_tests();
  assert!(
    simulator
      .should_enqueue_boot_on_connect()
      .expect("boot check")
  );

  simulator
    .enqueue_boot_notification()
    .expect("boot should validate");
  simulator.queue.clear();
  simulator.boot_registration_status = BootRegistrationStatus::Accepted;

  assert!(
    !simulator
      .should_enqueue_boot_on_connect()
      .expect("boot check")
  );

  simulator.boot_registration_status = BootRegistrationStatus::Pending;
  assert!(
    simulator
      .should_enqueue_boot_on_connect()
      .expect("boot check")
  );

  simulator.boot_registration_status = BootRegistrationStatus::Accepted;
  simulator.config.firmware = "1.2.3".to_string();
  assert!(
    simulator
      .should_enqueue_boot_on_connect()
      .expect("boot check")
  );
}

#[test]
fn connection_scope_change_resets_boot_registration_state() {
  let mut simulator = simulator_for_tests();
  simulator
    .enqueue_boot_notification()
    .expect("boot should validate");
  simulator.queue.clear();
  simulator.boot_registration_status = BootRegistrationStatus::Accepted;

  assert!(
    !simulator
      .should_enqueue_boot_on_connect()
      .expect("boot check")
  );

  simulator.apply_connection_config(connection_config_for_state_tests(
    OcppVersion::V1_6,
  ));

  assert_eq!(
    simulator.boot_registration_status,
    BootRegistrationStatus::Accepted
  );
  assert!(
    !simulator
      .should_enqueue_boot_on_connect()
      .expect("boot check")
  );

  let mut next_config = connection_config_for_state_tests(OcppVersion::V1_6);
  next_config.cp_id = "CP-OTHER".to_string();
  simulator.apply_connection_config(next_config);

  assert_eq!(
    simulator.boot_registration_status,
    BootRegistrationStatus::Rejected
  );
  assert!(simulator.last_boot_notification_payload.is_none());
  assert!(
    simulator
      .should_enqueue_boot_on_connect()
      .expect("boot check")
  );
}

#[test]
fn registration_tracks_the_current_password_across_profile_changes() {
  let mut station = simulator_for_tests();
  let password = "0123456789abcdef0123456789abcdef";
  station
    .set_configuration_with_policy(
      "AuthorizationKey",
      password,
      crate::PasswordPolicy::AllowPlaintext,
    )
    .unwrap();
  station.enqueue_boot_notification().unwrap();
  station.queue.clear();
  station.boot_registration_status = BootRegistrationStatus::Accepted;

  station
    .set_local_configuration("AuthorizationKey", password)
    .unwrap();
  assert!(!station.should_enqueue_boot_on_connect().unwrap());
  let mut target = connection_config_for_state_tests(OcppVersion::V1_6);
  target.basic_auth_password = Some(password.into());
  station.apply_connection_config(target);
  assert!(!station.should_enqueue_boot_on_connect().unwrap());

  station.apply_connection_config(connection_config_for_state_tests(
    OcppVersion::V1_6,
  ));
  assert!(station.should_enqueue_boot_on_connect().unwrap());
}

#[test]
fn profile_password_changes_follow_the_wire_encoding() {
  use OcppVersion::{V1_6, V2_0_1, V2_1};

  let password = "0123456789abcdef0123456789abcdef";
  let upper = password.to_ascii_uppercase();
  for (protocol, next, needs_boot) in [
    (V1_6, upper.as_str(), false),
    (V1_6, "1123456789abcdef0123456789abcdef", true),
    (V2_0_1, upper.as_str(), true),
    (V2_1, upper.as_str(), true),
  ] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    let mut target = connection_config_for_state_tests(protocol);
    target.security_profile = Some(1);
    target.basic_auth_password = Some(password.into());
    station.apply_connection_config(target.clone());
    station.enqueue_boot_notification().unwrap();
    station.queue.clear();
    station.boot_registration_status = BootRegistrationStatus::Accepted;

    target.basic_auth_password = Some(next.into());
    station.apply_connection_config(target);
    assert_eq!(
      station.should_enqueue_boot_on_connect().unwrap(),
      needs_boot
    );
  }
}

#[test]
fn protocol_security_scope_changes_reset_boot_registration_state() {
  let mut simulator = simulator_for_tests();
  simulator
    .enqueue_boot_notification()
    .expect("boot should validate");
  simulator.queue.clear();
  simulator.boot_registration_status = BootRegistrationStatus::Accepted;

  let mut next_config = connection_config_for_state_tests(OcppVersion::V2_0_1);
  next_config.security_profile = Some(2);
  next_config.basic_auth_password = Some("abcdefghijklmnop".to_string());

  simulator.apply_connection_config(next_config);

  assert_eq!(
    simulator.boot_registration_status,
    BootRegistrationStatus::Rejected
  );
  assert!(simulator.last_boot_notification_payload.is_none());
  assert!(
    simulator
      .should_enqueue_boot_on_connect()
      .expect("boot check")
  );
}

#[test]
fn trace_frame_redacts_network_profile_secrets() {
  let frame = json!([
    2,
    "m1",
    "SetNetworkProfile",
    {
      "configurationSlot": 1,
      "connectionData": {
        "apn": {
          "apn": "internet",
          "apnAuthentication": "CHAP",
          "apnPassword": "APN-PASSWORD",
          "simPin": 9876
        },
        "basicAuthPassword": "BASIC-PASSWORD",
        "messageTimeout": 30,
        "ocppCsmsUrl": "wss://user:secret@example.test/ocpp?token=SECRET",
        "ocppInterface": "Wired0",
        "ocppTransport": "JSON",
        "ocppVersion": "OCPP20",
        "securityProfile": 2,
        "vpn": {
          "group": "group",
          "key": "VPN-KEY",
          "password": "VPN-PASSWORD",
          "server": "vpn.example.test",
          "type": "IKEv2",
          "user": "user"
        }
      }
    }
  ])
  .to_string();

  let trace = sanitized_trace_frame_text(&frame);

  for secret in [
    "APN-PASSWORD",
    "BASIC-PASSWORD",
    "VPN-KEY",
    "VPN-PASSWORD",
    "9876",
    "secret",
    "SECRET",
  ] {
    assert!(!trace.contains(secret), "{secret} appeared in {trace}");
  }
  assert!(trace.contains("\"apnPassword\":\"<redacted>\""));
  assert!(trace.contains("\"basicAuthPassword\":\"<redacted>\""));
  assert!(trace.contains("\"key\":\"<redacted>\""));
  assert!(trace.contains("\"password\":\"<redacted>\""));
  assert!(trace.contains("\"simPin\":\"<redacted>\""));
  assert!(
    trace.contains("wss://<redacted>@example.test/ocpp?token=<redacted>")
  );
}

#[test]
fn reserve_and_cancel_updates_connector_status() {
  let mut simulator = simulator_for_tests();
  let reserve_payload = json!({
    "connectorId": 1,
    "expiryDate": now_timestamp(),
    "idTag": "TOKEN",
    "reservationId": 42
  });
  let cancel_payload = json!({
    "reservationId": 42
  });

  let reserve_status = simulator
    .reserve_now_v1_6(&reserve_payload)
    .expect("reserve should succeed");
  assert_eq!(reserve_status, ResponseStatus::Accepted);
  assert_eq!(
    simulator
      .connectors
      .get(&1)
      .map(|item| item.status().as_str()),
    Some("Reserved")
  );

  let cancel_status = simulator
    .cancel_reservation_v1_6(&cancel_payload)
    .expect("cancel should succeed");
  assert_eq!(cancel_status, ResponseStatus::Accepted);
  assert_eq!(
    simulator
      .connectors
      .get(&1)
      .map(|item| item.status().as_str()),
    Some("Available")
  );
}

#[test]
fn inoperative_connector_releases_its_reservation() {
  let mut simulator = simulator_for_tests();
  let reserve_payload = json!({
    "connectorId": 1,
    "expiryDate": now_timestamp(),
    "idTag": "TOKEN",
    "reservationId": 42
  });
  let inoperative_payload = json!({
    "connectorId": 1,
    "type": "Inoperative"
  });
  let cancel_payload = json!({
    "reservationId": 42
  });

  assert_eq!(
    simulator
      .reserve_now_v1_6(&reserve_payload)
      .expect("reserve should succeed"),
    ResponseStatus::Accepted
  );
  assert_eq!(
    simulator.reserve_connector(2, 43).unwrap(),
    ResponseStatus::Accepted
  );
  assert_eq!(
    simulator
      .change_availability_v1_6(&inoperative_payload)
      .expect("inoperative should succeed"),
    ResponseStatus::Accepted
  );
  assert_eq!(
    simulator
      .cancel_reservation_v1_6(&cancel_payload)
      .expect("cancel response"),
    ResponseStatus::Rejected
  );
  assert_eq!(
    simulator
      .connectors
      .get(&1)
      .map(|item| item.status().as_str()),
    Some("Unavailable")
  );
  assert_eq!(simulator.connectors[&2].status(), ConnectorStatus::Reserved);
  assert_eq!(simulator.connectors[&2].reservation_id(), Some(43));
}

#[test]
fn duplicate_reservation_id_is_rejected() {
  let mut simulator = simulator_for_tests();
  let first = json!({
    "connectorId": 1,
    "expiryDate": now_timestamp(),
    "idTag": "TOKEN",
    "reservationId": 42
  });
  let duplicate = json!({
    "connectorId": 2,
    "expiryDate": now_timestamp(),
    "idTag": "TOKEN",
    "reservationId": 42
  });

  assert_eq!(
    simulator.reserve_now_v1_6(&first).expect("reserve first"),
    ResponseStatus::Accepted
  );
  assert_eq!(
    simulator
      .reserve_now_v1_6(&duplicate)
      .expect("reserve duplicate"),
    ResponseStatus::Rejected
  );
  assert_eq!(
    simulator
      .connectors
      .get(&1)
      .map(|item| item.status().as_str()),
    Some("Reserved")
  );
  assert_eq!(
    simulator
      .connectors
      .get(&2)
      .map(|item| item.status().as_str()),
    Some("Available")
  );
}

#[test]
fn reservations_require_an_available_connector_even_after_a_stop() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    station
      .start_transaction(1, "driver".into(), false, None, false)
      .unwrap();
    station.stop_transaction(1, None, false, false).unwrap();
    assert_eq!(station.connectors[&1].status(), ConnectorStatus::Finishing);
    assert_eq!(
      station.reserve_connector(1, 42).unwrap(),
      ResponseStatus::Occupied
    );
    assert!(station.queue.is_empty());
    assert_eq!(
      station.reserve_connector(0, 42).unwrap(),
      ResponseStatus::Accepted
    );
    assert_eq!(station.connectors[&2].reservation_id(), Some(42));
    assert_eq!(station.connectors[&1].status(), ConnectorStatus::Finishing);
    assert_eq!(station.queue.len(), 1);
  }
}

#[test]
fn reservation_refusals_reflect_the_targeted_connectors() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    for (status, expected) in [
      ("Preparing", ResponseStatus::Occupied),
      ("Charging", ResponseStatus::Occupied),
      ("SuspendedEV", ResponseStatus::Occupied),
      ("SuspendedEVSE", ResponseStatus::Occupied),
      ("Occupied", ResponseStatus::Occupied),
      ("Reserved", ResponseStatus::Occupied),
      ("Unavailable", ResponseStatus::Unavailable),
      ("Faulted", ResponseStatus::Faulted),
    ] {
      for id in 1..=2 {
        station.set_connector_status(id, status, false).unwrap();
      }
      for id in [0, 1] {
        assert_eq!(station.reserve_connector(id, 42).unwrap(), expected);
      }
    }
    station
      .set_connector_status(1, "Unavailable", false)
      .unwrap();
    assert_eq!(
      station.reserve_connector(0, 42).unwrap(),
      ResponseStatus::Occupied
    );
    assert_no_reservations(&station);
    assert!(station.queue.is_empty());
  }
}

#[test]
fn reserve_now_checks_the_controller_before_selecting_a_connector() {
  let mut station = simulator_for_tests();
  for (status, expected) in [
    ("Faulted", ResponseStatus::Faulted),
    ("Unavailable", ResponseStatus::Unavailable),
  ] {
    station.set_connector_status(0, status, false).unwrap();
    assert!(station.first_startable_connector().is_none());
    assert!(
      station
        .start_transaction(1, "driver".into(), false, None, false)
        .is_err()
    );
    for connector in [0, 1] {
      let request = json!({
        "connectorId": connector, "idTag": "driver",
        "expiryDate": now_timestamp(), "reservationId": 1
      });
      assert_eq!(station.reserve_now_v1_6(&request).unwrap(), expected);
    }
  }
  assert_no_reservations(&station);
  assert!(station.queue.is_empty());
  assert_eq!(station.connectors[&1].status(), ConnectorStatus::Available);
}

#[test]
fn controller_outage_reveals_the_phase_behind_each_reservation() {
  let mut station = simulator_for_tests();
  for id in 1..=2 {
    assert_eq!(
      station.reserve_connector(id, id.into()).unwrap(),
      ResponseStatus::Accepted
    );
  }
  station.set_connector_status(2, "Preparing", false).unwrap();
  assert_eq!(station.connectors[&2].status(), ConnectorStatus::Reserved);
  station.queue.clear();
  station.config.outbound_queue_limit = 1;
  station.set_connector_status(0, "Faulted", true).unwrap();
  assert_no_reservations(&station);
  assert_eq!(station.connectors[&1].status(), ConnectorStatus::Available);
  assert_eq!(station.connectors[&2].status(), ConnectorStatus::Preparing);
  assert_eq!(queued_status_connector_ids(&station), [0]);
  station.queue.clear();
  station.enqueue_deferred_status_notifications();
  assert_eq!(queued_status_connector_ids(&station), [1]);
  assert_eq!(station.queue[0].payload["status"], "Available");
  station.queue.clear();
  station.enqueue_deferred_status_notifications();
  assert_eq!(queued_status_connector_ids(&station), [2]);
  assert_eq!(station.queue[0].payload["status"], "Preparing");
  assert!(station.first_startable_connector().is_none());
  station.set_connector_status(0, "Available", false).unwrap();
  assert_eq!(station.first_startable_connector(), Some(1));
}

#[test]
fn cancellation_reports_the_release_once_and_only_for_the_assigned_target() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for phase in [
      "Available",
      "Preparing",
      "Occupied",
      "Charging",
      "SuspendedEV",
      "SuspendedEVSE",
      "Finishing",
    ] {
      let mut station = simulator_for_tests_with_protocol(protocol);
      station.reserve_connector(1, 41).unwrap();
      // Automatic selection binds the second booking to connector 2.
      assert_eq!(
        station.reserve_connector(0, 42).unwrap(),
        ResponseStatus::Accepted
      );
      station.set_connector_status(2, phase, false).unwrap();
      station.queue.clear();
      assert_eq!(
        station.cancel_reservation(42).unwrap(),
        ResponseStatus::Accepted
      );
      assert_eq!(station.connectors[&1].reservation_id(), Some(41));
      assert_eq!(station.connectors[&2].status().as_str(), phase);
      if protocol == OcppVersion::V1_6 {
        assert_eq!(queued_status_connector_ids(&station), [2]);
        let expected = if phase == "Occupied" {
          "Charging"
        } else {
          phase
        };
        assert_eq!(station.queue[0].payload["status"], expected);
      } else {
        assert_eq!(station.queue[0].payload["connectorStatus"], "Available");
        if phase == "Available" {
          assert_eq!(queued_status_evse_ids(&station), [2]);
        } else {
          assert_eq!(queued_status_evse_ids(&station), [2, 2]);
          assert_eq!(station.queue[1].payload["connectorStatus"], "Occupied");
        }
      }
    }
  }
}

#[test]
fn a_new_outage_follows_a_deferred_reservation_release() {
  for_each_v2_x_simulator(|_, mut station| {
    station.config.outbound_queue_limit = 1;
    station.reserve_connector(1, 42).unwrap();
    station.set_connector_status(1, "Preparing", false).unwrap();
    station.cancel_reservation(42).unwrap();
    station.set_connector_status(1, "Faulted", true).unwrap();
    assert_eq!(
      station.queue.pop_front().unwrap().payload["connectorStatus"],
      "Reserved"
    );
    station.enqueue_deferred_status_notifications();
    assert_eq!(
      station.queue.pop_front().unwrap().payload["connectorStatus"],
      "Available"
    );
    station.enqueue_deferred_status_notifications();
    assert_eq!(station.queue[0].payload["connectorStatus"], "Faulted");
    assert!(station.deferred_statuses.is_empty());
  });
}

#[test]
fn pending_releases_belong_to_one_station_protocol_and_connector() {
  let protocol = OcppVersion::V2_1;
  let original = connection_config_for_state_tests(protocol);
  let mut firmware = original.clone();
  firmware.firmware = "updated".into();
  let mut endpoint = original.clone();
  endpoint.ws_url = "ws://localhost:9001/ocpp".into();
  let mut identity = original.clone();
  identity.cp_id = "OTHER".into();
  let mut resized = original.clone();
  resized.connectors = 1;
  let alternate = connection_config_for_state_tests(OcppVersion::V2_0_1);
  for (target, expected) in [
    (firmware, &["Available", "Occupied"][..]),
    (endpoint, &["Occupied"]),
    (identity, &["Occupied"]),
    (alternate, &["Occupied"]),
    (resized, &["Available"]),
  ] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    station.reserve_connector(2, 42).unwrap();
    station.set_connector_status(2, "Preparing", false).unwrap();
    station.cancel_reservation(42).unwrap();
    station.handle_disconnect("release never sent");
    let removed = target.connectors == 1;
    station.apply_connection_config(target);
    if removed {
      station.apply_connection_config(original.clone());
    }
    station.boot_registration_status = BootRegistrationStatus::Accepted;
    station.enqueue_all_status_notifications().unwrap();
    let reports: Vec<_> = station
      .queue
      .iter()
      .filter(|call| call.payload["evseId"] == 2)
      .map(|call| call.payload["connectorStatus"].as_str().unwrap())
      .collect();
    assert_eq!(reports, expected);
  }
}

#[test]
fn an_offline_unplug_does_not_fulfill_an_unsent_release() {
  for_each_v2_x_simulator(|_, mut station| {
    station.reserve_connector(1, 42).unwrap();
    station.set_connector_status(1, "Preparing", false).unwrap();
    station.cancel_reservation(42).unwrap();
    station.handle_disconnect("unsent release");
    station.set_connector_status(1, "Available", false).unwrap();
    station.set_connector_status(1, "Preparing", false).unwrap();
    station.enqueue_all_status_notifications().unwrap();
    assert_eq!(queued_status_evse_ids(&station), [1, 1, 2]);
    assert_eq!(station.queue[0].payload["connectorStatus"], "Available");
    assert_eq!(station.queue[1].payload["connectorStatus"], "Occupied");
  });
}

#[test]
fn an_operator_release_preserves_a_real_reservation() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    assert_eq!(
      station.reserve_connector(1, 42).unwrap(),
      ResponseStatus::Accepted
    );
    station.queue.clear();
    station.set_connector_status(1, "Available", true).unwrap();
    let field = if protocol == OcppVersion::V1_6 {
      "status"
    } else {
      "connectorStatus"
    };
    assert_eq!(station.queue[0].payload[field], "Reserved");
    let snapshot = station.diagnostic_snapshot();
    assert_eq!(snapshot.connectors[&1].reservation_id, Some(42));
    assert_eq!(snapshot.connectors[&1].status, ConnectorStatus::Reserved);
    assert!(station.validate_start_connector(1).is_err());
    assert_eq!(
      station.cancel_reservation(42).unwrap(),
      ResponseStatus::Accepted
    );
    station.validate_start_connector(1).unwrap();
  }
}

#[test]
fn scheduled_controller_outage_releases_reservations_when_it_takes_effect() {
  let mut station = simulator_for_tests();
  station
    .start_transaction(1, "driver".into(), false, None, false)
    .unwrap();
  let change = |station: &mut Engine, id, kind| {
    station
      .change_availability_v1_6(&json!({"connectorId":id, "type":kind}))
      .unwrap()
  };
  assert_eq!(
    change(&mut station, 0, "Inoperative"),
    ResponseStatus::Scheduled
  );
  assert_eq!(
    change(&mut station, 2, "Operative"),
    ResponseStatus::Accepted
  );
  assert_eq!(
    station.reserve_connector(2, 42).unwrap(),
    ResponseStatus::Accepted
  );
  assert_eq!(station.connectors[&2].status(), ConnectorStatus::Reserved);
  // Reaffirming current service cannot cancel a scheduled outage.
  station.set_connector_status(0, "Available", false).unwrap();
  station.stop_transaction(1, None, false, false).unwrap();
  assert_eq!(station.controller.status(), ConnectorStatus::Unavailable);
  assert_no_reservations(&station);
  assert_eq!(station.connectors[&2].status(), ConnectorStatus::Available);
}

fn change_station_availability(
  station: &mut Engine,
  status: &str,
) -> ResponseStatus {
  if station.config.protocol == OcppVersion::V1_6 {
    station.change_availability_v1_6(&json!({"connectorId":0,"type":status}))
  } else {
    station.change_availability_v2_x(&json!({"operationalStatus":status}))
  }
  .unwrap()
}

fn request_station_outage(station: &mut Engine, busy: bool) {
  let expected = if busy {
    station
      .start_transaction(1, "driver".into(), false, None, false)
      .unwrap();
    ResponseStatus::Scheduled
  } else {
    ResponseStatus::Accepted
  };
  assert_eq!(
    change_station_availability(station, "Inoperative"),
    expected
  );
}

#[test]
fn v2_x_outages_do_not_disable_the_v1_6_controller() {
  for busy in [false, true] {
    for_each_v2_x_simulator(|_, mut station| {
      request_station_outage(&mut station, busy);
      if busy {
        station.stop_transaction(1, None, false, false).unwrap();
      }
      station.apply_connection_config(connection_config_for_state_tests(
        OcppVersion::V1_6,
      ));
      assert_eq!(station.controller.status(), ConnectorStatus::Available);
      assert_eq!(
        station.connectors[&1].status(),
        ConnectorStatus::Unavailable
      );
      station
        .change_availability_v1_6(&json!({"connectorId":2,"type":"Operative"}))
        .unwrap();
      assert_eq!(
        station.reserve_connector(2, 42).unwrap(),
        ResponseStatus::Accepted
      );
    });
  }
}

#[test]
fn a_v2_x_recovery_cannot_cancel_a_v1_6_controller_outage() {
  for protocol in v2_x_protocols() {
    for busy in [false, true] {
      let mut station = simulator_for_tests();
      request_station_outage(&mut station, busy);
      // Keep a connector usable while the controller is hidden.
      station
        .change_availability_v1_6(&json!({"connectorId":2,"type":"Operative"}))
        .unwrap();
      station
        .apply_connection_config(connection_config_for_state_tests(protocol));
      change_station_availability(&mut station, "Operative");
      assert_eq!(
        station.reserve_connector(2, 42).unwrap(),
        ResponseStatus::Accepted
      );
      if busy {
        station.stop_transaction(1, None, false, false).unwrap();
      }
      station.apply_connection_config(connection_config_for_state_tests(
        OcppVersion::V1_6,
      ));
      assert_eq!(station.controller.status(), ConnectorStatus::Unavailable);
      assert_no_reservations(&station);
      assert_eq!(
        station.reserve_connector(2, 42).unwrap(),
        ResponseStatus::Unavailable
      );
    }
  }
}

#[tokio::test]
async fn entering_v1_6_reconciles_reservations_with_the_controller() {
  use crate::simulator::events::Publisher;

  let mut station = simulator_for_tests();
  station
    .set_connector_status(0, "Unavailable", false)
    .unwrap();
  station.apply_connection_config(connection_config_for_state_tests(
    OcppVersion::V2_0_1,
  ));
  assert_eq!(
    station.reserve_connector(1, 42).unwrap(),
    ResponseStatus::Accepted
  );
  let (publisher, observations, _) = Publisher::new(station.config.protocol);
  station.initialize_observations(publisher);
  let mut target = connection_config_for_state_tests(OcppVersion::V1_6);
  target.heartbeat_seconds = Some(17);
  let (event, first) =
    super::transport::snapshot_at_next_event(&observations, async {
      station.apply_connection_config(target);
    })
    .await;
  assert!(matches!(
    event,
    crate::EventKind::ControllerStatusChanged(Some(
      crate::ConnectorStatus::Unavailable
    ))
  ));
  assert_eq!(first, observations.snapshot());
  assert_no_reservations(&station);
  assert_eq!(station.connectors[&1].status(), ConnectorStatus::Available);
  assert!(station.validate_start_connector(1).is_err());
}

#[test]
fn reserve_now_reports_faulted_connector_status() {
  let mut simulator = simulator_for_tests();
  simulator.set_connector_status(1, "Faulted", false).unwrap();
  assert_eq!(
    simulator
      .reserve_now_v1_6(&json!({
        "connectorId": 1,
        "expiryDate": now_timestamp(),
        "idTag": "TOKEN",
        "reservationId": 42
      }))
      .expect("reserve faulted connector"),
    ResponseStatus::Faulted
  );
  assert!(simulator.queue.is_empty());

  for_each_v2_x_simulator(|_, mut simulator| {
    simulator.set_connector_status(1, "Faulted", false).unwrap();
    assert_eq!(
      simulator
        .reserve_now_v2_x(&json!({
          "evseId": 1,
          "expiryDateTime": now_timestamp(),
          "id": 42,
          "idToken": {
            "idToken": "TOKEN",
            "type": "Central"
          }
        }))
        .expect("reserve faulted evse"),
      ResponseStatus::Faulted
    );
    assert!(simulator.queue.is_empty());
  });
}

#[test]
fn operative_requests_preserve_every_local_phase_and_condition() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for &status in crate::ConnectorStatus::ALL {
      let mut station = simulator_for_tests_with_protocol(protocol);
      station
        .set_connector_status(1, status.as_str(), false)
        .unwrap();
      station.set_connector_status(2, "Preparing", false).unwrap();
      for _ in 0..2 {
        assert_eq!(
          change_station_availability(&mut station, "Operative"),
          ResponseStatus::Accepted
        );
      }
      assert_eq!(station.connectors[&1].status(), status);
      assert_eq!(station.connectors[&2].status(), ConnectorStatus::Preparing);
      assert!(station.queue.is_empty());
    }
  }
}

#[test]
fn service_recovery_restores_occupancy_but_ends_reservations() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for scheduled in [false, true] {
      let mut station = simulator_for_tests_with_protocol(protocol);
      station
        .start_transaction(1, "driver".into(), false, None, false)
        .unwrap();
      assert_eq!(
        station.reserve_connector(2, 42).unwrap(),
        ResponseStatus::Accepted
      );
      if scheduled {
        assert_eq!(
          change_station_availability(&mut station, "Inoperative"),
          ResponseStatus::Scheduled
        );
      }
      station.stop_transaction(1, None, false, false).unwrap();
      if !scheduled {
        assert_eq!(
          change_station_availability(&mut station, "Inoperative"),
          ResponseStatus::Accepted
        );
      }
      assert_eq!(
        station.connectors[&1].status(),
        ConnectorStatus::Unavailable
      );
      assert!(
        station
          .connectors
          .values()
          .all(|c| c.reservation_id().is_none())
      );
      station.queue.clear();
      // A retry must leave the original occupancy intact.
      assert_eq!(
        change_station_availability(&mut station, "Inoperative"),
        ResponseStatus::Accepted
      );
      assert!(station.queue.is_empty());
      assert_eq!(
        change_station_availability(&mut station, "Operative"),
        ResponseStatus::Accepted
      );
      assert_eq!(station.connectors[&1].status(), ConnectorStatus::Finishing);
      if protocol == OcppVersion::V1_6 {
        assert_eq!(queued_status_connector_ids(&station), [0, 1, 2]);
        assert_eq!(station.queue[1].payload["status"], "Finishing");
      } else {
        assert_eq!(queued_status_evse_ids(&station), [1, 2]);
        assert_eq!(station.queue[0].payload["connectorStatus"], "Occupied");
      }
      assert_eq!(
        station.reserve_connector(1, 42).unwrap(),
        ResponseStatus::Occupied
      );
      assert_eq!(
        station.reserve_connector(0, 42).unwrap(),
        ResponseStatus::Accepted
      );
      assert_eq!(station.connectors[&2].reservation_id(), Some(42));
    }
  }
}

#[test]
fn overlapping_v2_x_outages_survive_partial_recovery() {
  let station = json!({});
  let evse = json!({"evse": {"id": 1}});
  let connector = json!({"evse": {"id": 1, "connectorId": 1}});
  let change = |engine: &mut Engine, target: &Value, status: &str| {
    let mut request = target.clone();
    request["operationalStatus"] = json!(status);
    engine.change_availability_v2_x(&request).unwrap()
  };
  for (first, second) in [
    (&connector, &evse),
    (&evse, &connector),
    (&evse, &station),
    (&station, &evse),
    (&connector, &station),
    (&station, &connector),
  ] {
    for scheduled in [false, true] {
      for_each_v2_x_simulator(|_, mut engine| {
        engine
          .start_transaction(1, "driver".into(), false, None, false)
          .unwrap();
        let expected = if scheduled {
          ResponseStatus::Scheduled
        } else {
          engine.stop_transaction(1, None, false, false).unwrap();
          ResponseStatus::Accepted
        };
        for target in [first, second] {
          assert_eq!(change(&mut engine, target, "Inoperative"), expected);
        }
        engine.queue.clear();
        assert_eq!(
          change(&mut engine, second, "Operative"),
          ResponseStatus::Accepted
        );
        assert!(!queued_status_evse_ids(&engine).contains(&1));
        if scheduled {
          engine.stop_transaction(1, None, false, false).unwrap();
        }
        assert_eq!(
          engine.connectors[&1].status(),
          ConnectorStatus::Unavailable
        );
        assert_eq!(
          engine.reserve_connector(1, 42).unwrap(),
          ResponseStatus::Unavailable
        );
        engine.queue.clear();
        assert_eq!(
          change(&mut engine, first, "Operative"),
          ResponseStatus::Accepted
        );
        assert_eq!(engine.connectors[&1].status(), ConnectorStatus::Finishing);
        assert_eq!(engine.queue[0].payload["connectorStatus"], "Occupied");
      });
    }
  }
}

#[test]
fn a_1_6_retry_keeps_the_original_scope_across_a_round_trip() {
  for protocol in v2_x_protocols() {
    for target in [
      json!({}),
      json!({"evse":{"id":1}}),
      json!({"evse":{"id":1,"connectorId":1}}),
    ] {
      let mut station = simulator_for_tests_with_protocol(protocol);
      station
        .start_transaction(1, "driver".into(), false, None, false)
        .unwrap();
      let mut request = target;
      request["operationalStatus"] = json!("Inoperative");
      assert_eq!(
        station.change_availability_v2_x(&request).unwrap(),
        ResponseStatus::Scheduled
      );
      station.apply_connection_config(connection_config_for_state_tests(
        OcppVersion::V1_6,
      ));
      let retry = json!({"connectorId":1,"type":"Inoperative"});
      assert_eq!(
        station.change_availability_v1_6(&retry).unwrap(),
        ResponseStatus::Scheduled
      );
      station.stop_transaction(1, None, false, false).unwrap();
      station
        .apply_connection_config(connection_config_for_state_tests(protocol));
      assert_eq!(
        station.reserve_connector(1, 42).unwrap(),
        ResponseStatus::Unavailable
      );
      // The retry must not create a second outage on the connector.
      request["operationalStatus"] = json!("Operative");
      assert_eq!(
        station.change_availability_v2_x(&request).unwrap(),
        ResponseStatus::Accepted
      );
      assert_eq!(station.connectors[&1].status(), ConnectorStatus::Finishing);
    }
  }
}

#[test]
fn unplugging_neither_revives_a_canceled_outage_nor_accelerates_recovery() {
  for recovering in [false, true] {
    for_each_v2_x_simulator(|_, mut station| {
      let change = |station: &mut Engine, status| {
        station
          .change_availability_v2_x(&json!({
            "evse":{"id":1,"connectorId":1}, "operationalStatus":status
          }))
          .unwrap()
      };
      station
        .start_transaction(1, "driver".into(), false, None, false)
        .unwrap();
      if recovering {
        station.set_connector_status(1, "Faulted", false).unwrap();
        assert_eq!(
          change(&mut station, "Inoperative"),
          ResponseStatus::Accepted
        );
        assert_eq!(
          change(&mut station, "Operative"),
          ResponseStatus::Scheduled
        );
      } else {
        assert_eq!(
          change(&mut station, "Inoperative"),
          ResponseStatus::Scheduled
        );
        assert_eq!(change(&mut station, "Operative"), ResponseStatus::Accepted);
      }
      station.set_connector_status(1, "Available", false).unwrap();
      let expected = if recovering {
        ConnectorStatus::Unavailable
      } else {
        ConnectorStatus::Available
      };
      assert_eq!(station.connectors[&1].status(), expected);
      station.stop_transaction(1, None, false, false).unwrap();
      assert_eq!(
        station.reserve_connector(1, 42).unwrap(),
        ResponseStatus::Accepted
      );
    });
  }
}

#[test]
fn station_outage_covers_new_evses_and_preserves_individual_changes() {
  for_each_v2_x_simulator(|protocol, mut station| {
    change_station_availability(&mut station, "Inoperative");
    // A local repair must leave the station outage intact.
    station.set_connector_status(1, "Available", false).unwrap();
    assert!(station.validate_start_connector(1).is_err());
    let mut target = connection_config_for_state_tests(protocol);
    target.connectors = 3;
    station.apply_connection_config(target);
    assert_eq!(
      station.connectors[&3].status(),
      ConnectorStatus::Unavailable
    );
    assert!(station.validate_start_connector(3).is_err());
    station.queue.clear();
    for (id, status) in [(1, "Operative"), (2, "Inoperative")] {
      assert_eq!(
        station
          .change_availability_v2_x(&json!({
            "evse": {"id": id}, "operationalStatus": status
          }))
          .unwrap(),
        ResponseStatus::Accepted
      );
    }
    assert!(station.queue.is_empty());
    change_station_availability(&mut station, "Operative");
    assert_eq!(queued_status_evse_ids(&station), [1, 3]);
    station.validate_start_connector(1).unwrap();
    assert_eq!(
      station.connectors[&2].status(),
      ConnectorStatus::Unavailable
    );
    assert_eq!(
      station.reserve_connector(3, 42).unwrap(),
      ResponseStatus::Accepted
    );
  });
}

#[test]
fn availability_changes_cannot_repair_a_fault() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    station.set_connector_status(1, "Faulted", false).unwrap();
    for state in ["Inoperative", "Operative"] {
      if protocol == OcppVersion::V1_6 {
        station
          .change_availability_v1_6(&json!({
            "connectorId":0, "type":state
          }))
          .unwrap();
      } else {
        station
          .change_availability_v2_x(&json!({
            "operationalStatus":state
          }))
          .unwrap();
      }
      assert_eq!(station.connectors[&1].status(), ConnectorStatus::Faulted);
      assert!(station.validate_start_connector(1).is_err());
    }
    station
      .start_transaction(2, "driver".into(), false, None, false)
      .unwrap();
    let result = if protocol == OcppVersion::V1_6 {
      station.change_availability_v1_6(
        &json!({"connectorId":2,"type":"Inoperative"}),
      )
    } else {
      station.change_availability_v2_x(
        &json!({"evse":{"id":2},"operationalStatus":"Inoperative"}),
      )
    };
    assert_eq!(result.unwrap(), ResponseStatus::Scheduled);
    station.set_connector_status(2, "Faulted", false).unwrap();
    station.stop_transaction(2, None, false, false).unwrap();
    assert_eq!(station.connectors[&2].status(), ConnectorStatus::Faulted);
  }
}

#[test]
fn scheduled_availability_applies_after_stop() {
  let mut simulator = simulator_for_tests();
  simulator
    .start_transaction(1, "TOKEN".to_string(), false, None, false)
    .expect("start should succeed");
  let status = simulator
    .change_availability_v1_6(&json!({
      "connectorId": 1,
      "type": "Inoperative"
    }))
    .expect("change availability");

  assert_eq!(status, ResponseStatus::Scheduled);
  simulator
    .stop_transaction(1, Some("Local"), false, false)
    .expect("stop should succeed");
  assert_eq!(
    simulator
      .connectors
      .get(&1)
      .map(|item| item.status().as_str()),
    Some("Unavailable")
  );
}

#[test]
fn operative_availability_preserves_active_transaction_status() {
  let mut simulator = simulator_for_tests();
  simulator
    .start_transaction(1, "TOKEN".to_string(), false, None, false)
    .expect("start should succeed");
  simulator.queue.clear();

  let status = simulator
    .change_availability_v1_6(&json!({
      "connectorId": 1,
      "type": "Operative"
    }))
    .expect("change availability");

  assert_eq!(status, ResponseStatus::Accepted);
  assert_eq!(
    simulator
      .connectors
      .get(&1)
      .map(|item| item.status().as_str()),
    Some("Charging")
  );
  assert!(simulator.queue.is_empty());
}

#[test]
fn operative_availability_cancels_scheduled_inoperative_change() {
  let mut simulator = simulator_for_tests();
  simulator
    .start_transaction(1, "TOKEN".to_string(), false, None, false)
    .expect("start should succeed");
  assert_eq!(
    simulator
      .change_availability_v1_6(&json!({
        "connectorId": 1,
        "type": "Inoperative"
      }))
      .expect("schedule availability"),
    ResponseStatus::Scheduled
  );

  assert_eq!(
    simulator
      .change_availability_v1_6(&json!({
        "connectorId": 1,
        "type": "Operative"
      }))
      .expect("cancel scheduled availability"),
    ResponseStatus::Accepted
  );
  simulator
    .stop_transaction(1, Some("Local"), false, false)
    .expect("stop should succeed");
  assert_eq!(
    simulator
      .connectors
      .get(&1)
      .map(|item| item.status().as_str()),
    Some("Finishing")
  );
}

#[test]
fn change_availability_v1_6_connector_zero_updates_all_connectors() {
  let mut simulator = simulator_for_tests();
  let status = simulator
    .change_availability_v1_6(&json!({
      "connectorId": 0,
      "type": "Inoperative"
    }))
    .expect("change availability");

  assert_eq!(status, ResponseStatus::Accepted);
  assert!(
    simulator
      .connectors
      .values()
      .all(|connector| { connector.status() == ConnectorStatus::Unavailable })
  );
  assert_eq!(queued_status_connector_ids(&simulator), [0, 1, 2]);
  assert_eq!(simulator.queue[0].payload["status"], "Unavailable");
  simulator.queue.clear();
  simulator.enqueue_all_status_notifications().unwrap();
  assert_eq!(simulator.queue[0].payload["status"], "Unavailable");
}

#[test]
fn local_and_administrative_repairs_are_independent_on_every_1_6_target() {
  use crate::ConnectorCondition;
  use crate::simulator::connector::ConnectorChange;

  for local_first in [true, false] {
    let mut station = simulator_for_tests();
    let administrative = |station: &mut Engine, target: &str| {
      assert_eq!(
        station
          .change_availability_v1_6(&json!({"connectorId":0, "type":target}))
          .unwrap(),
        ResponseStatus::Accepted
      );
    };
    let local = |station: &mut Engine, condition| {
      for id in 0..=2 {
        station
          .change_connector(id, ConnectorChange::Condition(condition), false)
          .unwrap();
      }
    };

    administrative(&mut station, "Inoperative");
    local(&mut station, ConnectorCondition::Unavailable);
    if local_first {
      for id in 0..=2 {
        station
          .set_connector_status(id, "Available", false)
          .unwrap();
      }
    } else {
      administrative(&mut station, "Operative");
    }
    assert_eq!(station.controller.status(), ConnectorStatus::Unavailable);
    assert_eq!(
      station.connectors[&1].status(),
      ConnectorStatus::Unavailable
    );
    assert_eq!(
      station.reserve_connector(1, 42).unwrap(),
      ResponseStatus::Unavailable
    );
    if local_first {
      administrative(&mut station, "Operative");
    } else {
      local(&mut station, ConnectorCondition::Normal);
    }
    station.validate_start_connector(1).unwrap();
  }
}

#[test]
fn controller_status_is_independent_of_physical_connectors() {
  let mut station = simulator_for_tests();
  for status in ["Faulted", "Unavailable"] {
    for id in 1..=2 {
      station.set_connector_status(id, status, false).unwrap();
    }
    station.enqueue_all_status_notifications().unwrap();
    assert_eq!(station.queue[0].payload["status"], "Available");
    assert_eq!(station.queue[1].payload["status"], status);
    station.queue.clear();
  }

  assert!(station.set_connector_status(0, "Charging", true).is_err());
  assert!(station.enqueue_triggered_meter_values(0).is_err());
  assert!(station.queue.is_empty());
  station.set_connector_status(0, "Faulted", true).unwrap();
  assert_eq!(station.queue[0].payload["status"], "Faulted");
  station
    .change_availability_v1_6(&json!({
      "connectorId": 0, "type": "Operative"
    }))
    .unwrap();
  assert_eq!(station.controller.status(), ConnectorStatus::Faulted);
  // Neither the controller nor the physical connectors were repaired.
  assert_eq!(
    station.connectors[&1].status(),
    ConnectorStatus::Unavailable
  );
  assert_eq!(station.connectors.len(), 2);
  for_each_v2_x_simulator(|_, mut station| {
    assert!(station.set_connector_status(0, "Faulted", true).is_err());
    assert!(station.enqueue_status_notification(0).is_err());
    assert!(station.queue.is_empty());
  });
}

#[test]
fn controller_availability_waits_for_the_last_transaction_and_can_be_canceled()
{
  for cancel in [false, true] {
    let mut station = simulator_for_tests();
    station.connected = true;
    for id in 1..=2 {
      station
        .start_transaction(id, "driver".into(), false, None, false)
        .unwrap();
    }
    let change = |station: &mut Engine, target: &str| {
      station
        .change_availability_v1_6(&json!({
          "connectorId": 0, "type": target
        }))
        .unwrap()
    };
    assert_eq!(
      change(&mut station, "Inoperative"),
      ResponseStatus::Scheduled
    );
    station.complete_transaction_stop(1, 1).unwrap();
    assert_eq!(station.controller.status(), ConnectorStatus::Available);
    station.enqueue_deferred_status_notifications();
    assert_eq!(queued_status_connector_ids(&station), [1]);
    assert_eq!(station.queue[0].payload["status"], "Unavailable");
    station.queue.clear();
    if cancel {
      assert_eq!(change(&mut station, "Operative"), ResponseStatus::Accepted);
      station.queue.clear();
    }
    station.cancel_transaction_start(2, 2).unwrap();
    station.enqueue_deferred_status_notifications();
    if cancel {
      assert_eq!(station.controller.status(), ConnectorStatus::Available);
      assert!(station.queue.is_empty());
    } else {
      assert_eq!(queued_status_connector_ids(&station), [0, 2]);
      for report in &station.queue {
        assert_eq!(report.payload["status"], "Unavailable");
        assert!(!report.triggered_by_csms);
      }
    }
  }
}

#[test]
fn a_faulted_controller_defers_recovery_without_clearing_the_fault() {
  let mut station = simulator_for_tests();
  station
    .start_transaction(1, "driver".into(), false, None, false)
    .unwrap();
  station.set_connector_status(0, "Faulted", false).unwrap();
  assert_eq!(
    change_station_availability(&mut station, "Operative"),
    ResponseStatus::Scheduled
  );
  assert!(station.queue.is_empty());
  station.stop_transaction(1, None, false, false).unwrap();
  assert_eq!(station.controller.status(), ConnectorStatus::Faulted);
  assert_eq!(
    station.reserve_connector(2, 42).unwrap(),
    ResponseStatus::Faulted
  );
}

#[test]
fn controller_recovery_keeps_reservations_blocked_until_the_last_stop() {
  for override_fault in [false, true] {
    let mut station = simulator_for_tests();
    // An administratively disabled controller can still have to wait for
    // transactions that started offline under a different protocol.
    change_station_availability(&mut station, "Inoperative");
    for id in 1..=2 {
      station
        .change_availability_v1_6(
          &json!({"connectorId":id, "type":"Operative"}),
        )
        .unwrap();
    }
    station.apply_connection_config(connection_config_for_state_tests(
      OcppVersion::V2_0_1,
    ));
    for id in 1..=2 {
      station
        .start_transaction(id, "driver".into(), false, None, false)
        .unwrap();
    }
    station.apply_connection_config(connection_config_for_state_tests(
      OcppVersion::V1_6,
    ));
    station.connected = true;
    station.boot_registration_status = BootRegistrationStatus::Accepted;
    station.queue.clear();
    for _ in 0..2 {
      assert_eq!(
        change_station_availability(&mut station, "Operative"),
        ResponseStatus::Scheduled
      );
    }
    // A local stop reports its own phase before the last session ends.
    station.stop_transaction(1, None, false, false).unwrap();
    station.enqueue_deferred_status_notifications();
    assert_eq!(queued_status_connector_ids(&station), [1]);
    assert_eq!(station.queue[0].payload["status"], "Finishing");
    station.set_connector_status(1, "Available", true).unwrap();
    assert_eq!(station.queue[1].payload["status"], "Available");
    station.queue.clear();
    assert_eq!(
      station.reserve_connector(1, 42).unwrap(),
      ResponseStatus::Unavailable
    );
    assert!(station.queue.is_empty());
    if override_fault {
      station.set_connector_status(0, "Faulted", false).unwrap();
    }
    station.stop_transaction(2, None, false, false).unwrap();
    station.enqueue_deferred_status_notifications();
    assert_eq!(station.queue.back().unwrap().payload["status"], "Finishing");
    if override_fault {
      assert_eq!(station.controller.status(), ConnectorStatus::Faulted);
      assert_eq!(queued_status_connector_ids(&station), [2]);
    } else {
      assert_eq!(queued_status_connector_ids(&station), [0, 2]);
      assert_eq!(station.queue[0].payload["status"], "Available");
      assert_eq!(
        station.reserve_connector(1, 42).unwrap(),
        ResponseStatus::Accepted
      );
    }
  }
}

#[test]
fn change_availability_v1_6_requires_connector_id() {
  let mut simulator = simulator_for_tests();
  let result = simulator.change_availability_v1_6(&json!({
    "type": "Inoperative"
  }));

  assert!(result.is_err());
  assert!(simulator.queue.is_empty());
  assert!(
    simulator
      .connectors
      .values()
      .all(|connector| { connector.status() == ConnectorStatus::Available })
  );
}

#[test]
fn accepted_boot_result_enqueues_v1_6_status_for_charge_point_and_connectors() {
  let mut simulator = simulator_for_tests();
  simulator.boot_retry_after = Some(Instant::now() + Duration::from_secs(10));

  simulator
    .apply_call_result_context(
      &PendingContext::Boot,
      &json!({
        "status": "Accepted",
        "currentTime": now_timestamp()
      }),
    )
    .expect("boot result");

  assert_eq!(
    simulator.boot_registration_status,
    BootRegistrationStatus::Accepted
  );
  assert!(simulator.boot_retry_after.is_none());
  assert_eq!(queued_status_connector_ids(&simulator), vec![0, 1, 2]);
}

#[test]
fn rejected_boot_result_does_not_enqueue_initial_status_notifications() {
  let mut simulator = simulator_for_tests();
  simulator.connected = true;

  simulator
    .apply_call_result_context(
      &PendingContext::Boot,
      &json!({
        "status": "Rejected",
        "currentTime": now_timestamp(),
        "interval": 10
      }),
    )
    .expect("boot result");

  assert_eq!(
    simulator.boot_registration_status,
    BootRegistrationStatus::Rejected
  );
  assert!(simulator.boot_retry_after.is_some());
  assert!(
    !simulator
      .should_enqueue_boot_on_connect()
      .expect("boot check")
  );
  assert!(simulator.queue.is_empty());

  simulator
    .handle_common_command(Command::Boot, true)
    .expect("boot command");

  assert!(simulator.queue.is_empty());
  assert_eq!(
    simulator.boot_registration_status,
    BootRegistrationStatus::Rejected
  );
}

#[test]
fn pending_boot_result_keeps_v1_6_registration_pending() {
  let mut simulator = simulator_for_tests();

  simulator
    .apply_call_result_context(
      &PendingContext::Boot,
      &json!({
        "status": "Pending",
        "currentTime": now_timestamp(),
        "interval": 10
      }),
    )
    .expect("boot result");

  assert_eq!(
    simulator.boot_registration_status,
    BootRegistrationStatus::Pending
  );
  assert!(simulator.boot_retry_after.is_some());
  assert!(simulator.queue.is_empty());
}

#[test]
fn expired_boot_retry_interval_enqueues_v1_6_boot_retry() {
  let mut simulator = simulator_for_tests();
  simulator.connected = true;
  simulator.boot_registration_status = BootRegistrationStatus::Pending;
  simulator.boot_retry_after = Some(
    Instant::now()
      .checked_sub(Duration::from_secs(1))
      .expect("retry instant"),
  );

  simulator.check_boot_retry();

  assert_eq!(
    simulator.boot_registration_status,
    BootRegistrationStatus::AwaitingResponse
  );
  assert!(simulator.boot_retry_after.is_none());
  assert_eq!(
    simulator.queue.front().map(|call| call.action.as_str()),
    Some("BootNotification")
  );
}

#[test]
fn trigger_message_boot_bypasses_v1_6_retry_interval() {
  let mut simulator = simulator_for_tests();
  simulator.boot_registration_status = BootRegistrationStatus::Pending;
  simulator.boot_retry_after = Some(Instant::now() + Duration::from_secs(10));

  let status = simulator
    .trigger_message_v1_6_standard(
      crate::ocpp::TriggerMessage_V1_6::BootNotification,
      None,
    )
    .expect("trigger boot");

  assert_eq!(status, ResponseStatus::Accepted);
  assert_eq!(
    simulator.boot_registration_status,
    BootRegistrationStatus::AwaitingResponse
  );
  assert!(simulator.boot_retry_after.is_none());
  assert_eq!(
    simulator.queue.front().map(|call| call.action.as_str()),
    Some("BootNotification")
  );
}

#[test]
fn accepted_boot_result_enqueues_v2_x_connector_statuses_only() {
  for_each_v2_x_simulator(|_, mut simulator| {
    simulator
      .apply_call_result_context(
        &PendingContext::Boot,
        &json!({
          "status": "Accepted",
          "currentTime": now_timestamp()
        }),
      )
      .expect("boot result");

    assert_eq!(queued_status_evse_ids(&simulator), vec![1, 2]);
  });
}

#[test]
fn v1_6_commands_wait_for_boot_acceptance() {
  let mut simulator = simulator_for_tests();
  simulator.connected = true;
  simulator.boot_registration_status = BootRegistrationStatus::Pending;

  simulator
    .handle_common_command(
      Command::StartTransaction {
        connector: 1,
        id_token: "TOKEN".to_string(),
        require_online: false,
      },
      true,
    )
    .expect("start command should be handled");

  assert!(simulator.queue.is_empty());
  assert!(
    simulator
      .connectors
      .values()
      .all(|connector| connector.transaction.is_none())
  );

  simulator
    .apply_call_result_context(
      &PendingContext::Boot,
      &json!({
        "status": "Accepted",
        "currentTime": now_timestamp()
      }),
    )
    .expect("boot result");
  simulator.queue.clear();

  simulator
    .handle_common_command(
      Command::StartTransaction {
        connector: 1,
        id_token: "TOKEN".to_string(),
        require_online: false,
      },
      true,
    )
    .expect("start command should be handled after boot");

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
fn v2_x_commands_wait_for_boot_acceptance() {
  for_each_v2_x_simulator(|_, mut simulator| {
    simulator.connected = true;
    simulator.boot_registration_status = BootRegistrationStatus::Pending;

    simulator
      .handle_common_command(
        Command::StartTransaction {
          connector: 1,
          id_token: "TOKEN".to_string(),
          require_online: false,
        },
        true,
      )
      .expect("start command should be handled");

    assert!(simulator.queue.is_empty());
    assert!(
      simulator
        .connectors
        .values()
        .all(|connector| connector.transaction.is_none())
    );

    simulator
      .apply_call_result_context(
        &PendingContext::Boot,
        &json!({
          "status": "Accepted",
          "currentTime": now_timestamp()
        }),
      )
      .expect("boot result");
    simulator.queue.clear();

    simulator
      .handle_common_command(
        Command::StartTransaction {
          connector: 1,
          id_token: "TOKEN".to_string(),
          require_online: false,
        },
        true,
      )
      .expect("start command should be handled after boot");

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
        .any(|call| call.action == "TransactionEvent")
    );
  });
}

#[test]
fn change_availability_v2_x_updates_target_evse() {
  for_each_v2_x_simulator(|_, mut simulator| {
    let payload = json!({
      "operationalStatus": "Inoperative",
      "evse": { "id": 2 }
    });
    let status = simulator
      .change_availability_v2_x(&payload)
      .expect("request should succeed");

    assert_eq!(status, ResponseStatus::Accepted);
    assert_eq!(
      simulator
        .connectors
        .get(&2)
        .map(|item| item.status().as_str()),
      Some("Unavailable")
    );
  });
}

fn queued_status_connector_ids(simulator: &Engine) -> Vec<u64> {
  simulator
    .queue
    .iter()
    .filter(|call| call.action == "StatusNotification")
    .map(|call| call.payload["connectorId"].as_u64().expect("connector ID"))
    .collect()
}

fn queued_status_evse_ids(simulator: &Engine) -> Vec<u64> {
  simulator
    .queue
    .iter()
    .filter(|call| call.action == "StatusNotification")
    .map(|call| call.payload["evseId"].as_u64().expect("evse ID"))
    .collect()
}

#[test]
fn connector_outages_end_only_affected_v2_x_reservations() {
  for status in ["Faulted", "Unavailable"] {
    for online in [false, true] {
      for_each_v2_x_simulator(|_, mut station| {
        for id in 1..=2 {
          assert_eq!(
            station.reserve_connector(id, id.into()).unwrap(),
            ResponseStatus::Accepted
          );
        }
        station.set_connector_status(1, status, online).unwrap();
        assert_eq!(station.connectors[&1].status().as_str(), status);
        assert_eq!(
          station.cancel_reservation(1).unwrap(),
          ResponseStatus::Rejected
        );
        station
          .set_connector_status(1, "Available", online)
          .unwrap();
        station.validate_start_connector(1).unwrap();
        assert_eq!(station.connectors[&2].status(), ConnectorStatus::Reserved);
        assert_eq!(station.connectors[&2].reservation_id(), Some(2));
      });
    }
  }
}

#[test]
fn restoring_availability_does_not_revive_v2_x_reservations() {
  for all in [false, true] {
    for_each_v2_x_simulator(|_, mut station| {
      for id in 1..=2 {
        assert_eq!(
          station.reserve_connector(id, id.into()).unwrap(),
          ResponseStatus::Accepted
        );
      }
      for status in ["Inoperative", "Operative"] {
        let mut request = json!({"operationalStatus": status});
        if !all {
          request["evse"] = json!({"id": 1});
        }
        assert_eq!(
          station.change_availability_v2_x(&request).unwrap(),
          ResponseStatus::Accepted
        );
      }
      assert_eq!(station.connectors[&1].status(), ConnectorStatus::Available);
      assert_eq!(station.connectors[&2].reservation_id().is_some(), !all);
      assert_eq!(
        station.reserve_connector(1, 1).unwrap(),
        ResponseStatus::Accepted
      );
    });
  }
}

#[test]
fn reserve_and_cancel_v2_x_auto_selects_available_evse() {
  for_each_v2_x_simulator(|_, mut simulator| {
    let reserve_status = simulator
      .reserve_now_v2_x(&json!({
        "id": 77,
        "expiryDateTime": now_timestamp(),
        "idToken": {
          "idToken": "TOKEN",
          "type": "Central"
        }
      }))
      .expect("reserve should succeed");

    assert_eq!(reserve_status, ResponseStatus::Accepted);
    assert_eq!(simulator.connectors[&1].reservation_id(), Some(77));
    assert_eq!(
      simulator
        .connectors
        .get(&1)
        .map(|item| item.status().as_str()),
      Some("Reserved")
    );

    let cancel_status = simulator
      .cancel_reservation_v2_x(&json!({ "reservationId": 77 }))
      .expect("cancel should succeed");
    assert_eq!(cancel_status, ResponseStatus::Accepted);
    assert!(simulator.reservation_connector(77).is_none());
    assert_eq!(
      simulator
        .connectors
        .get(&1)
        .map(|item| item.status().as_str()),
      Some("Available")
    );
  });
}

#[test]
fn send_local_list_v2_x_updates_version() {
  for_each_v2_x_simulator(|_, mut simulator| {
    let payload = json!({ "versionNumber": 7, "updateType": "Full" });
    let status = simulator
      .send_local_list_v2_x(&payload)
      .expect("send local list should parse");

    assert_eq!(status, ResponseStatus::Accepted);
    assert_eq!(simulator.local_auth_list_version, 7);
  });
}

#[test]
fn disconnect_clears_pending_queue_and_status() {
  let mut simulator = simulator_for_tests();
  simulator.connected = true;
  simulator.enqueue_heartbeat();
  let call = simulator.queue.front().expect("queued call").clone();
  simulator.pending = Some(PendingCall {
    message_id: "pending".to_string(),
    sent_at: Instant::now(),
    call,
  });

  simulator.handle_disconnect("lost connection");

  assert!(!simulator.connected);
  assert!(simulator.pending.is_none());
  assert!(simulator.queue.is_empty());
}

#[test]
fn repeated_pending_timeouts_unblock_queued_calls() {
  let mut simulator = simulator_for_tests();
  simulator.config.request_timeout = std::time::Duration::from_millis(1);
  simulator.enqueue_heartbeat();
  simulator
    .enqueue_data_transfer("ocppsim", Some("Message"), Some(&json!("hello")))
    .expect("data transfer should validate");
  simulator
    .enqueue_authorize("TOKEN".to_string())
    .expect("authorize should validate");

  let mut timed_out_actions = Vec::new();
  while let Some(call) = simulator.queue.pop_front() {
    timed_out_actions.push(call.action.clone());
    simulator.pending = Some(PendingCall {
      message_id: format!("timeout-{}", timed_out_actions.len()),
      sent_at: Instant::now()
        .checked_sub(std::time::Duration::from_secs(1))
        .expect("past instant"),
      call,
    });

    simulator.check_pending_timeout();
    assert!(simulator.pending.is_none());
  }

  assert_eq!(
    timed_out_actions,
    vec![
      "Heartbeat".to_string(),
      "DataTransfer".to_string(),
      "Authorize".to_string(),
    ]
  );
}

#[test]
fn start_transaction_rejects_unstartable_connectors() {
  let mut simulator = simulator_for_tests();
  simulator
    .set_connector_status(1, "Unavailable", false)
    .unwrap();
  assert!(
    simulator
      .start_transaction(1, "TOKEN".to_string(), false, None, false)
      .is_err()
  );
  simulator.set_connector_status(1, "Faulted", false).unwrap();
  assert!(
    simulator
      .start_transaction(1, "TOKEN".to_string(), false, None, false)
      .is_err()
  );

  let reserve_payload = json!({
    "connectorId": 2,
    "expiryDate": now_timestamp(),
    "idTag": "TOKEN",
    "reservationId": 7
  });
  assert_eq!(
    simulator
      .reserve_now_v1_6(&reserve_payload)
      .expect("reserve connector"),
    ResponseStatus::Accepted
  );
  assert!(
    simulator
      .start_transaction(2, "TOKEN".to_string(), false, None, false)
      .is_err()
  );
  assert!(
    simulator
      .connectors
      .values()
      .all(|connector| connector.transaction.is_none())
  );
}

#[test]
fn connection_settings_must_preserve_active_transactions() {
  let mut station = simulator_for_tests();
  let mut target = connection_config_for_state_tests(OcppVersion::V1_6);
  station.apply_connection_config(target.clone());
  for online in [false, true] {
    station
      .start_transaction(2, "driver".into(), false, None, online)
      .unwrap();
    target.connectors = 1;
    assert!(station.transaction_conflict(&target).is_some());
    target.connectors = 2;
    assert!(station.transaction_conflict(&target).is_none());
    let mut other = target.clone();
    other.cp_id.push_str("-other");
    assert_eq!(station.transaction_conflict(&other).is_some(), online);
    station
      .cancel_transaction_start(
        2,
        station.connectors[&2]
          .transaction
          .as_ref()
          .unwrap()
          .local_id,
      )
      .unwrap();
  }
}
