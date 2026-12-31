use serde_json::json;

use super::*;

#[tokio::test]
async fn heartbeat_commands_keep_the_interval_and_origin_in_sync() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for running in [false, true] {
      let mut simulator = simulator_for_tests_with_protocol(protocol);
      assert_eq!(
        simulator.set_configuration_value(
          ConfigurationKey::HeartbeatInterval,
          "17",
          ConfigurationOrigin::Csms,
        ),
        ResponseStatus::Accepted
      );
      if running {
        simulator.start_heartbeat(17);
      }
      simulator
        .handle_common_command(Command::StartHeartbeat { seconds: 20 }, false)
        .unwrap();
      assert_eq!(simulator.heartbeat.as_ref().unwrap().seconds, 20);
      let entry =
        &simulator.configuration[&ConfigurationKey::HeartbeatInterval];
      assert_eq!(entry.value, "20");
      assert_eq!(entry.origin, ConfigurationOrigin::Local);
      let expected = entry.clone();
      simulator
        .handle_common_command(Command::StopHeartbeat, false)
        .unwrap();
      assert!(simulator.heartbeat.is_none());
      assert_eq!(
        simulator.configuration[&ConfigurationKey::HeartbeatInterval],
        expected
      );
      simulator
        .set_local_configuration("HeartbeatInterval", "25")
        .unwrap();
      assert!(simulator.heartbeat.is_none());
      assert!(simulator.queue.is_empty());
    }
  }
}

#[tokio::test]
async fn invalid_heartbeat_commands_preserve_the_running_timer() {
  let mut simulator = simulator_for_tests();
  simulator.start_heartbeat(10);
  let original = simulator.configuration.clone();
  for seconds in [0, 2_147_483_648, u64::MAX] {
    assert!(
      simulator
        .handle_common_command(Command::StartHeartbeat { seconds }, false,)
        .is_err()
    );
    assert_eq!(simulator.heartbeat.as_ref().unwrap().seconds, 10);
    assert_eq!(simulator.configuration, original);
    simulator.start_heartbeat(seconds);
    assert_eq!(simulator.heartbeat.as_ref().unwrap().seconds, 10);
  }
  simulator.stop_heartbeat();
}

#[test]
fn local_configuration_queries_show_origins_without_side_effects() {
  for connected in [false, true] {
    let (mut simulator, mut events) =
      simulator_for_tests_with_protocol_and_ui(OcppVersion::V1_6);
    simulator.connected = connected;
    simulator
      .change_configuration_v1_6(&json!({
        "key": "HeartbeatInterval", "value": "25"
      }))
      .unwrap();
    simulator
      .handle_common_command(
        Command::SetConfiguration {
          key: "authorizeremotetxrequests".to_string(),
          value: "false".to_string(),
          policy: crate::PasswordPolicy::RequireTls,
        },
        connected,
      )
      .unwrap();
    assert_eq!(
      drain_log_messages(&mut events),
      ["AuthorizeRemoteTxRequests=false (read-write, origin=local)"]
    );
    let original = simulator.configuration.clone();

    simulator
      .handle_common_command(Command::GetConfiguration { key: None }, connected)
      .unwrap();
    let lines = drain_log_messages(&mut events);
    assert_eq!(lines.len(), simulator.configuration.len());
    assert!(lines.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(
      lines.contains(
        &"HeartbeatInterval=25 (read-write, origin=csms)".to_string()
      )
    );
    assert!(lines.contains(
      &"MeterValueSampleInterval=60 (read-write, origin=default)".to_string()
    ));
    assert!(
      lines.contains(
        &"NumberOfConnectors=2 (read-only, origin=local)".to_string()
      )
    );

    simulator
      .handle_common_command(
        Command::GetConfiguration {
          key: Some("heartbeat-interval".to_string()),
        },
        connected,
      )
      .unwrap();
    assert_eq!(
      drain_log_messages(&mut events),
      ["HeartbeatInterval=25 (read-write, origin=csms)"]
    );
    assert_eq!(simulator.configuration, original);
    assert!(simulator.queue.is_empty());
    assert!(simulator.security.events.is_empty());
  }
}

#[test]
fn local_configuration_changes_are_visible_to_csms_queries() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut simulator = simulator_for_tests_with_protocol(protocol);
    simulator.connected = true;
    for (key, value) in [
      ("AuthorizeRemoteTxRequests", "false"),
      ("AllowOfflineTxForUnknownId", "TRUE"),
      ("AllowSecurityProfileDowngrade", "false"),
      ("HeartbeatInterval", "25"),
      ("MeterValueSampleInterval", "0"),
      ("WebSocketPingInterval", "0"),
      ("CertSigningRepeatTimes", "0"),
      ("CertSigningWaitMinimum", "60"),
      ("CpoName", "Example Operator"),
      ("SupportedFileTransferProtocols", "HTTP, HTTPS, FTP, FTPS"),
    ] {
      simulator
        .handle_common_command(
          Command::SetConfiguration {
            key: key.to_string(),
            value: value.to_string(),
            policy: crate::PasswordPolicy::RequireTls,
          },
          true,
        )
        .unwrap();
      let key = ConfigurationKey::parse(key).unwrap();
      assert_eq!(simulator.configuration[&key].value, value);
      assert_eq!(
        simulator.configuration[&key].origin,
        ConfigurationOrigin::Local
      );
    }
    if protocol == OcppVersion::V1_6 {
      let response = simulator.configuration_response_v1_6(&json!({
        "key": ["AuthorizeRemoteTxRequests"]
      }));
      assert_eq!(response.configuration_key[0].value, Some("false"));
    } else {
      let response = simulator
        .get_variables_v2_x(&json!({
          "getVariableData": [get_variable_data("AuthorizeRemoteTxRequests")]
        }))
        .unwrap();
      assert_eq!(response["getVariableResult"][0]["attributeValue"], "false");
    }
    assert!(!simulator.authorize_remote_tx_requests());
    assert_eq!(simulator.security.cpo_name, "Example Operator");
    assert_eq!(
      simulator.configuration[&ConfigurationKey::OrganizationName].origin,
      ConfigurationOrigin::Local
    );
    assert!(simulator.queue.is_empty());
    assert!(simulator.security.events.is_empty());
  }
}

#[test]
fn invalid_local_configuration_changes_preserve_state() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut simulator = simulator_for_tests_with_protocol(protocol);
    let original = simulator.configuration.clone();
    for (key, value) in [
      ("MissingKey", "true"),
      ("LightIntensity", "50"),
      ("NumberOfConnectors", "3"),
      ("AuthorizeRemoteTxRequests", "yes"),
      ("AllowOfflineTxForUnknownId", "1"),
      ("AllowSecurityProfileDowngrade", "enabled"),
      ("HeartbeatInterval", "0"),
      ("HeartbeatInterval", "18446744073709551615"),
      ("MeterValueSampleInterval", "-1"),
      ("WebSocketPingInterval", "1.5"),
      ("CertSigningRepeatTimes", "-1"),
      ("CertSigningWaitMinimum", "never"),
      ("CpoName", " "),
      ("OrganizationName", "Example\nOperator"),
      ("SupportedFileTransferProtocols", "HTTPS,"),
      ("SupportedFileTransferProtocols", "SMTP"),
      ("AuthorizationKey", "invalid"),
      ("SecurityProfile", "9"),
      ("SecurityProfile", "1"),
    ] {
      assert!(
        simulator
          .handle_common_command(
            Command::SetConfiguration {
              key: key.to_string(),
              value: value.to_string(),
              policy: crate::PasswordPolicy::RequireTls,
            },
            false
          )
          .is_err(),
        "{protocol:?}: {key}"
      );
      assert_eq!(simulator.configuration, original);
      assert!(simulator.queue.is_empty());
      assert!(simulator.security.events.is_empty());
      assert!(simulator.security.basic_auth_password.is_none());
    }
    assert!(simulator.show_configuration(Some("MissingKey")).is_err());
    let max_length = match protocol {
      OcppVersion::V1_6 => 500,
      OcppVersion::V2_0_1 => 1_000,
      OcppVersion::V2_1 => 2_500,
    };
    assert!(
      simulator
        .set_local_configuration("CpoName", &"a".repeat(max_length + 1))
        .is_err()
    );
    assert_eq!(simulator.configuration, original);
  }
}

#[tokio::test]
async fn local_configuration_write_restarts_active_heartbeat() {
  let mut simulator = simulator_for_tests();
  simulator.start_heartbeat(10);
  simulator
    .handle_common_command(
      Command::SetConfiguration {
        key: "HeartbeatInterval".to_string(),
        value: "25".to_string(),
        policy: crate::PasswordPolicy::RequireTls,
      },
      true,
    )
    .unwrap();
  assert_eq!(simulator.heartbeat.as_ref().unwrap().seconds, 25);
  assert!(simulator.queue.is_empty());
  simulator.stop_heartbeat();
}

#[test]
fn initial_configuration_distinguishes_defaults_and_local_settings() {
  let mut config = simulator_test_config(OcppVersion::V1_6);
  config.heartbeat_seconds = None;
  let entries = crate::simulator::default_configuration_entries(&config);
  for key in [
    ConfigurationKey::AuthorizeRemoteTxRequests,
    ConfigurationKey::HeartbeatInterval,
    ConfigurationKey::SecurityProfile,
    ConfigurationKey::AuthorizationKey,
    ConfigurationKey::BasicAuthPassword,
  ] {
    assert_eq!(entries[&key].origin, ConfigurationOrigin::Default);
  }
  for key in [
    ConfigurationKey::NumberOfConnectors,
    ConfigurationKey::CpoName,
    ConfigurationKey::OrganizationName,
  ] {
    assert_eq!(entries[&key].origin, ConfigurationOrigin::Local);
  }

  config.heartbeat_seconds = Some(30);
  config.security_profile = Some(1);
  config.basic_auth_password =
    Some("0123456789abcdef0123456789abcdef".to_string());
  let entries = crate::simulator::default_configuration_entries(&config);
  for key in [
    ConfigurationKey::HeartbeatInterval,
    ConfigurationKey::SecurityProfile,
    ConfigurationKey::AuthorizationKey,
    ConfigurationKey::BasicAuthPassword,
  ] {
    assert_eq!(entries[&key].origin, ConfigurationOrigin::Local);
  }
  assert_eq!(entries[&ConfigurationKey::AuthorizationKey].value, "");
  assert_eq!(entries[&ConfigurationKey::BasicAuthPassword].value, "");
}

#[test]
fn accepted_configuration_write_records_origin_even_if_value_is_unchanged() {
  let mut simulator = simulator_for_tests();
  let key = ConfigurationKey::AuthorizeRemoteTxRequests;
  assert_eq!(
    simulator.configuration[&key].origin,
    ConfigurationOrigin::Default
  );
  assert_eq!(
    simulator
      .change_configuration_v1_6(&json!({
        "key": key.as_str(), "value": "true"
      }))
      .expect("change configuration"),
    ResponseStatus::Accepted
  );
  assert_eq!(simulator.configuration[&key].value, "true");
  assert_eq!(
    simulator.configuration[&key].origin,
    ConfigurationOrigin::Csms
  );
}

#[test]
fn rejected_configuration_writes_preserve_values_and_origins() {
  let mut simulator = simulator_for_tests();
  let original = simulator.configuration.clone();
  for (key, value, status) in [
    ("AuthorizeRemoteTxRequests", "yes", ResponseStatus::Rejected),
    ("WebSocketPingInterval", "-1", ResponseStatus::Rejected),
    (
      "CertSigningRepeatTimes",
      "invalid",
      ResponseStatus::Rejected,
    ),
    (
      "SupportedFileTransferProtocols",
      "HTTPS,",
      ResponseStatus::Rejected,
    ),
    ("HeartbeatInterval", "0", ResponseStatus::Rejected),
    ("NumberOfConnectors", "8", ResponseStatus::Rejected),
    ("AuthorizationKey", "invalid", ResponseStatus::Rejected),
    ("SecurityProfile", "9", ResponseStatus::Rejected),
    ("MissingKey", "true", ResponseStatus::NotSupported),
  ] {
    assert_eq!(
      simulator
        .change_configuration_v1_6(&json!({"key": key, "value": value}))
        .expect("change configuration"),
      status
    );
    assert_eq!(simulator.configuration, original);
  }
  assert!(
    simulator
      .change_configuration_v1_6(&json!({"key": "CpoName", "value": ""}))
      .is_err()
  );
  assert_eq!(simulator.configuration, original);
}

#[test]
fn get_configuration_empty_keys_returns_all_settings() {
  let simulator = simulator_for_tests();
  let all_settings =
    serde_json::to_value(simulator.configuration_response_v1_6(&json!({})))
      .expect("serialize all settings");
  assert_eq!(
    all_settings["configurationKey"].as_array().unwrap().len(),
    simulator.configuration.len()
  );

  for request in [json!({}), json!({ "key": [] })] {
    assert_schema_valid("schemas/1.6/GetConfiguration.json", &request);
    let response =
      serde_json::to_value(simulator.configuration_response_v1_6(&request))
        .expect("serialize configuration response");
    assert_schema_valid("schemas/1.6/GetConfigurationResponse.json", &response);
    assert_eq!(response, all_settings);
  }
}

#[test]
fn get_configuration_reports_unknown_keys() {
  let simulator = simulator_for_tests();
  let payload = json!({ "key": ["HeartbeatInterval", "MissingKey"] });
  let response = simulator.configuration_response_v1_6(&payload);

  assert_eq!(response.configuration_key.len(), 1);
  assert_eq!(response.unknown_key, vec!["MissingKey".to_string()]);
}

#[test]
fn change_configuration_updates_writable_key() {
  let mut simulator = simulator_for_tests();
  let payload = json!({
    "key": "HeartbeatInterval",
    "value": "25"
  });
  let status = simulator
    .change_configuration_v1_6(&payload)
    .expect("change configuration should parse");

  assert_eq!(status, ResponseStatus::Accepted);
  let entry = simulator
    .configuration
    .get(&ConfigurationKey::HeartbeatInterval)
    .expect("key must exist");
  assert_eq!(entry.value, "25");
  assert_eq!(entry.origin, ConfigurationOrigin::Csms);
}

#[test]
fn change_configuration_rejects_read_only_key() {
  let mut simulator = simulator_for_tests();
  let payload = json!({
    "key": "NumberOfConnectors",
    "value": "8"
  });
  let status = simulator
    .change_configuration_v1_6(&payload)
    .expect("change configuration should parse");

  assert_eq!(status, ResponseStatus::Rejected);
}

#[test]
fn change_configuration_rejects_missing_value_without_mutating() {
  let mut simulator = simulator_for_tests();
  let original = simulator
    .configuration
    .get(&ConfigurationKey::MeterValueSampleInterval)
    .expect("key must exist")
    .value
    .clone();

  let error = simulator
    .change_configuration_v1_6(&json!({
      "key": "MeterValueSampleInterval"
    }))
    .expect_err("missing value should fail");

  assert!(error.to_string().contains("value is required"));
  assert_eq!(
    simulator
      .configuration
      .get(&ConfigurationKey::MeterValueSampleInterval)
      .expect("key must exist")
      .value,
    original
  );
}

#[test]
fn change_configuration_rejects_non_string_value_without_mutating() {
  let mut simulator = simulator_for_tests();
  let original = simulator
    .configuration
    .get(&ConfigurationKey::MeterValueSampleInterval)
    .expect("key must exist")
    .value
    .clone();

  let error = simulator
    .change_configuration_v1_6(&json!({
      "key": "MeterValueSampleInterval",
      "value": 30
    }))
    .expect_err("non-string value should fail");

  assert!(error.to_string().contains("value is required"));
  assert_eq!(
    simulator
      .configuration
      .get(&ConfigurationKey::MeterValueSampleInterval)
      .expect("key must exist")
      .value,
    original
  );
}

#[test]
fn get_variables_v2_x_reads_configuration() {
  for_each_v2_x_simulator(|protocol, simulator| {
    let schema =
      schema_path(v2_x_schema_dir(protocol), "GetVariablesResponse.json");
    assert_get_variables_reads_configuration(&simulator, &schema);
  });
}

fn assert_get_variables_reads_configuration(simulator: &Engine, schema: &str) {
  let response = simulator
    .get_variables_v2_x(&json!({
      "getVariableData": [
        get_variable_data("HeartbeatInterval"),
        get_variable_data("MissingKey"),
      ]
    }))
    .expect("get variables response");

  assert_eq!(
    response["getVariableResult"][0]["attributeStatus"],
    "Accepted"
  );
  assert_eq!(response["getVariableResult"][0]["attributeValue"], "10");
  assert_eq!(
    response["getVariableResult"][1]["attributeStatus"],
    "UnknownVariable"
  );
  assert_schema_valid(schema, &response);
}

#[test]
fn variable_responses_canonicalize_only_protocol_integer_fields() {
  for_each_v2_x_simulator(|_, mut station| {
    let mut entry = get_variable_data("HeartbeatInterval");
    let vendor = json!({"vendorId": "example", "id": 1.5, "connectorId": 3.0});
    entry["component"]["evse"] = json!({
      "id": 1.0, "connectorId": 2.0, "customData": vendor
    });
    let read = station
      .get_variables_v2_x(&json!({"getVariableData":[entry]}))
      .unwrap();
    let expected = json!({"id": 1, "connectorId": 2, "customData": vendor});
    assert_eq!(read["getVariableResult"][0]["component"]["evse"], expected);
    entry["attributeValue"] = json!("19");
    let write = station
      .set_variables_v2_x(&json!({"setVariableData":[entry]}))
      .unwrap();
    assert_eq!(write["setVariableResult"][0]["component"]["evse"], expected);

    let original = station.configuration.clone();
    for id in [json!(-1), json!(1.5), json!(2_147_483_648_i64)] {
      entry["component"]["evse"]["id"] = id;
      assert!(
        station
          .set_variables_v2_x(&json!({"setVariableData":[
            set_variable_data("HeartbeatInterval", "17"), entry
          ]}))
          .is_err()
      );
      assert_eq!(station.configuration, original);
    }
  });
}

#[test]
fn variable_addresses_must_fit_the_echoed_descriptors() {
  for_each_v2_x_simulator(|protocol, mut station| {
    let heartbeat = ConfigurationKey::HeartbeatInterval;
    let before = station.configuration[&heartbeat].clone();
    for field in ["component", "variable"] {
      for key in ["name", "instance"] {
        let mut entry = get_variable_data("HeartbeatInterval");
        // Schema lengths are in characters, including multibyte names.
        entry[field][key] = json!("\u{00e9}".repeat(50));
        let result = station
          .get_variables_v2_x(&json!({"getVariableData":[entry]}))
          .unwrap();
        assert_eq!(result["getVariableResult"][0][field], entry[field]);
        assert_schema_valid(
          &schema_path(v2_x_schema_dir(protocol), "GetVariablesResponse.json"),
          &result,
        );

        entry[field][key] = json!("x".repeat(51));
        assert!(
          station
            .get_variables_v2_x(&json!({"getVariableData":[entry]}))
            .is_err()
        );
        entry["attributeValue"] = json!("19");
        assert!(
          station
            .set_variables_v2_x(&json!({"setVariableData":[
              set_variable_data("HeartbeatInterval", "17"), entry
            ]}))
            .is_err()
        );
        assert_eq!(station.configuration[&heartbeat], before);
      }
    }
  });
}

#[test]
fn offline_threshold_accepts_only_its_2_0_1_device_model_address() {
  let mut station = simulator_for_tests_with_protocol(OcppVersion::V2_0_1);
  let address = json!({
    "component": {"name": "OCPPCommCtrlr"},
    "variable": {"name": "OfflineThreshold"}
  });
  let mut wrong_component = address.clone();
  wrong_component["component"]["name"] = json!("SecurityCtrlr");
  let mut wrong_variable = address.clone();
  wrong_variable["variable"]["name"] = json!("BasicAuthPassword");
  for (value, expected) in [
    ("42", "Accepted"),
    ("-1", "Rejected"),
    ("1.5", "Rejected"),
    ("2147483648", "Rejected"),
  ] {
    let mut write = address.clone();
    write["attributeValue"] = json!(value);
    let result = station
      .set_variables_v2_x(&json!({"setVariableData": [write]}))
      .unwrap();
    assert_eq!(result["setVariableResult"][0]["attributeStatus"], expected);
  }
  let response = station
    .get_variables_v2_x(&json!({
      "getVariableData": [address, wrong_component, wrong_variable]
    }))
    .unwrap();
  let result = &response["getVariableResult"];
  assert_eq!(result[0]["attributeValue"], "42");
  assert_eq!(result[1]["attributeStatus"], "UnknownVariable");
  assert_eq!(result[2]["attributeStatus"], "UnknownVariable");
}

#[test]
fn get_variables_v2_x_reports_component_and_attribute_errors() {
  for_each_v2_x_simulator(|protocol, simulator| {
    let response = simulator
      .get_variables_v2_x(&json!({
        "getVariableData": [
          {
            "component": { "name": "Connector" },
            "variable": { "name": "HeartbeatInterval" }
          },
          {
            "component": { "name": "ChargingStation" },
            "variable": { "name": "HeartbeatInterval" },
            "attributeType": "MinSet"
          }
        ]
      }))
      .expect("get variables response");

    assert_eq!(
      response["getVariableResult"][0]["attributeStatus"],
      "UnknownComponent"
    );
    assert_eq!(
      response["getVariableResult"][1]["attributeStatus"],
      "NotSupportedAttributeType"
    );
    assert_schema_valid(
      &schema_path(v2_x_schema_dir(protocol), "GetVariablesResponse.json"),
      &response,
    );
  });
}

#[test]
fn set_variables_v2_x_updates_configuration() {
  for_each_v2_x_simulator(|protocol, simulator| {
    let schema =
      schema_path(v2_x_schema_dir(protocol), "SetVariablesResponse.json");
    assert_set_variables_updates_configuration(simulator, &schema);
  });
}

fn assert_set_variables_updates_configuration(
  mut simulator: Engine,
  schema: &str,
) {
  let response = simulator
    .set_variables_v2_x(&json!({
      "setVariableData": [
        set_variable_data("HeartbeatInterval", "20"),
        set_variable_data("NumberOfConnectors", "8"),
        set_variable_data("AuthorizeRemoteTxRequests", "true"),
      ]
    }))
    .expect("set variables response");

  assert_eq!(
    response["setVariableResult"][0]["attributeStatus"],
    "Accepted"
  );
  assert_eq!(
    response["setVariableResult"][1]["attributeStatus"],
    "Rejected"
  );
  assert_eq!(
    simulator
      .configuration
      .get(&ConfigurationKey::HeartbeatInterval)
      .map(|entry| entry.value.as_str()),
    Some("20")
  );
  for key in [
    ConfigurationKey::HeartbeatInterval,
    ConfigurationKey::AuthorizeRemoteTxRequests,
  ] {
    assert_eq!(
      simulator.configuration[&key].origin,
      ConfigurationOrigin::Csms
    );
  }
  assert_eq!(
    simulator.configuration[&ConfigurationKey::NumberOfConnectors].origin,
    ConfigurationOrigin::Local
  );
  assert_schema_valid(schema, &response);
}

#[test]
fn data_transfer_v1_6_rejects_missing_vendor() {
  let error = Engine::data_transfer_v1_6(&json!({}))
    .expect_err("missing vendorId should fail");
  assert!(error.to_string().contains("vendorId is required"));
}

#[test]
fn data_transfer_v2_x_rejects_missing_vendor() {
  for _protocol in v2_x_protocols() {
    let error = Engine::data_transfer_v2_x(&json!({}))
      .expect_err("missing vendorId should fail");
    assert!(error.to_string().contains("vendorId is required"));
  }
}

#[tokio::test]
async fn set_variables_v2_x_restarts_active_heartbeat() {
  for_each_v2_x_simulator(|_, mut simulator| {
    simulator.start_heartbeat(10);

    let response = simulator
      .set_variables_v2_x(&json!({
        "setVariableData": [
          set_variable_data("HeartbeatInterval", "22")
        ]
      }))
      .expect("set variables response");

    assert_eq!(
      response["setVariableResult"][0]["attributeStatus"],
      ResponseStatus::Accepted.as_str()
    );
    assert_eq!(
      simulator.heartbeat.as_ref().map(|item| item.seconds),
      Some(22)
    );
    simulator.stop_heartbeat();
  });
}
