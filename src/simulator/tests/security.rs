use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde_json::{Value, json};

use crate::ocpp::CertificateType;
use crate::simulator::SimulatorConnectionConfig;

use super::*;

static TEMP_SECURITY_COUNTER: AtomicU64 = AtomicU64::new(0);
const TEST_CERTIFICATE: &str =
  "-----BEGIN CERTIFICATE-----TEST-----END CERTIFICATE-----";
const ROOT_CERTIFICATE: &str =
  "-----BEGIN CERTIFICATE-----ROOT-----END CERTIFICATE-----";

fn change_configuration_v1_6(
  simulator: &mut Engine,
  payload: &Value,
) -> ResponseStatus {
  simulator
    .change_configuration_v1_6(payload)
    .expect("change configuration should parse")
}

fn assert_change_configuration_status(
  simulator: &mut Engine,
  key: &str,
  value: &str,
  expected: ResponseStatus,
) {
  assert_eq!(
    change_configuration_v1_6(
      simulator,
      &json!({
        "key": key,
        "value": value
      }),
    ),
    expected
  );
}

#[test]
fn certificate_install_list_and_delete_v1_6() {
  let mut simulator = simulator_for_tests();
  let install_status = simulator
    .install_certificate_from_payload(&json!({
      "certificateType": "CentralSystemRootCertificate",
      "certificate": TEST_CERTIFICATE
    }))
    .expect("install certificate");

  assert_eq!(install_status, ResponseStatus::Accepted);
  let listed = simulator
    .get_installed_certificate_ids_v1_6(&json!({
      "certificateType": "CentralSystemRootCertificate"
    }))
    .expect("certificate ids");
  assert_eq!(listed["status"], ResponseStatus::Accepted.as_str());
  assert_eq!(
    listed["certificateHashData"].as_array().map(Vec::len),
    Some(1)
  );
  assert_schema_valid(
    "schemas/1.6/GetInstalledCertificateIdsResponse.json",
    &listed,
  );

  let hash = uppercase_certificate_hex(&listed["certificateHashData"][0]);
  let delete_status = delete_certificate(&mut simulator, &hash);
  assert_eq!(delete_status, ResponseStatus::Accepted);

  let empty = simulator
    .get_installed_certificate_ids_v1_6(&json!({
      "certificateType": "CentralSystemRootCertificate"
    }))
    .expect("empty certificate ids");
  assert_eq!(empty["status"], ResponseStatus::NotFound.as_str());
}

fn install_root(
  station: &mut Engine,
  role: &str,
  text: &str,
) -> ResponseStatus {
  station
    .install_certificate_from_payload(&json!({
      "certificateType": role, "certificate": text
    }))
    .unwrap()
}

fn delete_certificate(station: &mut Engine, hash: &Value) -> ResponseStatus {
  station
    .delete_certificate_from_payload(&json!({"certificateHashData": hash}))
    .unwrap()
}

fn uppercase_certificate_hex(hash: &Value) -> Value {
  let mut hash = hash.clone();
  for key in ["issuerNameHash", "issuerKeyHash", "serialNumber"] {
    hash[key] = json!(hash[key].as_str().unwrap().to_ascii_uppercase());
  }
  hash
}

fn delete_listed_certificate(station: &mut Engine, entry: &Value) {
  let hash = uppercase_certificate_hex(&entry["certificateHashData"]);
  assert_eq!(delete_certificate(station, &hash), ResponseStatus::Accepted);
}

#[test]
fn certificate_inventory_maps_signed_chains_before_filtering() {
  for_each_v2_x_simulator(|protocol, mut station| {
    let all = json!({});
    let chains = json!({"certificateType": ["V2GCertificateChain"]});
    let empty = json!({"status": "NotFound"});
    for purpose in [
      "ChargingStationCertificate",
      "V2GCertificate",
      "V2G20Certificate",
    ] {
      if purpose == "V2G20Certificate" && protocol != OcppVersion::V2_1 {
        continue;
      }
      station.enqueue_sign_certificate(Some(purpose));
      let call = station.queue.pop_front().unwrap();
      station
        .apply_call_result_context(&call.context, &json!({"status":"Accepted"}))
        .unwrap();
      let mut signed = json!({"certificateChain": TEST_CERTIFICATE});
      if protocol == OcppVersion::V2_1 {
        signed["requestId"] = call.payload["requestId"].clone();
      } else {
        signed["certificateType"] = json!(purpose);
      }
      assert_eq!(
        station.certificate_signed_v2_x(&signed).unwrap(),
        ResponseStatus::Accepted
      );
      let listed = station.get_installed_certificate_ids_v2_x(&all).unwrap();
      assert_schema_valid(
        &schema_path(
          v2_x_schema_dir(protocol),
          "GetInstalledCertificateIdsResponse.json",
        ),
        &listed,
      );
      assert_eq!(
        station.get_installed_certificate_ids_v2_x(&chains).unwrap(),
        listed
      );
      if purpose == "ChargingStationCertificate" {
        assert_eq!(listed, empty);
        continue;
      }
      assert_eq!(listed["status"], "Accepted");
      let entries = listed["certificateHashDataChain"].as_array().unwrap();
      assert_eq!(entries.len(), 1);
      assert_eq!(entries[0]["certificateType"], "V2GCertificateChain");
      delete_listed_certificate(&mut station, &entries[0]);
      assert_eq!(
        station.get_installed_certificate_ids_v2_x(&all).unwrap(),
        empty
      );
    }
    assert_eq!(station.security.signed_certificates.len(), 1);
    assert!(
      station
        .security
        .signed_certificates
        .contains_key(&CertificateType::ChargingStationCertificate)
    );
  });
}

#[tokio::test]
async fn certificate_inventory_follows_the_active_protocol() {
  let mut station = simulator_for_tests();
  station.security.certificate_store_max_length = 2;
  let central = json!({"certificateType": "CentralSystemRootCertificate"});
  let csms = json!({"certificateType": ["CSMSRootCertificate"]});
  let oem = json!({"certificateType": ["OEMRootCertificate"]});
  let install = |station: &mut Engine, role: &str| {
    assert_eq!(
      install_root(station, role, ROOT_CERTIFICATE),
      ResponseStatus::Accepted
    );
  };
  install(&mut station, "CentralSystemRootCertificate");
  let original = station
    .get_installed_certificate_ids_v1_6(&central)
    .unwrap();
  station
    .apply_connection_config(connection_config_for_protocol(OcppVersion::V2_1));
  install(&mut station, "OEMRootCertificate");
  // The alias is a duplicate even at capacity, but the OEM root is distinct.
  install(&mut station, "CSMSRootCertificate");
  let listed = station.get_installed_certificate_ids_v2_x(&csms).unwrap();
  assert_eq!(
    listed["certificateHashDataChain"].as_array().unwrap().len(),
    1
  );
  let entry = &listed["certificateHashDataChain"][0];
  assert_eq!(entry["certificateType"], "CSMSRootCertificate");
  assert_eq!(
    entry["certificateHashData"],
    original["certificateHashData"][0]
  );
  let oem_roots = station.get_installed_certificate_ids_v2_x(&oem).unwrap();
  assert_eq!(oem_roots["status"], "Accepted");
  station.apply_connection_config(connection_config_for_protocol(
    OcppVersion::V2_0_1,
  ));
  assert_eq!(
    station
      .get_installed_certificate_ids_v2_x(&json!({}))
      .unwrap(),
    listed
  );
  delete_listed_certificate(&mut station, entry);
  assert_eq!(
    station
      .get_installed_certificate_ids_v2_x(&json!({}))
      .unwrap(),
    json!({"status": "NotFound"})
  );
  install(&mut station, "CSMSRootCertificate");
  let listed = station.get_installed_certificate_ids_v2_x(&csms).unwrap();
  station
    .apply_connection_config(connection_config_for_protocol(OcppVersion::V1_6));
  install(&mut station, "CentralSystemRootCertificate");
  let roots = station
    .get_installed_certificate_ids_v1_6(&central)
    .unwrap();
  assert_eq!(roots, original);
  assert_eq!(
    roots["certificateHashData"][0],
    listed["certificateHashDataChain"][0]["certificateHashData"]
  );
  station
    .apply_connection_config(connection_config_for_protocol(OcppVersion::V2_1));
  assert_eq!(
    station.get_installed_certificate_ids_v2_x(&oem).unwrap(),
    oem_roots
  );
}

#[test]
fn certificate_install_list_and_delete_v2_x() {
  for_each_v2_x_simulator(|protocol, mut simulator| {
    let install_status = simulator
      .install_certificate_from_payload(&json!({
        "certificateType": "CSMSRootCertificate",
        "certificate": TEST_CERTIFICATE
      }))
      .expect("install certificate");
    assert_eq!(install_status, ResponseStatus::Accepted);

    let listed = simulator
      .get_installed_certificate_ids_v2_x(&json!({
        "certificateType": ["CSMSRootCertificate"]
      }))
      .expect("certificate ids");
    assert_eq!(listed["status"], ResponseStatus::Accepted.as_str());
    assert_eq!(
      listed["certificateHashDataChain"].as_array().map(Vec::len),
      Some(1)
    );

    let all = simulator
      .get_installed_certificate_ids_v2_x(&json!({}))
      .expect("all certificate ids");
    assert_eq!(all["status"], ResponseStatus::Accepted.as_str());
    assert_eq!(
      all["certificateHashDataChain"].as_array().map(Vec::len),
      Some(1)
    );
    assert!(
      simulator
        .get_installed_certificate_ids_v2_x(&json!({
          "certificateType": "CSMSRootCertificate"
        }))
        .is_err()
    );

    assert_schema_valid(
      &schema_path(
        v2_x_schema_dir(protocol),
        "GetInstalledCertificateIdsResponse.json",
      ),
      &listed,
    );

    delete_listed_certificate(
      &mut simulator,
      &listed["certificateHashDataChain"][0],
    );

    let empty = simulator
      .get_installed_certificate_ids_v2_x(&json!({}))
      .expect("empty certificate ids");
    assert_eq!(empty["status"], ResponseStatus::NotFound.as_str());
  });
}

#[test]
fn signed_firmware_invalid_signature_records_security_event() {
  let mut simulator = simulator_for_tests();
  let status = simulator
    .signed_update_firmware_v1_6(&json!({
      "requestId": 9,
      "firmware": {
        "location": "https://csms.example/firmware.bin",
        "retrieveDateTime": now_timestamp(),
        "signingCertificate": TEST_CERTIFICATE,
        "signature": "invalid-signature"
      }
    }))
    .expect("signed firmware request");

  assert_eq!(status, ResponseStatus::Accepted);
  assert_eq!(simulator.security.events.len(), 1);
  assert_eq!(
    simulator.security.events[0].event_type,
    SecurityEventType::InvalidFirmwareSignature
  );
  assert_eq!(
    queued_payload(&simulator, "SignedFirmwareStatusNotification")["status"],
    ResponseStatus::InvalidSignature.as_str()
  );
}

#[test]
fn update_firmware_invalid_certificate_rejects_immediately() {
  for_each_v2_x_simulator(|_, mut simulator| {
    let status = simulator
      .update_firmware_v2_x(&json!({
        "requestId": 9,
        "firmware": {
          "location": "https://csms.example/firmware.bin",
          "retrieveDateTime": now_timestamp(),
          "signingCertificate": "invalid-certificate"
        }
      }))
      .expect("update firmware request");

    assert_eq!(status, ResponseStatus::InvalidCertificate);
    assert_eq!(simulator.security.events.len(), 1);
    assert_eq!(
      simulator.security.events[0].event_type,
      SecurityEventType::InvalidFirmwareSigningCertificate
    );
    assert!(simulator.queue.is_empty());
  });
}

#[test]
fn basic_auth_password_is_write_only() {
  let mut simulator = simulator_for_tests();
  let password = "0123456789abcdef0123456789abcdef";

  assert_change_configuration_status(
    &mut simulator,
    "AuthorizationKey",
    password,
    ResponseStatus::Accepted,
  );
  assert_eq!(
    simulator.security.basic_auth_password.as_deref(),
    Some(password)
  );
  for key in [
    ConfigurationKey::AuthorizationKey,
    ConfigurationKey::BasicAuthPassword,
  ] {
    assert_eq!(
      simulator.configuration[&key].origin,
      ConfigurationOrigin::Csms
    );
    assert_eq!(simulator.configuration[&key].value, "");
  }

  let response = crate::simulator::payloads::to_value(
    &simulator.configuration_response_v1_6(&json!({
      "key": ["AuthorizationKey"]
    })),
  );
  assert!(response["configurationKey"][0].get("value").is_none());

  for_each_v2_x_simulator(|_, mut simulator| {
    let response = simulator
      .set_variables_v2_x(&json!({
        "setVariableData": [
          set_variable_data("BasicAuthPassword", password)
        ]
      }))
      .expect("set variables");
    assert_eq!(
      response["setVariableResult"][0]["attributeStatus"],
      ResponseStatus::Accepted.as_str()
    );

    for key in [
      ConfigurationKey::AuthorizationKey,
      ConfigurationKey::BasicAuthPassword,
    ] {
      assert_eq!(
        simulator.configuration[&key].origin,
        ConfigurationOrigin::Csms
      );
      assert_eq!(simulator.configuration[&key].value, "");
    }

    let response = simulator
      .get_variables_v2_x(&json!({
        "getVariableData": [
          get_variable_data("BasicAuthPassword")
        ]
      }))
      .expect("get variables");
    assert_eq!(
      response["getVariableResult"][0]["attributeStatus"],
      ResponseStatus::Rejected.as_str()
    );
    assert!(
      response["getVariableResult"][0]
        .get("attributeValue")
        .is_none()
    );
  });
}

#[test]
fn basic_auth_password_rejects_non_hex_and_short_and_long_values() {
  let mut simulator = simulator_for_tests();

  assert_change_configuration_status(
    &mut simulator,
    "AuthorizationKey",
    "not-a-hex-password",
    ResponseStatus::Rejected,
  );
  assert_change_configuration_status(
    &mut simulator,
    "AuthorizationKey",
    "0123456789abcdef",
    ResponseStatus::Rejected,
  );
  assert_change_configuration_status(
    &mut simulator,
    "AuthorizationKey",
    "0123456789abcdef0123456789abcdef012345678",
    ResponseStatus::Rejected,
  );
}

#[test]
fn basic_auth_password_v2_x_uses_password_string_rules() {
  let mut v2_0_1 = simulator_for_tests_with_protocol(OcppVersion::V2_0_1);
  let response = v2_0_1
    .set_variables_v2_x(&json!({
      "setVariableData": [
        set_variable_data("BasicAuthPassword", "not-a-hex-passwd")
      ]
    }))
    .expect("set variables");
  assert_eq!(
    response["setVariableResult"][0]["attributeStatus"],
    ResponseStatus::Accepted.as_str()
  );

  let response = v2_0_1
    .set_variables_v2_x(&json!({
      "setVariableData": [
        set_variable_data("BasicAuthPassword", "abcdefghijklmnop!")
      ]
    }))
    .expect("set variables");
  assert_eq!(
    response["setVariableResult"][0]["attributeStatus"],
    ResponseStatus::Rejected.as_str()
  );

  let mut v2_1 = simulator_for_tests_with_protocol(OcppVersion::V2_1);
  let response = v2_1
    .set_variables_v2_x(&json!({
      "setVariableData": [
        set_variable_data("BasicAuthPassword", "abcdefghijklmnop!")
      ]
    }))
    .expect("set variables");
  assert_eq!(
    response["setVariableResult"][0]["attributeStatus"],
    ResponseStatus::Accepted.as_str()
  );
}

#[test]
fn security_profile_v1_6_enforces_upgrade_prerequisites() {
  let mut simulator = simulator_for_tests();
  simulator.config.append_cp_id = true;

  assert_change_configuration_status(
    &mut simulator,
    "SecurityProfile",
    "1",
    ResponseStatus::Rejected,
  );

  assert_change_configuration_status(
    &mut simulator,
    "AuthorizationKey",
    "0123456789abcdef0123456789abcdef",
    ResponseStatus::Accepted,
  );
  assert_change_configuration_status(
    &mut simulator,
    "SecurityProfile",
    "1",
    ResponseStatus::Accepted,
  );
  assert_change_configuration_status(
    &mut simulator,
    "SecurityProfile",
    "1",
    ResponseStatus::Rejected,
  );

  assert_change_configuration_status(
    &mut simulator,
    "SecurityProfile",
    "2",
    ResponseStatus::Rejected,
  );
  assert_eq!(
    simulator
      .install_certificate_from_payload(&json!({
        "certificateType": "CentralSystemRootCertificate",
        "certificate": ROOT_CERTIFICATE
      }))
      .expect("install root"),
    ResponseStatus::Accepted
  );
  assert_change_configuration_status(
    &mut simulator,
    "SecurityProfile",
    "2",
    ResponseStatus::Accepted,
  );

  assert_change_configuration_status(
    &mut simulator,
    "SecurityProfile",
    "1",
    ResponseStatus::Rejected,
  );
  assert_change_configuration_status(
    &mut simulator,
    "AllowSecurityProfileDowngrade",
    "true",
    ResponseStatus::Accepted,
  );
  assert_change_configuration_status(
    &mut simulator,
    "SecurityProfile",
    "1",
    ResponseStatus::Rejected,
  );

  assert_change_configuration_status(
    &mut simulator,
    "SecurityProfile",
    "3",
    ResponseStatus::Rejected,
  );
  simulator.config.client_cert_path = Some(PathBuf::from("cp.pem"));
  simulator.config.client_key_path = Some(PathBuf::from("cp-key.pem"));
  assert_change_configuration_status(
    &mut simulator,
    "SecurityProfile",
    "3",
    ResponseStatus::Accepted,
  );
}

#[test]
fn profile_upgrades_preserve_the_configured_endpoint() {
  for (address, port) in [
    ("example.test", 443),
    ("example.test:80", 80),
    ("[::1]:9000", 9000),
  ] {
    for profile in [2, 3] {
      let mut config = simulator_test_config(OcppVersion::V1_6);
      let path = format!("{address}/a%2Fb/CP-TEST?x=1&y=2");
      config.ws_url = Some(format!("WS://{path}"));
      config.security_profile = Some(1);
      config.basic_auth_password =
        Some("0123456789abcdef0123456789abcdef".into());
      config.ca_cert_path = Some("ca.pem".into());
      config.client_cert_path = Some("cp.pem".into());
      config.client_key_path = Some("cp-key.pem".into());
      let mut station = simulator_for_tests();
      station.apply_connection_config(
        SimulatorConnectionConfig::from_config(config).unwrap(),
      );
      assert_change_configuration_status(
        &mut station,
        "SecurityProfile",
        &profile.to_string(),
        ResponseStatus::Accepted,
      );
      assert_eq!(station.config.ws_url, Some(format!("wss://{path}")));
      let url = station.config.connection_url().unwrap();
      assert_eq!(url.port_or_known_default(), Some(port));
      station.validate_connection_security(&url).unwrap();
    }
  }
}

#[test]
fn invalid_profile_target_keeps_the_previous_settings() {
  let mut station = simulator_for_tests();
  station.config.ca_cert_path = Some("ca.pem".into());
  station
    .set_configuration_with_policy(
      "AuthorizationKey",
      "0123456789abcdef0123456789abcdef",
      crate::PasswordPolicy::AllowPlaintext,
    )
    .unwrap();
  let original = station.config.ws_url.clone();
  station.connected = true;
  // The configured path does not end in the Basic Auth identity.
  assert_change_configuration_status(
    &mut station,
    "SecurityProfile",
    "2",
    ResponseStatus::Rejected,
  );
  assert_eq!(station.config.ws_url, original);
  assert_eq!(station.security.security_profile, None);
  assert!(station.security.pending_reconnect.is_none());
  assert!(station.security.events.is_empty());
}

#[test]
fn security_profile_rejects_ambiguous_basic_auth_identity() {
  let mut config = simulator_test_config(OcppVersion::V1_6);
  config.cp_id = Some("CP:TEST".to_string());
  let (ui_tx, _ui_rx) = tokio::sync::mpsc::unbounded_channel();
  let (cmd_tx, _cmd_rx) = tokio::sync::mpsc::unbounded_channel();
  let mut simulator = Engine::new(config, ui_tx, cmd_tx);

  assert_change_configuration_status(
    &mut simulator,
    "AuthorizationKey",
    "0123456789abcdef0123456789abcdef",
    ResponseStatus::Accepted,
  );
  assert_change_configuration_status(
    &mut simulator,
    "SecurityProfile",
    "1",
    ResponseStatus::Rejected,
  );
  assert_eq!(simulator.security.security_profile, None);

  simulator.security.security_profile = Some(1);
  assert!(
    simulator
      .validate_connection_security(
        &url::Url::parse("ws://localhost:9000/ocpp").expect("ws url"),
      )
      .is_err()
  );
}

#[test]
fn offline_security_events_replay_when_connection_becomes_available() {
  let mut simulator = simulator_for_tests();

  simulator.record_security_event(
    SecurityEventType::InvalidFirmwareSignature,
    Some("recorded while offline".to_string()),
  );
  assert!(simulator.queue.is_empty());

  simulator.connected = true;
  simulator.enqueue_pending_security_event_notifications();

  let payload = queued_payload(&simulator, "SecurityEventNotification");
  assert_eq!(payload["type"], "InvalidFirmwareSignature");
  assert_eq!(payload["techInfo"], "recorded while offline");

  let event_id = match &simulator.queue.front().expect("queued event").context {
    PendingContext::SecurityEventNotification { event_id } => *event_id,
    other => panic!("unexpected pending context: {other:?}"),
  };
  simulator.mark_security_event_notification_sent(event_id);
  simulator.queue.clear();
  simulator.enqueue_pending_security_event_notifications();
  assert!(simulator.queue.is_empty());
}

#[test]
fn queued_security_events_replay_after_disconnect_queue_clear() {
  let mut simulator = simulator_for_tests();
  simulator.connected = true;

  simulator.record_security_event(
    SecurityEventType::ReconfigurationOfSecurityParameters,
    Some("queued before reconnect".to_string()),
  );
  assert_eq!(
    queued_payload(&simulator, "SecurityEventNotification")["techInfo"],
    "queued before reconnect"
  );

  simulator.handle_disconnect("test disconnect");
  assert!(simulator.queue.is_empty());

  simulator.connected = true;
  simulator.enqueue_pending_security_event_notifications();
  assert_eq!(
    queued_payload(&simulator, "SecurityEventNotification")["techInfo"],
    "queued before reconnect"
  );
}

#[test]
fn security_event_limit_drops_sent_events_first() {
  let mut simulator = simulator_for_tests();
  simulator.config.security_event_limit = 2;

  simulator.record_security_event(
    SecurityEventType::FirmwareUpdated,
    Some("sent".to_string()),
  );
  simulator.record_security_event(
    SecurityEventType::SettingSystemTime,
    Some("pending".to_string()),
  );
  simulator.mark_security_event_notification_sent(1);
  simulator.record_security_event(
    SecurityEventType::ReconfigurationOfSecurityParameters,
    Some("new".to_string()),
  );

  let events = simulator
    .security
    .events
    .iter()
    .map(|event| event.event_type)
    .collect::<Vec<_>>();
  assert_eq!(
    events,
    vec![
      SecurityEventType::SettingSystemTime,
      SecurityEventType::ReconfigurationOfSecurityParameters
    ]
  );
}

#[test]
fn security_event_limit_drops_oldest_unsent_event_when_full() {
  let (mut simulator, mut ui_rx) =
    simulator_for_tests_with_protocol_and_ui(OcppVersion::V1_6);
  simulator.config.security_event_limit = 1;

  simulator.record_security_event(
    SecurityEventType::FirmwareUpdated,
    Some("old".to_string()),
  );
  simulator.record_security_event(
    SecurityEventType::SettingSystemTime,
    Some("new".to_string()),
  );

  assert_eq!(simulator.security.events.len(), 1);
  assert_eq!(
    simulator.security.events[0].event_type,
    SecurityEventType::SettingSystemTime
  );
  let messages = drain_log_messages(&mut ui_rx);
  assert!(messages.iter().any(|message| {
    message.contains("Security event limit 1 reached")
      && message.contains("dropped 1 unsent")
  }));
}

#[test]
fn repeated_password_writes_only_update_the_masked_origins() {
  use ConfigurationKey::{AuthorizationKey, BasicAuthPassword};
  use ConfigurationOrigin::{Csms, Local};

  let password = "0123456789abcdef0123456789abcdef";
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    station
      .set_configuration_with_policy(
        "AuthorizationKey",
        password,
        crate::PasswordPolicy::AllowPlaintext,
      )
      .unwrap();
    station.connected = true;
    for (key, origin) in [(BasicAuthPassword, Csms), (AuthorizationKey, Local)]
    {
      assert_eq!(
        station.set_configuration_value(key, password, origin),
        ResponseStatus::Accepted
      );
      for alias in [AuthorizationKey, BasicAuthPassword] {
        assert_eq!(station.configuration[&alias].origin, origin);
        assert_eq!(station.configuration[&alias].value, "");
      }
      assert!(station.security.pending_reconnect.is_none());
      assert!(station.security.events.is_empty());
    }

    // A case change only affects the password bytes in 2.x. A repeated
    // write must leave any reconnect already requested by the batch intact.
    let upper = password.to_ascii_uppercase();
    for key in [AuthorizationKey, BasicAuthPassword] {
      assert_eq!(
        station.set_configuration_value(key, &upper, Csms),
        ResponseStatus::Accepted
      );
      let changed = protocol != OcppVersion::V1_6;
      assert_eq!(station.security.pending_reconnect.is_some(), changed);
      assert_eq!(station.security.events.len(), usize::from(changed));
    }
  }
}

#[test]
fn security_configuration_changes_request_reconnect_when_connected() {
  let mut simulator = simulator_for_tests();
  simulator.config.append_cp_id = true;
  simulator.connected = true;

  assert_change_configuration_status(
    &mut simulator,
    "AuthorizationKey",
    "0123456789abcdef0123456789abcdef",
    ResponseStatus::Accepted,
  );
  let reconnect = simulator
    .security
    .pending_reconnect
    .as_ref()
    .expect("password reconnect");
  assert_eq!(
    reconnect.fallback_security_profile,
    SecurityProfileFallback::None
  );

  simulator.handle_disconnect("Lost password change reply");
  assert!(simulator.security.pending_reconnect.is_none());
  assert_eq!(
    simulator
      .install_certificate_from_payload(&json!({
        "certificateType": "CentralSystemRootCertificate",
        "certificate": ROOT_CERTIFICATE
      }))
      .expect("install root"),
    ResponseStatus::Accepted
  );
  simulator.connected = true;
  let previous =
    simulator.configuration[&ConfigurationKey::SecurityProfile].clone();
  assert_change_configuration_status(
    &mut simulator,
    "SecurityProfile",
    "2",
    ResponseStatus::Accepted,
  );
  let reconnect = simulator
    .security
    .pending_reconnect
    .as_ref()
    .expect("profile reconnect");
  assert_eq!(
    reconnect.fallback_security_profile,
    SecurityProfileFallback::Restore {
      profile: None,
      ws_url: Some("ws://localhost:9000/ocpp".to_string()),
      entry: previous,
    }
  );
  assert_eq!(
    simulator.configuration[&ConfigurationKey::SecurityProfile].origin,
    ConfigurationOrigin::Csms
  );
  simulator.handle_disconnect("Lost profile change reply");
  assert!(simulator.security.pending_reconnect.is_none());
  assert_eq!(simulator.security.security_profile, Some(2));
}

#[test]
fn whitepaper_read_only_keys_reject_v1_6_configuration_writes() {
  let mut simulator = simulator_for_tests();
  let response = crate::simulator::payloads::to_value(
    &simulator.configuration_response_v1_6(&json!({
      "key": [
        "AdditionalRootCertificateCheck",
        "CertificateSignedMaxChainSize"
      ]
    })),
  );
  assert!(
    response["configurationKey"]
      .as_array()
      .is_some_and(|items| {
        items.iter().all(|item| item["readonly"] == json!(true))
      })
  );
  assert_change_configuration_status(
    &mut simulator,
    "AdditionalRootCertificateCheck",
    "true",
    ResponseStatus::Rejected,
  );
  assert_change_configuration_status(
    &mut simulator,
    "CertificateSignedMaxChainSize",
    "10000",
    ResponseStatus::Rejected,
  );
}

#[test]
fn protocol_switch_refreshes_security_variable_mutability() {
  let mut simulator = simulator_for_tests();
  for key in always_read_only_security_keys() {
    assert!(configuration_is_read_only(&simulator, key));
  }
  assert!(!configuration_is_read_only(
    &simulator,
    ConfigurationKey::SecurityProfile
  ));

  simulator.apply_connection_config(connection_config_for_protocol(
    OcppVersion::V2_0_1,
  ));
  for key in always_read_only_security_keys() {
    assert!(configuration_is_read_only(&simulator, key));
  }
  assert!(configuration_is_read_only(
    &simulator,
    ConfigurationKey::SecurityProfile
  ));

  let mut simulator = simulator_for_tests_with_protocol(OcppVersion::V2_0_1);
  for key in always_read_only_security_keys() {
    assert!(configuration_is_read_only(&simulator, key));
  }
  assert!(configuration_is_read_only(
    &simulator,
    ConfigurationKey::SecurityProfile
  ));

  simulator
    .apply_connection_config(connection_config_for_protocol(OcppVersion::V1_6));
  for key in always_read_only_security_keys() {
    assert!(configuration_is_read_only(&simulator, key));
  }
  assert!(!configuration_is_read_only(
    &simulator,
    ConfigurationKey::SecurityProfile
  ));
}

#[test]
fn v2_x_security_ctrlr_read_only_variables_reject_writes() {
  for_each_v2_x_simulator(|_, mut simulator| {
    let response = simulator
      .set_variables_v2_x(&json!({
        "setVariableData": [
          set_variable_data("SecurityProfile", "2"),
          set_variable_data("AdditionalRootCertificateCheck", "true"),
          set_variable_data("CertificateSignedMaxChainSize", "5600"),
          set_variable_data("MaxCertificateChainSize", "5600")
        ]
      }))
      .expect("set variables");
    let results = response["setVariableResult"]
      .as_array()
      .expect("set variable results");
    assert!(results.iter().all(|result| {
      result["attributeStatus"] == ResponseStatus::Rejected.as_str()
    }));
  });
}

fn station_certificate_hash(station: &Engine) -> Value {
  let hash = &station.security.signed_certificates
    [&CertificateType::ChargingStationCertificate];
  json!({
    "hashAlgorithm": hash.hash_algorithm,
    "issuerNameHash": hash.issuer_name_hash,
    "issuerKeyHash": hash.issuer_key_hash,
    "serialNumber": hash.serial_number
  })
}

#[tokio::test]
async fn station_certificate_renewals_share_one_protected_slot() {
  let mut station = simulator_for_tests();
  let capacity = station.configuration
    [&ConfigurationKey::CertificateStoreMaxLength]
    .value
    .parse::<usize>()
    .unwrap();
  let sign = |station: &mut Engine, chain: &str| {
    match station.config.protocol {
      OcppVersion::V1_6 => station.certificate_signed_v1_6(
        &json!({"certificateChain": chain}),
      ),
      _ => station.certificate_signed_v2_x(&json!({
        "certificateChain": chain, "certificateType": "ChargingStationCertificate"
      })),
    }
    .unwrap()
  };
  for i in 0..=capacity {
    assert_eq!(
      sign(&mut station, &format!("station-{i}")),
      ResponseStatus::Accepted
    );
  }
  let role = "ManufacturerRootCertificate";
  for i in 0..capacity {
    assert_eq!(
      install_root(&mut station, role, &format!("root-{i}")),
      ResponseStatus::Accepted
    );
  }
  let mut current = station_certificate_hash(&station);
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1, OcppVersion::V1_6] {
    station.apply_connection_config(connection_config_for_protocol(protocol));
    assert_eq!(
      install_root(&mut station, role, "overflow"),
      ResponseStatus::Rejected
    );
    assert_eq!(sign(&mut station, "invalid"), ResponseStatus::Rejected);
    assert_eq!(
      delete_certificate(&mut station, &uppercase_certificate_hex(&current)),
      ResponseStatus::Failed
    );
    assert_eq!(station_certificate_hash(&station), current);
    assert_eq!(
      sign(&mut station, protocol.label()),
      ResponseStatus::Accepted
    );
    assert_eq!(
      delete_certificate(&mut station, &current),
      ResponseStatus::NotFound
    );
    current = station_certificate_hash(&station);
    assert_eq!(station.security.signed_certificates.len(), 1);
  }
  let listed = station
    .get_installed_certificate_ids_v1_6(&json!({"certificateType": role}))
    .unwrap();
  let roots = listed["certificateHashData"].as_array().unwrap();
  assert_eq!(roots.len(), capacity);
  assert_eq!(
    delete_certificate(&mut station, &roots[0]),
    ResponseStatus::Accepted
  );
  assert_eq!(
    install_root(&mut station, role, "overflow"),
    ResponseStatus::Accepted
  );
}

#[test]
fn untyped_chains_share_station_deletion_protection_until_renewal() {
  for_each_v2_x_simulator(|_, mut station| {
    let combined = json!({"certificateChain": TEST_CERTIFICATE});
    let filter = json!({"certificateType": ["V2GCertificateChain"]});
    assert_eq!(
      station.certificate_signed_v2_x(&combined).unwrap(),
      ResponseStatus::Accepted
    );
    let listed = station.get_installed_certificate_ids_v2_x(&filter).unwrap();
    let shared = &listed["certificateHashDataChain"][0]["certificateHashData"];
    assert_eq!(*shared, station_certificate_hash(&station));
    assert_eq!(
      delete_certificate(&mut station, shared),
      ResponseStatus::Failed
    );

    let renewal = json!({
      "certificateType": "ChargingStationCertificate",
      "certificateChain": "renewed-station"
    });
    assert_eq!(
      station.certificate_signed_v2_x(&renewal).unwrap(),
      ResponseStatus::Accepted
    );
    assert_eq!(
      delete_certificate(&mut station, shared),
      ResponseStatus::Accepted
    );
    assert_eq!(
      station.get_installed_certificate_ids_v2_x(&filter).unwrap()["status"],
      "NotFound"
    );
  });
}

#[test]
fn v2g_certificate_renewals_are_independent_of_other_purposes() {
  let mut station = simulator_for_tests_with_protocol(OcppVersion::V2_1);
  station.security.certificate_store_max_length = 1;
  assert_eq!(
    install_root(&mut station, "V2GRootCertificate", ROOT_CERTIFICATE),
    ResponseStatus::Accepted
  );
  let sign = |station: &mut Engine, purpose: &str, chain: &str| {
    station
      .certificate_signed_v2_x(&json!({
        "certificateType": purpose, "certificateChain": chain
      }))
      .unwrap()
  };
  let chains = |station: &Engine| {
    let listed = station
      .get_installed_certificate_ids_v2_x(
        &json!({"certificateType": ["V2GCertificateChain"]}),
      )
      .unwrap();
    listed["certificateHashDataChain"]
      .as_array()
      .unwrap()
      .clone()
  };
  let v2g = "V2GCertificate";
  let v2g20 = "V2G20Certificate";
  assert_eq!(sign(&mut station, v2g, "first"), ResponseStatus::Accepted);
  let old = chains(&station).remove(0);
  assert_eq!(sign(&mut station, v2g20, "first"), ResponseStatus::Accepted);
  let both = chains(&station);
  assert_eq!(both.len(), 2);
  assert_eq!(sign(&mut station, v2g, "invalid"), ResponseStatus::Rejected);
  assert_eq!(chains(&station), both);
  assert_eq!(sign(&mut station, v2g, "second"), ResponseStatus::Accepted);
  assert_eq!(
    delete_certificate(&mut station, &old["certificateHashData"]),
    ResponseStatus::NotFound
  );
  let renewed = chains(&station);
  assert_eq!(renewed.len(), 2);
  assert!(renewed.contains(both.iter().find(|entry| **entry != old).unwrap()));
  for entry in renewed {
    delete_listed_certificate(&mut station, &entry);
  }
  assert_eq!(station.security.roots.len(), 1);
}

#[test]
fn certificate_roles_are_checked_without_strict_mode() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    for action in ["InstallCertificate", "CertificateSigned"] {
      let schema =
        crate::embedded_schemas::incoming_request_schema_text(protocol, action)
          .unwrap();
      let schema: Value = serde_json::from_str(schema).unwrap();
      let validator = jsonschema::validator_for(&schema).unwrap();
      let roles = CertificateType::ALL.iter().map(|role| role.as_str());
      for role in roles.chain(["Unknown"]) {
        let mut payload = json!({"certificateType": role});
        let status = if action == "InstallCertificate" {
          payload["certificate"] = json!(TEST_CERTIFICATE);
          station.install_certificate_from_payload(&payload)
        } else {
          payload["certificateChain"] = json!(TEST_CERTIFICATE);
          match protocol {
            OcppVersion::V1_6 => station.certificate_signed_v1_6(&payload),
            _ => station.certificate_signed_v2_x(&payload),
          }
        }
        .unwrap();
        let expected = if validator.is_valid(&payload) {
          ResponseStatus::Accepted
        } else {
          ResponseStatus::Rejected
        };
        assert_eq!(status, expected, "{protocol:?} {action} {role}");
      }
    }
  }
}

#[test]
fn install_certificate_rejects_oversized_payload_without_strict_mode() {
  let mut simulator = simulator_for_tests();
  let oversized_certificate = "A".repeat(5_501);

  assert_eq!(
    simulator
      .install_certificate_from_payload(&json!({
        "certificateType": "CentralSystemRootCertificate",
        "certificate": oversized_certificate
      }))
      .expect("install oversized"),
    ResponseStatus::Rejected
  );
}

#[test]
fn additional_root_check_keeps_central_root_fallback_only() {
  let mut simulator = simulator_for_tests();
  simulator.security.additional_root_certificate_check = true;

  let role = "CentralSystemRootCertificate";
  for certificate in ["CENTRAL-A", "CENTRAL-B", "CENTRAL-C"] {
    assert_eq!(
      install_root(&mut simulator, role, certificate),
      ResponseStatus::Accepted
    );
  }
  let manufacturer = "ManufacturerRootCertificate";
  for certificate in ["MANUFACTURER-A", "MANUFACTURER-B"] {
    assert_eq!(
      install_root(&mut simulator, manufacturer, certificate),
      ResponseStatus::Accepted
    );
  }
  for role in [role, manufacturer] {
    let listed = simulator
      .get_installed_certificate_ids_v1_6(&json!({"certificateType": role}))
      .unwrap();
    assert_eq!(listed["certificateHashData"].as_array().unwrap().len(), 2);
  }
}

#[test]
fn root_rotation_protects_the_connection_until_the_next_handshake() {
  let mut station = simulator_for_tests();
  station.security.additional_root_certificate_check = true;
  station.security.security_profile = Some(2);
  station.security.certificate_store_max_length = 2;
  let role = "CentralSystemRootCertificate";
  let roots = |station: &Engine| {
    station
      .get_installed_certificate_ids_v1_6(&json!({"certificateType": role}))
      .unwrap()["certificateHashData"]
      .clone()
  };
  assert_eq!(
    install_root(&mut station, role, "A"),
    ResponseStatus::Accepted
  );
  station.activate_csms_root();
  let active = roots(&station)[0].clone();
  let other = "ManufacturerRootCertificate";
  assert_eq!(
    install_root(&mut station, other, "other"),
    ResponseStatus::Accepted
  );
  assert_eq!(
    install_root(&mut station, role, "B"),
    ResponseStatus::Rejected
  );
  assert_eq!(roots(&station), json!([active]));
  let listed = station
    .get_installed_certificate_ids_v1_6(&json!({"certificateType": other}))
    .unwrap();
  assert_eq!(
    delete_certificate(&mut station, &listed["certificateHashData"][0]),
    ResponseStatus::Accepted
  );
  for certificate in ["B", "C", "A"] {
    assert_eq!(
      install_root(&mut station, role, certificate),
      ResponseStatus::Accepted
    );
    assert_eq!(
      delete_certificate(&mut station, &active),
      ResponseStatus::Failed
    );
    let installed = roots(&station);
    assert_eq!(installed.as_array().unwrap().len(), 2);
    assert_eq!(installed[0], active);
  }
  let newest = roots(&station)[1].clone();
  station.handle_disconnect("reconnecting");
  station.activate_csms_root();
  assert_eq!(roots(&station), json!([newest]));
  assert_eq!(
    delete_certificate(&mut station, &newest),
    ResponseStatus::Failed
  );
  station.handle_disconnect("using configured CA");
  station.config.ca_cert_path = Some("ca.pem".into());
  station.activate_csms_root();
  assert_eq!(
    delete_certificate(&mut station, &newest),
    ResponseStatus::Accepted
  );
}

#[test]
fn uploads_require_room_for_both_progress_reports() {
  let log = json!({
    "logType": "SecurityLog",
    "requestId": 7,
    "log": {"remoteLocation": "https://csms.example/logs"}
  });
  let diagnostics = json!({"location": "https://csms.example/diagnostics"});
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    station.config.outbound_queue_limit = 2;
    station.enqueue_heartbeat();
    for fits in [false, true] {
      let response = if protocol == OcppVersion::V1_6 {
        station.get_log_v1_6(&log)
      } else {
        station.get_log_v2_x(&log)
      }
      .unwrap();
      assert_eq!(
        response["status"],
        if fits { "Accepted" } else { "Rejected" }
      );
      assert_eq!(response["filename"].is_string(), fits);
      if fits {
        assert_eq!(station.queue.len(), 2);
        for status in ["Uploading", "Uploaded"] {
          let call = station.queue.pop_front().unwrap();
          assert_eq!(call.action, "LogStatusNotification");
          assert_eq!(call.payload["status"], status);
          assert_eq!(call.payload["requestId"], 7);
        }
      }
      if protocol == OcppVersion::V1_6 {
        let response = station.get_diagnostics_v1_6(&diagnostics).unwrap();
        assert_eq!(response["fileName"].is_string(), fits);
        if fits {
          assert_eq!(station.queue.len(), 2);
          for status in ["Uploading", "Uploaded"] {
            let call = station.queue.pop_front().unwrap();
            assert_eq!(call.action, "DiagnosticsStatusNotification");
            assert_eq!(call.payload["status"], status);
          }
        }
      }
      if !fits {
        assert_eq!(station.queue.len(), 1);
        assert_eq!(station.queue.pop_front().unwrap().action, "Heartbeat");
      }
    }
  }
}

#[test]
fn firmware_progress_is_atomic_and_preserves_security_events() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for signature in [None, Some("signed"), Some("invalid-signature")] {
      if protocol == OcppVersion::V1_6 && signature.is_none() {
        continue;
      }
      let mut request = json!({
        "requestId": 9,
        "firmware": {
          "location": "https://csms.example/firmware.bin",
          "retrieveDateTime": now_timestamp()
        }
      });
      if let Some(signature) = signature {
        request["firmware"]["signingCertificate"] = json!(TEST_CERTIFICATE);
        request["firmware"]["signature"] = json!(signature);
      }
      let invalid = signature == Some("invalid-signature");
      let mut expected =
        vec!["Downloading", "Downloaded", "Installing", "Installed"];
      if invalid {
        expected = vec!["InvalidSignature"];
      } else if signature.is_some() {
        expected.insert(2, "SignatureVerified");
      }

      for fits in [false, true] {
        let mut station = simulator_for_tests_with_protocol(protocol);
        station.connected = true;
        station.boot_registration_status = BootRegistrationStatus::Accepted;
        station.config.outbound_queue_limit = expected.len();
        if !fits {
          station.enqueue_heartbeat();
        }
        let result = if protocol == OcppVersion::V1_6 {
          station.signed_update_firmware_v1_6(&request)
        } else {
          station.update_firmware_v2_x(&request)
        }
        .unwrap();
        if fits {
          assert_eq!(result, ResponseStatus::Accepted);
          let action = if protocol == OcppVersion::V1_6 {
            "SignedFirmwareStatusNotification"
          } else {
            "FirmwareStatusNotification"
          };
          for status in &expected {
            let call = station.queue.pop_front().unwrap();
            assert_eq!(call.action, action);
            assert_eq!(call.payload["requestId"], 9);
            assert_eq!(call.payload["status"], *status);
          }
        } else {
          assert_eq!(result, ResponseStatus::Rejected);
          assert_eq!(station.queue.pop_front().unwrap().action, "Heartbeat");
        }
        assert!(station.queue.is_empty());
        station.enqueue_pending_security_event_notifications();
        if invalid || fits {
          let event = if invalid {
            SecurityEventType::InvalidFirmwareSignature
          } else {
            SecurityEventType::FirmwareUpdated
          };
          assert_eq!(station.queue.len(), 1);
          assert_eq!(station.queue[0].action, "SecurityEventNotification");
          assert_eq!(station.queue[0].payload["type"], event.as_str());
        } else {
          assert!(station.security.events.is_empty());
        }
      }
    }
  }
}

#[test]
fn get_log_rejects_unsupported_file_transfer_schemes() {
  let mut simulator = simulator_for_tests();
  let response = simulator
    .get_log_v1_6(&json!({
      "logType": "SecurityLog",
      "requestId": 1,
      "log": { "remoteLocation": "ftp://csms.example/security.log" }
    }))
    .expect("get log");
  assert_eq!(response["status"], ResponseStatus::Rejected.as_str());
  assert!(simulator.queue.is_empty());

  for_each_v2_x_simulator(|_, mut simulator| {
    let response = simulator
      .get_log_v2_x(&json!({
        "logType": "SecurityLog",
        "requestId": 1,
        "log": { "remoteLocation": "ftp://csms.example/security.log" }
      }))
      .expect("get log");
    assert_eq!(response["status"], ResponseStatus::Rejected.as_str());
    assert!(simulator.queue.is_empty());
  });
}

#[test]
fn get_diagnostics_rejects_unsupported_file_transfer_schemes() {
  let mut simulator = simulator_for_tests();
  let response = simulator
    .get_diagnostics_v1_6(&json!({
      "location": "ftp://csms.example/diagnostics.log"
    }))
    .expect("get diagnostics");

  assert!(response.get("fileName").is_none());
  assert!(simulator.queue.is_empty());
}

#[test]
fn signed_firmware_rejects_unsupported_file_transfer_schemes() {
  let mut simulator = simulator_for_tests();
  let status = simulator
    .signed_update_firmware_v1_6(&json!({
      "requestId": 9,
      "firmware": {
        "location": "ftp://csms.example/firmware.bin",
        "retrieveDateTime": now_timestamp(),
        "signingCertificate": TEST_CERTIFICATE,
        "signature": "abcdef"
      }
    }))
    .expect("signed firmware request");
  assert_eq!(status, ResponseStatus::Rejected);
  assert!(simulator.queue.is_empty());

  for_each_v2_x_simulator(|_, mut simulator| {
    let status = simulator
      .update_firmware_v2_x(&json!({
        "requestId": 7,
        "firmware": {
          "location": "ftp://csms.example/firmware.bin",
          "retrieveDateTime": now_timestamp()
        }
      }))
      .expect("update firmware");
    assert_eq!(status, ResponseStatus::Rejected);
    assert!(simulator.queue.is_empty());
  });
}

#[test]
fn certificate_signed_v2_1_accepts_optional_request_id() {
  let mut simulator = simulator_for_tests_with_protocol(OcppVersion::V2_1);

  assert_eq!(
    simulator
      .certificate_signed_v2_x(&json!({
        "certificateChain": TEST_CERTIFICATE
      }))
      .expect("missing request ID"),
    ResponseStatus::Accepted
  );

  simulator.enqueue_sign_certificate(Some("ChargingStationCertificate"));
  let request = simulator.queue.pop_front().unwrap();
  simulator
    .apply_call_result_context(&request.context, &json!({"status":"Accepted"}))
    .unwrap();
  let request_id = request.payload["requestId"].as_i64().unwrap();
  assert!(
    simulator
      .certificate_signed_v2_x(&json!({
        "requestId": 1.5,
        "certificateChain": TEST_CERTIFICATE
      }))
      .is_err()
  );
  assert_eq!(
    simulator
      .certificate_signed_v2_x(&json!({
        "requestId": 2.0,
        "certificateChain": TEST_CERTIFICATE
      }))
      .expect("unknown request ID"),
    ResponseStatus::Rejected
  );
  assert_eq!(
    simulator
      .certificate_signed_v2_x(&json!({
        "requestId": 1.0,
        "certificateChain": TEST_CERTIFICATE
      }))
      .expect("matching request ID"),
    ResponseStatus::Accepted
  );
  assert_eq!(
    simulator
      .certificate_signed_v2_x(&json!({
        "requestId": request_id,
        "certificateChain": TEST_CERTIFICATE
      }))
      .expect("duplicate request ID"),
    ResponseStatus::Rejected
  );
}

#[tokio::test(start_paused = true)]
async fn only_accepted_signing_requests_enable_correlation() {
  for outcome in [
    "unsent",
    "disconnect",
    "timeout",
    "error",
    "Rejected",
    "Accepted",
  ] {
    let mut station = simulator_for_tests_with_protocol(OcppVersion::V2_1);
    station.connected = true;
    station.enqueue_sign_certificate(Some("ChargingStationCertificate"));
    let cert = json!({"requestId":1, "certificateChain":TEST_CERTIFICATE});
    assert_eq!(
      station.certificate_signed_v2_x(&cert).unwrap(),
      ResponseStatus::Rejected
    );
    if outcome == "unsent" {
      station.handle_disconnect("signing request never sent");
    } else {
      let (mut write, _rx, _tx, _read) =
        super::ws_lifecycle::in_memory_ws_pair().await;
      station.try_send_next(&mut write).await.unwrap();
      assert_eq!(
        station.certificate_signed_v2_x(&cert).unwrap(),
        ResponseStatus::Rejected
      );
      match outcome {
        "timeout" => {
          tokio::time::advance(station.config.request_timeout).await;
          station.check_pending_timeout();
        }
        "disconnect" => station.handle_disconnect("lost signing response"),
        "error" => station.handle_call_error("m1", "GenericError", "").unwrap(),
        status => station
          .handle_call_result("m1", &json!({"status":status}))
          .unwrap(),
      }
    }
    let expected = if outcome == "Accepted" {
      ResponseStatus::Accepted
    } else {
      ResponseStatus::Rejected
    };
    assert_eq!(station.certificate_signed_v2_x(&cert).unwrap(), expected);
    assert!(station.security.signing_requests.is_empty());
  }
}

#[tokio::test]
async fn signing_requests_remain_bound_to_their_purpose_and_station() {
  let mut station = simulator_for_tests_with_protocol(OcppVersion::V2_1);
  for purpose in ["V2GCertificate", "V2G20Certificate"] {
    station.enqueue_sign_certificate(Some(purpose));
    let call = station.queue.pop_front().unwrap();
    station
      .apply_call_result_context(&call.context, &json!({"status":"Accepted"}))
      .unwrap();
  }
  station.handle_disconnect("same station");
  let mut config = connection_config_for_protocol(OcppVersion::V2_1);
  config.heartbeat_seconds = None;
  station.apply_connection_config(config.clone());
  assert!(
    station
      .certificate_signed_v2_x(&json!({"requestId":1}))
      .is_err()
  );
  for invalid in [
    json!({"requestId":1, "certificateChain":"invalid-certificate"}),
    json!({"requestId":1, "certificateChain":TEST_CERTIFICATE,
      "certificateType":"V2G20Certificate"}),
  ] {
    assert_eq!(
      station.certificate_signed_v2_x(&invalid).unwrap(),
      ResponseStatus::Rejected
    );
  }
  let mut cert = json!({"requestId":1, "certificateChain":TEST_CERTIFICATE});
  assert_eq!(
    station.certificate_signed_v2_x(&cert).unwrap(),
    ResponseStatus::Accepted
  );
  assert!(
    station
      .security
      .signed_certificates
      .contains_key(&CertificateType::V2GCertificate)
  );
  assert_eq!(
    station.certificate_signed_v2_x(&cert).unwrap(),
    ResponseStatus::Rejected
  );
  assert_eq!(station.security.signing_requests.len(), 1);
  config.cp_id = "another-station".into();
  station.apply_connection_config(config);
  cert["requestId"] = json!(2);
  assert_eq!(
    station.certificate_signed_v2_x(&cert).unwrap(),
    ResponseStatus::Rejected
  );
}

#[test]
fn sign_certificate_v2_1_ignores_dropped_queue_entries() {
  let mut simulator = simulator_for_tests_with_protocol(OcppVersion::V2_1);
  simulator.config.outbound_queue_limit = 1;

  simulator.enqueue_heartbeat();
  simulator.enqueue_sign_certificate(Some("ChargingStationCertificate"));

  assert_eq!(simulator.queue.len(), 1);
  assert!(simulator.security.signing_requests.is_empty());
  assert_eq!(simulator.security.next_signing_request_id, 1);

  simulator.queue.clear();
  simulator.enqueue_sign_certificate(Some("ChargingStationCertificate"));

  assert!(simulator.security.signing_requests.is_empty());
  assert_eq!(simulator.security.next_signing_request_id, 2);
  assert_eq!(
    queued_payload(&simulator, "SignCertificate")["requestId"],
    1
  );
}

#[tokio::test]
async fn local_tls_setup_failure_does_not_record_security_event() {
  let path = write_temp_security_file("not a certificate");
  let mut simulator = simulator_for_tests();
  simulator.config.ws_url = Some("wss://127.0.0.1:9/ocpp/CP-TEST".to_string());
  simulator.config.ca_cert_path = Some(path.clone());
  simulator.security.security_profile = Some(2);
  simulator.security.basic_auth_password =
    Some("0123456789abcdef0123456789abcdef".to_string());

  let (_cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
  let result = simulator.connect(&mut cmd_rx, None).await;
  assert!(result.is_err());
  assert!(simulator.security.events.is_empty());

  let _ = fs::remove_file(path);
}

#[test]
fn secure_connection_certificate_failure_records_version_specific_event() {
  for (protocol, event_type, wire_type) in [
    (
      OcppVersion::V1_6,
      SecurityEventType::InvalidCentralSystemCertificate,
      "InvalidCentralSystemCertificate",
    ),
    (
      OcppVersion::V2_0_1,
      SecurityEventType::InvalidCsmsCertificate,
      "InvalidCsmsCertificate",
    ),
    (
      OcppVersion::V2_1,
      SecurityEventType::InvalidCsmsCertificate,
      "InvalidCsmsCertificate",
    ),
  ] {
    let mut simulator = simulator_for_tests_with_protocol(protocol);
    simulator.security.security_profile = Some(2);
    let error = rustls_websocket_error(rustls::Error::InvalidCertificate(
      rustls::CertificateError::UnknownIssuer,
    ));

    simulator.record_secure_connection_failure(&error);

    assert_eq!(simulator.security.events.len(), 1);
    assert_eq!(simulator.security.events[0].event_type, event_type);
    simulator.connected = true;
    simulator.enqueue_pending_security_event_notifications();
    assert_eq!(
      queued_payload(&simulator, "SecurityEventNotification")["type"],
      wire_type
    );
  }
}

#[test]
fn wrapped_tls_errors_replay_without_certificate_details() {
  use tokio_tungstenite::tungstenite::Error as WsError;

  // Tokio wraps rustls handshake failures in I/O errors. A name mismatch
  // can include the peer's entire list of subject alternative names.
  let error = WsError::Io(std::io::Error::new(
    std::io::ErrorKind::InvalidData,
    rustls::Error::InvalidCertificate(
      rustls::CertificateError::NotValidForNameContext {
        expected: "csms.example".try_into().unwrap(),
        presented: (0..20).map(|i| format!("peer-{i}.example")).collect(),
      },
    ),
  ));
  assert!(error.to_string().len() > 255);
  for protocol in v2_x_protocols() {
    for (from, to, name) in [
      (
        protocol,
        OcppVersion::V1_6,
        "InvalidCentralSystemCertificate",
      ),
      (OcppVersion::V1_6, protocol, "InvalidCsmsCertificate"),
    ] {
      for profile in [2, 3] {
        let mut station = simulator_for_tests_with_protocol(from);
        station.security.security_profile = Some(profile);
        station.record_secure_connection_failure(&error);
        assert_eq!(station.security.events.len(), 1);
        let event = &station.security.events[0];
        assert!(event.tech_info.is_none());
        let recorded_type = event.event_type;

        station.apply_connection_config(connection_config_for_protocol(to));
        station.connected = true;
        station.boot_registration_status = BootRegistrationStatus::Accepted;
        station.enqueue_pending_security_event_notifications();
        let report = queued_payload(&station, "SecurityEventNotification");
        assert_eq!(report["type"], name);
        assert!(report.get("techInfo").is_none());
        assert_eq!(station.security.events[0].event_type, recorded_type);
      }
    }
  }
  let failure = crate::simulator::connection_failure(&error.into());
  assert_eq!(failure.message(), "TLS handshake with the CSMS failed.");
}

#[test]
fn rejected_signed_certificates_keep_version_specific_event_names() {
  for (protocol, event_type, wire_type) in [
    (
      OcppVersion::V1_6,
      SecurityEventType::InvalidChargePointCertificate,
      "InvalidChargePointCertificate",
    ),
    (
      OcppVersion::V2_0_1,
      SecurityEventType::InvalidChargingStationCertificate,
      "InvalidChargingStationCertificate",
    ),
    (
      OcppVersion::V2_1,
      SecurityEventType::InvalidChargingStationCertificate,
      "InvalidChargingStationCertificate",
    ),
  ] {
    let mut simulator = simulator_for_tests_with_protocol(protocol);
    let payload = json!({ "certificateChain": "invalid-certificate" });
    let status = match protocol {
      OcppVersion::V1_6 => simulator.certificate_signed_v1_6(&payload),
      OcppVersion::V2_0_1 | OcppVersion::V2_1 => {
        simulator.certificate_signed_v2_x(&payload)
      }
    }
    .expect("certificate response");
    assert_eq!(status, ResponseStatus::Rejected);
    assert_eq!(simulator.security.events[0].event_type, event_type);
    simulator.connected = true;
    simulator.enqueue_pending_security_event_notifications();
    assert_eq!(
      queued_payload(&simulator, "SecurityEventNotification")["type"],
      wire_type
    );

    // Lose the acknowledgement, then replay the original incident under
    // each dialect without changing the recorded type or timestamp.
    let timestamp = simulator.security.events[0].timestamp.clone();
    for to in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
      simulator.handle_disconnect("unacknowledged incident");
      simulator.apply_connection_config(connection_config_for_protocol(to));
      simulator.connected = true;
      simulator.boot_registration_status = BootRegistrationStatus::Accepted;
      simulator.enqueue_pending_security_event_notifications();
      let report = queued_payload(&simulator, "SecurityEventNotification");
      let expected = if to == OcppVersion::V1_6 {
        "InvalidChargePointCertificate"
      } else {
        "InvalidChargingStationCertificate"
      };
      assert_eq!(report["type"], expected);
      assert_eq!(report["timestamp"], timestamp);
      assert_eq!(simulator.security.events[0].event_type, event_type);
    }
  }
}

#[test]
fn secure_connection_tls_failures_record_specific_security_events() {
  let mut simulator = simulator_for_tests();
  simulator.security.security_profile = Some(2);
  let version_error = rustls_websocket_error(rustls::Error::PeerIncompatible(
    rustls::PeerIncompatible::ServerDoesNotSupportTls12Or13,
  ));
  let cipher_error = rustls_websocket_error(rustls::Error::PeerIncompatible(
    rustls::PeerIncompatible::NoCipherSuitesInCommon,
  ));

  simulator.record_secure_connection_failure(&version_error);
  simulator.record_secure_connection_failure(&cipher_error);

  assert_eq!(simulator.security.events.len(), 2);
  assert_eq!(
    simulator.security.events[0].event_type,
    SecurityEventType::InvalidTlsVersion
  );
  assert_eq!(
    simulator.security.events[1].event_type,
    SecurityEventType::InvalidTlsCipherSuite
  );
  simulator.connected = true;
  simulator.enqueue_pending_security_event_notifications();
  let wire_types = simulator
    .queue
    .iter()
    .map(|call| call.payload["type"].as_str().expect("security event type"))
    .collect::<Vec<_>>();
  assert_eq!(wire_types, ["InvalidTLSVersion", "InvalidTLSCipherSuite"]);
}

#[test]
fn secure_connection_non_tls_failure_does_not_record_security_event() {
  let mut simulator = simulator_for_tests();
  simulator.security.security_profile = Some(2);
  let error = tokio_tungstenite::tungstenite::Error::Io(std::io::Error::new(
    std::io::ErrorKind::ConnectionRefused,
    "refused",
  ));

  simulator.record_secure_connection_failure(&error);

  assert!(simulator.security.events.is_empty());
}

#[test]
fn basic_auth_v1_6_encodes_binary_authorization_keys() {
  let key = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x80, 0xff, 0xab, 0xcd,
    0xef, 0x3a, 0x7f, 0xcc, 0x10, 0x20, 0x30, 0x40,
  ];
  for profile in [1, 2] {
    for length in 16..=20 {
      let mut simulator = simulator_for_tests();
      simulator.security.security_profile = Some(profile);
      let password = &"000102030405060780ffabcdef3a7fcc10203040"[..length * 2];
      let uppercase = password.to_ascii_uppercase();
      for password in [password, uppercase.as_str()] {
        assert_change_configuration_status(
          &mut simulator,
          "AuthorizationKey",
          password,
          ResponseStatus::Accepted,
        );
        let mut expected = b"CP-TEST:".to_vec();
        expected.extend_from_slice(&key[..length]);
        assert_eq!(basic_auth_credentials(&simulator), expected);
      }
    }
  }
}

#[test]
fn basic_auth_v2_x_preserves_password_text() {
  for protocol in v2_x_protocols() {
    for profile in [1, 2] {
      let mut simulator = simulator_for_tests_with_protocol(protocol);
      simulator.security.security_profile = Some(profile);
      let mut passwords =
        vec!["0123456789abcdef0123456789abcdef", "not-a-hex-passwd_+:"];
      if protocol == OcppVersion::V2_1 {
        passwords.push("password-\u{e9}-123456");
      }
      for password in passwords {
        simulator.security.basic_auth_password = Some(password.to_string());
        assert_eq!(
          basic_auth_credentials(&simulator),
          format!("CP-TEST:{password}").as_bytes()
        );
      }
    }
  }
}

#[test]
fn basic_auth_v1_6_rejects_partial_key_bytes() {
  for length in [33, 35, 37, 39] {
    let mut simulator = simulator_for_tests();
    let password = "a".repeat(length);
    assert_change_configuration_status(
      &mut simulator,
      "AuthorizationKey",
      &password,
      ResponseStatus::Rejected,
    );
    assert!(simulator.security.basic_auth_password.is_none());
    simulator.security.security_profile = Some(1);
    simulator.security.basic_auth_password = Some(password);
    assert!(simulator.basic_auth_header().is_err());
  }
}

fn basic_auth_credentials(simulator: &Engine) -> Vec<u8> {
  let header = simulator
    .basic_auth_header()
    .expect("valid authentication header")
    .expect("Basic authentication is configured");
  let encoded = header
    .to_str()
    .expect("ASCII header")
    .strip_prefix("Basic ")
    .expect("Basic authentication scheme");
  base64::engine::general_purpose::STANDARD
    .decode(encoded)
    .expect("Base64 credentials")
}

#[test]
fn security_profile_transport_validation_and_basic_auth() {
  let mut simulator = simulator_for_tests();
  simulator.security.security_profile = Some(1);
  simulator.security.basic_auth_password =
    Some("0123456789abcdef0123456789abcdef".to_string());

  let ws_url =
    url::Url::parse("ws://localhost:9000/ocpp/CP-TEST").expect("ws url");
  let secure_url =
    url::Url::parse("wss://localhost:9000/ocpp").expect("wss url");
  assert!(simulator.validate_connection_security(&ws_url).is_ok());
  assert!(simulator.validate_connection_security(&secure_url).is_err());

  let header = simulator
    .basic_auth_header()
    .expect("auth header")
    .expect("auth header present");
  assert!(
    header
      .to_str()
      .expect("header string")
      .starts_with("Basic ")
  );
}

#[test]
fn basic_auth_identity_must_match_final_url_path() {
  let mut simulator = simulator_for_tests();
  simulator.security.security_profile = Some(1);
  simulator.security.basic_auth_password =
    Some("0123456789abcdef0123456789abcdef".to_string());

  let matching =
    url::Url::parse("ws://localhost:9000/ocpp/CP-TEST").expect("matching url");
  let encoded =
    url::Url::parse("ws://localhost:9000/ocpp/%43P-TEST").expect("encoded url");
  let mismatched =
    url::Url::parse("ws://localhost:9000/ocpp/OTHER").expect("mismatched url");

  assert!(simulator.validate_connection_security(&matching).is_ok());
  assert!(simulator.validate_connection_security(&encoded).is_ok());
  assert!(
    simulator
      .validate_connection_security(&mismatched)
      .expect_err("identity mismatch should fail")
      .to_string()
      .contains("Basic Auth username")
  );
}

fn write_temp_security_file(content: &str) -> PathBuf {
  let base = std::env::current_dir().expect("cwd");
  let timestamp = SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .expect("time")
    .as_nanos();
  let sequence = TEMP_SECURITY_COUNTER.fetch_add(1, Ordering::Relaxed);
  let pid = std::process::id();
  let path = base.join(format!(
    ".tmp-ocppsim-security-{pid}-{timestamp}-{sequence}.pem"
  ));
  fs::write(&path, content).expect("write temp file");
  path
}

fn rustls_websocket_error(
  error: rustls::Error,
) -> tokio_tungstenite::tungstenite::Error {
  tokio_tungstenite::tungstenite::Error::Tls(
    tokio_tungstenite::tungstenite::error::TlsError::Rustls(Box::new(error)),
  )
}

fn always_read_only_security_keys() -> [ConfigurationKey; 3] {
  [
    ConfigurationKey::AdditionalRootCertificateCheck,
    ConfigurationKey::CertificateSignedMaxChainSize,
    ConfigurationKey::MaxCertificateChainSize,
  ]
}

fn configuration_is_read_only(
  simulator: &Engine,
  key: ConfigurationKey,
) -> bool {
  simulator
    .configuration
    .get(&key)
    .expect("configuration entry")
    .read_only
}

fn connection_config_for_protocol(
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
    request_timeout: std::time::Duration::from_secs(30),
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
