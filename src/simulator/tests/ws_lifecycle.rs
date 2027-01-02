use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::io::{DuplexStream, duplex};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::protocol::{Message, Role};

use crate::ocpp::{
  OcppFrame, build_call, build_call_error, build_call_result, parse_frame,
};

use super::*;

type TestWsStream = WebSocketStream<DuplexStream>;
type TestWsWrite = SplitSink<TestWsStream, Message>;
type TestWsRead = SplitStream<TestWsStream>;

#[tokio::test]
async fn local_security_configuration_reconnects_without_exposing_passwords() {
  let password = "0123456789abcdef0123456789abcdef";
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let (mut write, _read, _server_write, _server_read) =
      in_memory_ws_pair().await;
    let (mut simulator, mut events) =
      simulator_for_tests_with_protocol_and_ui(protocol);
    simulator.connected = true;
    let outcome = simulator
      .handle_connected_command(
        Command::SetConfiguration {
          key: "BasicAuthPassword".to_string(),
          value: password.to_string(),
          policy: crate::PasswordPolicy::AllowPlaintext,
        }
        .into(),
        &mut write,
      )
      .await
      .unwrap();
    assert!(matches!(
      outcome,
      crate::simulator::CommandOutcome::Reconnect
    ));
    assert_eq!(
      simulator.security.basic_auth_password.as_deref(),
      Some(password)
    );
    assert!(simulator.security.pending_reconnect.is_some());
    assert!(simulator.security.events.is_empty());
    assert!(simulator.queue.is_empty());
    for key in [
      ConfigurationKey::AuthorizationKey,
      ConfigurationKey::BasicAuthPassword,
    ] {
      assert_eq!(
        simulator.configuration[&key].origin,
        ConfigurationOrigin::Local
      );
      assert_eq!(simulator.configuration[&key].value, "");
    }
    simulator.show_configuration(None).unwrap();
    simulator
      .show_configuration(Some("AuthorizationKey"))
      .unwrap();
    let logs = drain_log_messages(&mut events);
    assert!(logs.iter().all(|line| !line.contains(password)));
    assert!(logs.contains(
      &"AuthorizationKey=<redacted> (write-only, origin=local)".to_string()
    ));
  }
}

fn format_violation_code(protocol: OcppVersion) -> &'static str {
  match protocol {
    OcppVersion::V1_6 => "FormationViolation",
    OcppVersion::V2_0_1 | OcppVersion::V2_1 => "FormatViolation",
  }
}

pub(super) async fn in_memory_ws_pair()
-> (TestWsWrite, TestWsRead, TestWsWrite, TestWsRead) {
  let (client, server) = duplex(64 * 1024);
  let client_ws =
    WebSocketStream::from_raw_socket(client, Role::Client, None).await;
  let server_ws =
    WebSocketStream::from_raw_socket(server, Role::Server, None).await;
  let (client_write, client_read) = client_ws.split();
  let (server_write, server_read) = server_ws.split();
  (client_write, client_read, server_write, server_read)
}

async fn read_ws_text(read: &mut TestWsRead) -> String {
  let message = read
    .next()
    .await
    .expect("response frame")
    .expect("response frame ok");
  message.to_text().expect("text frame").to_string()
}

pub(super) async fn read_ocpp_frame(read: &mut TestWsRead) -> OcppFrame {
  parse_frame(&read_ws_text(read).await).expect("parse response")
}

async fn read_ocpp_frames(
  read: &mut TestWsRead,
  count: usize,
) -> Vec<OcppFrame> {
  let mut frames = Vec::new();
  for _ in 0..count {
    frames.push(read_ocpp_frame(read).await);
  }
  frames
}

async fn capture_inbound_call_response(
  protocol: OcppVersion,
  action: &str,
  payload: Value,
) -> (OcppFrame, Engine) {
  let (frame, simulator, _events) =
    capture_inbound_call_response_with_events(protocol, false, action, payload)
      .await;
  (frame, simulator)
}

async fn capture_inbound_call_response_with_strict(
  protocol: OcppVersion,
  strict: bool,
  action: &str,
  payload: Value,
) -> (OcppFrame, Engine) {
  let (frame, simulator, _events) = capture_inbound_call_response_with_events(
    protocol, strict, action, payload,
  )
  .await;
  (frame, simulator)
}

async fn capture_inbound_call_response_with_events(
  protocol: OcppVersion,
  strict: bool,
  action: &str,
  payload: Value,
) -> (OcppFrame, Engine, Vec<Diagnostic>) {
  let (mut write, _read, _server_write, mut server_read) =
    in_memory_ws_pair().await;
  let (mut simulator, mut ui_rx) =
    simulator_for_tests_with_protocol_and_ui(protocol);
  super::boot::register_station(&mut simulator);
  while ui_rx.try_recv().is_ok() {}
  simulator.config.strict = strict;
  simulator
    .handle_incoming_call(&mut write, "test-message", action, payload)
    .await
    .expect("handle inbound call");
  drop(write);

  let frame = read_ocpp_frame(&mut server_read).await;
  let mut events = Vec::new();
  while let Ok(event) = ui_rx.try_recv() {
    events.push(event);
  }
  (frame, simulator, events)
}

async fn capture_ws_text_response_with_events(
  protocol: OcppVersion,
  text: String,
) -> (OcppFrame, Engine, Vec<Diagnostic>) {
  let (mut write, _read, _server_write, mut server_read) =
    in_memory_ws_pair().await;
  let (mut simulator, mut ui_rx) =
    simulator_for_tests_with_protocol_and_ui(protocol);
  simulator.config.trace_frames = true;
  simulator
    .handle_ws_text(text, &mut write)
    .await
    .expect("handle text");
  drop(write);

  let frame = read_ocpp_frame(&mut server_read).await;
  let mut events = Vec::new();
  while let Ok(event) = ui_rx.try_recv() {
    events.push(event);
  }
  (frame, simulator, events)
}

async fn capture_ws_text_events(
  protocol: OcppVersion,
  text: String,
) -> Vec<Diagnostic> {
  let (mut write, read, _server_write, _server_read) =
    in_memory_ws_pair().await;
  let (mut simulator, mut ui_rx) =
    simulator_for_tests_with_protocol_and_ui(protocol);
  simulator.config.trace_frames = true;
  simulator
    .handle_ws_text(text, &mut write)
    .await
    .expect("handle text");
  drop(write);
  drop(read);

  let mut events = Vec::new();
  while let Ok(event) = ui_rx.try_recv() {
    events.push(event);
  }
  events
}

fn assert_trace_redacted(events: &[Diagnostic], secret: &str) {
  let log_messages = events
    .iter()
    .filter_map(|event| {
      if let Diagnostic::Log { message, .. } = event {
        Some(message.as_str())
      } else {
        None
      }
    })
    .collect::<Vec<_>>();
  assert!(
    log_messages.iter().all(|message| !message.contains(secret)),
    "secret appeared in logs: {log_messages:?}"
  );
  assert!(
    log_messages
      .iter()
      .any(|message| message.contains("<redacted>")),
    "redacted marker missing from logs: {log_messages:?}"
  );
}

fn assert_log_contains(events: &[Diagnostic], expected: &str) {
  let log_messages = events
    .iter()
    .filter_map(|event| {
      if let Diagnostic::Log { message, .. } = event {
        Some(message.as_str())
      } else {
        None
      }
    })
    .collect::<Vec<_>>();
  assert!(
    log_messages
      .iter()
      .any(|message| message.contains(expected)),
    "expected `{expected}` in logs: {log_messages:?}"
  );
}

#[test]
fn validates_websocket_response() {
  use http::header::{
    SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_EXTENSIONS, SEC_WEBSOCKET_PROTOCOL,
    UPGRADE,
  };
  use http::{HeaderMap, HeaderValue};

  let mut base = HeaderMap::new();
  base.insert(UPGRADE, HeaderValue::from_static("WebSocket"));
  base.insert(SEC_WEBSOCKET_ACCEPT, HeaderValue::from_static("verified"));
  let validate = |values: &[&[u8]]| {
    let mut headers = base.clone();
    for value in values {
      headers.append(
        SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_bytes(value).unwrap(),
      );
    }
    validate_websocket_response("ocpp1.6", &headers)
  };
  let valid = b"ocpp1.6";
  validate(&[valid]).unwrap();
  assert!(validate(&[]).is_err());
  assert!(validate(&[valid, valid]).is_err());
  for invalid in [b"ocpp2.0.1".as_slice(), b"ocpp1.6, ocpp2.0.1", b"\x80"] {
    assert!(validate(&[invalid]).is_err());
    assert!(validate(&[valid, invalid]).is_err());
    assert!(validate(&[invalid, valid]).is_err());
  }

  base.insert(SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static("ocpp1.6"));
  for name in [UPGRADE, SEC_WEBSOCKET_ACCEPT] {
    let mut headers = base.clone();
    let value = headers.remove(&name).unwrap();
    assert!(validate_websocket_response("ocpp1.6", &headers).is_err());
    headers.append(&name, value.clone());
    headers.append(name, value);
    assert!(validate_websocket_response("ocpp1.6", &headers).is_err());
  }
  base.insert(SEC_WEBSOCKET_EXTENSIONS, HeaderValue::from_static(""));
  assert!(validate_websocket_response("ocpp1.6", &base).is_err());
}

#[tokio::test]
async fn trace_frames_redacts_change_configuration_authorization_key() {
  let password = "0123456789abcdef0123456789abcdef";
  let frame = build_call(
    "secret-message",
    "ChangeConfiguration",
    &json!({
      "key": "AuthorizationKey",
      "value": password
    }),
  );

  let (_response, simulator, events) =
    capture_ws_text_response_with_events(OcppVersion::V1_6, frame).await;

  assert_eq!(
    simulator.security.basic_auth_password.as_deref(),
    Some(password)
  );
  assert_trace_redacted(&events, password);
}

#[tokio::test]
async fn trace_frames_mask_ftps_credentials_before_transfer_validation() {
  let url = "FtPs://alice:private@example.test/log?token=confidential";
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let log = json!({
      "logType": "SecurityLog", "requestId": 1,
      "log": {"remoteLocation": url}
    });
    let firmware = json!({
      "requestId": 2,
      "firmware": {
        "location": url, "retrieveDateTime": now_timestamp(),
        "signingCertificate": "certificate", "signature": "signature"
      }
    });
    let mut calls = vec![("GetLog", log)];
    if protocol == OcppVersion::V1_6 {
      calls.push(("GetDiagnostics", json!({"location": url})));
      calls.push(("SignedUpdateFirmware", firmware));
    } else {
      calls.push(("UpdateFirmware", firmware));
    }
    for (action, payload) in calls {
      let frame = build_call("upload", action, &payload);
      let (response, station, events) =
        capture_ws_text_response_with_events(protocol, frame).await;
      let OcppFrame::CallResult { payload, .. } = response else {
        panic!("expected a transfer response for {action}");
      };
      if action == "GetDiagnostics" {
        assert_eq!(payload, json!({}));
      } else {
        assert_eq!(payload["status"], "Rejected");
      }
      assert!(station.queue.is_empty());
      for secret in ["alice", "private", "confidential"] {
        assert_trace_redacted(&events, secret);
      }
      assert_log_contains(&events, "<redacted>@example.test/log");
    }
  }
}

#[tokio::test]
async fn signed_transfer_queries_are_omitted_from_traces_and_handler_logs() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let url = "https://example.test/log?X-Amz-Signature=aws-secret&sig=azure-secret&other=custom-secret";
    let frame = build_call(
      "upload",
      "GetLog",
      &json!({
        "logType": "SecurityLog", "requestId": 1, "log": {"remoteLocation": url}
      }),
    );
    let (response, _, events) =
      capture_ws_text_response_with_events(protocol, frame).await;
    assert!(matches!(response, OcppFrame::CallResult { payload, .. }
      if payload["status"] == "Accepted"));
    assert_log_contains(&events, "https://example.test/log");
    for event in events {
      if let Diagnostic::Log { message, .. } = event {
        assert!(!message.contains("secret"), "{message}");
      }
    }
  }
}

#[test]
fn trace_masks_whole_transfer_urls_even_when_malformed() {
  for location in [
    "//user:private@example.test/file?token=secret",
    "ftps://user:private phrase@example.test/file?token=secret",
    "ftps://user:private@example.test:bad/file?token=secret",
    "ftps://example.test/?next=ftps://user:private@example.test/?token=secret",
  ] {
    let frame =
      build_call("log", "GetDiagnostics", &json!({ "location": location }));
    let trace = sanitized_trace_frame_text(&frame);
    assert!(trace.contains("<redacted>"));
    assert!(!trace.contains("private"));
    assert!(!trace.contains("phrase"));
    assert!(!trace.contains("secret"));
  }
}

#[tokio::test]
async fn error_logs_redact_free_text_before_serializing_the_trace() {
  let description = r#"Upload https://example.test/?token="sample value""#;
  let details = json!({"location":"https://example.test/file?ticket=example"});
  for kind in [4, 5] {
    let frame = json!([kind, "msg", "GenericError", description, details]);
    let events =
      capture_ws_text_events(OcppVersion::V2_1, frame.to_string()).await;
    let expected = json!([kind, "msg", "GenericError", "Upload <redacted>",
      {"location":"https://example.test/file"}]);
    assert_log_contains(&events, &expected.to_string());
    assert_log_contains(&events, "msg GenericError Upload <redacted>");
    assert_trace_redacted(&events, "sample value");
  }
}

#[tokio::test]
async fn overflowing_payloads_are_identifiable_in_diagnostics() {
  let (mut station, mut events) =
    simulator_for_tests_with_protocol_and_ui(OcppVersion::V2_1);
  station.config.trace_frames = true;
  station.connected = true;
  station.enqueue_boot_with_registration_state().unwrap();
  let (mut write, _rx, _tx, mut read) = in_memory_ws_pair().await;
  station.try_send_next(&mut write).await.unwrap();
  let _boot = read_ocpp_frame(&mut read).await;
  drain_log_messages(&mut events);

  for (header, summary) in [
    (r#"3,"m1""#, "CALLRESULT m1"),
    (
      r#"6,"wss://user:secret@host/","VendorAction""#,
      "SEND wss://<redacted>@host/",
    ),
    (r#"2,"call","VendorAction""#, "CALL call"),
  ] {
    let frame = format!(
      r#"[{header},{{"interval":1e400,"AuthorizationKey":"private-key"}}]"#
    );
    station.handle_ws_text(frame, &mut write).await.unwrap();
    let logs = drain_log_messages(&mut events);
    assert!(logs.iter().any(|line| line.contains(summary)), "{logs:?}");
    assert!(logs.iter().all(|line| !line.contains("private-key")));
    assert!(logs.iter().all(|line| !line.contains("secret")));
    if serde_json::from_str::<Value>("1e400").is_err() {
      assert!(logs.iter().any(|line| line.contains("payload omitted")));
      assert!(
        logs
          .iter()
          .any(|line| line.contains("could not be decoded"))
      );
      assert!(logs.iter().all(|line| !line.contains("AuthorizationKey")));
    }
  }
  assert_eq!(
    station.boot_registration_status,
    BootRegistrationStatus::Failed
  );
}

#[tokio::test]
async fn overflowing_error_details_never_leak_into_traces() {
  for kind in [4, 5] {
    let frame = format!(
      r#"[{kind},"id","GenericError","failed",
        {{"n":1e400,"AuthorizationKey":"private-key"}}]"#
    );
    let events = capture_ws_text_events(OcppVersion::V2_1, frame).await;
    assert_log_contains(&events, "id GenericError failed");
    assert!(!format!("{events:?}").contains("private-key"));
  }
}

#[tokio::test]
async fn trace_frames_redacts_call_error_details() {
  let password = "0123456789abcdef0123456789abcdef";
  let frame = json!([
    4,
    "secret-message",
    "GenericError",
    "failed",
    { "BasicAuthPassword": password }
  ])
  .to_string();

  let events = capture_ws_text_events(OcppVersion::V1_6, frame).await;

  assert_trace_redacted(&events, password);
  assert_log_contains(&events, "CALLERROR details=");
  assert_log_contains(&events, "\"BasicAuthPassword\":\"<redacted>\"");
}

#[tokio::test]
async fn trace_frames_redacts_call_result_error_details() {
  let password = "0123456789abcdef0123456789abcdef";
  let frame = json!([
    5,
    "secret-message",
    "GenericError",
    "failed",
    { "AuthorizationKey": password }
  ])
  .to_string();

  let events = capture_ws_text_events(OcppVersion::V2_1, frame).await;

  assert_trace_redacted(&events, password);
  assert_log_contains(&events, "CALLRESULTERROR details=");
  assert_log_contains(&events, "\"AuthorizationKey\":\"<redacted>\"");
}

#[tokio::test]
async fn trace_frames_redacts_send_payload() {
  let password = "0123456789abcdef0123456789abcdef";
  let frame = json!([
    6,
    "secret-message",
    "SetVariables",
    {
      "setVariableData": [
        set_variable_data("BasicAuthPassword", password)
      ]
    }
  ])
  .to_string();

  let events = capture_ws_text_events(OcppVersion::V2_1, frame).await;

  assert_trace_redacted(&events, password);
  assert_log_contains(&events, "SEND payload=");
  assert_log_contains(&events, "\"attributeValue\":\"<redacted>\"");
}

#[tokio::test]
async fn v2_x_rejects_unsupported_message_types() {
  use OcppVersion::{V2_0_1, V2_1};

  for (protocol, frame) in [
    (V2_0_1, json!([5, "id", "GenericError", "failed", {}])),
    (V2_0_1, json!([6, "id", "SetVariables", {}])),
    (V2_0_1, json!([5, "id"])),
    (V2_0_1, json!([6, "id", false, []])),
    (V2_0_1, json!([99, "id"])),
    (V2_1, json!([99, "id"])),
  ] {
    let (response, _, events) =
      capture_ws_text_response_with_events(protocol, frame.to_string()).await;
    let OcppFrame::CallError {
      message_id, code, ..
    } = response
    else {
      panic!("expected CALLERROR frame");
    };
    assert_eq!(message_id, "id");
    assert_eq!(code, "MessageTypeNotSupported");
    assert_log_contains(
      &events,
      &format!("Unsupported message type {}.", frame[0]),
    );
  }
}

#[tokio::test]
async fn inbound_call_id_limit_disconnects_before_dispatch() {
  use crate::simulator::{CommandOutcome, MAX_INBOUND_MESSAGE_IDS};

  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let (mut write, _read, _server_write, mut server_read) =
      in_memory_ws_pair().await;
    let mut simulator = simulator_for_tests_with_protocol(protocol);
    simulator.incoming_message_ids = (0..MAX_INBOUND_MESSAGE_IDS - 1)
      .map(|index| format!("seen-{index}"))
      .collect();
    let last = build_call(
      "last-allowed",
      "DataTransfer",
      &json!({ "vendorId": "ocppsim" }),
    );
    simulator
      .handle_ws_text(last.clone(), &mut write)
      .await
      .unwrap();
    assert!(matches!(
      read_ocpp_frame(&mut server_read).await,
      OcppFrame::CallResult { .. }
    ));
    assert_eq!(
      simulator.incoming_message_ids.len(),
      MAX_INBOUND_MESSAGE_IDS
    );

    simulator.handle_ws_text(last, &mut write).await.unwrap();
    let OcppFrame::CallError { code, .. } =
      read_ocpp_frame(&mut server_read).await
    else {
      panic!("expected duplicate CALLERROR");
    };
    assert_eq!(code, "OccurrenceConstraintViolation");

    let previous = simulator.configuration
      [&ConfigurationKey::HeartbeatInterval]
      .value
      .clone();
    let (action, payload) = if protocol == OcppVersion::V1_6 {
      (
        "ChangeConfiguration",
        json!({
          "key": "HeartbeatInterval", "value": "20"
        }),
      )
    } else {
      (
        "SetVariables",
        json!({ "setVariableData": [
        set_variable_data("HeartbeatInterval", "20")
      ] }),
      )
    };
    let mut outcome = CommandOutcome::Continue;
    let disconnected = crate::simulator::handle_connected_ws_message(
      &mut simulator,
      Some(Ok(Message::Text(
        build_call("over-limit", action, &payload).into(),
      ))),
      &mut write,
      &mut outcome,
    )
    .await;
    assert!(disconnected);
    assert_eq!(
      simulator.incoming_message_ids.len(),
      MAX_INBOUND_MESSAGE_IDS
    );
    assert!(!simulator.incoming_message_ids.contains("over-limit"));
    assert_eq!(
      simulator.configuration[&ConfigurationKey::HeartbeatInterval].value,
      previous
    );
  }
}

#[tokio::test]
async fn inbound_send_id_limit_disconnects_without_growing_history() {
  use crate::simulator::{CommandOutcome, MAX_INBOUND_MESSAGE_IDS};

  let (mut write, _read, _server_write, _server_read) =
    in_memory_ws_pair().await;
  let mut simulator = simulator_for_tests_with_protocol(OcppVersion::V2_1);
  simulator.incoming_message_ids = (0..MAX_INBOUND_MESSAGE_IDS - 1)
    .map(|index| format!("seen-{index}"))
    .collect();
  let last = json!([6, "last-allowed", "NotifyEvent", {}]).to_string();
  simulator
    .handle_ws_text(last.clone(), &mut write)
    .await
    .unwrap();
  simulator.handle_ws_text(last, &mut write).await.unwrap();
  assert_eq!(
    simulator.incoming_message_ids.len(),
    MAX_INBOUND_MESSAGE_IDS
  );

  let mut outcome = CommandOutcome::Continue;
  let disconnected = crate::simulator::handle_connected_ws_message(
    &mut simulator,
    Some(Ok(Message::Text(
      json!([6, "over-limit", "NotifyEvent", {}])
        .to_string()
        .into(),
    ))),
    &mut write,
    &mut outcome,
  )
  .await;
  assert!(disconnected);
  assert_eq!(
    simulator.incoming_message_ids.len(),
    MAX_INBOUND_MESSAGE_IDS
  );
  assert!(!simulator.incoming_message_ids.contains("over-limit"));
}

#[tokio::test]
async fn duplicate_inbound_call_ids_return_call_error_without_dispatch() {
  let (mut write, _read, _server_write, mut server_read) =
    in_memory_ws_pair().await;
  let mut simulator = simulator_for_tests();
  let frame = build_call(
    "duplicate-message",
    "RemoteStartTransaction",
    &json!({ "idTag": "TOKEN" }),
  );

  simulator
    .handle_ws_text(frame.clone(), &mut write)
    .await
    .expect("handle first request");

  let OcppFrame::CallResult { payload, .. } =
    read_ocpp_frame(&mut server_read).await
  else {
    panic!("expected CALLRESULT frame");
  };
  assert_eq!(payload["status"], json!(ResponseStatus::Accepted.as_str()));
  assert_eq!(simulator.queue.len(), 1);

  simulator
    .handle_ws_text(frame, &mut write)
    .await
    .expect("handle duplicate request");

  let OcppFrame::CallError { code, .. } =
    read_ocpp_frame(&mut server_read).await
  else {
    panic!("expected CALLERROR frame");
  };
  assert_eq!(code, "OccurrenceConstraintViolation");
  assert_eq!(simulator.queue.len(), 1);
}

#[tokio::test]
async fn duplicate_inbound_send_ids_are_logged_and_dropped() {
  let (mut write, read, _server_write, _server_read) =
    in_memory_ws_pair().await;
  let (mut simulator, mut ui_rx) =
    simulator_for_tests_with_protocol_and_ui(OcppVersion::V2_1);
  let frame = json!([6, "duplicate-send", "NotifyEvent", {}]).to_string();

  simulator
    .handle_ws_text(frame.clone(), &mut write)
    .await
    .expect("handle first send");
  simulator
    .handle_ws_text(frame, &mut write)
    .await
    .expect("handle duplicate send");
  drop(write);
  drop(read);

  assert_eq!(simulator.incoming_message_ids.len(), 1);
  let messages = drain_log_messages(&mut ui_rx);
  assert!(
    messages
      .iter()
      .any(|message| message.contains("Duplicate inbound OCPP messageId")),
    "duplicate SEND log missing: {messages:?}"
  );
}

#[tokio::test]
async fn trace_frames_redacts_set_variables_basic_auth_password() {
  let password = "0123456789abcdef0123456789abcdef";
  let frame = build_call(
    "secret-message",
    "SetVariables",
    &json!({
      "setVariableData": [
        set_variable_data("BasicAuthPassword", password)
      ]
    }),
  );

  let (_response, simulator, events) =
    capture_ws_text_response_with_events(OcppVersion::V2_0_1, frame).await;

  assert_eq!(
    simulator.security.basic_auth_password.as_deref(),
    Some(password)
  );
  assert_trace_redacted(&events, password);
}

#[test]
fn trace_frame_text_redacts_v1_6_transaction_id_tags() {
  let start = build_call(
    "start-message",
    "StartTransaction",
    &json!({
      "connectorId": 1,
      "idTag": "SECRET-TOKEN",
      "meterStart": 0,
      "timestamp": now_timestamp()
    }),
  );
  let stop = build_call(
    "stop-message",
    "StopTransaction",
    &json!({
      "idTag": "SECRET-TOKEN",
      "meterStop": 0,
      "timestamp": now_timestamp(),
      "transactionId": 42
    }),
  );

  for trace in [
    sanitized_trace_frame_text(&start),
    sanitized_trace_frame_text(&stop),
  ] {
    assert!(!trace.contains("SECRET-TOKEN"), "idTag appeared in {trace}");
    assert!(trace.contains("\"idTag\":\"<redacted>\""));
  }
}

#[test]
fn trace_frame_text_redacts_v2_x_id_tokens() {
  let frame = build_call(
    "auth-message",
    "Authorize",
    &json!({
      "idToken": {
        "idToken": "SECRET-TOKEN",
        "type": "ISO14443"
      }
    }),
  );

  let trace = sanitized_trace_frame_text(&frame);

  assert!(
    !trace.contains("SECRET-TOKEN"),
    "idToken appeared in {trace}"
  );
  assert!(trace.contains("\"idToken\":\"<redacted>\""));
  assert!(trace.contains("\"type\":\"ISO14443\""));
}

#[tokio::test]
async fn outbound_trace_logs_redacted_frame_but_sends_real_frame() {
  let (mut write, read, _server_write, mut server_read) =
    in_memory_ws_pair().await;
  let (mut simulator, mut ui_rx) =
    simulator_for_tests_with_protocol_and_ui(OcppVersion::V1_6);
  simulator.config.trace_frames = true;
  simulator
    .start_transaction(1, "SECRET-TOKEN".to_string(), false, None, true)
    .expect("start should enqueue");
  simulator
    .try_send_next(&mut write)
    .await
    .expect("send start");
  drop(write);
  drop(read);

  let wire_frame = read_ws_text(&mut server_read).await;
  assert!(wire_frame.contains("\"idTag\":\"SECRET-TOKEN\""));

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
      .any(|message| message.contains("\"idTag\":\"<redacted>\"")),
    "redacted idTag missing from logs: {messages:?}"
  );
}

#[tokio::test]
async fn pending_security_events_enqueue_when_queue_space_opens() {
  let (mut write, _read, _server_write, mut server_read) =
    in_memory_ws_pair().await;
  let mut simulator = simulator_for_tests();
  simulator.connected = true;
  simulator.config.outbound_queue_limit = 1;

  simulator.enqueue_heartbeat();
  simulator
    .record_security_event(SecurityEventType::InvalidFirmwareSignature, None);
  assert_eq!(simulator.queue.len(), 1);

  simulator
    .try_send_next(&mut write)
    .await
    .expect("send heartbeat");

  let OcppFrame::Call { action, .. } = read_ocpp_frame(&mut server_read).await
  else {
    panic!("expected CALL frame");
  };
  assert_eq!(action, "Heartbeat");
  assert_eq!(simulator.queue.len(), 1);
  assert_eq!(
    simulator.queue.front().map(|call| call.action.as_str()),
    Some("SecurityEventNotification")
  );
}

#[tokio::test(start_paused = true)]
async fn security_reports_drain_when_authorization_releases_its_slot() {
  for outcome in ["blocked", "error", "timeout"] {
    let (mut write, _rx, _tx, mut read) = in_memory_ws_pair().await;
    let mut station = simulator_for_tests();
    station.connected = true;
    station.config.outbound_queue_limit = 1;
    station
      .enqueue_remote_start_authorize_v1_6(1, "driver".into(), None)
      .unwrap();
    station.try_send_next(&mut write).await.unwrap();
    let _ = read_ocpp_frame(&mut read).await;
    station
      .record_security_event(SecurityEventType::InvalidFirmwareSignature, None);
    assert!(station.queue.is_empty());

    match outcome {
      "timeout" => {
        tokio::time::advance(station.config.request_timeout).await;
        station.check_pending_timeout();
      }
      "error" => station.handle_call_error("m1", "GenericError", "").unwrap(),
      _ => station
        .handle_call_result("m1", &json!({"idTagInfo":{"status":"Blocked"}}))
        .unwrap(),
    }
    assert_eq!(station.first_startable_connector(), Some(1));
    station.try_send_next(&mut write).await.unwrap();
    let OcppFrame::Call {
      action, message_id, ..
    } = read_ocpp_frame(&mut read).await
    else {
      panic!("expected notification")
    };
    assert_eq!(action, "SecurityEventNotification");

    // A protocol failure should wait for replay rather than spin.
    station
      .handle_call_error(&message_id, "GenericError", "")
      .unwrap();
    station.try_send_next(&mut write).await.unwrap();
    assert!(station.queue.is_empty());
    assert!(station.pending.is_none());
    station.handle_disconnect("reconnect");
    station.connected = true;
    station.enqueue_pending_security_event_notifications();
    assert_eq!(station.queue.len(), 1);
  }
}

#[tokio::test]
async fn failed_security_reports_cannot_retry_each_other() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let (mut write, _rx, _tx, _read) = in_memory_ws_pair().await;
    let mut station = simulator_for_tests_with_protocol(protocol);
    station.connected = true;
    station.config.outbound_queue_limit = 1;
    for kind in [
      SecurityEventType::InvalidFirmwareSignature,
      SecurityEventType::SettingSystemTime,
    ] {
      station.record_security_event(kind, None);
    }
    for id in ["m1", "m2"] {
      station.try_send_next(&mut write).await.unwrap();
      assert_eq!(station.pending.as_ref().unwrap().message_id, id);
      station.handle_call_error(id, "GenericError", "").unwrap();
    }
    station.try_send_next(&mut write).await.unwrap();
    assert!(station.queue.is_empty());
    assert!(station.pending.is_none());
    // Independent traffic can still initiate replay.
    station.enqueue_heartbeat();
    station.try_send_next(&mut write).await.unwrap();
    assert_eq!(station.queue[0].action, "SecurityEventNotification");
    station.handle_call_result("m3", &json!({})).unwrap();
    for id in ["m4", "m5"] {
      station.try_send_next(&mut write).await.unwrap();
      assert_eq!(
        station.pending.as_ref().unwrap().call.action,
        "SecurityEventNotification"
      );
      station.handle_call_result(id, &json!({})).unwrap();
    }
    assert!(station.queue.is_empty());
    assert!(station.pending.is_none());
  }
}

#[tokio::test]
async fn boot_retry_is_prioritized_when_registration_is_not_accepted() {
  let (mut write, _read, _server_write, mut server_read) =
    in_memory_ws_pair().await;
  let mut simulator = simulator_for_tests();
  simulator.connected = true;
  simulator.boot_registration_status = BootRegistrationStatus::Pending;

  simulator.enqueue_heartbeat();
  simulator
    .handle_common_command(Command::Boot, true)
    .expect("boot command");
  assert_eq!(
    simulator
      .queue
      .iter()
      .map(|call| call.action.as_str())
      .collect::<Vec<_>>(),
    vec!["Heartbeat", "BootNotification"]
  );

  simulator
    .try_send_next(&mut write)
    .await
    .expect("send boot retry");
  assert!(simulator.pending.is_some());

  let OcppFrame::Call { action, .. } = read_ocpp_frame(&mut server_read).await
  else {
    panic!("expected CALL frame");
  };
  assert_eq!(action, "BootNotification");
  assert_eq!(
    simulator.queue.front().map(|call| call.action.as_str()),
    Some("Heartbeat")
  );
}

#[tokio::test]
async fn boot_response_starts_heartbeat_from_interval() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    assert_boot_response_heartbeat_origin(protocol);
  }
}

fn assert_boot_response_heartbeat_origin(protocol: OcppVersion) {
  let mut simulator = simulator_for_tests_with_protocol(protocol);
  simulator
    .apply_call_result_context(
      &PendingContext::Boot,
      &json!({
        "status": "Accepted",
        "currentTime": now_timestamp(),
        "interval": 17
      }),
    )
    .expect("boot response should apply");

  assert_eq!(
    simulator.heartbeat.as_ref().map(|item| item.seconds),
    Some(17)
  );
  assert_eq!(
    simulator
      .configuration
      .get(&ConfigurationKey::HeartbeatInterval)
      .map(|entry| entry.value.as_str()),
    Some("17")
  );
  assert_eq!(
    simulator.configuration[&ConfigurationKey::HeartbeatInterval].origin,
    ConfigurationOrigin::Csms
  );
  simulator.stop_heartbeat();
}

#[tokio::test]
async fn ignored_boot_intervals_preserve_configuration_origin() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for (status, interval) in [
      ("Accepted", 0),
      ("Accepted", 2_147_483_648),
      ("Accepted", u64::MAX),
      ("Pending", 17),
      ("Rejected", 17),
    ] {
      let mut simulator = simulator_for_tests_with_protocol(protocol);
      let original = simulator.configuration.clone();
      simulator
        .apply_call_result_context(
          &PendingContext::Boot,
          &json!({
            "status": status,
            "currentTime": now_timestamp(),
            "interval": interval
          }),
        )
        .expect("boot response should apply");
      assert_eq!(simulator.configuration, original);
      assert!(simulator.heartbeat.is_none());
    }
  }
}

#[tokio::test]
async fn mock_csms_boot_lifecycle_updates_heartbeat() {
  let (mut write, mut read, mut server_write, mut server_read) =
    in_memory_ws_pair().await;
  let mut simulator = simulator_for_tests();
  simulator.connected = true;
  simulator
    .enqueue_boot_notification()
    .expect("boot should validate");
  assert_eq!(
    simulator
      .queue
      .iter()
      .map(|call| call.action.as_str())
      .collect::<Vec<_>>(),
    vec!["BootNotification"]
  );
  simulator
    .try_send_next(&mut write)
    .await
    .expect("send boot");
  let frame = read_ocpp_frame(&mut server_read).await;
  let OcppFrame::Call {
    message_id, action, ..
  } = frame
  else {
    panic!("expected CALL frame");
  };
  assert_eq!(action, "BootNotification");
  let response = build_call_result(
    &message_id,
    &json!({
      "status": "Accepted",
      "currentTime": now_timestamp(),
      "interval": 9
    }),
  );
  server_write
    .send(Message::Text(response.into()))
    .await
    .expect("send boot response");
  let message = read
    .next()
    .await
    .expect("boot response")
    .expect("boot response ok");
  simulator
    .handle_ws_message(message, &mut write)
    .await
    .expect("handle response");

  assert_eq!(
    simulator
      .queue
      .iter()
      .filter(|call| call.action == "StatusNotification")
      .map(|call| {
        call.payload["connectorId"].as_u64().expect("connector ID")
      })
      .collect::<Vec<_>>(),
    vec![0, 1, 2]
  );
  assert_eq!(
    simulator.heartbeat.as_ref().map(|item| item.seconds),
    Some(9)
  );
  simulator.stop_heartbeat();
}

#[tokio::test]
async fn malformed_remote_start_returns_call_error() {
  let (frame, simulator) = capture_inbound_call_response(
    OcppVersion::V1_6,
    "RemoteStartTransaction",
    json!({}),
  )
  .await;
  let OcppFrame::CallError { code, .. } = frame else {
    panic!("expected CALLERROR frame");
  };
  assert_eq!(code, "FormationViolation");
  assert!(
    simulator
      .connectors
      .values()
      .all(|connector| connector.transaction.is_none())
  );
}

#[tokio::test]
async fn remote_start_v1_6_authorizes_before_start_when_configured() {
  let (frame, simulator) = capture_inbound_call_response(
    OcppVersion::V1_6,
    "RemoteStartTransaction",
    json!({ "idTag": "TOKEN" }),
  )
  .await;

  let OcppFrame::CallResult { payload, .. } = frame else {
    panic!("expected CALLRESULT frame");
  };
  assert_eq!(payload["status"], json!(ResponseStatus::Accepted.as_str()));
  assert!(
    simulator
      .connectors
      .values()
      .all(|connector| connector.transaction.is_none())
  );
  let authorize = simulator.queue.front().expect("queued authorize");
  assert_eq!(authorize.action, "Authorize");
  assert!(matches!(
    &authorize.context,
    PendingContext::RemoteStartAuthorizeV1_6 {
      connector: 1,
      id_token,
      charging_profile,
    } if id_token == "TOKEN" && charging_profile.is_none()
  ));
}

#[tokio::test]
async fn remote_authorization_holds_its_connector_until_resolved() {
  for outcome in ["accepted", "denied", "error", "disconnect"] {
    let mut station = simulator_for_tests();
    let (mut write, _rx, _tx, mut read) = in_memory_ws_pair().await;
    station
      .enqueue_remote_start_authorize_v1_6(1, "driver".into(), None)
      .unwrap();
    for stage in ["queued", "sent"] {
      if stage == "sent" {
        station.try_send_next(&mut write).await.unwrap();
        let _ = read_ocpp_frame(&mut read).await;
      }
      assert_eq!(station.first_startable_connector(), Some(2));
      assert!(
        station
          .start_transaction(1, "local".into(), false, None, true)
          .is_err()
      );
      assert_eq!(
        station.reserve_connector(1, 12).unwrap(),
        ResponseStatus::Occupied
      );
      let frame = build_call(
        stage,
        "RemoteStartTransaction",
        &json!({
          "connectorId":1, "idTag":"other"
        }),
      );
      station.handle_ws_text(frame, &mut write).await.unwrap();
      let OcppFrame::CallResult { payload, .. } =
        read_ocpp_frame(&mut read).await
      else {
        panic!("expected remote start result")
      };
      assert_eq!(payload["status"], "Rejected");
    }
    match outcome {
      "disconnect" => station.handle_disconnect("authorization interrupted"),
      "error" => station.handle_call_error("m1", "GenericError", "").unwrap(),
      _ => {
        let status = if outcome == "accepted" {
          "Accepted"
        } else {
          "Blocked"
        };
        station
          .handle_call_result("m1", &json!({"idTagInfo":{"status":status}}))
          .unwrap();
      }
    }
    assert!(!station.remote_start_pending(1));
    if outcome == "accepted" {
      assert_eq!(station.queue.len(), 1);
      assert_eq!(station.queue[0].action, "StartTransaction");
      assert_eq!(station.queue[0].payload["idTag"], "driver");
    } else {
      assert_eq!(station.first_startable_connector(), Some(1));
    }
  }
}

#[tokio::test]
async fn remote_starts_reject_invalid_profiles_before_side_effects() {
  async fn assert_rejected(station: &mut Engine, action: &str, request: Value) {
    let (mut write, _read, _server_write, mut server_read) =
      in_memory_ws_pair().await;
    station
      .handle_incoming_call(&mut write, "start", action, request)
      .await
      .unwrap();
    let OcppFrame::CallResult { payload, .. } =
      read_ocpp_frame(&mut server_read).await
    else {
      panic!("expected CALLRESULT frame");
    };
    assert_eq!(payload, json!({"status": "Rejected"}));
    assert_no_charging_profiles(station);
  }

  for profile in [
    json!({"chargingSchedulePeriod": [{"limit": "NaN"}]}),
    json!({"chargingProfilePurpose": "TxDefaultProfile",
      "chargingSchedulePeriod": [{"limit": 0}]}),
    json!({"chargingProfilePurpose": "TxProfile", "transactionId": 1,
      "chargingSchedulePeriod": [{"limit": 0}]}),
  ] {
    for authorize in ["true", "false"] {
      let mut station = simulator_for_tests();
      assert_eq!(
        station.set_configuration_value(
          ConfigurationKey::AuthorizeRemoteTxRequests,
          authorize,
          ConfigurationOrigin::Local,
        ),
        ResponseStatus::Accepted
      );
      let request = json!({
        "idTag": "REMOTE", "connectorId": 1, "chargingProfile": profile
      });
      assert_rejected(&mut station, "RemoteStartTransaction", request).await;
      assert!(station.queue.is_empty());
      assert!(station.connectors[&1].transaction.is_none());
    }
    for protocol in v2_x_protocols() {
      let mut station = simulator_for_tests_with_protocol(protocol);
      let request = json!({
        "evseId": 1, "remoteStartId": 12,
        "idToken": {"idToken": "REMOTE", "type": "Central"},
        "chargingProfile": profile
      });
      let action = "RequestStartTransaction";
      assert_rejected(&mut station, action, request.clone()).await;
      assert!(station.queue.is_empty());
      assert!(station.connectors[&1].transaction.is_none());

      station
        .start_transaction(1, "LOCAL".into(), false, None, true)
        .unwrap();
      let original = station.queue[0].payload.clone();
      assert_rejected(&mut station, action, request).await;
      assert_eq!(station.queue.len(), 1);
      assert_eq!(station.queue[0].payload, original);
      let tx = station.connectors[&1].transaction.as_ref().unwrap();
      assert_eq!(tx.id_token, "LOCAL");
      assert_eq!(tx.remote_start_id, None);
      assert_eq!(tx.seq_no, 1);
    }
  }
}

#[tokio::test]
async fn remote_start_v1_6_rejects_invalid_profile_before_authorize() {
  let profile = json!({
    "chargingProfileId": 1,
    "chargingProfilePurpose": "TxProfile",
    "chargingProfileKind": "Absolute",
    "chargingSchedule": {
      "chargingRateUnit": "A",
      "chargingSchedulePeriod": [{ "startPeriod": 0 }]
    }
  });
  let (frame, simulator) = capture_inbound_call_response(
    OcppVersion::V1_6,
    "RemoteStartTransaction",
    json!({
      "idTag": "TOKEN",
      "chargingProfile": profile
    }),
  )
  .await;

  let OcppFrame::CallResult { payload, .. } = frame else {
    panic!("expected CALLRESULT frame");
  };
  assert_eq!(payload["status"], json!(ResponseStatus::Rejected.as_str()));
  assert!(simulator.queue.is_empty());
  assert_no_charging_profiles(&simulator);
  assert!(
    simulator
      .connectors
      .values()
      .all(|connector| connector.transaction.is_none())
  );
}

#[tokio::test]
async fn remote_start_v1_6_rejects_invalid_profile_before_immediate_start() {
  let profile = json!({
    "chargingProfileId": 1,
    "chargingProfilePurpose": "TxProfile",
    "chargingProfileKind": "Absolute",
    "chargingSchedule": {
      "chargingRateUnit": "A",
      "chargingSchedulePeriod": [{ "startPeriod": 0 }]
    }
  });
  let (mut write, _read, _server_write, mut server_read) =
    in_memory_ws_pair().await;
  let mut simulator = simulator_for_tests();
  assert_eq!(
    simulator.set_configuration_value(
      ConfigurationKey::AuthorizeRemoteTxRequests,
      "false",
      ConfigurationOrigin::Local,
    ),
    ResponseStatus::Accepted
  );

  simulator
    .handle_incoming_call(
      &mut write,
      "test-message",
      "RemoteStartTransaction",
      json!({
        "idTag": "TOKEN",
        "chargingProfile": profile
      }),
    )
    .await
    .expect("handle remote start");

  let OcppFrame::CallResult { payload, .. } =
    read_ocpp_frame(&mut server_read).await
  else {
    panic!("expected CALLRESULT frame");
  };
  assert_eq!(payload["status"], json!(ResponseStatus::Rejected.as_str()));
  assert!(simulator.queue.is_empty());
  assert_no_charging_profiles(&simulator);
  assert!(
    simulator
      .connectors
      .values()
      .all(|connector| connector.transaction.is_none())
  );
}

#[tokio::test]
async fn remote_start_stop_v1_6_rejected_until_boot_accepted() {
  let (mut write, _read, _server_write, mut server_read) =
    in_memory_ws_pair().await;
  let mut simulator = simulator_for_tests();
  simulator.boot_registration_status = BootRegistrationStatus::Pending;

  simulator
    .handle_incoming_call(
      &mut write,
      "start-before-boot",
      "RemoteStartTransaction",
      json!({ "connectorId": 1, "idTag": "TOKEN" }),
    )
    .await
    .expect("handle remote start");

  let OcppFrame::CallResult { payload, .. } =
    read_ocpp_frame(&mut server_read).await
  else {
    panic!("expected CALLRESULT frame");
  };
  assert_eq!(payload["status"], json!(ResponseStatus::Rejected.as_str()));
  assert!(
    simulator
      .connectors
      .values()
      .all(|connector| connector.transaction.is_none())
  );
  assert!(simulator.queue.is_empty());

  simulator
    .start_transaction(1, "TOKEN".to_string(), false, None, false)
    .expect("local transaction");

  simulator
    .handle_incoming_call(
      &mut write,
      "stop-before-boot",
      "RemoteStopTransaction",
      json!({ "transactionId": 1 }),
    )
    .await
    .expect("handle remote stop");

  let OcppFrame::CallResult { payload, .. } =
    read_ocpp_frame(&mut server_read).await
  else {
    panic!("expected CALLRESULT frame");
  };
  assert_eq!(payload["status"], json!(ResponseStatus::Rejected.as_str()));
  assert!(
    simulator
      .connectors
      .get(&1)
      .and_then(|state| state.transaction.as_ref())
      .is_some()
  );
  assert!(simulator.queue.is_empty());
}

#[tokio::test]
async fn remote_start_v1_6_rejects_unstartable_connectors() {
  for connector_id in [0, 999] {
    let (frame, simulator) = capture_inbound_call_response(
      OcppVersion::V1_6,
      "RemoteStartTransaction",
      json!({
        "connectorId": connector_id,
        "idTag": "TOKEN"
      }),
    )
    .await;

    let OcppFrame::CallResult { payload, .. } = frame else {
      panic!("expected CALLRESULT frame");
    };
    assert_eq!(payload["status"], json!(ResponseStatus::Rejected.as_str()));
    assert!(simulator.queue.is_empty());
    assert!(
      simulator
        .connectors
        .values()
        .all(|connector| connector.transaction.is_none())
    );
  }
}

#[tokio::test]
async fn remote_start_v1_6_applies_charging_profile_after_authorize() {
  let profile = json!({
    "chargingProfileId": 1,
    "chargingProfilePurpose": "TxProfile",
    "chargingProfileKind": "Absolute",
    "chargingSchedule": {
      "chargingRateUnit": "A",
      "chargingSchedulePeriod": [
        { "startPeriod": 0, "limit": 0 }
      ]
    }
  });
  let (frame, mut simulator) = capture_inbound_call_response(
    OcppVersion::V1_6,
    "RemoteStartTransaction",
    json!({
      "idTag": "TOKEN",
      "chargingProfile": profile.clone()
    }),
  )
  .await;

  let OcppFrame::CallResult { payload, .. } = frame else {
    panic!("expected CALLRESULT frame");
  };
  assert_eq!(payload["status"], json!(ResponseStatus::Accepted.as_str()));
  let authorize = simulator.queue.pop_front().expect("queued authorize");
  assert!(matches!(
    &authorize.context,
    PendingContext::RemoteStartAuthorizeV1_6 {
      connector: 1,
      id_token,
      charging_profile: Some(queued_profile),
    } if id_token == "TOKEN" && queued_profile.target == 1
       && queued_profile.id == Some(1)
       && queued_profile.matches_criteria(OcppVersion::V1_6, Some("TxProfile"), Some(0))
  ));

  simulator
    .apply_call_result_context(
      &authorize.context,
      &json!({
        "idTagInfo": { "status": "Accepted" }
      }),
    )
    .expect("remote-start authorization should apply");

  let stored = simulator.connector_profile(1).unwrap();
  assert_eq!(stored.target, 1);
  assert!(stored.matches_criteria(
    OcppVersion::V1_6,
    Some("TxProfile"),
    Some(0)
  ));
  assert_eq!(stored.id, Some(1));
  assert_eq!(stored.limit, 0.0);
  assert_eq!(
    simulator
      .connectors
      .get(&1)
      .map(|item| item.status().as_str()),
    Some("SuspendedEVSE")
  );
  let start = simulator.queue.pop_front().unwrap();
  assert_eq!(start.action, "StartTransaction");
  assert!(simulator.queue.is_empty());
  simulator
    .apply_call_result_context(
      &start.context,
      &json!({"transactionId":42,"idTagInfo":{"status":"Accepted"}}),
    )
    .unwrap();
  assert_eq!(simulator.queue.len(), 1);
  let status_payload = queued_payload(&simulator, "StatusNotification");
  assert_eq!(status_payload["status"], json!("SuspendedEVSE"));
}

#[tokio::test]
async fn malformed_request_start_v2_x_returns_call_error() {
  let malformed_payloads = [
    json!({
      "idToken": {
        "idToken": "TOKEN",
        "type": "Central"
      }
    }),
    json!({
      "remoteStartId": 11,
      "idToken": {
        "idToken": "TOKEN"
      }
    }),
    json!({
      "remoteStartId": 11,
      "idToken": {
        "type": "Central"
      }
    }),
    json!({
      "remoteStartId": 11,
      "idToken": {
        "idToken": "TOKEN",
        "type": "Central"
      },
      "evseId": "bad"
    }),
  ];

  for protocol in v2_x_protocols() {
    for payload in malformed_payloads.clone() {
      let (frame, simulator) = capture_inbound_call_response(
        protocol,
        "RequestStartTransaction",
        payload,
      )
      .await;
      let OcppFrame::CallError { code, .. } = frame else {
        panic!("expected CALLERROR frame");
      };
      assert_eq!(code, format_violation_code(protocol));
      assert!(
        simulator
          .connectors
          .values()
          .all(|connector| connector.transaction.is_none())
      );
    }
  }
}

#[tokio::test]
async fn request_start_stop_v2_x_rejected_until_boot_accepted() {
  for protocol in v2_x_protocols() {
    let (mut write, _read, _server_write, mut server_read) =
      in_memory_ws_pair().await;
    let mut simulator = simulator_for_tests_with_protocol(protocol);
    simulator.boot_registration_status = BootRegistrationStatus::Pending;

    simulator
      .handle_incoming_call(
        &mut write,
        "start-before-boot",
        "RequestStartTransaction",
        json!({
          "remoteStartId": 12,
          "idToken": {
            "idToken": "TOKEN",
            "type": "Central"
          },
          "evseId": 1
        }),
      )
      .await
      .expect("handle request start");

    let OcppFrame::CallResult { payload, .. } =
      read_ocpp_frame(&mut server_read).await
    else {
      panic!("expected CALLRESULT frame");
    };
    assert_eq!(payload["status"], json!(ResponseStatus::Rejected.as_str()));
    assert!(
      simulator
        .connectors
        .values()
        .all(|connector| connector.transaction.is_none())
    );

    simulator
      .start_transaction(1, "TOKEN".to_string(), false, None, false)
      .expect("local transaction");
    let transaction_id = simulator
      .active_transaction_uid(1)
      .expect("active transaction uid");

    simulator
      .handle_incoming_call(
        &mut write,
        "stop-before-boot",
        "RequestStopTransaction",
        json!({ "transactionId": transaction_id }),
      )
      .await
      .expect("handle request stop");

    let OcppFrame::CallResult { payload, .. } =
      read_ocpp_frame(&mut server_read).await
    else {
      panic!("expected CALLRESULT frame");
    };
    assert_eq!(payload["status"], json!(ResponseStatus::Rejected.as_str()));
    assert!(
      simulator
        .connectors
        .get(&1)
        .and_then(|state| state.transaction.as_ref())
        .is_some()
    );
  }
}

#[tokio::test]
async fn request_start_v2_x_applies_charging_profile() {
  for protocol in v2_x_protocols() {
    let profile = json!({
      "id": 1,
      "stackLevel": 0,
      "chargingProfilePurpose": "TxProfile",
      "chargingProfileKind": "Absolute",
      "chargingSchedule": [
        {
          "id": 1,
          "startSchedule": now_timestamp(),
          "chargingRateUnit": "A",
          "chargingSchedulePeriod": [
            { "startPeriod": 0, "limit": 0 }
          ]
        }
      ]
    });
    let (frame, mut simulator) = capture_inbound_call_response(
      protocol,
      "RequestStartTransaction",
      json!({
        "remoteStartId": 12,
        "idToken": {
          "idToken": "TOKEN",
          "type": "Central"
        },
        "evseId": 1,
        "chargingProfile": profile.clone()
      }),
    )
    .await;

    let OcppFrame::CallResult { payload, .. } = frame else {
      panic!("expected CALLRESULT frame");
    };
    assert_eq!(payload["status"], json!(ResponseStatus::Accepted.as_str()));
    let stored = simulator.connector_profile(1).unwrap();
    assert_eq!(stored.target, 1);
    assert!(stored.matches_criteria(protocol, Some("TxProfile"), Some(0)));
    assert_eq!(stored.limit, 0.0);
    assert_eq!(
      simulator
        .connectors
        .get(&1)
        .map(|item| item.status().as_str()),
      Some("SuspendedEVSE")
    );
    let start = simulator.queue.pop_front().unwrap();
    assert_eq!(start.action, "TransactionEvent");
    assert!(simulator.queue.is_empty());
    simulator
      .apply_call_result_context(
        &start.context,
        &json!({"idTokenInfo":{"status":"Accepted"}}),
      )
      .unwrap();
    assert_eq!(simulator.queue.len(), 1);
    let status_payload = queued_payload(&simulator, "StatusNotification");
    assert_eq!(status_payload["connectorStatus"], json!("Occupied"));
  }
}

#[tokio::test]
async fn request_start_v2_x_rejects_invalid_profile_before_start() {
  for protocol in v2_x_protocols() {
    let profile = json!({
      "id": 1,
      "stackLevel": 0,
      "chargingProfilePurpose": "TxProfile",
      "chargingProfileKind": "Absolute",
      "chargingSchedule": [
        {
          "id": 1,
          "chargingRateUnit": "A",
          "chargingSchedulePeriod": [{ "startPeriod": 0 }]
        }
      ]
    });
    let (frame, simulator) = capture_inbound_call_response(
      protocol,
      "RequestStartTransaction",
      json!({
        "remoteStartId": 12,
        "idToken": {
          "idToken": "TOKEN",
          "type": "Central"
        },
        "evseId": 1,
        "chargingProfile": profile
      }),
    )
    .await;

    let OcppFrame::CallResult { payload, .. } = frame else {
      panic!("expected CALLRESULT frame");
    };
    assert_eq!(payload["status"], json!(ResponseStatus::Rejected.as_str()));
    assert!(simulator.queue.is_empty());
    assert_no_charging_profiles(&simulator);
    assert!(
      simulator
        .connectors
        .values()
        .all(|connector| connector.transaction.is_none())
    );
  }
}

#[tokio::test]
async fn offline_v2_x_transaction_stays_local_after_connecting() {
  for protocol in v2_x_protocols() {
    let mut simulator = simulator_for_tests_with_protocol(protocol);
    simulator
      .start_transaction(1, "TOKEN".into(), false, None, false)
      .unwrap();
    let id = simulator.active_transaction_uid(1).unwrap();
    assert!(simulator.queue.is_empty());
    simulator.connected = true;

    let (mut write, _read, _server_write, mut server_read) =
      in_memory_ws_pair().await;
    for (action, request) in [
      ("RequestStopTransaction", json!({ "transactionId": id })),
      (
        "RequestStartTransaction",
        json!({
          "evseId": 1, "remoteStartId": 12,
          "idToken": { "idToken": "REMOTE", "type": "Central" }
        }),
      ),
      (
        "TriggerMessage",
        json!({
          "requestedMessage": "TransactionEvent", "evse": { "id": 1 }
        }),
      ),
    ] {
      simulator
        .handle_incoming_call(&mut write, action, action, request)
        .await
        .unwrap();
      let OcppFrame::CallResult { payload, .. } =
        read_ocpp_frame(&mut server_read).await
      else {
        panic!("expected a response to {action}");
      };
      assert_eq!(payload, json!({ "status": "Rejected" }));
    }
    let tx = simulator.connectors[&1].transaction.as_ref().unwrap();
    assert_eq!(tx.seq_no, 0);
    assert_eq!(tx.id_token, "TOKEN");
    assert_eq!(tx.remote_start_id, None);
    simulator
      .send_meter_value(1, Measurand::EnergyActiveImportRegister, true)
      .unwrap();
    let report = simulator.queue.pop_front().unwrap();
    assert_eq!(report.action, "MeterValues");
    assert_eq!(report.payload["evseId"], 1);
    assert!(report.payload.get("transactionInfo").is_none());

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
  }
}

#[tokio::test]
async fn request_start_v2_x_reuses_the_queued_start_snapshot() {
  for protocol in v2_x_protocols() {
    let (mut write, _read, _server_write, mut server_read) =
      in_memory_ws_pair().await;
    let mut simulator = simulator_for_tests_with_protocol(protocol);
    simulator
      .start_transaction(1, "TOKEN".to_string(), false, None, true)
      .expect("start transaction");
    let transaction_id = simulator
      .active_transaction_uid(1)
      .expect("active transaction uid");
    let original = simulator.queue[0].payload.clone();
    simulator
      .set_meter_value(1, MeterReading::energy(1200))
      .unwrap();
    simulator.config.outbound_queue_limit = 1;

    simulator
      .handle_incoming_call(
        &mut write,
        "duplicate-start",
        "RequestStartTransaction",
        json!({
          "remoteStartId": 12,
          "idToken": {
            "idToken": "REMOTE-TOKEN",
            "type": "ISO14443"
          },
          "evseId": 1
        }),
      )
      .await
      .expect("handle request start");

    let OcppFrame::CallResult { payload, .. } =
      read_ocpp_frame(&mut server_read).await
    else {
      panic!("expected CALLRESULT frame");
    };
    assert_eq!(payload["status"], json!(ResponseStatus::Accepted.as_str()));
    assert_eq!(payload["transactionId"], json!(transaction_id));
    assert_eq!(simulator.queue.len(), 1);
    let event = &simulator.queue[0].payload;
    assert_eq!(event["eventType"], "Started");
    assert_eq!(event["timestamp"], original["timestamp"]);
    assert_eq!(event["meterValue"], original["meterValue"]);
    assert_eq!(event["seqNo"], original["seqNo"]);
    assert_eq!(event["triggerReason"], "RemoteStart");
    assert_eq!(event["transactionInfo"]["transactionId"], transaction_id);
    assert_eq!(event["transactionInfo"]["remoteStartId"], 12);
    assert_eq!(event["idToken"]["idToken"], "REMOTE-TOKEN");
    assert_eq!(event["idToken"]["type"], "ISO14443");
    let tx = simulator.connectors[&1].transaction.as_ref().unwrap();
    assert_eq!(tx.seq_no, 1);
    assert_eq!(tx.id_token, "REMOTE-TOKEN");
    assert_eq!(tx.id_token_type, "ISO14443");
    assert_eq!(tx.remote_start_id, Some(12));
    assert_schema_valid(
      &schema_path(v2_x_schema_dir(protocol), "TransactionEventRequest.json"),
      event,
    );
  }
}

#[tokio::test]
async fn request_start_v2_x_rejects_faulted_or_unavailable_active_evse() {
  for protocol in v2_x_protocols() {
    for status in [ConnectorStatus::Faulted, ConnectorStatus::Unavailable] {
      let (mut write, _read, _server_write, mut server_read) =
        in_memory_ws_pair().await;
      let mut simulator = simulator_for_tests_with_protocol(protocol);
      simulator
        .start_transaction(1, "LOCAL".into(), false, None, true)
        .unwrap();
      simulator.try_send_next(&mut write).await.unwrap();
      let _ = read_ocpp_frame(&mut server_read).await;
      simulator
        .set_connector_status(1, status.as_str(), false)
        .unwrap();

      simulator
        .handle_incoming_call(
          &mut write,
          "remote-start",
          "RequestStartTransaction",
          json!({
            "evseId": 1, "remoteStartId": 12,
            "idToken": {"idToken": "REMOTE", "type": "ISO14443"}
          }),
        )
        .await
        .unwrap();
      let OcppFrame::CallResult { payload, .. } =
        read_ocpp_frame(&mut server_read).await
      else {
        panic!("expected CALLRESULT frame");
      };
      assert_eq!(payload, json!({"status": "Rejected"}));
      let state = &simulator.connectors[&1];
      assert_eq!(state.status(), status);
      let tx = state.transaction.as_ref().unwrap();
      assert_eq!(tx.id_token, "LOCAL");
      assert_eq!(tx.id_token_type, "Central");
      assert_eq!(tx.remote_start_id, None);
      assert!(simulator.queue.is_empty());
    }
  }
}

#[tokio::test]
async fn request_start_v2_x_rejects_authorized_active_evse() {
  for protocol in v2_x_protocols() {
    let (mut write, _read, _server_write, mut server_read) =
      in_memory_ws_pair().await;
    let mut simulator = simulator_for_tests_with_protocol(protocol);
    simulator
      .start_transaction(1, "TOKEN".to_string(), false, None, true)
      .expect("start transaction");
    let context = simulator
      .queue
      .iter()
      .find(|call| {
        matches!(
          &call.context,
          PendingContext::TxEvent {
            event_type: TxEventType::Started,
            ..
          }
        )
      })
      .map(|call| call.context.clone())
      .expect("queued started event");
    simulator
      .apply_call_result_context(
        &context,
        &json!({
          "idTokenInfo": { "status": "Accepted" }
        }),
      )
      .expect("apply transaction event response");
    simulator.queue.clear();

    simulator
      .handle_incoming_call(
        &mut write,
        "duplicate-start",
        "RequestStartTransaction",
        json!({
          "remoteStartId": 13,
          "idToken": {
            "idToken": "TOKEN",
            "type": "Central"
          },
          "evseId": 1
        }),
      )
      .await
      .expect("handle request start");

    let OcppFrame::CallResult { payload, .. } =
      read_ocpp_frame(&mut server_read).await
    else {
      panic!("expected CALLRESULT frame");
    };
    assert_eq!(payload["status"], json!(ResponseStatus::Rejected.as_str()));
    assert!(payload.get("transactionId").is_none());
    assert!(simulator.queue.is_empty());
  }
}

#[tokio::test]
async fn malformed_request_stop_v2_x_returns_call_error() {
  for protocol in v2_x_protocols() {
    let (frame, simulator) = capture_inbound_call_response(
      protocol,
      "RequestStopTransaction",
      json!({}),
    )
    .await;

    let OcppFrame::CallError { code, .. } = frame else {
      panic!("expected CALLERROR frame");
    };
    assert_eq!(code, format_violation_code(protocol));
    assert!(
      simulator
        .connectors
        .values()
        .all(|connector| connector.transaction.is_none())
    );
  }
}

#[tokio::test]
async fn malformed_supported_requests_return_format_violation_code() {
  let mut cases = vec![
    (
      OcppVersion::V1_6,
      "ReserveNow",
      json!({ "reservationId": 1 }),
    ),
    (OcppVersion::V1_6, "UnlockConnector", json!({})),
    (
      OcppVersion::V1_6,
      "ChangeConfiguration",
      json!({ "key": "MeterValueSampleInterval" }),
    ),
    (
      OcppVersion::V1_6,
      "ChangeAvailability",
      json!({ "type": "Inoperative" }),
    ),
    (
      OcppVersion::V1_6,
      "SetChargingProfile",
      json!({ "csChargingProfiles": {} }),
    ),
    (
      OcppVersion::V1_6,
      "GetCompositeSchedule",
      json!({ "connectorId": 1 }),
    ),
    (OcppVersion::V1_6, "TriggerMessage", json!({})),
  ];

  for protocol in v2_x_protocols() {
    cases.extend([
      (protocol, "UnlockConnector", json!({ "evseId": 1 })),
      (
        protocol,
        "SetChargingProfile",
        json!({ "chargingProfile": {} }),
      ),
      (protocol, "GetCompositeSchedule", json!({ "evseId": 1 })),
      (protocol, "TriggerMessage", json!({})),
    ]);
  }

  for (protocol, action, payload) in cases {
    let (frame, simulator) =
      capture_inbound_call_response(protocol, action, payload).await;
    let OcppFrame::CallError { code, .. } = frame else {
      panic!("expected CALLERROR frame for {action}");
    };
    assert_eq!(code, format_violation_code(protocol));
    assert!(
      simulator
        .connectors
        .values()
        .all(|connector| connector.transaction.is_none())
    );
  }
}

#[tokio::test]
async fn v2_x_unlock_rejects_unsupported_connector_id() {
  let cases = [
    (OcppVersion::V2_0_1, 0),
    (OcppVersion::V2_0_1, 2),
    (OcppVersion::V2_1, 2),
  ];

  for (protocol, connector_id) in cases {
    let (frame, simulator) = capture_inbound_call_response(
      protocol,
      "UnlockConnector",
      json!({
        "evseId": 1,
        "connectorId": connector_id,
      }),
    )
    .await;

    let OcppFrame::CallResult { payload, .. } = frame else {
      panic!("expected CALLRESULT frame");
    };
    assert_eq!(
      payload["status"],
      json!(ResponseStatus::UnknownConnector.as_str())
    );
    assert!(simulator.queue.is_empty());
  }
}

#[tokio::test]
async fn unsupported_actions_return_protocol_call_errors() {
  let cases = [
    (OcppVersion::V2_0_1, "GetBaseReport", "NotSupported"),
    (OcppVersion::V2_1, "BatterySwap", "NotSupported"),
    (OcppVersion::V1_6, "TotallyUnknown", "NotImplemented"),
    (OcppVersion::V2_0_1, "TotallyUnknown", "NotImplemented"),
  ];

  for (protocol, action, expected_code) in cases {
    let (frame, _) =
      capture_inbound_call_response(protocol, action, json!({})).await;
    let OcppFrame::CallError { code, .. } = frame else {
      panic!("expected CALLERROR frame for {action}");
    };
    assert_eq!(code, expected_code);
  }
}

#[tokio::test]
async fn long_unknown_actions_respect_the_error_description_limit() {
  let action = "a".repeat(256);
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let (frame, _) =
      capture_inbound_call_response(protocol, &action, json!({})).await;
    let OcppFrame::CallError {
      code, description, ..
    } = frame
    else {
      panic!("expected CALLERROR frame");
    };
    assert_eq!(code, "NotImplemented");
    if protocol == OcppVersion::V1_6 {
      assert!(description.contains(&action));
    } else {
      assert!(description.chars().count() <= 255);
    }
  }
}

#[tokio::test]
async fn v1_6_update_firmware_returns_not_supported_for_whitepaper() {
  let (frame, simulator) = capture_inbound_call_response(
    OcppVersion::V1_6,
    "UpdateFirmware",
    json!({
      "location": "https://csms.example/firmware.bin",
      "retrieveDate": now_timestamp()
    }),
  )
  .await;

  let OcppFrame::CallError {
    code, description, ..
  } = frame
  else {
    panic!("expected CALLERROR frame");
  };
  assert_eq!(code, "NotSupported");
  assert!(description.contains("SignedUpdateFirmware"));
  assert!(simulator.queue.is_empty());
}

#[tokio::test]
async fn variable_scope_is_checked_for_each_read_and_write() {
  for protocol in v2_x_protocols() {
    for strict in [false, true] {
      let (mut write, _read, _server_write, mut server_read) =
        in_memory_ws_pair().await;
      let mut station = simulator_for_tests_with_protocol(protocol);
      station.config.strict = strict;
      station.connected = true;
      let mut entries = vec![set_variable_data("HeartbeatInterval", "17"); 8];
      entries[0]["component"]["evse"] = json!({"id":9});
      entries[0]["component"]["evse"]["customData"] =
        json!({"vendorId":"test", "extension":true});
      entries[1]["component"]["evse"] = json!({"id":1, "connectorId":1});
      entries[2]["component"]["instance"] = json!("other");
      entries[3]["variable"]["instance"] = json!("other");
      entries[4] = set_variable_data("BasicAuthPassword", "0123456789abcdef");
      entries[4]["component"] =
        json!({"name":"SecurityCtrlr", "evse":{"id":0}});
      entries[5] = set_variable_data("meterValueSampleInterval", "37");
      entries[5]["component"]["name"] = json!("securityCTRL");
      entries[5]["component"]["instance"] = json!("");
      entries[5]["variable"]["instance"] = json!("");
      entries[6]["component"]["name"] = json!("Charging-Station");
      entries[7]["variable"]["name"] = json!("Heartbeat-Interval");
      let previous =
        station.configuration[&ConfigurationKey::HeartbeatInterval].clone();

      for (action, data, result) in [
        ("SetVariables", "setVariableData", "setVariableResult"),
        ("GetVariables", "getVariableData", "getVariableResult"),
      ] {
        station
          .handle_incoming_call(
            &mut write,
            action,
            action,
            json!({(data):entries}),
          )
          .await
          .unwrap();
        let OcppFrame::CallResult { payload, .. } =
          read_ocpp_frame(&mut server_read).await
        else {
          panic!("expected {action} results");
        };
        assert_schema_valid(
          &schema_path(
            v2_x_schema_dir(protocol),
            &format!("{action}Response.json"),
          ),
          &payload,
        );
        let results = payload[result].as_array().unwrap();
        assert_eq!(results.len(), entries.len());
        for (i, entry) in entries.iter_mut().enumerate() {
          let expected = match i {
            3 | 7 => "UnknownVariable",
            5 => "Accepted",
            _ => "UnknownComponent",
          };
          assert_eq!(results[i]["attributeStatus"], expected);
          assert_eq!(results[i]["component"], entry["component"]);
          assert_eq!(results[i]["variable"], entry["variable"]);
          if i == 5 && action == "GetVariables" {
            assert_eq!(results[i]["attributeValue"], "37");
          } else {
            assert!(results[i].get("attributeValue").is_none());
          }
          entry.as_object_mut().unwrap().remove("attributeValue");
        }
      }
      assert_eq!(
        station.configuration[&ConfigurationKey::HeartbeatInterval],
        previous
      );
      assert!(station.security.basic_auth_password.is_none());
      assert!(station.security.pending_reconnect.is_none());
      assert!(station.security.events.is_empty());
    }
  }
}

#[tokio::test]
async fn malformed_set_variables_batch_has_no_side_effects() {
  for protocol in v2_x_protocols() {
    for malformed in [
      json!({}),
      json!({
        "component":{"name":"ChargingStation", "instance":"x".repeat(51)},
        "variable":{"name":"HeartbeatInterval"}, "attributeValue":"5"
      }),
      json!({
        "component":{"name":"ChargingStation"}, "attributeType":"Other",
        "variable":{"name":"HeartbeatInterval"}, "attributeValue":"5"
      }),
      json!({
        "component":{"name":"ChargingStation"},
        "variable":{"name":"HeartbeatInterval","evse":{"id":1}},
        "attributeValue":"5"
      }),
      json!({
        "component":{"name":"ChargingStation",
          "evse":{"id":1,"customData":{"vendorId":"x".repeat(256)}}},
        "variable":{"name":"HeartbeatInterval"}, "attributeValue":"5"
      }),
      json!({
        "component":{"name":"ChargingStation", "evse":{}},
        "variable":{"name":"HeartbeatInterval"}, "attributeValue":"5"
      }),
      json!({
        "component":{
          "name":"ChargingStation", "evse":{"id":1, "connectorId":"1"}
        },
        "variable":{"name":"HeartbeatInterval"}, "attributeValue":"5"
      }),
      json!({
        "component":{"name":"ChargingStation", "instance":1},
        "variable":{"name":"HeartbeatInterval"}, "attributeValue":"5"
      }),
      json!({
        "component":{"name":"ChargingStation"},
        "variable":{"name":"HeartbeatInterval", "instance":null},
        "attributeValue":"5"
      }),
      json!({
        "component": { "name": "ChargingStation" },
        "variable": { "name": "HeartbeatInterval" },
        "attributeValue": 5,
      }),
      json!({
        "component": { "name": 1 },
        "variable": { "name": "HeartbeatInterval" },
        "attributeValue": "5",
      }),
      json!({
        "component": { "name": "ChargingStation" },
        "variable": {},
        "attributeValue": "5",
      }),
    ] {
      let (mut write, _read, _server_write, mut server_read) =
        in_memory_ws_pair().await;
      let mut simulator = simulator_for_tests_with_protocol(protocol);
      simulator.connected = true;
      simulator.start_heartbeat(10);
      let previous = simulator.configuration
        [&ConfigurationKey::HeartbeatInterval]
        .value
        .clone();
      simulator
        .handle_incoming_call(
          &mut write,
          "malformed-batch",
          "SetVariables",
          json!({ "setVariableData": [
          set_variable_data("BasicAuthPassword", "0123456789abcdef"),
          set_variable_data("HeartbeatInterval", "20"),
          malformed,
        ] }),
        )
        .await
        .unwrap();
      let OcppFrame::CallError { code, .. } =
        read_ocpp_frame(&mut server_read).await
      else {
        panic!("expected CALLERROR frame");
      };
      assert_eq!(code, "FormatViolation");
      assert!(simulator.security.basic_auth_password.is_none());
      assert!(simulator.security.pending_reconnect.is_none());
      assert!(simulator.security.events.is_empty());
      assert!(simulator.queue.is_empty());
      assert_eq!(simulator.heartbeat.as_ref().unwrap().seconds, 10);
      assert_eq!(
        simulator.configuration[&ConfigurationKey::HeartbeatInterval].value,
        previous
      );
      simulator.stop_heartbeat();
    }
  }
}

#[tokio::test]
async fn strict_validation_redacts_invalid_request_credentials() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for secret in ["0123456789abcdef".to_string(), "1".repeat(2_501)] {
      let value = if secret.len() == 2_501 {
        json!(secret)
      } else {
        json!([secret])
      };
      let (action, payload) = if protocol == OcppVersion::V1_6 {
        (
          "ChangeConfiguration",
          json!({
            "key": "AuthorizationKey",
            "value": value,
          }),
        )
      } else {
        (
          "SetVariables",
          json!({
            "setVariableData": [{
              "component": { "name": "SecurityCtrlr" },
              "variable": { "name": "BasicAuthPassword" },
              "attributeValue": value,
            }]
          }),
        )
      };
      let (frame, simulator, events) =
        capture_inbound_call_response_with_events(
          protocol, true, action, payload,
        )
        .await;
      let OcppFrame::CallError { description, .. } = frame else {
        panic!("expected CALLERROR frame");
      };
      assert!(!description.contains(&secret));
      assert!(description.contains("<redacted>"));
      assert_trace_redacted(&events, &secret);
      assert!(simulator.security.basic_auth_password.is_none());
    }
  }
}

#[tokio::test]
async fn strict_validation_redacts_invalid_response_credentials() {
  let secret = "0123456789abcdef";
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let (mut write, _read, _server_write, mut server_read) =
      in_memory_ws_pair().await;
    let (mut simulator, mut ui_rx) =
      simulator_for_tests_with_protocol_and_ui(protocol);
    simulator.config.strict = true;
    simulator.enqueue_authorize("TOKEN".to_string()).unwrap();
    simulator.try_send_next(&mut write).await.unwrap();
    let OcppFrame::Call { message_id, .. } =
      read_ocpp_frame(&mut server_read).await
    else {
      panic!("expected CALL frame");
    };
    let info_key = if protocol == OcppVersion::V1_6 {
      "idTagInfo"
    } else {
      "idTokenInfo"
    };
    simulator
      .handle_ws_text(
        build_call_result(
          &message_id,
          &json!({
            info_key: { "status": [secret] }
          }),
        ),
        &mut write,
      )
      .await
      .unwrap();
    if protocol == OcppVersion::V2_1 {
      let OcppFrame::CallResultError { description, .. } =
        read_ocpp_frame(&mut server_read).await
      else {
        panic!("expected CALLRESULTERROR frame");
      };
      assert!(!description.contains(secret));
      assert!(description.contains("<redacted>"));
    }
    let messages = drain_log_messages(&mut ui_rx).join("\n");
    assert!(!messages.contains(secret));
    assert!(messages.contains("<redacted>"));
    assert!(simulator.pending.is_none());
  }
}

#[tokio::test]
async fn strict_mode_rejects_schema_invalid_v1_6_requests() {
  let (frame, simulator) = capture_inbound_call_response_with_strict(
    OcppVersion::V1_6,
    true,
    "DataTransfer",
    json!({
      "vendorId": "ocppsim",
      "data": { "not": "a string" }
    }),
  )
  .await;

  let OcppFrame::CallError { code, .. } = frame else {
    panic!("expected CALLERROR frame");
  };
  assert_eq!(code, "FormationViolation");
  assert!(simulator.queue.is_empty());
}

#[tokio::test]
async fn strict_mode_rejects_oversized_install_certificate_v1_6() {
  let (frame, simulator) = capture_inbound_call_response_with_strict(
    OcppVersion::V1_6,
    true,
    "InstallCertificate",
    json!({
      "certificateType": "CentralSystemRootCertificate",
      "certificate": "A".repeat(5_501)
    }),
  )
  .await;

  let OcppFrame::CallError { code, .. } = frame else {
    panic!("expected CALLERROR frame");
  };
  assert_eq!(code, "FormationViolation");
  assert!(simulator.security.roots.is_empty());
}

#[tokio::test]
async fn strict_mode_rejects_schema_invalid_v2_x_requests() {
  for protocol in v2_x_protocols() {
    let (frame, simulator) = capture_inbound_call_response_with_strict(
      protocol,
      true,
      "Reset",
      json!({}),
    )
    .await;

    let OcppFrame::CallError { code, .. } = frame else {
      panic!("expected CALLERROR frame");
    };
    assert_eq!(code, format_violation_code(protocol));
    assert!(simulator.queue.is_empty());
  }
}

#[tokio::test]
async fn strict_mode_caches_request_schema_validator_per_action() {
  let (mut write, _read, _server_write, mut server_read) =
    in_memory_ws_pair().await;
  let mut simulator = simulator_for_tests_with_protocol(OcppVersion::V2_1);
  simulator.config.strict = true;

  simulator
    .handle_incoming_call(&mut write, "message-1", "Reset", json!({}))
    .await
    .expect("first strict call");

  let first_frame = read_ocpp_frame(&mut server_read).await;
  let OcppFrame::CallError { code, .. } = first_frame else {
    panic!("expected CALLERROR frame");
  };
  assert_eq!(code, "FormatViolation");

  let cache_key = format!("{}:Reset", OcppVersion::V2_1.subprotocol());
  assert_eq!(simulator.incoming_request_validators.len(), 1);
  assert!(
    simulator
      .incoming_request_validators
      .contains_key(&cache_key)
  );

  simulator
    .handle_incoming_call(&mut write, "message-2", "Reset", json!({}))
    .await
    .expect("second strict call");

  let second_frame = read_ocpp_frame(&mut server_read).await;
  let OcppFrame::CallError { code, .. } = second_frame else {
    panic!("expected CALLERROR frame");
  };
  assert_eq!(code, "FormatViolation");
  assert_eq!(simulator.incoming_request_validators.len(), 1);
  assert!(
    simulator
      .incoming_request_validators
      .contains_key(&cache_key)
  );
}

#[tokio::test]
async fn strict_mode_rejects_schema_invalid_v1_6_call_result() {
  let (mut write, _read, _server_write, mut server_read) =
    in_memory_ws_pair().await;
  let mut simulator = simulator_for_tests();
  simulator.config.strict = true;
  simulator
    .start_transaction(1, "TOKEN".to_string(), false, None, true)
    .expect("start transaction");
  simulator
    .try_send_next(&mut write)
    .await
    .expect("send start transaction");
  let OcppFrame::Call { message_id, .. } =
    read_ocpp_frame(&mut server_read).await
  else {
    panic!("expected CALL frame");
  };

  simulator
    .handle_ws_text(
      build_call_result(
        &message_id,
        &json!({
          "idTagInfo": { "status": "Accepted" }
        }),
      ),
      &mut write,
    )
    .await
    .expect("handle invalid response");

  assert!(simulator.pending.is_none());
  assert!(simulator.connector_ref(1).unwrap().transaction.is_none());
  assert_eq!(
    simulator.connector_ref(1).unwrap().status(),
    ConnectorStatus::Available
  );
}

#[tokio::test]
async fn strict_mode_sends_call_result_error_for_invalid_v2_1_response() {
  let (mut write, _read, _server_write, mut server_read) =
    in_memory_ws_pair().await;
  let mut simulator = simulator_for_tests_with_protocol(OcppVersion::V2_1);
  simulator.config.strict = true;
  simulator.connected = true;
  simulator
    .enqueue_boot_with_registration_state()
    .expect("boot should validate");
  simulator
    .try_send_next(&mut write)
    .await
    .expect("send boot");
  let OcppFrame::Call { message_id, .. } =
    read_ocpp_frame(&mut server_read).await
  else {
    panic!("expected CALL frame");
  };

  // The schema error can include the full name of an unexpected property.
  let payload = json!({ "status": "Accepted", ("x".repeat(256)): 0 });
  simulator
    .handle_ws_text(build_call_result(&message_id, &payload), &mut write)
    .await
    .expect("handle invalid response");

  let OcppFrame::CallResultError {
    message_id: error_message_id,
    code,
    description,
    details,
  } = read_ocpp_frame(&mut server_read).await
  else {
    panic!("expected CALLRESULTERROR frame");
  };
  assert_eq!(error_message_id, message_id);
  assert_eq!(code, "FormatViolation");
  assert!(description.chars().count() <= 255);
  assert_eq!(details, Some(json!({})));
  assert!(simulator.pending.is_none());
  assert_eq!(
    simulator.boot_registration_status,
    BootRegistrationStatus::Failed
  );
  assert!(simulator.boot_retry_remaining().is_some());
  assert!(simulator.queue.is_empty());
}

#[tokio::test]
async fn strict_mode_warns_when_request_schema_is_missing() {
  let (frame, simulator, events) = capture_inbound_call_response_with_events(
    OcppVersion::V1_6,
    true,
    "TotallyUnknown",
    json!({}),
  )
  .await;

  let OcppFrame::CallError { code, .. } = frame else {
    panic!("expected CALLERROR frame");
  };
  assert_eq!(code, "NotImplemented");
  assert!(simulator.queue.is_empty());
  assert!(events.iter().any(|event| {
    matches!(
      event,
      Diagnostic::Log {
        level: LogLevel::Warn,
        message,
      } if message.contains("Strict schema coverage is missing")
        && message.contains("TotallyUnknown")
    )
  }));
}

#[tokio::test]
async fn invalid_composite_schedule_unit_returns_property_constraint() {
  for strict in [false, true] {
    let (frame, _) = capture_inbound_call_response_with_strict(
      OcppVersion::V1_6,
      strict,
      "GetCompositeSchedule",
      json!({
        "connectorId": 1,
        "duration": 60,
        "chargingRateUnit": "Wh",
      }),
    )
    .await;

    let OcppFrame::CallError { code, .. } = frame else {
      panic!("expected CALLERROR frame");
    };
    assert_eq!(code, "PropertyConstraintViolation");
  }
}

#[tokio::test]
async fn non_strict_mode_rejects_data_transfer_without_vendor_id() {
  let protocols = [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1];

  for protocol in protocols {
    let (frame, simulator) =
      capture_inbound_call_response(protocol, "DataTransfer", json!({})).await;

    let OcppFrame::CallError { code, .. } = frame else {
      panic!("expected CALLERROR frame");
    };
    assert_eq!(code, format_violation_code(protocol));
    assert!(simulator.queue.is_empty());
  }
}

#[tokio::test]
async fn non_strict_mode_rejects_non_string_data_transfer_data_v1_6() {
  let (frame, simulator) = capture_inbound_call_response(
    OcppVersion::V1_6,
    "DataTransfer",
    json!({
      "vendorId": "ocppsim",
      "data": { "not": "a string" }
    }),
  )
  .await;

  let OcppFrame::CallError { code, .. } = frame else {
    panic!("expected CALLERROR frame");
  };
  assert_eq!(code, "FormationViolation");
  assert!(simulator.queue.is_empty());
}

#[tokio::test]
async fn non_strict_mode_rejects_malformed_clear_charging_profile_v1_6() {
  let (frame, simulator) = capture_inbound_call_response(
    OcppVersion::V1_6,
    "ClearChargingProfile",
    json!({ "connectorId": "1" }),
  )
  .await;

  let OcppFrame::CallError { code, .. } = frame else {
    panic!("expected CALLERROR frame");
  };
  assert_eq!(code, "FormationViolation");
  assert!(simulator.queue.is_empty());
}

#[tokio::test]
async fn non_strict_mode_rejects_malformed_clear_charging_profile_v2_x() {
  for protocol in v2_x_protocols() {
    let (frame, simulator) = capture_inbound_call_response(
      protocol,
      "ClearChargingProfile",
      json!({
        "chargingProfileCriteria": {
          "evseId": "1"
        }
      }),
    )
    .await;

    let OcppFrame::CallError { code, .. } = frame else {
      panic!("expected CALLERROR frame");
    };
    assert_eq!(code, format_violation_code(protocol));
    assert!(simulator.queue.is_empty());
  }
}

#[tokio::test]
async fn integral_payload_numbers_work_in_both_validation_modes() {
  for protocol in v2_x_protocols() {
    for strict in [false, true] {
      for (action, request) in [
        (
          "RequestStartTransaction",
          json!({
            "evseId": 1.0, "remoteStartId": 12.0,
            "idToken": {"idToken":"TOKEN", "type":"Central"}
          }),
        ),
        (
          "TriggerMessage",
          json!({
            "requestedMessage":"StatusNotification", "evse":{"id":1.0}
          }),
        ),
        (
          "ChangeAvailability",
          json!({
            "operationalStatus":"Inoperative", "evse":{"id":1.0}
          }),
        ),
      ] {
        let (reply, station) = capture_inbound_call_response_with_strict(
          protocol, strict, action, request,
        )
        .await;
        let OcppFrame::CallResult { payload, .. } = reply else {
          panic!("expected result for {action}: {reply:?}");
        };
        assert_eq!(payload["status"], "Accepted");
        assert_eq!(station.queue.len(), 1);
        if action == "RequestStartTransaction" {
          let event = &station.queue[0].payload;
          assert_eq!(event["transactionInfo"]["remoteStartId"], 12);
        } else {
          assert_eq!(sampled_payload(&station, &station.queue[0])["evseId"], 1);
        }
      }
    }
  }
}

#[tokio::test]
async fn strict_1_6_integer_rules_follow_the_action_schema() {
  for text in ["1.0", "1e0"] {
    let id: Value = serde_json::from_str(text).unwrap();
    let (reply, station) = capture_inbound_call_response_with_strict(
      OcppVersion::V1_6,
      true,
      "ChangeAvailability",
      json!({"connectorId": id, "type": "Inoperative"}),
    )
    .await;
    assert!(matches!(reply, OcppFrame::CallError { .. }), "{reply:?}");
    assert!(station.queue.is_empty());

    let (reply, _) = capture_inbound_call_response_with_strict(
      OcppVersion::V1_6,
      true,
      "GetLog",
      json!({
        "logType": "SecurityLog", "requestId": id,
        "log": {"remoteLocation":"https://example.org/log"}
      }),
    )
    .await;
    assert!(matches!(reply, OcppFrame::CallResult { .. }), "{reply:?}");
  }
}

#[tokio::test]
async fn availability_scope_uses_the_decoded_connector_number() {
  // Draft 4 sees the representation selected by the JSON decoder for -0.
  let negative_zero = serde_json::from_str::<Value>("-0").unwrap();
  for (strict, id, all) in [
    (true, "0", true),
    (true, "-0", negative_zero.is_i64()),
    (true, "-0.0", false),
    (true, "0e0", false),
    (true, "1e-400", false),
    (false, "1e-400", true),
  ] {
    let mut station = simulator_for_tests();
    station.config.strict = strict;
    let (mut write, _rx, _tx, mut read) = in_memory_ws_pair().await;
    let frame = format!(
      r#"[2,"scope","ChangeAvailability",{{
        "connectorId":{id},"type":"Inoperative"
      }}]"#
    );
    station.handle_ws_text(frame, &mut write).await.unwrap();
    let reply = read_ocpp_frame(&mut read).await;
    let expected = if all {
      assert!(
        matches!(reply, OcppFrame::CallResult { ref payload, .. }
        if payload["status"] == "Accepted"),
        "{id}: {reply:?}"
      );
      ConnectorStatus::Unavailable
    } else {
      assert!(
        matches!(reply, OcppFrame::CallError { ref code, .. }
        if code == "FormationViolation"),
        "{id}: {reply:?}"
      );
      ConnectorStatus::Available
    };
    assert!(station.connectors.values().all(|s| s.status() == expected));
  }
}

#[tokio::test]
async fn rounded_identifiers_can_select_a_connector_or_reservation() {
  for protocol in v2_x_protocols() {
    for strict in [false, true] {
      let mut station = simulator_for_tests_with_protocol(protocol);
      station.config.strict = strict;
      let (mut write, _rx, _tx, mut read) = in_memory_ws_pair().await;
      station.reserve_connector(2, 7).unwrap();
      for frame in [
        r#"[2,"scope","ChangeAvailability",{
          "evse":{"id":1.00000000000000001},"operationalStatus":"Inoperative"
        }]"#,
        r#"[2,"cancel","CancelReservation",{
          "reservationId":7.0000000000000001
        }]"#,
      ] {
        station
          .handle_ws_text(frame.into(), &mut write)
          .await
          .unwrap();
        let reply = read_ocpp_frame(&mut read).await;
        assert!(
          matches!(reply, OcppFrame::CallResult { ref payload, .. }
          if payload["status"] == "Accepted"),
          "{reply:?}"
        );
      }
      assert_eq!(
        station.connectors[&1].status(),
        ConnectorStatus::Unavailable
      );
      assert_eq!(station.connectors[&2].status(), ConnectorStatus::Available);
    }
  }
}

#[tokio::test]
async fn fractional_and_out_of_range_ids_cannot_change_station_state() {
  for protocol in v2_x_protocols() {
    for strict in [false, true] {
      let mut station = simulator_for_tests_with_protocol(protocol);
      station.config.strict = strict;
      let (mut write, _rx, _tx, mut read) = in_memory_ws_pair().await;
      for id in ["1e-10", "1.0000000000000002", "65536"] {
        let frame = format!(
          r#"[2,"{id}","ChangeAvailability",{{
            "evse":{{"id":{id}}},"operationalStatus":"Inoperative"
          }}]"#
        );
        station.handle_ws_text(frame, &mut write).await.unwrap();
        assert!(matches!(
          read_ocpp_frame(&mut read).await,
          OcppFrame::CallError { message_id, code, .. }
            if message_id == id && code == "FormatViolation"
        ));
        assert!(
          station
            .connectors
            .values()
            .all(|state| { state.status() == ConnectorStatus::Available })
        );
      }
      for id in ["9007199254740993.0", "2147483648", "-2147483649"] {
        let frame = format!(
          r#"[2,"{id}","RequestStartTransaction",{{
            "evseId":1,"remoteStartId":{id},
            "idToken":{{"idToken":"driver","type":"Central"}}
          }}]"#
        );
        station.handle_ws_text(frame, &mut write).await.unwrap();
        assert!(matches!(
          read_ocpp_frame(&mut read).await,
          OcppFrame::CallError { message_id, code, .. }
            if message_id == id && code == "FormatViolation"
        ));
        assert!(station.queue.is_empty());
        assert!(station.connectors[&1].transaction.is_none());
      }
    }
  }
}

#[tokio::test]
async fn start_response_preserves_exact_transaction_id() {
  for (id, expected) in [
    ("9007199254740993", Some(9_007_199_254_740_993_i64)),
    ("9007199254740993.0", None),
    ("1.0000000000000002", None),
  ] {
    let mut station = simulator_for_tests();
    station.config.strict = false;
    let (mut write, _rx, _tx, _read) = in_memory_ws_pair().await;
    station
      .start_transaction(1, "driver".into(), false, None, true)
      .unwrap();
    station.try_send_next(&mut write).await.unwrap();
    let frame = format!(
      r#"[3,"m1",{{"transactionId":{id},"idTagInfo":{{"status":"Accepted"}}}}]"#
    );
    station.handle_ws_text(frame, &mut write).await.unwrap();
    let transaction = station.connectors[&1].transaction.as_ref();
    assert_eq!(
      transaction.and_then(|tx| tx.v1_6_transaction_id.assigned()),
      expected
    );
    assert_eq!(transaction.is_some(), expected.is_some());
  }
}

#[test]
fn charging_profiles_and_filters_use_the_same_integer_bounds() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    let mut profile = json!({"chargingSchedulePeriod":[{"limit":32}]});
    for level in ["1.0000000000000002", "9007199254740993.0"] {
      profile["stackLevel"] = serde_json::from_str(level).unwrap();
      assert!(station.apply_set_charging_profile(1, &profile).is_err());
      assert_no_charging_profiles(&station);
    }
    let level = if protocol == OcppVersion::V1_6 {
      9_007_199_254_740_993_i64
    } else {
      profile["stackLevel"] = json!(2_147_483_648_i64);
      assert!(station.apply_set_charging_profile(1, &profile).is_err());
      assert_no_charging_profiles(&station);
      i64::from(i32::MAX)
    };
    profile["stackLevel"] = json!(level);
    station.apply_set_charging_profile(1, &profile).unwrap();
    for (id, expected) in [
      (level - 1, ResponseStatus::Unknown),
      (level, ResponseStatus::Accepted),
    ] {
      let filter = json!({"stackLevel":id});
      let result = if protocol == OcppVersion::V1_6 {
        station.clear_charging_profile_v1_6(&filter)
      } else {
        station.clear_charging_profile_v2_x(&json!({
          "chargingProfileCriteria": filter
        }))
      };
      assert_eq!(result.unwrap(), expected);
    }
  }
}

#[test]
fn payload_integer_checks_scale_sign_and_bounds() {
  use crate::simulator::support::payload_integer;

  for (text, expected) in [
    ("-15.00", Some(-15)),
    ("0.012e3", Some(12)),
    ("1230e-1", Some(123)),
    ("1e-2", None),
    ("-9223372036854775809.0", None),
    ("9223372036854775807.0", None),
    ("9007199254740991.0", Some(9_007_199_254_740_991)),
    ("-9007199254740991.0", Some(-9_007_199_254_740_991)),
    ("9007199254740992.0", None),
    ("-9007199254740992.0", None),
    ("9007199254740993.0", None),
    ("9007199254740993", Some(9_007_199_254_740_993)),
    ("1e-400", Some(0)),
    ("1.00000000000000001", Some(1)),
    ("9223372036854775808", None),
    ("1e65", None),
    ("-9223372036854775808", Some(i64::MIN)),
    ("9223372036854775807", Some(i64::MAX)),
  ] {
    let value = serde_json::from_str(text).unwrap();
    assert_eq!(payload_integer(&value), expected, "{text}");
  }
  assert_eq!(payload_integer::<u16>(&json!(-1.0)), None);
  assert_eq!(payload_integer::<u16>(&json!(65536.0)), None);
  assert_eq!(payload_integer::<u64>(&json!(u64::MAX)), Some(u64::MAX));
  assert_eq!(payload_integer::<u64>(&json!("1")), None);
}

#[tokio::test]
async fn non_strict_mode_rejects_non_integer_clear_charging_profile_id_v2_x() {
  for protocol in v2_x_protocols() {
    let (frame, simulator) = capture_inbound_call_response(
      protocol,
      "ClearChargingProfile",
      json!({
        "chargingProfileId": "123"
      }),
    )
    .await;

    let OcppFrame::CallError { code, .. } = frame else {
      panic!("expected CALLERROR frame");
    };
    assert_eq!(code, format_violation_code(protocol));
    assert!(simulator.queue.is_empty());
  }
}

#[tokio::test]
async fn non_strict_mode_rejects_set_charging_profile_without_limit_v1_6() {
  let (frame, simulator) = capture_inbound_call_response(
    OcppVersion::V1_6,
    "SetChargingProfile",
    json!({
      "connectorId": 1,
      "csChargingProfiles": {
        "chargingSchedule": {
          "chargingSchedulePeriod": [
            { "startPeriod": 0 }
          ]
        }
      }
    }),
  )
  .await;

  let OcppFrame::CallError { code, .. } = frame else {
    panic!("expected CALLERROR frame");
  };
  assert_eq!(code, "FormationViolation");
  assert!(simulator.connector_profile(1).is_none());
}

#[tokio::test]
async fn non_strict_mode_rejects_set_charging_profile_without_limit_v2_x() {
  for protocol in v2_x_protocols() {
    let (frame, simulator) = capture_inbound_call_response(
      protocol,
      "SetChargingProfile",
      json!({
        "evseId": 1,
        "chargingProfile": {
          "chargingSchedule": [
            {
              "chargingSchedulePeriod": [
                { "startPeriod": 0 }
              ]
            }
          ]
        }
      }),
    )
    .await;

    let OcppFrame::CallError { code, .. } = frame else {
      panic!("expected CALLERROR frame");
    };
    assert_eq!(code, format_violation_code(protocol));
    assert!(simulator.connector_profile(1).is_none());
  }
}

#[tokio::test]
async fn non_strict_mode_keeps_pragmatic_v2_x_request_handling() {
  for protocol in v2_x_protocols() {
    let (frame, _) =
      capture_inbound_call_response(protocol, "Reset", json!({})).await;

    let OcppFrame::CallResult { payload, .. } = frame else {
      panic!("expected CALLRESULT frame");
    };
    assert_eq!(payload["status"], json!(ResponseStatus::Accepted.as_str()));
  }
}

#[tokio::test]
async fn rejected_v1_6_registration_ignores_inbound_calls_without_response() {
  let (mut write, _read, _server_write, mut server_read) =
    in_memory_ws_pair().await;
  let mut simulator = simulator_for_tests();
  simulator.boot_registration_status = BootRegistrationStatus::Rejected;

  simulator
    .handle_ws_text(
      build_call("blocked", "GetConfiguration", &json!({})),
      &mut write,
    )
    .await
    .expect("handle inbound call");

  let read_result =
    tokio::time::timeout(Duration::from_millis(20), server_read.next()).await;
  assert!(read_result.is_err());
  assert!(simulator.queue.is_empty());
}

#[tokio::test]
async fn trigger_message_v1_6_enqueues_requested_simulator_calls() {
  let (v1_6_frame, v1_6_simulator) = capture_inbound_call_response(
    OcppVersion::V1_6,
    "TriggerMessage",
    json!({ "requestedMessage": "Heartbeat" }),
  )
  .await;
  let OcppFrame::CallResult { payload, .. } = v1_6_frame else {
    panic!("expected CALLRESULT frame");
  };
  assert_eq!(payload["status"], json!(ResponseStatus::Accepted.as_str()));
  assert!(
    v1_6_simulator
      .queue
      .iter()
      .any(|call| call.action == "Heartbeat")
  );
}

#[tokio::test]
async fn trigger_message_v1_6_standard_and_extended_are_separate() {
  let (frame, simulator) = capture_inbound_call_response(
    OcppVersion::V1_6,
    "TriggerMessage",
    json!({ "requestedMessage": "DiagnosticsStatusNotification" }),
  )
  .await;
  let OcppFrame::CallResult { payload, .. } = frame else {
    panic!("expected CALLRESULT frame");
  };
  assert_eq!(payload["status"], json!(ResponseStatus::Accepted.as_str()));
  assert!(
    simulator
      .queue
      .iter()
      .any(|call| { call.action == "DiagnosticsStatusNotification" })
  );

  let (frame, simulator) = capture_inbound_call_response(
    OcppVersion::V1_6,
    "TriggerMessage",
    json!({ "requestedMessage": "LogStatusNotification" }),
  )
  .await;
  let OcppFrame::CallResult { payload, .. } = frame else {
    panic!("expected CALLRESULT frame");
  };
  assert_eq!(
    payload["status"],
    json!(ResponseStatus::NotImplemented.as_str())
  );
  assert!(simulator.queue.is_empty());

  let (frame, simulator) = capture_inbound_call_response(
    OcppVersion::V1_6,
    "ExtendedTriggerMessage",
    json!({ "requestedMessage": "LogStatusNotification" }),
  )
  .await;
  let OcppFrame::CallResult { payload, .. } = frame else {
    panic!("expected CALLRESULT frame");
  };
  assert_eq!(payload["status"], json!(ResponseStatus::Accepted.as_str()));
  assert!(
    simulator
      .queue
      .iter()
      .any(|call| { call.action == "LogStatusNotification" })
  );
}

#[tokio::test]
async fn malformed_or_unsupported_evses_never_select_other_connectors() {
  for protocol in v2_x_protocols() {
    for strict in [false, true] {
      for (action, request) in [
        (
          "ChangeAvailability",
          json!({"operationalStatus":"Inoperative"}),
        ),
        (
          "TriggerMessage",
          json!({"requestedMessage":"StatusNotification"}),
        ),
        ("TriggerMessage", json!({"requestedMessage":"MeterValues"})),
        (
          "TriggerMessage",
          json!({"requestedMessage":"TransactionEvent"}),
        ),
      ] {
        for (evse, malformed) in [
          (json!({}), true),
          (json!({"connectorId":1}), true),
          (json!({"id":1,"connectorId":"1"}), true),
          (json!({"id":0}), false),
          (json!({"id":3}), false),
          (json!({"id":1,"connectorId":0}), false),
          (json!({"id":1,"connectorId":2}), false),
        ] {
          let mut payload = request.clone();
          payload["evse"] = evse;
          let (reply, station) = capture_inbound_call_response_with_strict(
            protocol, strict, action, payload,
          )
          .await;
          match reply {
            OcppFrame::CallError { code, .. } if malformed => {
              assert_eq!(code, format_violation_code(protocol));
            }
            OcppFrame::CallResult { payload, .. } if !malformed => {
              assert_eq!(payload["status"], "Rejected");
            }
            _ => panic!("unexpected {action} result: {reply:?}"),
          }
          assert!(station.queue.is_empty());
          assert!(
            station
              .connectors
              .values()
              .all(|state| state.status() == ConnectorStatus::Available)
          );
        }
      }
    }
  }
}

#[tokio::test]
async fn station_triggers_ignore_irrelevant_connector_numbers() {
  for protocol in v2_x_protocols() {
    let (reply, station) = capture_inbound_call_response(
      protocol,
      "TriggerMessage",
      json!({
        "requestedMessage":"Heartbeat", "evse":{"id":1,"connectorId":2}
      }),
    )
    .await;
    assert!(matches!(
      reply,
      OcppFrame::CallResult { payload, .. } if payload["status"] == "Accepted"
    ));
    assert_eq!(station.queue[0].action, "Heartbeat");
  }
}

#[test]
fn reservation_ids_use_the_same_bounds_for_booking_and_cancellation() {
  for protocol in v2_x_protocols() {
    let mut station = simulator_for_tests_with_protocol(protocol);
    let mut request = json!({
      "expiryDateTime":"2026-11-03T00:00:00Z",
      "idToken":{"idToken":"driver","type":"Central"}
    });
    for id in [-2_147_483_649_i64, 2_147_483_648] {
      request["id"] = json!(id);
      assert!(station.reserve_now_v2_x(&request).is_err());
      assert_no_reservations(&station);
    }

    request["id"] = json!(2_147_483_647.0);
    assert_eq!(
      station.reserve_now_v2_x(&request).unwrap(),
      ResponseStatus::Accepted
    );
    let invalid = json!({"reservationId":2_147_483_648_i64,"id":i32::MAX});
    assert!(station.cancel_reservation_v2_x(&invalid).is_err());
    assert_eq!(
      station.connectors[&1].reservation_id(),
      Some(i32::MAX.into())
    );
    assert_eq!(
      station
        .cancel_reservation_v2_x(&json!({"reservationId":i32::MAX}))
        .unwrap(),
      ResponseStatus::Accepted
    );
    assert_no_reservations(&station);
  }
}

#[test]
fn evse_selection_for_reservations_requires_omission_or_a_positive_id() {
  for protocol in v2_x_protocols() {
    let mut station = simulator_for_tests_with_protocol(protocol);
    let mut request = json!({
      "expiryDateTime":"2026-11-03T00:00:00Z","id":7,
      "idToken":{"idToken":"driver","type":"Central"}
    });
    request["evseId"] = json!(0);
    assert_eq!(
      station.reserve_now_v2_x(&request).unwrap(),
      ResponseStatus::Rejected
    );
    assert_no_reservations(&station);
    request.as_object_mut().unwrap().remove("evseId");
    assert_eq!(
      station.reserve_now_v2_x(&request).unwrap(),
      ResponseStatus::Accepted
    );
    assert_eq!(station.connectors[&1].reservation_id(), Some(7));
  }
}

#[tokio::test]
async fn trigger_message_v2_x_enqueues_requested_simulator_calls() {
  for protocol in v2_x_protocols() {
    let (frame, simulator) = capture_inbound_call_response(
      protocol,
      "TriggerMessage",
      json!({
        "requestedMessage": "StatusNotification",
        "evse": { "id": 2 }
      }),
    )
    .await;
    let OcppFrame::CallResult { payload, .. } = frame else {
      panic!("expected CALLRESULT frame");
    };
    assert_eq!(payload["status"], json!(ResponseStatus::Accepted.as_str()));
    let status_payload = queued_payload(&simulator, "StatusNotification");
    assert_eq!(status_payload["evseId"], json!(2));
  }
}

#[tokio::test]
async fn trigger_message_v2_x_uses_version_specific_values() {
  let (frame, simulator) = capture_inbound_call_response(
    OcppVersion::V2_0_1,
    "TriggerMessage",
    json!({ "requestedMessage": "SignV2G20Certificate" }),
  )
  .await;
  let OcppFrame::CallResult { payload, .. } = frame else {
    panic!("expected CALLRESULT frame");
  };
  assert_eq!(
    payload["status"],
    json!(ResponseStatus::NotImplemented.as_str())
  );
  assert!(simulator.queue.is_empty());

  let (frame, simulator) = capture_inbound_call_response(
    OcppVersion::V2_1,
    "TriggerMessage",
    json!({ "requestedMessage": "SignV2G20Certificate" }),
  )
  .await;
  let OcppFrame::CallResult { payload, .. } = frame else {
    panic!("expected CALLRESULT frame");
  };
  assert_eq!(payload["status"], json!(ResponseStatus::Accepted.as_str()));
  let sign_payload = queued_payload(&simulator, "SignCertificate");
  assert_eq!(sign_payload["certificateType"], "V2G20Certificate");
}

#[test]
fn trigger_message_v2_x_can_trigger_active_transaction_event() {
  for protocol in v2_x_protocols() {
    let mut simulator = simulator_for_tests_with_protocol(protocol);
    simulator
      .start_transaction(1, "TOKEN".to_string(), false, None, true)
      .expect("start transaction");
    simulator.queue.clear();

    let status = simulator
      .trigger_message_v2_x(
        crate::ocpp::TriggerMessage_V2_X::TransactionEvent,
        Some(1),
      )
      .expect("trigger transaction event");
    assert_eq!(status, ResponseStatus::Accepted);
    let payload = queued_payload(&simulator, "TransactionEvent");
    assert_eq!(payload["triggerReason"], "Trigger");
    assert_eq!(payload["eventType"], "Updated");
    assert_eq!(payload["seqNo"], 2);
    assert_eq!(payload["transactionInfo"]["chargingState"], "Charging");

    let schema =
      schema_path(v2_x_schema_dir(protocol), "TransactionEventRequest.json");
    for (index, (status, expected)) in [
      ("SuspendedEV", "SuspendedEV"),
      ("SuspendedEVSE", "SuspendedEVSE"),
      ("Preparing", "EVConnected"),
      ("Faulted", "SuspendedEVSE"),
      ("Available", "Idle"),
      ("Charging", "Charging"),
    ]
    .into_iter()
    .enumerate()
    {
      simulator.begin_call_write("trigger".into());
      simulator.handle_call_result("trigger", &json!({})).unwrap();
      simulator.set_connector_status(1, status, false).unwrap();
      simulator.restore_retained_calls(0);
      let change = simulator.remove_queued_call(0).unwrap();
      assert_eq!(change.payload["seqNo"], 2 * index + 3);
      assert_eq!(change.payload["transactionInfo"]["chargingState"], expected);
      assert_schema_valid(&schema, &change.payload);
      let response = simulator
        .trigger_message_v2_x(
          crate::ocpp::TriggerMessage_V2_X::TransactionEvent,
          Some(1),
        )
        .unwrap();
      assert_eq!(response, ResponseStatus::Accepted);
      let event = queued_payload(&simulator, "TransactionEvent");
      assert_eq!(event["seqNo"], 2 * index + 4);
      assert_eq!(event["transactionInfo"]["chargingState"], expected);
      assert_schema_valid(&schema, &event);
    }
  }
}

#[tokio::test]
async fn mock_csms_remote_start_meter_and_stop_v2_x_lifecycle() {
  for protocol in v2_x_protocols() {
    let (mut write, _read, _server_write, mut server_read) =
      in_memory_ws_pair().await;
    let mut simulator = simulator_for_tests_with_protocol(protocol);
    simulator
      .handle_incoming_call(
        &mut write,
        "remote-start",
        "RequestStartTransaction",
        json!({
          "remoteStartId": 99,
          "idToken": {
            "idToken": "TOKEN",
            "type": "Central"
          },
          "evseId": 1
        }),
      )
      .await
      .expect("handle request start");
    simulator
      .send_meter_value(1, Measurand::EnergyActiveImportRegister, true)
      .expect("meter should enqueue update");
    let transaction_id = simulator
      .active_transaction_uid(1)
      .expect("active transaction uid");
    simulator
      .handle_incoming_call(
        &mut write,
        "remote-stop",
        "RequestStopTransaction",
        json!({ "transactionId": transaction_id }),
      )
      .await
      .expect("handle request stop");
    drop(write);

    let frames = read_ocpp_frames(&mut server_read, 2).await;
    assert_eq!(frames.len(), 2);
    assert!(frames.iter().all(|frame| {
      matches!(
        frame,
        OcppFrame::CallResult {
          payload,
          ..
        } if payload.get("status").and_then(Value::as_str)
          == Some(ResponseStatus::Accepted.as_str())
      )
    }));
    assert!(
      simulator
        .queue
        .iter()
        .filter(|call| call.action == "TransactionEvent")
        .count()
        >= 3
    );
    assert_eq!(
      simulator
        .connectors
        .get(&1)
        .map(|item| item.status().as_str()),
      Some("Finishing")
    );
  }
}

#[tokio::test]
async fn envelope_decisions_do_not_depend_on_payload_depth() {
  // Exceed the decoder's nesting limit even with arbitrary precision.
  let deep = format!(r#"{{"n":{}0{}}}"#, "[".repeat(130), "]".repeat(130));
  assert!(serde_json::from_str::<Value>(&deep).is_err());

  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let outcome = async |text: String| {
      let mut station = simulator_for_tests_with_protocol(protocol);
      let (mut write, _rx, _tx, mut read) = in_memory_ws_pair().await;
      station.enqueue_heartbeat();
      station.try_send_next(&mut write).await.unwrap();
      assert!(matches!(read_ocpp_frame(&mut read).await,
        OcppFrame::Call { message_id, .. } if message_id == "m1"));

      station.handle_ws_text(text, &mut write).await.unwrap();
      write.close().await.unwrap();
      // Error descriptions and details can depend on the decoder failure.
      let mut replies = Vec::new();
      while let Message::Text(text) = read.next().await.unwrap().unwrap() {
        let OcppFrame::CallError {
          message_id, code, ..
        } = parse_frame(&text).unwrap()
        else {
          panic!("unexpected reply: {text}");
        };
        replies.push((message_id, code));
      }
      (
        replies,
        station.incoming_message_ids,
        station.pending.is_some(),
      )
    };

    for frame in [
      r#"[-0,"m1",{}]"#,
      r#"[99,"m1",{}]"#,
      "[99,42,{}]",
      r#"[2,"m1","UnknownAction",{}]"#,
      r#"[2.0,"m1","UnknownAction",{}]"#,
      r#"[2e0,"m1","UnknownAction",{}]"#,
      r#"[2,42,"UnknownAction",{}]"#,
      r#"[2,"m1",{}]"#,
      r#"[2,"m1","UnknownAction",{},0]"#,
      r#"[3,"m1",{}]"#,
      r#"[3,"other",{}]"#,
      r#"[4,"m1","GenericError","",{}]"#,
      r#"[4,"m1",42,"",{}]"#,
      r#"[5,"m1","GenericError","",{}]"#,
      r#"[6,"m1","VendorAction",{}]"#,
    ] {
      let ordinary = outcome(frame.into()).await;
      assert_eq!(
        outcome(frame.replace("{}", &deep)).await,
        ordinary,
        "{protocol:?} {frame}"
      );
      // A malformed envelope takes the recovery path at both depths.
      if crate::ocpp::parse_frame_for_protocol(protocol, frame).is_err() {
        assert_eq!(
          ordinary.0,
          [("-1".to_string(), "ProtocolError".to_string())],
          "{protocol:?} {frame}"
        );
      }
    }
  }
}

#[tokio::test]
async fn overflow_recovery_respects_direction_and_validates_the_whole_frame() {
  let mut station = simulator_for_tests_with_protocol(OcppVersion::V2_1);
  station.connected = true;
  station.enqueue_boot_with_registration_state().unwrap();
  let (mut write, _rx, _tx, mut read) = in_memory_ws_pair().await;
  station.try_send_next(&mut write).await.unwrap();
  let _boot = read_ocpp_frame(&mut read).await;
  for frame in [
    r#"[3,"other",{"interval":1e400}]"#,
    r#"[5,"m1","FormatViolation","",{"n":1e400}]"#,
    r#"[6,"m1","VendorAction",{"n":1e400}]"#,
  ] {
    station
      .handle_ws_text(frame.into(), &mut write)
      .await
      .unwrap();
    assert_eq!(station.pending.as_ref().unwrap().message_id, "m1");
  }

  // Invalid JSON and unpaired surrogates cannot prove the peer replied.
  for frame in [
    r#"[3,"m1",{"interval":1e400}"#,
    r#"[3,"m1",{"interval":1e400}] trailing"#,
    r#"[4,"m1","GenericError","",{"n":1e400}"#,
    r#"[4,"m1","GenericError","",{"n":1e400}] trailing"#,
    r#"[99,"id",{"n":1e400}] trailing"#,
    r#"[4,"m1","GenericError","",{"info":"\uD800"}]"#,
    r#"[4,"m1","GenericError","",{"n":1e400,"list":[{"\uDC00":0}]}]"#,
    r#"[3,"m1",{"extra":["a\"b\uD800"],"interval":1e400}]"#,
  ] {
    station
      .handle_ws_text(frame.into(), &mut write)
      .await
      .unwrap();
    assert_eq!(station.pending.as_ref().unwrap().message_id, "m1");
    assert!(matches!(read_ocpp_frame(&mut read).await,
      OcppFrame::CallError { message_id, code, .. }
        if message_id == "-1" && code == "ProtocolError"));
  }

  station
    .handle_ws_text(
      r#"[4,"m1","InternalError","",{"n":1e400}]"#.into(),
      &mut write,
    )
    .await
    .unwrap();
  assert!(station.pending.is_none());
  assert_eq!(
    station.boot_registration_status,
    BootRegistrationStatus::Failed
  );
}

#[tokio::test]
async fn overflowing_requests_preserve_admission_and_schema_precedence() {
  for (protocol, action) in [
    (OcppVersion::V1_6, "UpdateFirmware"),
    (OcppVersion::V2_0_1, "GetBaseReport"),
    (OcppVersion::V2_1, "BatterySwap"),
  ] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    let (mut write, _rx, _tx, mut read) = in_memory_ws_pair().await;
    for (id, strict, expected) in [
      ("loose", false, "NotSupported"),
      ("strict", true, format_violation_code(protocol)),
    ] {
      station.config.strict = strict;
      let call = format!(r#"[2,"{id}","{action}",{{"n":1e400}}]"#);
      station.handle_ws_text(call, &mut write).await.unwrap();
      assert!(matches!(read_ocpp_frame(&mut read).await,
        OcppFrame::CallError { message_id, code, .. }
          if message_id == id && code == expected));
    }

    if protocol != OcppVersion::V1_6 {
      station.boot_registration_status = BootRegistrationStatus::Rejected;
      let call = r#"[2,"bad","UnknownAction",{"n":1e400}]"#;
      station
        .handle_ws_text(call.into(), &mut write)
        .await
        .unwrap();
      assert!(matches!(read_ocpp_frame(&mut read).await,
        OcppFrame::CallError { message_id, code, .. }
          if message_id == "bad" && code == "SecurityError"));
    }
  }
}

#[tokio::test]
async fn malformed_envelopes_do_not_reserve_message_ids() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    station.config.strict = true;
    let (mut write, _rx, _tx, mut read) = in_memory_ws_pair().await;
    let mut malformed = vec![
      r#"[2,"id","GetLocalListVersion",[]]"#,
      r#"[2,"id","UnknownAction",[1e400]]"#,
      r#"[2,"id","GetLocalListVersion",{"n":1e400},{}]"#,
      r#"[3,"id",[]]"#,
      r#"[4,"id","GenericError","",[]]"#,
      r#"[4,"id",1,"",{"n":1e400}]"#,
    ];
    if protocol == OcppVersion::V2_1 {
      malformed.extend([
        r#"[5,"id","GenericError","",[1e400]]"#,
        r#"[6,"id","VendorAction",[]]"#,
      ]);
    }
    for frame in malformed {
      station
        .handle_ws_text(frame.into(), &mut write)
        .await
        .unwrap();
      assert!(
        matches!(read_ocpp_frame(&mut read).await,
        OcppFrame::CallError { message_id, code, .. }
          if message_id == "-1" && code == "ProtocolError"),
        "{frame}"
      );
    }
    let call = r#"[2,"id","GetLocalListVersion",{}]"#;
    station
      .handle_ws_text(call.into(), &mut write)
      .await
      .unwrap();
    assert!(matches!(read_ocpp_frame(&mut read).await,
      OcppFrame::CallResult { message_id, .. } if message_id == "id"));
  }
}

#[tokio::test]
async fn rejected_overflowing_requests_still_reserve_their_message_id() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut station = simulator_for_tests_with_protocol(protocol);
    let (mut write, _rx, _tx, mut read) = in_memory_ws_pair().await;
    let payload = if protocol == OcppVersion::V1_6 {
      r#"{"connectorId":1e400,"type":"Inoperative"}"#
    } else {
      r#"{"evse":{"id":1e400},"operationalStatus":"Inoperative"}"#
    };
    let frame = format!(r#"[2,"change","ChangeAvailability",{payload}]"#);
    for expected in [
      format_violation_code(protocol),
      "OccurrenceConstraintViolation",
    ] {
      station
        .handle_ws_text(frame.clone(), &mut write)
        .await
        .unwrap();
      assert!(matches!(read_ocpp_frame(&mut read).await,
        OcppFrame::CallError { message_id, code, .. }
          if message_id == "change" && code == expected));
    }
    assert!(
      station
        .connectors
        .values()
        .all(|s| s.status() == ConnectorStatus::Available)
    );
  }
}

#[tokio::test]
async fn malformed_ws_text_returns_protocol_error() {
  let (frame, _, _) = capture_ws_text_response_with_events(
    OcppVersion::V1_6,
    "not-json".to_string(),
  )
  .await;
  let OcppFrame::CallError { code, .. } = frame else {
    panic!("expected CALLERROR frame");
  };
  assert_eq!(code, "ProtocolError");
}

#[tokio::test]
async fn call_error_logs_escape_control_characters() {
  let events = capture_ws_text_events(
    OcppVersion::V2_1,
    build_call_error(
      "m1",
      "InternalError",
      "bad\u{1b}[31m\nline\rend",
      &json!({}),
    ),
  )
  .await;

  let log_messages = events
    .iter()
    .filter_map(|event| {
      if let Diagnostic::Log { message, .. } = event {
        Some(message)
      } else {
        None
      }
    })
    .collect::<Vec<_>>();

  assert!(
    log_messages
      .iter()
      .all(|message| !message.contains('\u{1b}'))
  );
  assert!(log_messages.iter().all(|message| !message.contains('\r')));
  assert!(
    log_messages
      .iter()
      .any(|message| message.contains("\\u001b"))
  );
  assert!(
    log_messages
      .iter()
      .any(|message| message.contains("\\u000a"))
  );
  assert!(
    log_messages
      .iter()
      .any(|message| message.contains("\\u000d"))
  );
}

#[tokio::test]
async fn remote_stop_v1_6_uses_only_the_csms_transaction_id() {
  let (mut write, _read, _server_write, mut server_read) =
    in_memory_ws_pair().await;
  let mut simulator = simulator_for_tests();
  simulator.config.strict = true;
  for (connector, remote_id) in [(1, 101), (2, 1)] {
    simulator
      .start_transaction(connector, "TOKEN".to_string(), false, None, false)
      .expect("start locally");
    simulator
      .set_v1_6_transaction_id(connector, u64::from(connector), remote_id)
      .expect("assign CSMS transaction ID");
  }

  for (message_id, transaction_id, expected_status) in
    [("local-only", 2, "Rejected"), ("remote-id", 1, "Accepted")]
  {
    simulator
      .handle_incoming_call(
        &mut write,
        message_id,
        "RemoteStopTransaction",
        json!({ "transactionId": transaction_id }),
      )
      .await
      .expect("handle remote stop");
    let OcppFrame::CallResult { payload, .. } =
      read_ocpp_frame(&mut server_read).await
    else {
      panic!("expected remote stop response");
    };
    assert_eq!(payload["status"], json!(expected_status));
  }

  let stop = simulator.queue.front().expect("queued stop");
  assert_eq!(stop.payload["transactionId"], json!(1));
  assert!(matches!(
    stop.context,
    PendingContext::StopTxV1_6 { connector: 2, .. }
  ));
  assert_eq!(simulator.connectors[&1].status(), ConnectorStatus::Charging);
  assert_eq!(
    simulator.connectors[&2].status(),
    ConnectorStatus::Finishing
  );
}

#[tokio::test]
async fn v1_6_stop_waits_for_start_response_and_preserves_meter_sample() {
  let (mut write, _read, _server_write, mut server_read) =
    in_memory_ws_pair().await;
  let mut simulator = simulator_for_tests();
  simulator.config.strict = true;
  simulator
    .start_transaction(1, "TOKEN".to_string(), false, None, true)
    .expect("queue start");
  simulator
    .try_send_next(&mut write)
    .await
    .expect("send start");
  let OcppFrame::Call {
    message_id, action, ..
  } = read_ocpp_frame(&mut server_read).await
  else {
    panic!("expected start request");
  };
  assert_eq!(action, "StartTransaction");

  simulator
    .set_meter_value(1, MeterReading::energy(42))
    .expect("set stopping meter value");
  simulator
    .stop_transaction(1, Some("Local"), false, true)
    .expect("queue stop before start response");
  let stopped = queued_payload(&simulator, "StopTransaction");
  simulator
    .set_meter_value(1, MeterReading::energy(99))
    .expect("later meter change");
  simulator
    .try_send_next(&mut write)
    .await
    .expect("wait for start");
  assert_eq!(simulator.pending.as_ref().unwrap().message_id, message_id);

  simulator
    .handle_ws_text(
      build_call_result(
        &message_id,
        &json!({
          "transactionId": 123,
          "idTagInfo": { "status": "Accepted" }
        }),
      ),
      &mut write,
    )
    .await
    .expect("handle start response");
  simulator
    .try_send_next(&mut write)
    .await
    .expect("send deferred stop");
  let OcppFrame::Call {
    action, payload, ..
  } = read_ocpp_frame(&mut server_read).await
  else {
    panic!("expected stop request");
  };
  assert_eq!(action, "StopTransaction");
  assert_schema_valid("schemas/1.6/StopTransaction.json", &payload);
  assert_eq!(payload["transactionId"], json!(123));
  assert_eq!(payload["meterStop"], json!(42));
  assert_eq!(payload["timestamp"], stopped["timestamp"]);
}

#[tokio::test]
async fn v1_6_denied_start_ends_the_assigned_transaction_once() {
  for status in ["Blocked", "Expired", "Invalid", "ConcurrentTx"] {
    for stop_before_response in [false, true] {
      let (mut write, _read, _server_write, mut server_read) =
        in_memory_ws_pair().await;
      let mut simulator = simulator_for_tests();
      simulator.config.strict = true;
      simulator
        .start_transaction(1, "TOKEN".to_string(), false, None, true)
        .expect("queue start");
      simulator
        .try_send_next(&mut write)
        .await
        .expect("send start");
      let OcppFrame::Call { message_id, .. } =
        read_ocpp_frame(&mut server_read).await
      else {
        panic!("expected start request");
      };
      if stop_before_response {
        simulator
          .stop_transaction(1, Some("Local"), false, true)
          .expect("stop before start response");
      }
      simulator
        .handle_ws_text(
          build_call_result(
            &message_id,
            &json!({
              "transactionId": 123,
              "idTagInfo": { "status": status }
            }),
          ),
          &mut write,
        )
        .await
        .expect("handle valid denied authorization");
      assert_eq!(
        simulator.connectors[&1]
          .transaction
          .as_ref()
          .and_then(|tx| tx.v1_6_transaction_id.assigned()),
        Some(123)
      );
      assert_eq!(
        simulator
          .queue
          .iter()
          .filter(|call| call.action == "StopTransaction")
          .count(),
        1
      );
      simulator
        .try_send_next(&mut write)
        .await
        .expect("send stop");
      let OcppFrame::Call {
        message_id,
        action,
        payload,
      } = read_ocpp_frame(&mut server_read).await
      else {
        panic!("expected stop request");
      };
      assert_eq!(action, "StopTransaction");
      assert_schema_valid("schemas/1.6/StopTransaction.json", &payload);
      assert_eq!(payload["transactionId"], json!(123));
      assert_eq!(payload["reason"], json!("DeAuthorized"));
      assert_eq!(
        simulator.connectors[&1].status(),
        ConnectorStatus::Finishing
      );
      simulator
        .handle_ws_text(build_call_result(&message_id, &json!({})), &mut write)
        .await
        .expect("acknowledge stop");
      assert!(simulator.connectors[&1].transaction.is_none());
    }
  }
}
#[tokio::test]
async fn request_start_v2_x_preserves_token_type() {
  for protocol in v2_x_protocols() {
    let token_types = if protocol == OcppVersion::V2_1 {
      vec!["ISO14443", "eMAID", "DirectPayment"]
    } else {
      vec!["ISO14443", "eMAID"]
    };
    for token_type in token_types {
      let (frame, simulator) = capture_inbound_call_response(
        protocol,
        "RequestStartTransaction",
        json!({
          "remoteStartId": 12,
          "idToken": {"idToken": "TOKEN", "type": token_type},
          "evseId": 1
        }),
      )
      .await;
      let OcppFrame::CallResult { payload, .. } = frame else {
        panic!("expected CALLRESULT frame");
      };
      assert_eq!(payload["status"], "Accepted");
      let event = queued_payload(&simulator, "TransactionEvent");
      assert_eq!(event["idToken"]["idToken"], "TOKEN");
      assert_eq!(event["idToken"]["type"], token_type);
      assert_schema_valid(
        &schema_path(v2_x_schema_dir(protocol), "TransactionEventRequest.json"),
        &event,
      );
    }
  }
}

#[tokio::test]
async fn request_start_rejects_invalid_token_type_before_start() {
  for (protocol, token_type) in [
    (OcppVersion::V2_0_1, "DirectPayment"),
    (OcppVersion::V2_1, "TypeLongerThanTwentyChars"),
  ] {
    let (frame, simulator) = capture_inbound_call_response(
      protocol,
      "RequestStartTransaction",
      json!({
        "remoteStartId": 12,
        "idToken": {"idToken": "TOKEN", "type": token_type},
        "evseId": 1
      }),
    )
    .await;
    assert!(matches!(frame, OcppFrame::CallError { .. }));
    assert!(simulator.connectors[&1].transaction.is_none());
    assert!(simulator.queue.is_empty());
  }
}

#[tokio::test]
async fn request_start_v2_x_rejects_when_an_update_cannot_queue() {
  for protocol in v2_x_protocols() {
    let (mut write, _read, _server_write, mut server_read) =
      in_memory_ws_pair().await;
    let mut simulator = simulator_for_tests_with_protocol(protocol);
    simulator.config.outbound_queue_limit = 1;
    simulator
      .start_transaction(1, "ORIGINAL".to_string(), false, None, true)
      .expect("start transaction");
    simulator.try_send_next(&mut write).await.unwrap();
    let _ = read_ocpp_frame(&mut server_read).await;
    simulator.enqueue_heartbeat();

    simulator
      .handle_incoming_call(
        &mut write,
        "remote-start",
        "RequestStartTransaction",
        json!({
          "remoteStartId": 12,
          "idToken": {"idToken": "REPLACEMENT", "type": "ISO14443"},
          "evseId": 1
        }),
      )
      .await
      .expect("handle request start");
    let OcppFrame::CallResult { payload, .. } =
      read_ocpp_frame(&mut server_read).await
    else {
      panic!("expected CALLRESULT frame");
    };
    assert_eq!(payload["status"], "Rejected");
    let tx = simulator.connectors[&1].transaction.as_ref().unwrap();
    assert_eq!(tx.id_token, "ORIGINAL");
    assert_eq!(tx.id_token_type, "Central");
    assert_eq!(tx.remote_start_id, None);
    assert_eq!(simulator.queue.len(), 1);
    assert_eq!(simulator.queue[0].action, "Heartbeat");
  }
}

#[tokio::test]
async fn protocol_observers_match_same_id_exchanges_by_direction() {
  use crate::simulator::events::Publisher;
  use crate::{
    Direction, EventKind, MessageKind, ObservationError, ProtocolObservation,
  };

  let mut simulator = simulator_for_tests();
  let (publisher, _, mut events) = Publisher::new(simulator.config.protocol);
  simulator.observations = Some(publisher);
  simulator.connected = true;
  let (mut write, _read, _server_write, _server_read) =
    in_memory_ws_pair().await;
  simulator.enqueue_heartbeat();
  simulator.try_send_next(&mut write).await.unwrap();
  let id = simulator.pending.as_ref().unwrap().message_id.clone();

  // The peer may use the same ID for a CALL while our request is in flight.
  let remote = build_call(&id, "GetLocalListVersion", &json!({}));
  simulator.handle_ws_text(remote, &mut write).await.unwrap();
  let heartbeat = build_call_result(
    &id,
    &json!({
      "currentTime": "2026-11-27T12:00:00Z",
    }),
  );
  simulator
    .handle_ws_text(heartbeat, &mut write)
    .await
    .unwrap();
  drop(simulator);

  let mut exchanges = Vec::<ProtocolObservation>::new();
  loop {
    match events.recv().await {
      Ok(event) => {
        if let EventKind::Protocol(frame) = event.kind {
          assert_eq!(frame.message_id.as_deref(), Some(id.as_str()));
          assert!(frame.operation_id.is_none());
          exchanges.push(frame);
        }
      }
      Err(ObservationError::Closed) => break,
      Err(error) => panic!("{error}"),
    }
  }
  let metadata: Vec<_> = exchanges
    .iter()
    .map(|frame| (frame.direction, frame.kind, frame.action.as_deref()))
    .collect();
  assert_eq!(
    metadata,
    [
      (Direction::Outgoing, MessageKind::Call, Some("Heartbeat")),
      (
        Direction::Incoming,
        MessageKind::Call,
        Some("GetLocalListVersion")
      ),
      (
        Direction::Outgoing,
        MessageKind::CallResult,
        Some("GetLocalListVersion")
      ),
      (
        Direction::Incoming,
        MessageKind::CallResult,
        Some("Heartbeat")
      ),
    ]
  );
}

#[tokio::test]
async fn strict_start_rejects_an_unrepresentable_transaction_id() {
  let mut station = simulator_for_tests();
  station.config.strict = true;
  station
    .start_transaction(1, "driver".into(), false, None, true)
    .unwrap();
  let (mut write, _read, _server_write, _server_read) =
    in_memory_ws_pair().await;
  station.try_send_next(&mut write).await.unwrap();
  let id = station.pending.as_ref().unwrap().message_id.clone();
  station
    .handle_ws_text(
      json!([3, id, {
        "transactionId": u64::MAX, "idTagInfo": {"status": "Accepted"}
      }])
      .to_string(),
      &mut write,
    )
    .await
    .unwrap();
  assert!(station.connectors[&1].transaction.is_none());
}

#[tokio::test]
async fn peer_close_flushes_the_websocket_reply() {
  let (mut write, mut read, mut peer_write, mut peer_read) =
    in_memory_ws_pair().await;
  peer_write.send(Message::Close(None)).await.unwrap();
  let mut station = simulator_for_tests();
  let message = read.next().await.unwrap().unwrap();
  assert!(
    station
      .handle_ws_message(message, &mut write)
      .await
      .unwrap()
  );
  assert!(matches!(
    peer_read.next().await.unwrap().unwrap(),
    Message::Close(_)
  ));
}
