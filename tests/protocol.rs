//! Exercises the simulator against a local WebSocket CSMS.

use std::collections::BTreeSet;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use http::HeaderValue;
use http::header::{
  SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_EXTENSIONS, SEC_WEBSOCKET_PROTOCOL,
  UPGRADE,
};
use ocppsim::{
  BootRegistrationStatus, ConfigurationKey, ConfigurationOrigin,
  ConnectionState, Delivery, Direction, ErrorKind, Event, EventKind, Events,
  Measurand, MessageKind, MeterReading, MeterUpdate, MeterValue,
  ObservationError, OcppVersion, Operation, OperationError, OperationId,
  OperationOutcome, OperationStage, PasswordPolicy, RejectionStatus, Simulator,
  SimulatorHandle, SimulatorSettings, SimulatorSettingsBuilder,
  StartTransactionOperation, TransactionStart,
};
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::{WebSocketStream, accept_hdr_async};

/// Maximum wait for a single test exchange or observable state change.
const DEADLINE: Duration = Duration::from_secs(3);
/// Fixed CSMS clock value for reproducible responses.
const NOW: &str = "2026-12-01T00:00:00Z";

/// A response field appended to the server's normal handshake.
type ResponseHeader = (http::HeaderName, &'static str);
const SECOND_ACCEPT: ResponseHeader = (SEC_WEBSOCKET_ACCEPT, "second-accept");
const UNREQUESTED_EXTENSION: ResponseHeader =
  (SEC_WEBSOCKET_EXTENSIONS, "permessage-deflate");
const OTHER_UPGRADE: ResponseHeader = (UPGRADE, "h2c");

/// Availability targets for the first physical connector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AvailabilityTarget {
  Station,
  Evse,
  Connector,
}

/// Local CSMS peer paired with the simulator and its observation stream.
struct Csms {
  /// Owns the station task until the test shuts it down.
  simulator: Simulator,
  /// Submits station commands and reads snapshots during an exchange.
  handle: SimulatorHandle,
  /// Listening socket retained so the station can reconnect to the same URL.
  listener: TcpListener,
  /// CSMS end of the current OCPP session.
  socket: WebSocketStream<TcpStream>,
  /// Subscription opened at simulator startup.
  events: Events,
  /// Events consumed so far, in publication order.
  history: Vec<Event>,
}

impl Csms {
  /// Registers a station with the selected dialect and outbound queue limit.
  async fn connect(protocol: OcppVersion, queue_limit: usize) -> Self {
    Self::connect_with(
      SimulatorSettings::builder().protocol(protocol),
      queue_limit,
    )
    .await
  }

  /// Registers a station with custom settings on a fresh loopback port.
  async fn connect_with(
    builder: SimulatorSettingsBuilder,
    queue_limit: usize,
  ) -> Self {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    Self::connect_on(listener, builder, queue_limit).await
  }

  /// Opens a connection and completes registration on the supplied listener.
  async fn connect_on(
    listener: TcpListener,
    builder: SimulatorSettingsBuilder,
    queue_limit: usize,
  ) -> Self {
    let mut peer = Self::open_on(listener, builder, queue_limit).await;
    let protocol = peer.handle.observations().snapshot().protocol;
    peer.register(protocol).await;
    peer
  }

  /// Accepts boot, stops heartbeats, and acknowledges the initial reports
  /// for the controller (1.6 only) and the first physical connector.
  async fn register(&mut self, protocol: OcppVersion) {
    let boot = self.call("BootNotification").await;
    self.reply(&boot, boot_response()).await;
    self
      .expect_registration(BootRegistrationStatus::Accepted)
      .await;
    let mut stop = self.handle.stop_heartbeat().unwrap();
    wait_operation(&mut stop).await.unwrap();
    let reports = if protocol == OcppVersion::V1_6 { 2 } else { 1 };
    for _ in 0..reports {
      let status = self.call("StatusNotification").await;
      self.acknowledge_status(&status).await;
    }
  }

  /// Waits until the station processes the status acknowledgement.
  async fn acknowledge_status(&mut self, status: &Value) {
    self.reply(status, json!({})).await;
    self
      .event(|event| {
        matches!(&event.kind, EventKind::Protocol(message)
        if message.direction == Direction::Incoming
          && message.message_id.as_deref() == status[1].as_str())
      })
      .await;
  }

  /// Checks the immediate reply without consuming out-of-order reports.
  async fn change_availability(
    &mut self,
    target: AvailabilityTarget,
    status: &str,
    expected: &str,
  ) {
    let id = uuid::Uuid::new_v4().to_string();
    let payload = match (self.handle.observations().snapshot().protocol, target)
    {
      (OcppVersion::V1_6, AvailabilityTarget::Evse) => {
        panic!("1.6 has no EVSE target")
      }
      (OcppVersion::V1_6, _) => json!({
        "connectorId": u16::from(target == AvailabilityTarget::Connector), "type": status
      }),
      (_, AvailabilityTarget::Station) => json!({"operationalStatus":status}),
      (_, AvailabilityTarget::Evse) => {
        json!({"evse":{"id":1},"operationalStatus":status})
      }
      (_, AvailabilityTarget::Connector) => {
        json!({"evse":{"id":1,"connectorId":1},"operationalStatus":status})
      }
    };
    self
      .send(json!([2, id, "ChangeAvailability", payload]))
      .await;
    assert_eq!(self.frame().await, json!([3, id, {"status": expected}]));
  }

  /// Checks the next report for connector 1 without skipping earlier frames.
  async fn expect_status_report(&mut self, expected: &str) {
    let report = self.frame().await;
    assert_eq!(report[2], "StatusNotification");
    assert_eq!(report[3]["connectorId"], 1);
    if self.handle.observations().snapshot().protocol == OcppVersion::V1_6 {
      assert_eq!(report[3]["status"], expected);
    } else {
      assert_eq!(report[3]["evseId"], 1);
      assert_eq!(report[3]["connectorStatus"], expected);
    }
    self.acknowledge_status(&report).await;
  }

  /// Checks both the next report and the local charging phase.
  async fn expect_connector_status(
    &mut self,
    wire: &str,
    local: ocppsim::ConnectorStatus,
  ) {
    self.expect_status_report(wire).await;
    assert_eq!(
      self.handle.observations().snapshot().connectors[&1].status,
      local
    );
  }

  /// Checks the reservation decision without skipping unexpected reports.
  async fn expect_reservation(&mut self, expected: &str) {
    self.expect_reservation_id(7, expected).await;
  }

  /// Requests an explicit reservation ID under the current dialect.
  async fn expect_reservation_id(&mut self, booking: i64, expected: &str) {
    let id = uuid::Uuid::new_v4().to_string();
    let reserve = match self.handle.observations().snapshot().protocol {
      OcppVersion::V1_6 => json!({
        "connectorId": 1, "reservationId": booking,
        "expiryDate": "2035-01-01T00:00:00Z", "idTag": "driver"
      }),
      _ => json!({
        "evseId": 1, "id": booking, "expiryDateTime": "2035-01-01T00:00:00Z",
        "idToken": {"type": "Central", "idToken": "driver"}
      }),
    };
    self.send(json!([2, id, "ReserveNow", reserve])).await;
    assert_eq!(self.frame().await, json!([3, id, {"status": expected}]));
  }

  /// Cancels the booking made by `expect_reservation`.
  async fn cancel_reservation(&mut self) {
    let id = uuid::Uuid::new_v4().to_string();
    self
      .send(json!([2, id, "CancelReservation", {"reservationId":7}]))
      .await;
    assert_eq!(self.frame().await, json!([3, id, {"status":"Accepted"}]));
  }

  /// Plugs an EV into connector 1 without presenting a reservation token.
  async fn occupy_reserved_connector(&mut self) {
    self.expect_reservation("Accepted").await;
    self.expect_status_report("Reserved").await;
    let mut plug = self
      .handle
      .set_connector_phase(1, ocppsim::ConnectorPhase::Occupied)
      .unwrap();
    self.expect_status_report("Reserved").await;
    wait_operation(&mut plug).await.unwrap();
  }

  /// Requests an independent live sample of the first OCPP 2.x connector.
  async fn trigger_connector_status(&mut self) {
    self
      .send(json!([2, "status", "TriggerMessage", {
        "requestedMessage":"StatusNotification","evse":{"id":1,"connectorId":1}
      }]))
      .await;
    assert_eq!(
      self.frame().await,
      json!([3,"status",{"status":"Accepted"}])
    );
  }

  /// Checks for unexpected reports before the next explicit request.
  async fn expect_heartbeat_next(&mut self) {
    let mut beat = self.handle.heartbeat().unwrap();
    let frame = self.frame().await;
    assert_eq!(frame[2], "Heartbeat");
    self.reply_background(&frame).await;
    wait_operation(&mut beat).await.unwrap();
  }

  /// Completes the handshake and leaves the boot exchange to the caller.
  async fn open_on(
    listener: TcpListener,
    builder: SimulatorSettingsBuilder,
    queue_limit: usize,
  ) -> Self {
    let address = listener.local_addr().unwrap();
    let settings = builder
      .connection(format!("ws://{address}/ocpp"), "CP-TEST")
      .request_timeout(Duration::from_secs(5))
      .outbound_queue_limit(queue_limit)
      .build()
      .unwrap();
    let protocol = settings.protocol();
    let (simulator, events) = Simulator::start(settings).unwrap();
    Self::connect_started(listener, protocol, simulator, events).await
  }

  /// Connects a running station after any offline configuration writes.
  async fn connect_started(
    listener: TcpListener,
    protocol: OcppVersion,
    simulator: Simulator,
    events: Events,
  ) -> Self {
    let handle = simulator.handle().clone();
    let mut connect = handle.connect().unwrap();
    let socket = Self::accept(&listener, protocol).await;
    assert_eq!(
      wait_operation(&mut connect).await.unwrap(),
      OperationOutcome::Local
    );
    Self {
      simulator,
      handle,
      listener,
      socket,
      events,
      history: Vec::new(),
    }
  }

  /// Checks the station's proposed subprotocol and echoes it in the handshake.
  async fn accept(
    listener: &TcpListener,
    protocol: OcppVersion,
  ) -> WebSocketStream<TcpStream> {
    Self::accept_with_extra_header(listener, protocol, None).await
  }

  /// Optionally appends a field after the expected handshake headers.
  async fn accept_with_extra_header(
    listener: &TcpListener,
    protocol: OcppVersion,
    extra: Option<ResponseHeader>,
  ) -> WebSocketStream<TcpStream> {
    let (stream, _) =
      timeout(DEADLINE, listener.accept()).await.unwrap().unwrap();
    // Tungstenite requires its unboxed HTTP error response in this callback.
    #[allow(clippy::result_large_err)]
    let callback = |request: &Request, mut response: Response| {
      assert_eq!(
        request.headers()[SEC_WEBSOCKET_PROTOCOL],
        protocol.subprotocol()
      );
      response.headers_mut().insert(
        SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static(protocol.subprotocol()),
      );
      if let Some((name, value)) = extra {
        response
          .headers_mut()
          .append(name, HeaderValue::from_static(value));
      }
      Ok(response)
    };
    timeout(DEADLINE, accept_hdr_async(stream, callback))
      .await
      .unwrap()
      .unwrap()
  }

  /// Reads the next JSON frame, skipping WebSocket pings and pongs.
  async fn frame(&mut self) -> Value {
    timeout(DEADLINE, async {
      loop {
        match self.socket.next().await.unwrap().unwrap() {
          Message::Text(text) => return serde_json::from_str(&text).unwrap(),
          Message::Ping(_) | Message::Pong(_) => {}
          frame => panic!("unexpected WebSocket frame: {frame:?}"),
        }
      }
    })
    .await
    .expect("simulator should send a frame")
  }

  /// Checks the fallback response to a malformed OCPP envelope.
  async fn expect_protocol_error(&mut self) {
    let error = self.frame().await;
    assert_eq!(error[0], 4);
    assert_eq!(error[1], "-1");
    assert_eq!(error[2], "ProtocolError");
  }

  /// Sends a JSON value as one WebSocket text message.
  async fn send(&mut self, frame: Value) {
    self
      .socket
      .send(Message::text(frame.to_string()))
      .await
      .unwrap();
  }

  /// Sends a CALLRESULT with the request's message ID.
  async fn reply(&mut self, request: &Value, payload: Value) {
    self.send(json!([3, request[1], payload])).await;
  }

  /// Waits for the requested CALL while answering routine station traffic.
  async fn call(&mut self, action: &str) -> Value {
    timeout(DEADLINE, async {
      loop {
        let frame = self.frame().await;
        assert_eq!(frame[0], 2);
        if frame[2] == action {
          return frame;
        }
        self.reply_background(&frame).await;
      }
    })
    .await
    .expect("expected request action")
  }

  /// Answers status reports and heartbeats and fails on unexpected actions.
  async fn reply_background(&mut self, frame: &Value) {
    let payload = match frame[2].as_str().unwrap() {
      "StatusNotification" => json!({}),
      "Heartbeat" => json!({ "currentTime": NOW }),
      action => panic!("unexpected request: {action}"),
    };
    self.reply(frame, payload).await;
  }

  /// Waits for a CSMS command's result and returns its payload.
  async fn response(&mut self, id: &str) -> Value {
    timeout(DEADLINE, async {
      loop {
        let frame = self.frame().await;
        if frame[0] == 3 && frame[1] == id {
          return frame[2].clone();
        }
        assert_eq!(frame[0], 2);
        self.reply_background(&frame).await;
      }
    })
    .await
    .expect("expected remote-command response")
  }

  /// Records events through the first match and returns the matching event.
  async fn event(&mut self, predicate: impl Fn(&Event) -> bool) -> Event {
    timeout(DEADLINE, async {
      loop {
        let event = self.events.recv().await.unwrap();
        let matched = predicate(&event);
        self.history.push(event.clone());
        if matched {
          return event;
        }
      }
    })
    .await
    .expect("expected structured event")
  }

  /// Returns the projected payload of a station-initiated operation.
  async fn observed_request(&mut self, id: OperationId) -> Value {
    let event = self
      .event(|event| {
        matches!(&event.kind, EventKind::Protocol(message)
          if message.direction == Direction::Outgoing
            && message.operation_id == Some(id))
      })
      .await;
    let EventKind::Protocol(message) = event.kind else {
      unreachable!()
    };
    message.payload.expect("expected a projected payload")
  }

  /// Checks that the registration event and the snapshot agree.
  async fn expect_registration(&mut self, expected: BootRegistrationStatus) {
    self
      .event(|event| {
        matches!(event.kind,
          EventKind::RegistrationChanged(Some(status)) if status == expected
        )
      })
      .await;
    assert_eq!(
      self.handle.observations().snapshot().registration,
      Some(expected)
    );
  }

  /// Leaves the station pending for a minute and checks the transition.
  async fn defer_registration(&mut self, request: &Value) {
    assert_eq!(request[2], "BootNotification");
    self
      .reply(
        request,
        json!({"status": "Pending", "currentTime": NOW, "interval": 60}),
      )
      .await;
    self
      .expect_registration(BootRegistrationStatus::Pending)
      .await;
  }

  /// Replies to a CALL and checks the receipt against its action and wire ID.
  async fn exchange(
    &mut self,
    mut operation: Operation,
    action: &str,
    payload: Value,
  ) -> (OperationId, Value) {
    let request = self.call(action).await;
    self.reply(&request, payload).await;
    let result = wait_operation(&mut operation).await.unwrap();
    assert!(matches!(result, OperationOutcome::Acknowledged {
      action: observed_action, message_id, ..
    } if observed_action == action && message_id == request[1]));
    (operation.id(), request)
  }

  /// Waits until the operation's request enters the outbound queue.
  async fn wait_queued(&mut self, id: OperationId) {
    self
      .event(|event| {
        matches!(&event.kind, EventKind::Operation(op) if op.id == id
        && matches!(op.stage, OperationStage::Queued { .. }))
      })
      .await;
  }

  /// Shuts down the station, drains events, and verifies their order.
  async fn finish(mut self) -> Vec<Event> {
    timeout(DEADLINE, self.simulator.shutdown())
      .await
      .unwrap()
      .unwrap();
    timeout(DEADLINE, async {
      loop {
        match self.events.recv().await {
          Ok(event) => self.history.push(event),
          Err(ObservationError::Closed) => break,
          Err(error) => panic!("incomplete observation history: {error}"),
        }
      }
    })
    .await
    .expect("shutdown closes the event stream");
    assert!(self.history.windows(2).all(|events| {
      events[0].sequence < events[1].sequence
        && events[0].elapsed <= events[1].elapsed
        && events[0].instance == events[1].instance
    }));
    self.history
  }

  /// Accepts a station-initiated start and checks its receipt and snapshot.
  async fn start_local_transaction(
    &mut self,
    protocol: OcppVersion,
  ) -> (StartTransactionOperation, Value) {
    let action = if protocol == OcppVersion::V1_6 {
      "StartTransaction"
    } else {
      "TransactionEvent"
    };
    let mut operation = self
      .handle
      .start_transaction(1, "private-test-token")
      .unwrap();
    let request = self.call(action).await;
    self
      .reply(&request, accepted_start_response(protocol))
      .await;
    let TransactionStart {
      transaction,
      message_id,
      ..
    } = operation.wait_for(DEADLINE).await.unwrap().unwrap();
    assert_eq!(message_id.as_deref(), request[1].as_str());
    let snapshot = self.handle.observations().snapshot();
    assert_eq!(
      snapshot.connectors[&1].transaction.as_ref(),
      Some(&transaction)
    );
    assert!(transaction.authorization_accepted);
    assert_eq!(
      transaction.csms_id,
      (protocol == OcppVersion::V1_6).then_some(42)
    );
    assert_eq!(
      transaction.transaction_uid.is_some(),
      protocol != OcppVersion::V1_6
    );
    (operation, request)
  }

  /// Sets connector 1's energy register and checks the snapshot.
  async fn update_energy(&mut self, wh: i64) {
    let mut update = self
      .handle
      .update_meter(1, MeterUpdate::Set(MeterReading::energy(wh)))
      .unwrap();
    assert_eq!(
      wait_operation(&mut update).await.unwrap(),
      OperationOutcome::Local
    );
    let snapshot = self.handle.observations().snapshot();
    let energy = snapshot.connectors[&1]
      .readings
      .iter()
      .find(|reading| {
        reading.measurand() == Measurand::EnergyActiveImportRegister
      })
      .unwrap();
    assert_eq!(energy.unit(), "Wh");
    assert_eq!(energy.value().as_i64(), Some(wh));
  }
}

/// Accepts registration with a one-hour heartbeat interval.
fn boot_response() -> Value {
  json!({ "status": "Accepted", "currentTime": NOW, "interval": 3600 })
}

/// Accepts the credential and assigns transaction ID 42 for OCPP 1.6.
fn accepted_start_response(protocol: OcppVersion) -> Value {
  if protocol == OcppVersion::V1_6 {
    json!({ "transactionId": 42, "idTagInfo": { "status": "Accepted" } })
  } else {
    json!({ "idTokenInfo": { "status": "Accepted" } })
  }
}

/// Returns the receipt outcome or fails the test if the deadline expires.
async fn wait_operation(
  operation: &mut Operation,
) -> Result<OperationOutcome, OperationError> {
  timeout(DEADLINE, operation.wait())
    .await
    .expect("operation completes within its test deadline")
}

/// Checks the originating operation on both directions of an exchange.
fn assert_exchange_origin(
  history: &[Event],
  operation: OperationId,
  frame: &Value,
) {
  for direction in [Direction::Outgoing, Direction::Incoming] {
    assert!(history.iter().any(|event| {
      matches!(&event.kind, EventKind::Protocol(message)
        if message.direction == direction
          && message.message_id.as_deref() == frame[1].as_str()
          && message.operation_id == Some(operation)
          && message.action.as_deref() == frame[2].as_str())
    }));
  }
}

/// Checks both directions of an exchange and the operation's progress events.
fn assert_correlated(
  history: &[Event],
  operation: OperationId,
  frame: &Value,
  applied: bool,
) {
  assert_exchange_origin(history, operation, frame);
  let stages: Vec<_> = history
    .iter()
    .filter_map(|event| match &event.kind {
      EventKind::Operation(progress) if progress.id == operation => {
        Some(&progress.stage)
      }
      _ => None,
    })
    .collect();
  let (submitted, stages) = stages.split_first().unwrap();
  assert_eq!(**submitted, OperationStage::Submitted);
  let stages = if applied {
    let (first, rest) = stages.split_first().unwrap();
    assert_eq!(**first, OperationStage::Applied);
    rest
  } else {
    stages
  };
  assert!(matches!(
    stages,
    [
      OperationStage::Queued { .. },
      OperationStage::Sent { .. },
      OperationStage::Finished(Ok(_))
    ]
  ));
}

/// Checks transaction IDs and meter values across start, sample, and stop.
fn assert_transaction_wire(
  protocol: OcppVersion,
  transaction_uid: Option<&str>,
  start: &Value,
  meter: &Value,
  stop: &Value,
) {
  let reading = &meter[3]["meterValue"][0]["sampledValue"][0];
  assert_eq!(reading["measurand"], "Energy.Active.Import.Register");
  if protocol == OcppVersion::V1_6 {
    assert_eq!(reading["context"], "Sample.Periodic");
    assert_eq!(start[3]["connectorId"], 1);
    assert_eq!(start[3]["meterStart"], 0);
    assert_eq!(meter[3]["connectorId"], 1);
    assert_eq!(meter[3]["transactionId"], 42);
    assert_eq!(reading["value"], "12000");
    assert_eq!(reading["unit"], "Wh");
    assert_eq!(stop[3]["transactionId"], 42);
    assert_eq!(stop[3]["meterStop"], 12_000);
  } else {
    for (frame, event_type, context) in [
      (start, "Started", "Transaction.Begin"),
      (meter, "Updated", "Sample.Periodic"),
      (stop, "Ended", "Transaction.End"),
    ] {
      assert_eq!(frame[3]["eventType"], event_type);
      assert_eq!(
        frame[3]["meterValue"][0]["sampledValue"][0]["context"],
        context
      );
      assert_eq!(frame[3]["evse"]["id"], 1);
      assert_eq!(frame[3]["evse"]["connectorId"], 1);
      assert_eq!(
        frame[3]["transactionInfo"]["transactionId"].as_str(),
        transaction_uid
      );
    }
    assert_eq!(reading["value"], 12_000);
    assert_eq!(reading["unitOfMeasure"]["unit"], "Wh");
    assert!(start[3]["seqNo"].as_u64() < meter[3]["seqNo"].as_u64());
    assert!(meter[3]["seqNo"].as_u64() < stop[3]["seqNo"].as_u64());
  }
}

#[tokio::test]
async fn connection_receipts_distinguish_local_tls_and_http_refusal() {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let address = listener.local_addr().unwrap();
  let missing_ca = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
    .join("target")
    .join(format!("missing-ca-{}.pem", std::process::id()));
  let settings = SimulatorSettings::builder()
    .connection(format!("wss://{address}"), "CP")
    .connectors(2)
    .ca_certificate(&missing_ca)
    .build()
    .unwrap();
  let (simulator, _) = Simulator::start(settings).unwrap();
  let handle = simulator.handle();
  let error = wait_operation(&mut handle.connect().unwrap())
    .await
    .unwrap_err();
  assert_eq!(error.kind(), ErrorKind::InvalidInput);
  assert_eq!(error.delivery(), Delivery::NotSent);
  assert!(!error.was_applied());
  assert!(error.message().contains("CA certificate file"));
  assert!(
    error
      .message()
      .contains(&std::io::ErrorKind::NotFound.to_string())
  );

  let settings = SimulatorSettings::builder()
    .connection(format!("ws://{address}"), "REPLACEMENT")
    .ca_certificate(missing_ca)
    .build()
    .unwrap();
  let mut events = handle.observations().subscribe();
  let mut connect = handle.connect_with(settings).unwrap();
  let (stream, _) =
    timeout(DEADLINE, listener.accept()).await.unwrap().unwrap();
  // Tungstenite's handshake callback returns its HTTP error response by value.
  #[allow(clippy::result_large_err)]
  let refuse = |_: &Request, _: Response| {
    Err(
      http::Response::builder()
        .status(403)
        .body(Some("private response detail".to_owned()))
        .unwrap(),
    )
  };
  assert!(
    timeout(DEADLINE, accept_hdr_async(stream, refuse))
      .await
      .unwrap()
      .is_err()
  );
  let error = wait_operation(&mut connect).await.unwrap_err();
  assert_eq!(error.kind(), ErrorKind::Unavailable);
  assert_eq!(error.delivery(), Delivery::NotSent);
  assert!(error.was_applied());
  let snapshot = handle.observations().snapshot();
  assert_eq!(snapshot.cp_id.as_deref(), Some("REPLACEMENT"));
  assert!(!snapshot.connectors.contains_key(&2));
  assert!(error.message().contains("HTTP 403"));
  assert!(!format!("{error:?}").contains("private response detail"));
  simulator.shutdown().await.unwrap();
  let mut stages = Vec::new();
  while let Ok(event) = events.recv().await {
    if let EventKind::Operation(op) = event.kind
      && op.id == connect.id()
    {
      stages.push(op.stage);
    }
  }
  assert_eq!(
    stages,
    [
      OperationStage::Submitted,
      OperationStage::Applied,
      OperationStage::Finished(Err(error)),
    ]
  );
}

#[tokio::test]
async fn protocol_switch_drops_the_2_0_1_offline_threshold() {
  use ConfigurationKey::{MeterValueSampleInterval, OfflineThreshold};

  let mut peer = Csms::connect(OcppVersion::V2_0_1, 10).await;
  let handle = peer.handle.clone();
  // Both values represent zero but exceed the OCPP 1.6 length limit.
  let value = "0".repeat(501);
  set_offline_threshold(&mut peer, &value).await;
  handle.disconnect().unwrap().wait().await.unwrap();
  handle
    .set_configuration(MeterValueSampleInterval, &value)
    .unwrap()
    .wait()
    .await
    .unwrap();
  let before = handle.observations().snapshot();
  assert_eq!(
    before.configuration[&OfflineThreshold].origin,
    ConfigurationOrigin::Csms
  );
  let target = SimulatorSettings::builder()
    .connection(
      format!("ws://{}/ocpp", peer.listener.local_addr().unwrap()),
      "CP-TEST",
    )
    .protocol(OcppVersion::V1_6);
  // Explicitly supplying the key in a 1.6 profile is still invalid.
  assert!(
    target
      .clone()
      .configuration(OfflineThreshold, "30")
      .build()
      .is_err()
  );
  let mut connect = handle
    .connect_with(target.clone().build().unwrap())
    .unwrap();
  let error = wait_operation(&mut connect).await.unwrap_err();
  assert_eq!(error.kind(), ErrorKind::InvalidInput);
  assert!(
    error.message().contains(MeterValueSampleInterval.as_str()),
    "{error}"
  );
  assert!(!error.was_applied());
  assert_eq!(handle.observations().snapshot(), before);

  // Replacing the shared key is sufficient. OCPP 1.6 has no threshold.
  let settings = target
    .configuration(MeterValueSampleInterval, "44")
    .build()
    .unwrap();
  let mut retry = handle.connect_with(settings).unwrap();
  peer.socket = tokio::select! {
    res = wait_operation(&mut retry) => panic!("switch failed: {res:?}"),
    socket = Csms::accept(&peer.listener, OcppVersion::V1_6) => socket,
  };
  wait_operation(&mut retry).await.unwrap();
  let after = handle.observations().snapshot();
  assert!(!after.configuration.contains_key(&OfflineThreshold));
  assert_eq!(
    after.configuration[&MeterValueSampleInterval]
      .value
      .as_deref(),
    Some("44")
  );
  peer.finish().await;
}

#[tokio::test]
async fn settings_changes_keep_reservations_cancelable() {
  use OcppVersion::{V1_6, V2_0_1, V2_1};

  let large = i64::from(i32::MAX) + 1;
  for protocol in [V2_0_1, V2_1] {
    check_reservation_switch(V1_6, false, large, protocol, false).await;
  }
  for source in [V1_6, V2_0_1, V2_1] {
    // In 2.1 the initial negative reservation requires permissive mode.
    check_reservation_switch(source, source != V2_1, -1, V2_1, true).await;
  }
}

/// Checks atomic rejection, cancellation under the original settings and retry.
async fn check_reservation_switch(
  source: OcppVersion,
  strict: bool,
  id: i64,
  destination: OcppVersion,
  target_strict: bool,
) {
  let initial = SimulatorSettings::builder().protocol(source).strict(strict);
  let mut peer = Csms::connect_with(initial, 10).await;
  peer.expect_reservation_id(id, "Accepted").await;
  peer.expect_status_report("Reserved").await;
  peer.handle.disconnect().unwrap().wait().await.unwrap();
  let before = peer.handle.observations().snapshot();
  assert_eq!(before.connectors[&1].reservation_id, Some(id));

  let target = SimulatorSettings::builder()
    .connection(
      format!("ws://{}/ocpp", peer.listener.local_addr().unwrap()),
      "CP-TEST",
    )
    .protocol(destination)
    .strict(target_strict)
    .build()
    .unwrap();
  let mut switch = peer.handle.connect_with(target.clone()).unwrap();
  let error = wait_operation(&mut switch).await.unwrap_err();
  assert_eq!(error.kind(), ErrorKind::InvalidInput);
  assert!(error.message().contains("reservationId"));
  assert!(!error.was_applied());
  assert_eq!(peer.handle.observations().snapshot(), before);

  let mut reconnect = peer.handle.connect().unwrap();
  peer.socket = Csms::accept(&peer.listener, source).await;
  wait_operation(&mut reconnect).await.unwrap();
  peer
    .send(json!([2, "release", "CancelReservation", {
      "reservationId": id
    }]))
    .await;
  assert_eq!(peer.response("release").await["status"], "Accepted");
  peer.expect_status_report("Available").await;
  peer.handle.disconnect().unwrap().wait().await.unwrap();
  let mut switch = peer.handle.connect_with(target).unwrap();
  peer.socket = Csms::accept(&peer.listener, destination).await;
  wait_operation(&mut switch).await.unwrap();
  peer.finish().await;
}

#[tokio::test]
async fn protocol_changes_validate_retained_overrides_before_applying() {
  use ConfigurationKey::{
    CpoName, MeterValueSampleInterval, OrganizationName,
    SupportedFileTransferProtocols,
  };

  for (protocol, limit) in
    [(OcppVersion::V1_6, 500), (OcppVersion::V2_0_1, 1000)]
  {
    let mut peer = Csms::connect(OcppVersion::V2_1, 10).await;
    let handle = peer.handle.clone();
    // Keep the list HTTPS-only. Resetting it to defaults would enable HTTP.
    let protocols = format!("{}HTTPS", "HTTPS,".repeat(limit / 6));
    peer
      .send(json!([2, "set", "SetVariables", {
        "setVariableData": [{
          "component": {"name": "SecurityCtrlr"},
          "variable": {"name": "SupportedFileTransferProtocols"},
          "attributeValue": protocols
        }]
      }]))
      .await;
    let result = peer.response("set").await;
    assert_eq!(
      result["setVariableResult"][0]["attributeStatus"],
      "Accepted"
    );
    handle.disconnect().unwrap().wait().await.unwrap();
    for (key, value) in [
      (OrganizationName, "a".repeat(limit + 1)),
      (MeterValueSampleInterval, "44".into()),
    ] {
      handle
        .set_configuration(key, value)
        .unwrap()
        .wait()
        .await
        .unwrap();
    }
    let before = handle.observations().snapshot();
    let target = SimulatorSettings::builder()
      .connection(
        format!("ws://{}/ocpp", peer.listener.local_addr().unwrap()),
        "NEW",
      )
      .protocol(protocol)
      .strict(true);
    for (key, other, value) in [
      (CpoName, SupportedFileTransferProtocols, "HTTPS"),
      (SupportedFileTransferProtocols, CpoName, "operator"),
    ] {
      let settings =
        target.clone().configuration(other, value).build().unwrap();
      let mut connect = handle.connect_with(settings).unwrap();
      let error = wait_operation(&mut connect).await.unwrap_err();
      assert_eq!(error.kind(), ErrorKind::InvalidInput);
      assert!(error.message().contains(key.as_str()));
      assert!(!error.was_applied());
      assert_eq!(handle.observations().snapshot(), before);
    }

    let settings = target
      .configuration(CpoName, "operator")
      .configuration(SupportedFileTransferProtocols, "HTTPS")
      .build()
      .unwrap();
    let mut connect = handle.connect_with(settings).unwrap();
    peer.socket = Csms::accept(&peer.listener, protocol).await;
    wait_operation(&mut connect).await.unwrap();
    let after = handle.observations().snapshot();
    for key in [CpoName, OrganizationName] {
      let entry = &after.configuration[&key];
      assert_eq!(entry.value.as_deref(), Some("operator"));
      assert_eq!(entry.origin, ConfigurationOrigin::Profile);
    }
    assert_eq!(
      after.configuration[&MeterValueSampleInterval],
      before.configuration[&MeterValueSampleInterval]
    );
    assert_eq!(
      after.configuration[&SupportedFileTransferProtocols]
        .value
        .as_deref(),
      Some("HTTPS")
    );
    peer.finish().await;
  }
}

#[tokio::test]
async fn connect_with_keeps_remote_transactions_at_the_original_target() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 100).await;
    let _ = peer.start_local_transaction(protocol).await;
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    let original = peer.handle.observations().snapshot();
    let url = format!("ws://{}/ocpp", peer.listener.local_addr().unwrap());
    let settings = SimulatorSettings::builder().protocol(protocol);
    for target in [
      settings
        .clone()
        .connection(format!("{url}/other"), "CP-TEST"),
      settings.clone().connection(&url, "CP-OTHER"),
      settings
        .clone()
        .protocol(OcppVersion::V2_0_1)
        .connection(&url, "CP-TEST"),
    ] {
      let mut attempt =
        peer.handle.connect_with(target.build().unwrap()).unwrap();
      let error = wait_operation(&mut attempt).await.unwrap_err();
      assert_eq!(error.kind(), ErrorKind::Unavailable);
      assert!(!error.was_applied());
      assert_eq!(peer.handle.observations().snapshot(), original);
    }

    // Two spellings of the same endpoint can continue the transaction.
    let target = settings
      .connection(format!("{url}/CP-TEST"), "CP-TEST")
      .append_cp_id(false)
      .build()
      .unwrap();
    let mut reconnect = peer.handle.connect_with(target).unwrap();
    peer.socket = Csms::accept(&peer.listener, protocol).await;
    wait_operation(&mut reconnect).await.unwrap();
    let boot = peer.call("BootNotification").await;
    peer.reply(&boot, boot_response()).await;
    peer
      .event(|event| {
        matches!(
          event.kind,
          EventKind::RegistrationChanged(Some(
            BootRegistrationStatus::Accepted
          ))
        )
      })
      .await;
    let action = if protocol == OcppVersion::V1_6 {
      "StopTransaction"
    } else {
      "TransactionEvent"
    };
    let stop = peer.handle.stop_transaction(1, None).unwrap();
    let (_, frame) = peer.exchange(stop, action, json!({})).await;
    if protocol == OcppVersion::V1_6 {
      assert_eq!(frame[3]["transactionId"], 42);
    } else {
      assert_eq!(frame[3]["eventType"], "Ended");
      let original_tx = original.connectors[&1].transaction.as_ref().unwrap();
      assert_eq!(
        frame[3]["transactionInfo"]["transactionId"].as_str(),
        original_tx.transaction_uid.as_deref()
      );
    }
  }
}

#[tokio::test]
async fn reconnected_offline_transactions_keep_local_stop_receipts() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 100).await;
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    let mut start = peer.handle.start_transaction(1, "driver").unwrap();
    let started = start.wait_for(DEADLINE).await.unwrap().unwrap();
    assert_eq!(started.message_id, None);
    reconnect(&mut peer).await;
    if protocol == OcppVersion::V2_0_1 {
      let report = peer.frame().await;
      assert_eq!(report[2], "StatusNotification");
      assert_eq!(report[3]["connectorStatus"], "Occupied");
      peer.acknowledge_status(&report).await;
    }

    let mut online = peer.handle.stop_transaction_online(1, None).unwrap();
    let error = wait_operation(&mut online).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unavailable);
    assert_eq!(error.delivery(), Delivery::NotSent);
    assert!(!error.was_applied());
    assert_eq!(
      peer.handle.observations().snapshot().connectors[&1].transaction,
      Some(started.transaction)
    );
    let reading = Measurand::EnergyActiveImportRegister;
    let meter = peer.handle.send_meter(1, reading).unwrap();
    let (_, report) = peer.exchange(meter, "MeterValues", json!({})).await;
    assert_eq!(report[3]["evseId"], 1);
    assert_eq!(
      report[3]["meterValue"][0]["sampledValue"][0]["context"],
      "Sample.Periodic"
    );
    let mut stop = peer.handle.stop_transaction(1, None).unwrap();
    assert_eq!(
      wait_operation(&mut stop).await.unwrap(),
      OperationOutcome::Local
    );
    assert!(
      peer.handle.observations().snapshot().connectors[&1]
        .transaction
        .is_none()
    );
    peer.simulator.shutdown().await.unwrap();
  }
}

#[tokio::test]
async fn operative_requests_cannot_free_a_connector_after_a_stop() {
  use ocppsim::ConnectorStatus::Finishing;

  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 10).await;
    let _ = peer.start_local_transaction(protocol).await;
    let stop = peer.handle.stop_transaction(1, None).unwrap();
    let v1_6 = protocol == OcppVersion::V1_6;
    let action = if v1_6 {
      "StopTransaction"
    } else {
      "TransactionEvent"
    };
    peer.exchange(stop, action, json!({})).await;
    let report = peer.call("StatusNotification").await;
    if v1_6 {
      assert_eq!(report[3]["status"], "Finishing");
    } else {
      assert_eq!(report[3]["connectorStatus"], "Occupied");
    }
    peer.acknowledge_status(&report).await;

    for (id, all) in [("target", false), ("station", true)] {
      let change = if v1_6 {
        json!({"connectorId": u16::from(!all), "type": "Operative"})
      } else if all {
        json!({"operationalStatus": "Operative"})
      } else {
        json!({"evse": {"id": 1}, "operationalStatus": "Operative"})
      };
      peer
        .send(json!([2, id, "ChangeAvailability", change]))
        .await;
      assert_eq!(peer.frame().await, json!([3, id, {"status": "Accepted"}]));
      assert_eq!(
        peer.handle.observations().snapshot().connectors[&1].status,
        Finishing
      );
    }

    peer.expect_reservation("Occupied").await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn restoring_a_parent_cannot_reopen_an_inoperative_connector() {
  use AvailabilityTarget::{Connector, Evse};
  use ocppsim::ConnectorStatus::{Available, Unavailable};

  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 10).await;
    peer
      .change_availability(Connector, "Inoperative", "Accepted")
      .await;
    peer
      .expect_connector_status("Unavailable", Unavailable)
      .await;
    peer
      .change_availability(Evse, "Inoperative", "Accepted")
      .await;
    peer
      .change_availability(Evse, "Operative", "Accepted")
      .await;
    assert_eq!(
      peer.handle.observations().snapshot().connectors[&1].status,
      Unavailable
    );
    // Read the next frames directly to catch any premature status report.
    peer.expect_reservation("Unavailable").await;
    let token = json!({"type": "Central", "idToken": "driver"});
    peer
      .send(json!([2, "start", "RequestStartTransaction", {
        "evseId": 1, "remoteStartId": 12, "idToken": token
      }]))
      .await;
    assert_eq!(
      peer.frame().await,
      json!([3, "start", {"status": "Rejected"}])
    );
    peer
      .change_availability(Connector, "Operative", "Accepted")
      .await;
    peer.expect_connector_status("Available", Available).await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn a_pending_stop_preserves_each_remaining_v2_x_outage() {
  use AvailabilityTarget::{Connector, Evse, Station};
  use ocppsim::ConnectorStatus::{Finishing, Occupied, Unavailable};

  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for remaining in [Station, Evse, Connector] {
      let mut peer = Csms::connect(protocol, 1).await;
      let _ = peer.start_local_transaction(protocol).await;
      peer.expect_connector_status("Occupied", Occupied).await;
      let mut stop = peer.handle.stop_transaction_online(1, None).unwrap();
      let end = peer.frame().await;
      assert_eq!(end[2], "TransactionEvent");
      assert_eq!(end[3]["eventType"], "Ended");

      // Withhold the end acknowledgement until only one outage remains.
      for target in [Evse, Station, Connector] {
        peer
          .change_availability(target, "Inoperative", "Scheduled")
          .await;
      }
      for target in [Station, Connector, Evse] {
        if target != remaining {
          peer
            .change_availability(target, "Operative", "Accepted")
            .await;
        }
      }
      let pending = peer.handle.observations().snapshot();
      assert_eq!(pending.connectors[&1].status, Finishing);
      assert!(pending.connectors[&1].transaction.is_some());
      assert_eq!(pending.queue_depth, 0);

      peer.reply(&end, json!({})).await;
      wait_operation(&mut stop).await.unwrap();
      peer
        .expect_connector_status("Unavailable", Unavailable)
        .await;
      peer
        .change_availability(remaining, "Operative", "Accepted")
        .await;
      peer.expect_connector_status("Occupied", Finishing).await;
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn reconnect_replays_the_connector_outage_after_start_rollback() {
  use AvailabilityTarget::{Connector, Evse, Station};
  use ocppsim::ConnectorStatus::{Available, Unavailable};

  let mut peer = Csms::connect(OcppVersion::V2_0_1, 1).await;
  // Keep the start queued so disconnect rolls it back before replay.
  let _held = peer.handle.heartbeat().unwrap();
  assert_eq!(peer.frame().await[2], "Heartbeat");
  let mut start = peer.handle.start_transaction(1, "driver").unwrap();
  peer.wait_queued(start.id()).await;
  peer
    .change_availability(Connector, "Inoperative", "Scheduled")
    .await;
  peer
    .change_availability(Station, "Inoperative", "Scheduled")
    .await;
  peer
    .change_availability(Station, "Operative", "Accepted")
    .await;

  wait_operation(&mut peer.handle.disconnect().unwrap())
    .await
    .unwrap();
  let failure = start.wait_for(DEADLINE).await.unwrap().unwrap_err();
  assert_eq!(failure.delivery(), Delivery::NotSent);
  let offline = peer.handle.observations().snapshot();
  assert!(offline.connectors[&1].transaction.is_none());
  assert_eq!(offline.connectors[&1].status, Unavailable);

  reconnect(&mut peer).await;
  peer
    .expect_connector_status("Unavailable", Unavailable)
    .await;
  peer
    .change_availability(Evse, "Operative", "Accepted")
    .await;
  assert_eq!(
    peer.handle.observations().snapshot().connectors[&1].status,
    Unavailable
  );
  peer
    .change_availability(Connector, "Operative", "Accepted")
    .await;
  peer.expect_connector_status("Available", Available).await;
  peer.finish().await;
}

#[tokio::test]
async fn recovery_waits_for_the_session_even_under_another_outage() {
  use AvailabilityTarget::{Connector, Evse, Station};
  use ocppsim::{ConnectorCondition, ConnectorStatus};

  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut cases = vec![(Connector, None)];
    if protocol != OcppVersion::V1_6 {
      for first in [Connector, Evse, Station] {
        for second in [Station, Evse, Connector] {
          if first != second {
            cases.push((first, Some(second)));
          }
        }
      }
    }
    for (target, other) in cases {
      for (condition, pending) in [
        (ConnectorCondition::Faulted, false),
        (ConnectorCondition::Unavailable, false),
        (ConnectorCondition::Faulted, true),
        (ConnectorCondition::Unavailable, true),
      ] {
        if pending && other.is_none() {
          continue;
        }
        let mut peer = Csms::connect(protocol, 1).await;
        let _ = peer.start_local_transaction(protocol).await;
        let initial = peer.frame().await;
        peer.acknowledge_status(&initial).await;
        if let Some(scope) = other
          && pending
        {
          peer
            .change_availability(scope, "Inoperative", "Scheduled")
            .await;
        }
        let change = peer.handle.set_connector_condition(1, condition).unwrap();
        peer.exchange(change, "StatusNotification", json!({})).await;
        if protocol != OcppVersion::V1_6 {
          if condition == ConnectorCondition::Faulted {
            expect_transition(&mut peer, "AbnormalCondition", "SuspendedEVSE")
              .await;
          } else {
            expect_charging_state(&mut peer, "SuspendedEVSE").await;
          }
        }
        peer
          .change_availability(target, "Inoperative", "Accepted")
          .await;
        if let Some(scope) = other
          && !pending
        {
          peer
            .change_availability(scope, "Inoperative", "Accepted")
            .await;
        }
        for _ in 0..2 {
          peer
            .change_availability(target, "Operative", "Scheduled")
            .await;
        }
        // Repairing the local condition must leave the administrative
        // restriction in place until the CSMS acknowledges the stop.
        let repair = peer
          .handle
          .set_connector_condition(1, ConnectorCondition::Normal)
          .unwrap();
        let (_, report) =
          peer.exchange(repair, "StatusNotification", json!({})).await;
        let v1_6 = protocol == OcppVersion::V1_6;
        let field = if v1_6 { "status" } else { "connectorStatus" };
        assert_eq!(report[3][field], "Unavailable");
        let mut stop = peer.handle.stop_transaction_online(1, None).unwrap();
        let action = if v1_6 {
          "StopTransaction"
        } else {
          "TransactionEvent"
        };
        let end = peer.frame().await;
        assert_eq!(end[2], action);
        peer.reply(&end, json!({})).await;
        wait_operation(&mut stop).await.unwrap();
        if let Some(scope) = other {
          peer
            .expect_connector_status(
              "Unavailable",
              ConnectorStatus::Unavailable,
            )
            .await;
          peer.expect_reservation("Unavailable").await;
          peer
            .change_availability(scope, "Operative", "Accepted")
            .await;
        }
        let wire = if v1_6 { "Finishing" } else { "Occupied" };
        peer
          .expect_connector_status(wire, ConnectorStatus::Finishing)
          .await;
        peer.expect_reservation("Occupied").await;
        peer.finish().await;
      }
    }
  }
}

#[tokio::test]
async fn station_availability_accounts_for_other_operational_evses() {
  use AvailabilityTarget::Station;
  use ocppsim::ConnectorCondition;

  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let settings = SimulatorSettings::builder()
      .protocol(protocol)
      .connectors(2);
    let mut peer = Csms::connect_with(settings, 2).await;
    let second = peer.frame().await;
    assert_eq!(second[3]["evseId"], 2);
    peer.acknowledge_status(&second).await;
    let _ = peer.start_local_transaction(protocol).await;
    peer.expect_status_report("Occupied").await;
    let fault = peer
      .handle
      .set_connector_condition(1, ConnectorCondition::Faulted)
      .unwrap();
    peer.exchange(fault, "StatusNotification", json!({})).await;
    expect_transition(&mut peer, "AbnormalCondition", "SuspendedEVSE").await;

    // EVSE 2 can still charge, so the station is operative.
    peer
      .change_availability(Station, "Operative", "Accepted")
      .await;
    peer
      .change_availability(Station, "Inoperative", "Scheduled")
      .await;
    let idle = peer.frame().await;
    assert_eq!(idle[3]["evseId"], 2);
    assert_eq!(idle[3]["connectorStatus"], "Unavailable");
    peer.acknowledge_status(&idle).await;

    let repair = peer
      .handle
      .set_connector_condition(1, ConnectorCondition::Normal)
      .unwrap();
    let (_, active) =
      peer.exchange(repair, "StatusNotification", json!({})).await;
    assert_eq!(active[3]["connectorStatus"], "Occupied");
    expect_charging_state(&mut peer, "Charging").await;
    let stop = peer.handle.stop_transaction(1, None).unwrap();
    peer.exchange(stop, "TransactionEvent", json!({})).await;
    peer.expect_status_report("Unavailable").await;
    peer.expect_reservation("Unavailable").await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn an_inoperative_retry_in_1_6_preserves_a_2_x_schedule() {
  use AvailabilityTarget::{Connector, Evse, Station};
  use ocppsim::{ConnectorCondition, ConnectorStatus};

  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for target in [Station, Evse, Connector] {
      let mut peer = Csms::connect(protocol, 10).await;
      peer.handle.disconnect().unwrap().wait().await.unwrap();
      let mut start = peer.handle.start_transaction(1, "driver").unwrap();
      assert_eq!(
        start.wait_for(DEADLINE).await.unwrap().unwrap().message_id,
        None
      );
      reconnect(&mut peer).await;
      if protocol == OcppVersion::V2_0_1 {
        peer.expect_status_report("Occupied").await;
      }
      peer
        .change_availability(target, "Inoperative", "Scheduled")
        .await;
      let change = peer
        .handle
        .set_connector_condition(1, ConnectorCondition::Unavailable)
        .unwrap();
      peer.exchange(change, "StatusNotification", json!({})).await;
      peer.handle.disconnect().unwrap().wait().await.unwrap();
      let url = format!("ws://{}/ocpp", peer.listener.local_addr().unwrap());
      let settings = SimulatorSettings::builder()
        .protocol(OcppVersion::V1_6)
        .connection(url, "CP-TEST")
        .build()
        .unwrap();
      let mut connect = peer.handle.connect_with(settings).unwrap();
      peer.socket = Csms::accept(&peer.listener, OcppVersion::V1_6).await;
      wait_operation(&mut connect).await.unwrap();
      peer.register(OcppVersion::V1_6).await;
      peer
        .change_availability(Connector, "Inoperative", "Accepted")
        .await;
      let release = peer
        .handle
        .set_connector_status(1, ConnectorStatus::Available)
        .unwrap();
      let (_, report) = peer
        .exchange(release, "StatusNotification", json!({}))
        .await;
      assert_eq!(report[3]["status"], "Available");
      let mut stop = peer.handle.stop_transaction(1, None).unwrap();
      assert_eq!(
        wait_operation(&mut stop).await.unwrap(),
        OperationOutcome::Local
      );
      peer.expect_status_report("Unavailable").await;
      peer.expect_reservation("Unavailable").await;
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn unplugging_applies_an_outage_even_if_the_stop_fails() {
  use AvailabilityTarget::{Connector, Evse, Station};
  use ocppsim::{ConnectorPhase, ConnectorStatus};

  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for scope in [Station, Evse, Connector] {
      let mut peer = Csms::connect(protocol, 1).await;
      let _ = peer.start_local_transaction(protocol).await;
      peer.expect_status_report("Occupied").await;
      peer
        .change_availability(scope, "Inoperative", "Scheduled")
        .await;
      let mut stop = peer.handle.stop_transaction_online(1, None).unwrap();
      let end = peer.frame().await;
      let mut unplug = peer
        .handle
        .set_connector_phase(1, ConnectorPhase::Available)
        .unwrap();
      peer.wait_queued(unplug.id()).await;
      let snapshot = peer.handle.observations().snapshot();
      let connector = &snapshot.connectors[&1];
      assert_eq!(connector.phase, ConnectorPhase::Available);
      assert_eq!(connector.status, ConnectorStatus::Unavailable);
      assert!(connector.transaction.is_some());

      peer.send(json!([4, end[1], "GenericError", "", {}])).await;
      assert_eq!(
        wait_operation(&mut stop).await.unwrap_err().kind(),
        ErrorKind::Protocol
      );
      // Both the queued unplug report and the failure report must show
      // the outage. A temporary Available report would mislead the CSMS.
      peer.expect_status_report("Unavailable").await;
      wait_operation(&mut unplug).await.unwrap();
      expect_charging_state(&mut peer, "Idle").await;
      peer.expect_status_report("Unavailable").await;
      peer.expect_reservation("Unavailable").await;

      // The transaction survived the failed stop, but the EV is gone.
      peer
        .send(json!([2, "state", "TriggerMessage", {
          "requestedMessage": "TransactionEvent", "evse": {"id": 1}
        }]))
        .await;
      assert_eq!(
        peer.frame().await,
        json!([3, "state", {"status": "Accepted"}])
      );
      let event = peer.frame().await;
      assert_eq!(event[2], "TransactionEvent");
      assert_eq!(event[3]["transactionInfo"]["chargingState"], "Idle");
      peer.reply(&event, json!({})).await;

      let retry = peer.handle.stop_transaction_online(1, None).unwrap();
      peer.exchange(retry, "TransactionEvent", json!({})).await;
      peer.expect_status_report("Unavailable").await;
      peer
        .change_availability(scope, "Operative", "Accepted")
        .await;
      peer
        .expect_connector_status("Available", ConnectorStatus::Available)
        .await;
      peer.expect_reservation("Accepted").await;
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn station_outages_cover_both_sessions_regardless_of_fault_or_stop_order()
{
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for fault_first in [false, true] {
      for second_first in [false, true] {
        check_station_outage(protocol, fault_first, second_first).await;
      }
    }
  }
}

/// Checks a station decision with two transactions and a local repair.
async fn check_station_outage(
  protocol: OcppVersion,
  fault_first: bool,
  second_first: bool,
) {
  use ocppsim::{ConnectorCondition, ConnectorStatus};

  let settings = SimulatorSettings::builder()
    .protocol(protocol)
    .connectors(2);
  let mut peer = Csms::connect_with(settings, 4).await;
  let initial = peer.frame().await;
  peer.acknowledge_status(&initial).await;
  let _ = peer.start_local_transaction(protocol).await;
  peer.expect_status_report("Occupied").await;
  let mut second = peer.handle.start_transaction(2, "second").unwrap();
  let start = peer.frame().await;
  peer.reply(&start, accepted_start_response(protocol)).await;
  second.wait_for(DEADLINE).await.unwrap().unwrap();
  let occupied = peer.frame().await;
  assert_eq!(occupied[3]["evseId"], 2);
  peer.acknowledge_status(&occupied).await;

  for fault in [fault_first, !fault_first] {
    if fault {
      let op = peer
        .handle
        .set_connector_condition(1, ConnectorCondition::Faulted)
        .unwrap();
      peer.exchange(op, "StatusNotification", json!({})).await;
      expect_transition(&mut peer, "AbnormalCondition", "SuspendedEVSE").await;
    } else {
      peer
        .change_availability(
          AvailabilityTarget::Station,
          "Inoperative",
          "Scheduled",
        )
        .await;
    }
  }
  let order = if second_first { [2, 1] } else { [1, 2] };
  for id in order {
    let mut stop = peer.handle.stop_transaction_online(id, None).unwrap();
    let end = peer.frame().await;
    assert_eq!(end[3]["eventType"], "Ended");
    // Clear the fault and release the cable while the end is outstanding.
    let mut release = (id == 1).then(|| {
      peer
        .handle
        .set_connector_status(1, ConnectorStatus::Available)
        .unwrap()
    });
    if let Some(op) = &release {
      peer.wait_queued(op.id()).await;
    }
    peer.reply(&end, json!({})).await;
    wait_operation(&mut stop).await.unwrap();
    if let Some(op) = &mut release {
      peer.expect_status_report("Unavailable").await;
      wait_operation(op).await.unwrap();
    }
    let report = peer.frame().await;
    assert_eq!(report[3]["evseId"], id);
    assert_eq!(report[3]["connectorStatus"], "Unavailable");
    peer.acknowledge_status(&report).await;
  }
  peer.expect_reservation("Unavailable").await;
  peer.send(json!([2, "restart", "RequestStartTransaction", {
    "evseId":1,"remoteStartId":9,"idToken":{"type":"Central","idToken":"driver"}
  }])).await;
  assert_eq!(
    peer.frame().await,
    json!([3,"restart",{"status":"Rejected"}])
  );
  peer.finish().await;
}

#[tokio::test]
async fn controller_outage_blocks_an_already_authorized_remote_start() {
  let mut peer = Csms::connect(OcppVersion::V1_6, 10).await;
  peer
    .send(json!([2, "start", "RemoteStartTransaction", {
      "connectorId": 1, "idTag": "driver"
    }]))
    .await;
  assert_eq!(peer.response("start").await["status"], "Accepted");
  let auth = peer.call("Authorize").await;
  let mut change = peer
    .handle
    .set_connector_status(0, ocppsim::ConnectorStatus::Unavailable)
    .unwrap();
  peer.wait_queued(change.id()).await;
  peer
    .reply(&auth, json!({"idTagInfo":{"status":"Accepted"}}))
    .await;
  let report = peer.frame().await;
  assert_eq!(report[2], "StatusNotification");
  assert_eq!(report[3]["connectorId"], 0);
  peer.acknowledge_status(&report).await;
  wait_operation(&mut change).await.unwrap();
  // A heartbeat after the authorization reply exposes any queued start.
  let mut heartbeat = peer.handle.heartbeat().unwrap();
  let frame = peer.frame().await;
  assert_eq!(frame[2], "Heartbeat");
  peer.reply(&frame, json!({"currentTime":NOW})).await;
  wait_operation(&mut heartbeat).await.unwrap();
  assert!(
    peer.handle.observations().snapshot().connectors[&1]
      .transaction
      .is_none()
  );
  peer.finish().await;
}

/// Resumes an accepted registration on the same socket address.
async fn reconnect(peer: &mut Csms) {
  let protocol = peer.handle.observations().snapshot().protocol;
  let mut connect = peer.handle.connect().unwrap();
  peer.socket = Csms::accept(&peer.listener, protocol).await;
  wait_operation(&mut connect).await.unwrap();
}

/// Checks for exactly one correction before the next ordinary request.
async fn expect_correction(peer: &mut Csms, status: &str) {
  let mut beat = peer.handle.heartbeat().unwrap();
  peer.expect_status_report(status).await;
  let next = peer.frame().await;
  assert_eq!(next[2], "Heartbeat");
  peer.reply_background(&next).await;
  wait_operation(&mut beat).await.unwrap();
}

#[tokio::test]
async fn interrupted_corrections_follow_only_the_affected_connector() {
  use ocppsim::ConnectorStatus::{Available, Faulted, Unavailable};

  for confirm_history in [false, true] {
    let settings = SimulatorSettings::builder()
      .protocol(OcppVersion::V2_1)
      .connectors(2);
    let mut peer = Csms::connect_with(settings, 2).await;
    let second = peer.frame().await;
    assert_eq!(second[3]["evseId"], 2);
    peer.acknowledge_status(&second).await;

    // Both changes precede the first write. Interrupt either that write's
    // response or the confirmation of the subsequent correction.
    let mut hold = peer.handle.heartbeat().unwrap();
    let beat = peer.frame().await;
    for status in [Faulted, Available] {
      let change = peer.handle.set_connector_status(1, status).unwrap();
      peer.wait_queued(change.id()).await;
    }
    peer.reply_background(&beat).await;
    wait_operation(&mut hold).await.unwrap();
    let history = peer.frame().await;
    assert_eq!(history[3]["connectorStatus"], "Faulted");
    if confirm_history {
      peer.acknowledge_status(&history).await;
      assert_eq!(peer.frame().await[3]["connectorStatus"], "Available");
    }
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    for (id, status) in [(1, Unavailable), (2, Faulted)] {
      let mut change = peer.handle.set_connector_status(id, status).unwrap();
      wait_operation(&mut change).await.unwrap();
    }
    reconnect(&mut peer).await;
    expect_correction(&mut peer, "Unavailable").await;
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    reconnect(&mut peer).await;
    peer.expect_heartbeat_next().await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn only_the_status_at_reconnect_can_settle_an_offline_correction() {
  use ocppsim::ConnectorStatus::{Available, Unavailable};

  for slots in [2, 3] {
    for changes in [&[Unavailable][..], &[Unavailable, Available]] {
      let mut peer = Csms::connect(OcppVersion::V2_1, slots).await;
      let mut hold = peer.handle.heartbeat().unwrap();
      let first = peer.frame().await;
      let target = AvailabilityTarget::Connector;
      peer
        .change_availability(target, "Inoperative", "Accepted")
        .await;
      let gate = peer.handle.heartbeat().unwrap();
      peer.wait_queued(gate.id()).await;
      peer
        .change_availability(target, "Operative", "Accepted")
        .await;
      peer.reply_background(&first).await;
      wait_operation(&mut hold).await.unwrap();
      peer.expect_status_report("Unavailable").await;
      // The correction is still queued or deferred behind the heartbeat.
      assert_eq!(peer.frame().await[2], "Heartbeat");
      peer.handle.disconnect().unwrap().wait().await.unwrap();
      for &status in changes {
        let mut change = peer.handle.set_connector_status(1, status).unwrap();
        wait_operation(&mut change).await.unwrap();
      }
      reconnect(&mut peer).await;
      if changes.last() == Some(&Available) {
        expect_correction(&mut peer, "Available").await;
      } else {
        peer.expect_heartbeat_next().await;
      }
      // Neither kind of settlement can revive on a later offline change.
      peer.handle.disconnect().unwrap().wait().await.unwrap();
      let mut fault = peer
        .handle
        .set_connector_status(1, ocppsim::ConnectorStatus::Faulted)
        .unwrap();
      wait_operation(&mut fault).await.unwrap();
      reconnect(&mut peer).await;
      peer.expect_heartbeat_next().await;
      peer.finish().await;
    }
  }
}

/// Requires fresh registration at the same CSMS after a firmware change.
async fn reconnect_with_new_firmware(
  peer: &mut Csms,
  settings: SimulatorSettingsBuilder,
) -> Value {
  let address = peer.listener.local_addr().unwrap();
  let settings = settings
    .connection(format!("ws://{address}/ocpp"), "CP-TEST")
    .identity("Vendor", "Model", "new-firmware")
    .build()
    .unwrap();
  let protocol = settings.protocol();
  let mut connect = peer.handle.connect_with(settings).unwrap();
  peer.socket = Csms::accept(&peer.listener, protocol).await;
  wait_operation(&mut connect).await.unwrap();
  let boot = peer.frame().await;
  assert_eq!(boot[2], "BootNotification");
  boot
}

#[tokio::test]
async fn a_fresh_boot_checks_corrections_before_registration() {
  use ocppsim::ConnectorStatus::{Available, Faulted, Unavailable};

  for on_connect in [Available, Unavailable] {
    let settings = SimulatorSettings::builder()
      .protocol(OcppVersion::V2_1)
      .connectors(2);
    let mut peer = Csms::connect_with(settings.clone(), 4).await;
    let second = peer.frame().await;
    assert_eq!(second[3]["evseId"], 2);
    peer.acknowledge_status(&second).await;
    let hold = queue_status_reports(&mut peer, &[Unavailable, Available]).await;
    peer.reply_background(&hold).await;
    peer.expect_status_report("Unavailable").await;
    assert_eq!(peer.frame().await[2], "Heartbeat");
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    let mut change = peer.handle.set_connector_status(1, on_connect).unwrap();
    wait_operation(&mut change).await.unwrap();

    let boot = reconnect_with_new_firmware(&mut peer, settings).await;
    // Change the target during registration and interrupt its baseline
    // behind a different EVSE's earlier report.
    for id in [2, 1] {
      let mut fault = peer.handle.set_connector_status(id, Faulted).unwrap();
      assert_eq!(
        wait_operation(&mut fault).await.unwrap(),
        OperationOutcome::Local
      );
    }
    peer.reply(&boot, boot_response()).await;
    let first = peer.frame().await;
    assert_eq!(first[2], "StatusNotification");
    assert_eq!(first[3]["evseId"], 2);
    peer.handle.stop_heartbeat().unwrap().wait().await.unwrap();
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    let mut release = peer.handle.set_connector_status(1, Available).unwrap();
    wait_operation(&mut release).await.unwrap();
    reconnect(&mut peer).await;
    if on_connect == Unavailable {
      peer.expect_heartbeat_next().await;
    } else {
      expect_correction(&mut peer, "Available").await;
    }
    peer.finish().await;
  }
}

/// Holds the first report behind a heartbeat and pauses after each write.
async fn queue_status_reports(
  peer: &mut Csms,
  statuses: &[ocppsim::ConnectorStatus],
) -> Value {
  let _hold = peer.handle.heartbeat().unwrap();
  let first = peer.frame().await;
  assert_eq!(first[2], "Heartbeat");
  for &status in statuses {
    let change = peer.handle.set_connector_status(1, status).unwrap();
    peer.wait_queued(change.id()).await;
    let gate = peer.handle.heartbeat().unwrap();
    peer.wait_queued(gate.id()).await;
  }
  first
}

/// Holds a failed start's snapshot and its rollback behind a heartbeat.
async fn queue_rollback_correction(peer: &mut Csms) -> (Value, Operation) {
  use ocppsim::ConnectorPhase::Occupied;

  let mut start = peer.handle.start_transaction(1, "driver").unwrap();
  let request = peer.frame().await;
  assert_eq!(request[3]["eventType"], "Started");
  let hold = peer.handle.heartbeat().unwrap();
  peer.wait_queued(hold.id()).await;
  // Repeating the phase leaves the start reversible but owns a report.
  let snapshot = peer.handle.set_connector_phase(1, Occupied).unwrap();
  peer.wait_queued(snapshot.id()).await;
  let gate = peer.handle.heartbeat().unwrap();
  peer.wait_queued(gate.id()).await;
  peer
    .send(json!([4, request[1], "GenericError", "", {}]))
    .await;
  let error = start.wait_for(DEADLINE).await.unwrap().unwrap_err();
  assert_eq!(error.delivery(), Delivery::Responded);
  let first = peer.frame().await;
  assert_eq!(first[2], "Heartbeat");
  (first, snapshot)
}

/// Queues a start while a different request holds the writer.
async fn queue_retry(peer: &mut Csms) -> StartTransactionOperation {
  let op = peer.handle.start_transaction(1, "retry").unwrap();
  peer.wait_queued(op.id()).await;
  op
}

#[tokio::test]
async fn a_provisional_match_cannot_change_when_a_correction_settles() {
  use ocppsim::ConnectorStatus::{Available, Faulted, Occupied, Unavailable};

  enum Retry {
    Absent,
    BeforeTransitionWrite,
    BeforeSnapshotWrite,
    AfterWrite,
  }
  for retry in [
    Retry::Absent,
    Retry::BeforeTransitionWrite,
    Retry::BeforeSnapshotWrite,
    Retry::AfterWrite,
  ] {
    for release_first in [false, true] {
      for fault_first in [false, true] {
        let mut peer = Csms::connect(OcppVersion::V2_1, 6).await;
        let hold = if matches!(retry, Retry::BeforeSnapshotWrite) {
          let (hold, _) = queue_rollback_correction(&mut peer).await;
          let barrier = peer.handle.heartbeat().unwrap();
          peer.wait_queued(barrier.id()).await;
          hold
        } else {
          queue_status_reports(&mut peer, &[Occupied, Available]).await
        };
        let mut start = None;
        if matches!(
          retry,
          Retry::BeforeTransitionWrite | Retry::BeforeSnapshotWrite
        ) {
          start = Some(queue_retry(&mut peer).await);
        }
        peer.reply_background(&hold).await;
        let history = peer.frame().await;
        assert_eq!(history[3]["connectorStatus"], "Occupied");
        if matches!(retry, Retry::AfterWrite) {
          start = Some(queue_retry(&mut peer).await);
        }
        // Only a queued retry can make the historical report look current.
        for release in [release_first, !release_first] {
          if release {
            let op = peer.handle.set_connector_status(1, Available).unwrap();
            peer.wait_queued(op.id()).await;
          } else {
            peer.acknowledge_status(&history).await;
          }
        }
        let gate = peer.frame().await;
        assert_eq!(gate[2], "Heartbeat");
        peer.reply_background(&gate).await;
        let correction = peer.frame().await;
        assert_eq!(correction[3]["connectorStatus"], "Available");
        for fault in [fault_first, !fault_first] {
          if fault {
            let op = peer.handle.set_connector_status(1, Faulted).unwrap();
            peer.wait_queued(op.id()).await;
          } else {
            peer.acknowledge_status(&correction).await;
          }
        }
        assert_eq!(peer.frame().await[2], "Heartbeat");
        peer.handle.disconnect().unwrap().wait().await.unwrap();
        if let Some(mut start) = start {
          let error = start.wait_for(DEADLINE).await.unwrap().unwrap_err();
          assert_eq!(error.delivery(), Delivery::NotSent);
        }
        let mut change =
          peer.handle.set_connector_status(1, Unavailable).unwrap();
        wait_operation(&mut change).await.unwrap();
        reconnect(&mut peer).await;
        if fault_first {
          expect_correction(&mut peer, "Unavailable").await;
        } else {
          peer.expect_heartbeat_next().await;
        }
        peer.finish().await;
      }
    }
  }
}

#[tokio::test]
async fn only_a_new_historical_write_replaces_a_provisional_match() {
  use ocppsim::ConnectorPhase::SuspendedEv;
  use ocppsim::ConnectorStatus::{Available, Faulted, Occupied, Unavailable};

  enum SecondWrite {
    Queued,
    BeforeFault,
    InFlight,
    Acknowledged,
    CallError,
  }
  for fault_first in [false, true] {
    for (status, write) in [
      (Occupied, SecondWrite::Queued),
      (Occupied, SecondWrite::BeforeFault),
      (Occupied, SecondWrite::InFlight),
      (Occupied, SecondWrite::Acknowledged),
      (Occupied, SecondWrite::CallError),
      (Faulted, SecondWrite::InFlight),
      (Faulted, SecondWrite::Acknowledged),
      (Faulted, SecondWrite::CallError),
    ] {
      let mut peer = Csms::connect(OcppVersion::V2_1, 7).await;
      let hold =
        queue_status_reports(&mut peer, &[Occupied, status, Available]).await;
      let mut start = queue_retry(&mut peer).await;
      peer.reply_background(&hold).await;
      peer.expect_status_report("Occupied").await;
      let gate = peer.frame().await;
      assert_eq!(gate[2], "Heartbeat");

      // A repeat written now can still make its own provisional match
      // against the first confirmation, even if its reply is lost.
      if matches!(write, SecondWrite::BeforeFault) {
        peer.reply_background(&gate).await;
        assert_eq!(peer.frame().await[3]["connectorStatus"], "Occupied");
      }
      // Suspension establishes the start's occupancy even if the fault
      // already hides it. Only Occupied is stale after the fault.
      for fault in [fault_first, !fault_first] {
        let change = if fault {
          peer.handle.set_connector_status(1, Faulted)
        } else {
          peer.handle.set_connector_phase(1, SuspendedEv)
        }
        .unwrap();
        peer.wait_queued(change.id()).await;
      }
      let after_fault =
        !matches!(write, SecondWrite::Queued | SecondWrite::BeforeFault);
      if after_fault {
        peer.reply_background(&gate).await;
        let report = peer.frame().await;
        assert_eq!(report[2], "StatusNotification");
        assert_eq!(report[3]["connectorStatus"], status.as_str());
        if matches!(write, SecondWrite::Acknowledged) {
          peer.acknowledge_status(&report).await;
        } else if matches!(write, SecondWrite::CallError) {
          peer
            .send(json!([4, report[1], "GenericError", "", {}]))
            .await;
        }
      }
      if matches!(write, SecondWrite::Acknowledged | SecondWrite::CallError) {
        assert_eq!(peer.frame().await[2], "Heartbeat");
      }
      peer.handle.disconnect().unwrap().wait().await.unwrap();
      let error = start.wait_for(DEADLINE).await.unwrap().unwrap_err();
      assert_eq!(error.delivery(), Delivery::NotSent);
      assert_eq!(
        peer.handle.observations().snapshot().connectors[&1].status,
        Faulted
      );
      // A current write must not revive the old correction and cause
      // an unrelated offline change to be reported on reconnect.
      if status == Faulted {
        let mut change =
          peer.handle.set_connector_status(1, Unavailable).unwrap();
        wait_operation(&mut change).await.unwrap();
      }
      reconnect(&mut peer).await;
      if after_fault && status == Occupied {
        expect_correction(&mut peer, "Faulted").await;
      } else {
        peer.expect_heartbeat_next().await;
      }
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn a_repeated_status_preserves_only_confirmed_2_1_wire_values() {
  use ocppsim::ConnectorStatus::{Available, Faulted, Unavailable};

  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for status in [Available, Unavailable] {
      let mut peer = Csms::connect(protocol, 4).await;
      let mut hold = peer.handle.heartbeat().unwrap();
      let first = peer.frame().await;
      let change = peer.handle.set_connector_status(1, status).unwrap();
      peer.wait_queued(change.id()).await;
      if status != Available {
        let restore = peer.handle.set_connector_status(1, Available).unwrap();
        peer.wait_queued(restore.id()).await;
      }
      let mut retry = queue_retry(&mut peer).await;
      peer.reply_background(&first).await;
      wait_operation(&mut hold).await.unwrap();
      let report = peer.frame().await;
      assert_eq!(report[2], "StatusNotification");
      let field = if protocol == OcppVersion::V1_6 {
        "status"
      } else {
        "connectorStatus"
      };
      assert_eq!(report[3][field], status.as_str());
      peer.handle.disconnect().unwrap().wait().await.unwrap();
      let error = retry.wait_for(DEADLINE).await.unwrap().unwrap_err();
      assert_eq!(error.delivery(), Delivery::NotSent);
      assert_eq!(
        peer.handle.observations().snapshot().connectors[&1].status,
        Available
      );
      // Rollback restored the confirmed value unless the peer could
      // have received a different value in the meantime.
      if protocol == OcppVersion::V2_1 {
        let mut fault = peer.handle.set_connector_status(1, Faulted).unwrap();
        wait_operation(&mut fault).await.unwrap();
      }
      reconnect(&mut peer).await;
      if protocol != OcppVersion::V2_1 {
        expect_correction(&mut peer, "Available").await;
      } else if status == Available {
        peer.expect_heartbeat_next().await;
      } else {
        expect_correction(&mut peer, "Faulted").await;
      }
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn a_queued_retry_cannot_settle_or_revive_a_rollback_correction() {
  use ocppsim::ConnectorStatus::{Available, Faulted, Preparing};

  for retry_first in [false, true] {
    for (changes, corrected, expected) in [
      (&[][..], false, Some("Available")),
      (&[Faulted], false, Some("Faulted")),
      (&[Available, Preparing, Faulted], false, None),
      (&[], true, None),
    ] {
      let mut peer = Csms::connect(OcppVersion::V2_1, 5).await;
      let (hold, mut snapshot) = queue_rollback_correction(&mut peer).await;
      peer.reply_background(&hold).await;
      let history = peer.frame().await;
      assert_eq!(history[3]["connectorStatus"], "Occupied");

      // Hold the retry behind another heartbeat if the correction should
      // reach the CSMS before the disconnect.
      if corrected {
        let barrier = peer.handle.heartbeat().unwrap();
        peer.wait_queued(barrier.id()).await;
      }
      // A retry can make the history look current on either side of its
      // acknowledgment. The retry itself never reaches the wire.
      for acknowledge in [!retry_first, retry_first] {
        if acknowledge {
          peer.acknowledge_status(&history).await;
          wait_operation(&mut snapshot).await.unwrap();
        } else {
          let _retry = queue_retry(&mut peer).await;
        }
      }
      let heartbeat = peer.frame().await;
      assert_eq!(heartbeat[2], "Heartbeat");
      if corrected {
        peer.reply_background(&heartbeat).await;
        peer.expect_status_report("Available").await;
        assert_eq!(peer.frame().await[2], "Heartbeat");
      }
      // A fault alone hides the speculative start. A physical replug
      // first establishes an independent match for the confirmed value.
      for &status in changes {
        let change = peer.handle.set_connector_status(1, status).unwrap();
        peer.wait_queued(change.id()).await;
      }
      peer.handle.disconnect().unwrap().wait().await.unwrap();
      if corrected {
        // Discarding the unsent retry restored the confirmed value before
        // offline operation began. A later fault is unrelated.
        let mut change = peer.handle.set_connector_status(1, Faulted).unwrap();
        wait_operation(&mut change).await.unwrap();
      }
      reconnect(&mut peer).await;
      if let Some(status) = expected {
        expect_correction(&mut peer, status).await;
      } else {
        peer.expect_heartbeat_next().await;
      }
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn short_outages_report_only_changed_2_0_1_wire_statuses() {
  use ocppsim::ConnectorStatus::{Available, Faulted, Finishing, Preparing};

  let settings = SimulatorSettings::builder()
    .protocol(OcppVersion::V2_0_1)
    .connectors(3);
  let mut peer = Csms::connect_with(settings, 1).await;
  for id in 2..=3 {
    let report = peer.frame().await;
    assert_eq!(report[3]["evseId"], id);
    peer.acknowledge_status(&report).await;
  }
  let change = peer.handle.set_connector_status(3, Preparing).unwrap();
  peer.exchange(change, "StatusNotification", json!({})).await;
  peer.handle.disconnect().unwrap().wait().await.unwrap();

  // EVSE 1 returns to its original status. EVSE 3 stays Occupied on the wire.
  for (id, status) in
    [(1, Faulted), (2, Faulted), (1, Available), (3, Finishing)]
  {
    let mut change = peer.handle.set_connector_status(id, status).unwrap();
    wait_operation(&mut change).await.unwrap();
  }
  reconnect(&mut peer).await;
  for (id, status) in [(2, "Faulted"), (1, "Available")] {
    let report = peer.frame().await;
    assert_eq!(report[2], "StatusNotification");
    assert_eq!(report[3]["evseId"], id);
    assert_eq!(report[3]["connectorId"], 1);
    assert_eq!(report[3]["connectorStatus"], status);
    peer.acknowledge_status(&report).await;
  }
  let mut heartbeat = peer.handle.heartbeat().unwrap();
  let frame = peer.frame().await;
  assert_eq!(frame[2], "Heartbeat");
  peer.reply(&frame, json!({"currentTime": NOW})).await;
  wait_operation(&mut heartbeat).await.unwrap();
  peer.finish().await;
}

#[tokio::test]
async fn denial_and_release_agree_in_both_orders_even_if_the_stop_fails() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for release_first in [false, true] {
      for reject_stop in [false, true] {
        check_release_and_denial(protocol, release_first, reject_stop).await;
      }
    }
  }
}

/// Verifies both the live state and the ordered reports behind a stop.
async fn check_release_and_denial(
  protocol: OcppVersion,
  release_first: bool,
  reject_stop: bool,
) {
  use ocppsim::{ConnectorPhase, ConnectorStatus};

  let mut peer = Csms::connect(protocol, 10).await;
  let mut start = peer.handle.start_transaction(1, "driver").unwrap();
  let request = peer.frame().await;
  let mut stop = peer.handle.stop_transaction(1, None).unwrap();
  peer.wait_queued(stop.id()).await;
  let release = |peer: &Csms| {
    peer
      .handle
      .set_connector_phase(1, ConnectorPhase::Available)
      .unwrap()
  };
  let early = release_first.then(|| release(&peer));
  if let Some(op) = &early {
    peer.wait_queued(op.id()).await;
  }
  let v1_6 = protocol == OcppVersion::V1_6;
  let denied = if v1_6 {
    json!({"transactionId":42, "idTagInfo":{"status":"Invalid"}})
  } else {
    json!({"idTokenInfo":{"status":"Invalid"}})
  };
  peer.reply(&request, denied).await;
  let error = start.wait_for(DEADLINE).await.unwrap().unwrap_err();
  assert_eq!(error.kind(), ErrorKind::Rejected);
  let end = peer.frame().await;
  let reason = if v1_6 {
    &end[3]["reason"]
  } else {
    // The stop was queued while plugged in, even when release preceded
    // the denial. Its sample must describe that earlier boundary.
    assert_eq!(end[3]["transactionInfo"]["chargingState"], "EVConnected");
    &end[3]["transactionInfo"]["stoppedReason"]
  };
  assert_eq!(reason, "DeAuthorized");

  let mut released = if let Some(op) = early {
    op
  } else {
    let op = release(&peer);
    peer.wait_queued(op.id()).await;
    op
  };
  let snapshot = peer.handle.observations().snapshot();
  let connector = &snapshot.connectors[&1];
  assert!(connector.transaction.as_ref().unwrap().deauthorized);
  assert_eq!(connector.phase, ConnectorPhase::Available);
  assert_eq!(connector.status, ConnectorStatus::Available);

  if reject_stop {
    peer.send(json!([4, end[1], "GenericError", "", {}])).await;
    assert_eq!(
      wait_operation(&mut stop).await.unwrap_err().kind(),
      ErrorKind::Protocol
    );
  } else {
    peer.reply(&end, json!({})).await;
    wait_operation(&mut stop).await.unwrap();
  }
  let snapshot = peer.handle.observations().snapshot();
  let connector = &snapshot.connectors[&1];
  assert_eq!(connector.transaction.is_some(), reject_stop);
  assert_eq!(connector.phase, ConnectorPhase::Available);
  assert_eq!(connector.status, ConnectorStatus::Available);

  // The denial commits the 1.6 deauthorization stop or the earlier
  // 2.x connection, regardless of when the cable was released.
  if v1_6 {
    check_status_origin(&mut peer, 1, "Finishing", Some(stop.id())).await;
  } else {
    check_status_origin(&mut peer, 1, "Occupied", Some(start.id())).await;
  }
  check_status_origin(&mut peer, 1, "Available", Some(released.id())).await;
  wait_operation(&mut released).await.unwrap();
  if !v1_6 && reject_stop {
    // A denial while plugged in interrupted energy delivery before
    // the physical release. An earlier release already established Idle.
    if !release_first {
      expect_charging_state(&mut peer, "SuspendedEVSE").await;
    }
    expect_charging_state(&mut peer, "Idle").await;
  }
  check_status_origin(&mut peer, 1, "Available", Some(stop.id())).await;
  if reject_stop {
    // Releasing the cable does not authorize charging or end the session.
    let mut resume = peer
      .handle
      .set_connector_phase(1, ConnectorPhase::Charging)
      .unwrap();
    assert_eq!(
      wait_operation(&mut resume).await.unwrap_err().kind(),
      ErrorKind::Unavailable
    );
    let mut retry = peer.handle.stop_transaction(1, None).unwrap();
    let request = peer.frame().await;
    peer.reply(&request, json!({})).await;
    wait_operation(&mut retry).await.unwrap();
    peer.expect_status_report("Available").await;
  }
  peer.finish().await;
}

#[tokio::test]
async fn repeating_the_phase_preserves_start_rollback_and_stop_delivery() {
  use ocppsim::ConnectorStatus::{Available, Finishing};

  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for starting in [true, false] {
      let mut peer = Csms::connect(protocol, 4).await;
      let mut start = peer.handle.start_transaction(1, "driver").unwrap();
      let mut request = peer.frame().await;
      let mut stop = None;
      if !starting {
        peer
          .reply(&request, accepted_start_response(protocol))
          .await;
        start.wait_for(DEADLINE).await.unwrap().unwrap();
        let initial = peer.frame().await;
        peer.acknowledge_status(&initial).await;
        stop = Some(peer.handle.stop_transaction(1, None).unwrap());
        request = peer.frame().await;
      }
      let before = peer.handle.observations().snapshot();
      let mut same = peer
        .handle
        .set_connector_phase(1, before.connectors[&1].phase)
        .unwrap();
      peer.wait_queued(same.id()).await;
      assert_eq!(
        peer.handle.observations().snapshot().connectors,
        before.connectors
      );
      let origin = stop.as_ref().map_or(start.id(), Operation::id);
      if let Some(mut stop) = stop {
        peer.reply(&request, json!({})).await;
        wait_operation(&mut stop).await.unwrap();
      } else {
        peer
          .send(json!([4, request[1], "GenericError", "", {}]))
          .await;
        start.wait_for(DEADLINE).await.unwrap().unwrap_err();
      }
      let snapshot = peer.handle.observations().snapshot();
      assert!(snapshot.connectors[&1].transaction.is_none());
      assert_eq!(
        snapshot.connectors[&1].status,
        if starting { Available } else { Finishing }
      );
      let v1_6 = protocol == OcppVersion::V1_6;
      let during = if !v1_6 {
        "Occupied"
      } else if starting {
        "Charging"
      } else {
        "Finishing"
      };
      // Only the 1.6 stop changes the wire status before the assignment.
      // A rolled-back start and a 2.x stop report at response time.
      if v1_6 && !starting {
        check_status_origin(&mut peer, 1, during, Some(origin)).await;
      }
      check_status_origin(&mut peer, 1, during, Some(same.id())).await;
      wait_operation(&mut same).await.unwrap();
      if !v1_6 || starting {
        let after = if starting { "Available" } else { during };
        check_status_origin(&mut peer, 1, after, Some(origin)).await;
      }
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn rejected_connector_changes_preserve_all_inputs() {
  use ocppsim::{ConnectorCondition, ConnectorPhase};

  let mut peer = Csms::connect(OcppVersion::V2_1, 1).await;
  let mut pending = peer.handle.heartbeat().unwrap();
  let heartbeat = peer.frame().await;
  let queued = peer.handle.heartbeat().unwrap();
  peer.wait_queued(queued.id()).await;
  let before = peer.handle.observations().snapshot();
  for mut change in [
    peer
      .handle
      .set_connector_phase(1, ConnectorPhase::Preparing)
      .unwrap(),
    peer
      .handle
      .set_connector_condition(1, ConnectorCondition::Faulted)
      .unwrap(),
  ] {
    let error = wait_operation(&mut change).await.unwrap_err();
    assert!(!error.was_applied());
    assert_eq!(error.delivery(), Delivery::NotSent);
    assert_eq!(
      peer.handle.observations().snapshot().connectors,
      before.connectors
    );
  }
  peer.reply_background(&heartbeat).await;
  wait_operation(&mut pending).await.unwrap();
  peer
    .exchange(queued, "Heartbeat", json!({"currentTime":NOW}))
    .await;
  peer.finish().await;
}

#[tokio::test]
async fn csms_requests_cannot_clear_local_unavailability() {
  use ocppsim::{ConnectorCondition, ConnectorStatus};

  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 4).await;
    let local = peer
      .handle
      .set_connector_condition(1, ConnectorCondition::Unavailable)
      .unwrap();
    peer.exchange(local, "StatusNotification", json!({})).await;
    for (id, target) in [
      ("same", "Operative"),
      ("down", "Inoperative"),
      ("restore", "Operative"),
    ] {
      let change = if protocol == OcppVersion::V1_6 {
        json!({"connectorId":1, "type":target})
      } else {
        json!({"evse":{"id":1,"connectorId":1}, "operationalStatus":target})
      };
      peer
        .send(json!([2, id, "ChangeAvailability", change]))
        .await;
      assert_eq!(peer.response(id).await["status"], "Accepted");
      let snapshot = peer.handle.observations().snapshot();
      assert_eq!(
        snapshot.connectors[&1].condition,
        ConnectorCondition::Unavailable
      );
      assert_eq!(snapshot.connectors[&1].status, ConnectorStatus::Unavailable);
    }
    let mut blocked = peer.handle.start_transaction(1, "driver").unwrap();
    let error = blocked.wait_for(DEADLINE).await.unwrap().unwrap_err();
    assert!(!error.was_applied());
    // Drain automatic reports before the operator restores service.
    let beat = peer.handle.heartbeat().unwrap();
    peer
      .exchange(beat, "Heartbeat", json!({"currentTime":NOW}))
      .await;
    let restore = peer
      .handle
      .set_connector_condition(1, ConnectorCondition::Normal)
      .unwrap();
    peer
      .exchange(restore, "StatusNotification", json!({}))
      .await;
    let _ = peer.start_local_transaction(protocol).await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn plugging_in_without_a_token_keeps_the_reservation_until_canceled() {
  use ocppsim::{ConnectorPhase, ConnectorStatus};

  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 4).await;
    peer
      .send(json!([2, "reserve", "ReserveNow", {
        "evseId":1, "id":42, "expiryDateTime":"2035-01-01T00:00:00Z",
        "idToken":{"type":"Central", "idToken":"owner"}
      }]))
      .await;
    assert_eq!(peer.response("reserve").await["status"], "Accepted");
    peer.expect_status_report("Reserved").await;
    for phase in [ConnectorPhase::Preparing, ConnectorPhase::Occupied] {
      let change = peer.handle.set_connector_phase(1, phase).unwrap();
      let (_, report) =
        peer.exchange(change, "StatusNotification", json!({})).await;
      assert_eq!(report[3]["connectorStatus"], "Reserved");
      let snapshot = peer.handle.observations().snapshot();
      assert_eq!(snapshot.connectors[&1].phase, phase);
      assert_eq!(snapshot.connectors[&1].reservation_id, Some(42));
      assert_eq!(snapshot.connectors[&1].status, ConnectorStatus::Reserved);
    }
    peer
      .send(json!([2, "cancel", "CancelReservation", {"reservationId":42}]))
      .await;
    assert_eq!(peer.response("cancel").await["status"], "Accepted");
    peer
      .expect_connector_status("Available", ConnectorStatus::Occupied)
      .await;
    peer.expect_status_report("Occupied").await;
    peer.expect_heartbeat_next().await;
    let snapshot = peer.handle.observations().snapshot();
    assert!(snapshot.connectors[&1].reservation_id.is_none());
    assert_eq!(snapshot.connectors[&1].status, ConnectorStatus::Occupied);
    peer.finish().await;
  }
}

#[tokio::test]
async fn a_replacement_booking_cannot_acknowledge_an_unsent_release() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for disconnect in [false, true] {
      let mut peer = Csms::connect(protocol, 1).await;
      peer.expect_reservation("Accepted").await;
      peer.expect_status_report("Reserved").await;
      let mut hold = peer.handle.heartbeat().unwrap();
      let first = peer.frame().await;
      let mut block = peer.handle.heartbeat().unwrap();
      peer.wait_queued(block.id()).await;
      peer.cancel_reservation().await;
      peer
        .send(json!([2, "new", "ReserveNow", {
          "evseId": 1, "id": 8, "expiryDateTime": "2035-01-01T00:00:00Z",
          "idToken": {"type": "Central", "idToken": "new"}
        }]))
        .await;
      assert_eq!(peer.frame().await, json!([3, "new", {"status":"Accepted"}]));
      if disconnect {
        peer.handle.disconnect().unwrap().wait().await.unwrap();
        wait_operation(&mut hold).await.unwrap_err();
        wait_operation(&mut block).await.unwrap_err();
        reconnect(&mut peer).await;
      } else {
        peer.reply_background(&first).await;
        wait_operation(&mut hold).await.unwrap();
        let second = peer.frame().await;
        peer.reply_background(&second).await;
        wait_operation(&mut block).await.unwrap();
      }
      peer.expect_status_report("Available").await;
      peer.expect_status_report("Reserved").await;
      peer.expect_heartbeat_next().await;
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn cancellation_reports_survive_a_full_single_slot_queue() {
  use ocppsim::{ConnectorPhase, ConnectorStatus};

  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 1).await;
    peer.expect_reservation("Accepted").await;
    let reserved = peer.frame().await;
    assert_eq!(reserved[3]["connectorStatus"], "Reserved");
    let mut plug = peer
      .handle
      .set_connector_phase(1, ConnectorPhase::Preparing)
      .unwrap();
    peer.wait_queued(plug.id()).await;
    for (id, expected) in [("cancel", "Accepted"), ("retry", "Rejected")] {
      peer
        .send(json!([2, id, "CancelReservation", {"reservationId":7}]))
        .await;
      assert_eq!(peer.frame().await, json!([3, id, {"status":expected}]));
      let snapshot = peer.handle.observations().snapshot();
      assert_eq!(snapshot.queue_depth, 1);
      assert_eq!(snapshot.connectors[&1].status, ConnectorStatus::Preparing);
      assert_eq!(snapshot.connectors[&1].reservation_id, None);
    }
    peer.acknowledge_status(&reserved).await;
    peer.expect_status_report("Reserved").await;
    wait_operation(&mut plug).await.unwrap();
    peer.expect_status_report("Available").await;
    peer.expect_status_report("Occupied").await;
    // Preparing permits a new driver to start once the booking is gone.
    let mut start = peer.handle.start_transaction(1, "new-driver").unwrap();
    let frame = peer.frame().await;
    assert_eq!(frame[2], "TransactionEvent");
    peer.reply(&frame, accepted_start_response(protocol)).await;
    start.wait_for(DEADLINE).await.unwrap().unwrap();
    peer.finish().await;
  }
}

#[tokio::test]
async fn deferred_statuses_track_an_unsent_release_until_shutdown() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 1).await;
    let observations = peer.handle.observations().clone();
    peer.expect_reservation("Accepted").await;
    let reserved = peer.frame().await;
    assert_eq!(reserved[3]["connectorStatus"], "Reserved");
    peer.cancel_reservation().await;
    let queued = observations.snapshot();
    assert_eq!(queued.queue_depth, 1);
    assert_eq!(queued.deferred_statuses, 0);

    // The unsent cancellation survives the connection that queued it.
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    let offline = observations.snapshot();
    assert!(offline.pending.is_none());
    assert_eq!(offline.queue_depth, 0);
    assert_eq!(offline.retained_calls, 0);
    assert_eq!(offline.deferred_statuses, 1);
    peer.finish().await;
    assert_eq!(observations.snapshot().deferred_statuses, 0);
  }
}

#[tokio::test]
async fn reconnect_finishes_an_interrupted_reservation_release() {
  use ocppsim::ConnectorPhase;

  for (protocol, long) in [
    (OcppVersion::V2_0_1, false),
    (OcppVersion::V2_0_1, true),
    (OcppVersion::V2_1, false),
  ] {
    let mut peer = Csms::connect(protocol, 1).await;
    if long {
      set_offline_threshold(&mut peer, "30").await;
    }
    peer.expect_reservation("Accepted").await;
    peer.expect_status_report("Reserved").await;
    let mut plug = peer
      .handle
      .set_connector_phase(1, ConnectorPhase::Occupied)
      .unwrap();
    let held = peer.frame().await;
    assert_eq!(held[3]["connectorStatus"], "Reserved");
    peer.cancel_reservation().await;
    // Available was queued behind the held plug-in report but never sent.
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    wait_operation(&mut plug).await.unwrap_err();
    if long {
      advance_offline_time(31).await;
    }
    reconnect(&mut peer).await;
    let release = peer.frame().await;
    assert_eq!(release[3]["connectorStatus"], "Available");
    // Lose the first reply and then the correction's reply as well.
    for acknowledge in [false, true] {
      peer.handle.disconnect().unwrap().wait().await.unwrap();
      reconnect(&mut peer).await;
      let beat = peer.handle.heartbeat().unwrap();
      let current = peer.frame().await;
      assert_eq!(current[2], "StatusNotification");
      assert_eq!(current[3]["connectorStatus"], "Occupied");
      if acknowledge {
        peer.acknowledge_status(&current).await;
        peer
          .exchange(beat, "Heartbeat", json!({"currentTime": NOW}))
          .await;
      }
    }
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    reconnect(&mut peer).await;
    peer.expect_heartbeat_next().await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn an_admitted_offline_change_survives_a_release_and_repair() {
  use ocppsim::ConnectorStatus::{Available, Faulted, Preparing, Unavailable};

  for (written, boot) in [(false, false), (true, false), (false, true)] {
    for (change, expected) in [
      (Faulted, "Faulted"),
      (Preparing, "Occupied"),
      (Unavailable, "Unavailable"),
    ] {
      let settings = SimulatorSettings::builder()
        .protocol(OcppVersion::V2_0_1)
        .connectors(if written { 2 } else { 1 });
      let mut peer = Csms::connect_with(settings, 3).await;
      if written {
        let second = peer.frame().await;
        assert_eq!(second[3]["evseId"], 2);
        peer.acknowledge_status(&second).await;
      }
      peer.expect_reservation("Accepted").await;
      peer.expect_status_report("Reserved").await;
      if !written {
        let _hold = peer.handle.heartbeat().unwrap();
        assert_eq!(peer.frame().await[2], "Heartbeat");
      }
      peer.cancel_reservation().await;
      if written {
        assert_eq!(peer.frame().await[3]["connectorStatus"], "Available");
      }
      peer.handle.disconnect().unwrap().wait().await.unwrap();

      // Either the release or an earlier change on EVSE 2 holds the
      // writer while the independent B04 report is already admitted.
      if written {
        let mut fault = peer.handle.set_connector_status(2, Faulted).unwrap();
        wait_operation(&mut fault).await.unwrap();
      }
      let mut offline = peer.handle.set_connector_status(1, change).unwrap();
      wait_operation(&mut offline).await.unwrap();
      reconnect(&mut peer).await;
      let first = peer.frame().await;
      if written {
        assert_eq!(first[3]["evseId"], 2);
        assert_eq!(first[3]["connectorStatus"], "Faulted");
      } else {
        assert_eq!(first[3]["connectorStatus"], "Available");
      }
      let mut repair = peer.handle.set_connector_status(1, Available).unwrap();
      peer.wait_queued(repair.id()).await;
      // A new baseline cannot discard an admitted offline change either.
      if boot {
        let mut request = peer.handle.boot().unwrap();
        peer.wait_queued(request.id()).await;
        peer.acknowledge_status(&first).await;
        accept_queued_boot(&mut peer, &mut request).await;
      } else {
        peer.acknowledge_status(&first).await;
      }
      peer.expect_status_report(expected).await;
      peer.expect_status_report("Available").await;
      wait_operation(&mut repair).await.unwrap();
      peer.expect_heartbeat_next().await;
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn an_offline_unplug_is_independent_of_an_unsent_release() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 1).await;
    peer.occupy_reserved_connector().await;
    let mut held = peer.handle.heartbeat().unwrap();
    assert_eq!(peer.frame().await[2], "Heartbeat");
    peer.cancel_reservation().await;
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    wait_operation(&mut held).await.unwrap_err();
    peer
      .handle
      .set_connector_phase(1, ocppsim::ConnectorPhase::Available)
      .unwrap()
      .wait()
      .await
      .unwrap();
    reconnect(&mut peer).await;
    peer.expect_status_report("Available").await;
    // Only 2.0.1 also reports the later offline change under B04.
    if protocol == OcppVersion::V2_0_1 {
      peer.expect_status_report("Available").await;
    }
    peer.expect_heartbeat_next().await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn an_earlier_release_cannot_confirm_a_later_offline_unplug() {
  use ocppsim::ConnectorStatus::{Available, Faulted};

  for limit in [1, 4] {
    for (acknowledge, outage) in
      [(true, false), (false, false), (true, true), (false, true)]
    {
      let settings = SimulatorSettings::builder()
        .protocol(OcppVersion::V2_0_1)
        .connectors(2);
      let mut peer = Csms::connect_with(settings, limit).await;
      let second = peer.frame().await;
      assert_eq!(second[3]["evseId"], 2);
      peer.acknowledge_status(&second).await;
      peer.occupy_reserved_connector().await;
      let _held = peer.handle.heartbeat().unwrap();
      assert_eq!(peer.frame().await[2], "Heartbeat");
      peer.cancel_reservation().await;
      peer.handle.disconnect().unwrap().wait().await.unwrap();

      // The fault separates two Available reports for EVSE 1 and
      // interrupts delivery before the unplug reaches the wire.
      for (id, status) in [(2, Faulted), (1, Available)] {
        let mut change = peer.handle.set_connector_status(id, status).unwrap();
        wait_operation(&mut change).await.unwrap();
      }
      reconnect(&mut peer).await;
      let release = peer.frame().await;
      assert_eq!(release[3]["evseId"], 1);
      assert_eq!(release[3]["connectorStatus"], "Available");
      if acknowledge {
        peer.acknowledge_status(&release).await;
      } else {
        peer
          .send(json!([4, release[1], "GenericError", "", {}]))
          .await;
      }
      assert_eq!(peer.frame().await[3]["evseId"], 2);
      peer.handle.disconnect().unwrap().wait().await.unwrap();
      reconnect(&mut peer).await;
      let fault = peer.frame().await;
      assert_eq!(fault[3]["evseId"], 2);
      assert_eq!(fault[3]["connectorStatus"], "Faulted");
      // Even after a failed release, the admitted unplug is independent
      // of a later outage on EVSE 1.
      if outage {
        peer
          .change_availability(
            AvailabilityTarget::Connector,
            "Inoperative",
            "Accepted",
          )
          .await;
      }
      peer.acknowledge_status(&fault).await;
      peer.expect_status_report("Available").await;
      if outage {
        peer.expect_status_report("Unavailable").await;
      }
      peer.expect_heartbeat_next().await;
      peer.handle.disconnect().unwrap().wait().await.unwrap();
      reconnect(&mut peer).await;
      peer.expect_heartbeat_next().await;
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn a_previous_release_cannot_make_an_offline_unplug_replaceable() {
  let mut peer = Csms::connect(OcppVersion::V2_0_1, 4).await;
  peer.expect_reservation("Accepted").await;
  peer.expect_status_report("Reserved").await;
  peer.cancel_reservation().await;
  let first = peer.frame().await;
  assert_eq!(first[3]["connectorStatus"], "Available");

  // Leave the first release unconfirmed and the second one unsent.
  peer
    .send(json!([2, "reserve", "ReserveNow", {
      "evseId": 1, "id": 8, "expiryDateTime": "2035-01-01T00:00:00Z",
      "idToken": {"type": "Central", "idToken": "new"}
    }]))
    .await;
  assert_eq!(peer.response("reserve").await["status"], "Accepted");
  let plug = peer
    .handle
    .set_connector_phase(1, ocppsim::ConnectorPhase::Occupied)
    .unwrap();
  peer.wait_queued(plug.id()).await;
  peer
    .send(json!([2, "cancel", "CancelReservation", {"reservationId":8}]))
    .await;
  assert_eq!(peer.response("cancel").await["status"], "Accepted");
  peer.handle.disconnect().unwrap().wait().await.unwrap();
  let mut unplug = peer
    .handle
    .set_connector_phase(1, ocppsim::ConnectorPhase::Available)
    .unwrap();
  wait_operation(&mut unplug).await.unwrap();
  reconnect(&mut peer).await;
  let second = peer.frame().await;
  assert_eq!(second[3]["connectorStatus"], "Available");
  peer
    .change_availability(
      AvailabilityTarget::Connector,
      "Inoperative",
      "Accepted",
    )
    .await;
  peer.acknowledge_status(&second).await;
  peer.expect_status_report("Available").await;
  peer.expect_status_report("Unavailable").await;
  peer.expect_heartbeat_next().await;
  peer.finish().await;
}

/// Lets boot overtake the queued status, then disconnects at the
/// second heartbeat before the transaction request reaches the wire.
async fn interrupt_after_boot(
  peer: &mut Csms,
  heartbeat: &Value,
  confirmation: Option<&str>,
) {
  let mut boot = peer.handle.boot().unwrap();
  peer.wait_queued(boot.id()).await;
  peer.reply_background(heartbeat).await;
  accept_queued_boot(peer, &mut boot).await;
  if let Some(status) = confirmation {
    peer.expect_status_report(status).await;
  }
  assert_eq!(peer.frame().await[2], "Heartbeat");
  peer.handle.disconnect().unwrap().wait().await.unwrap();
  reconnect(peer).await;
  if peer.handle.observations().snapshot().protocol == OcppVersion::V1_6 {
    // The controller baseline was still queued at disconnect.
    let controller = peer.frame().await;
    assert_eq!(controller[3]["connectorId"], 0);
    peer.acknowledge_status(&controller).await;
  }
}

#[tokio::test]
async fn unwritten_start_restores_only_post_boot_coverage() {
  use OcppVersion::{V1_6, V2_0_1};
  use ocppsim::ConnectorStatus::{Available, Preparing};

  for (protocol, release) in [(V1_6, false), (V2_0_1, false), (V2_0_1, true)] {
    for after_boot in [true, false] {
      let mut peer = Csms::connect(protocol, 4).await;
      if release {
        peer.expect_reservation("Accepted").await;
        peer.expect_status_report("Reserved").await;
      } else {
        let plug = peer.handle.set_connector_status(1, Preparing).unwrap();
        peer.exchange(plug, "StatusNotification", json!({})).await;
      }
      let _hold = peer.handle.heartbeat().unwrap();
      let mut beat = peer.frame().await;
      assert_eq!(beat[2], "Heartbeat");
      if release {
        peer.cancel_reservation().await;
      } else {
        let unplug = peer.handle.set_connector_status(1, Available).unwrap();
        peer.wait_queued(unplug.id()).await;
      }
      if !after_boot {
        peer.reply_background(&beat).await;
        peer.expect_status_report("Available").await;
        let _hold = peer.handle.heartbeat().unwrap();
        beat = peer.frame().await;
        assert_eq!(beat[2], "Heartbeat");
      }
      let gate = peer.handle.heartbeat().unwrap();
      peer.wait_queued(gate.id()).await;
      let mut start = peer.handle.start_transaction(1, "driver").unwrap();
      peer.wait_queued(start.id()).await;
      interrupt_after_boot(&mut peer, &beat, after_boot.then_some("Available"))
        .await;
      let failure = start.wait_for(DEADLINE).await.unwrap().unwrap_err();
      assert_eq!(failure.delivery(), Delivery::NotSent);
      if !after_boot {
        peer.expect_status_report("Available").await;
      }
      peer.expect_heartbeat_next().await;
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn unwritten_stop_restores_post_boot_coverage() {
  let mut peer = Csms::connect(OcppVersion::V1_6, 4).await;
  let _ = peer.start_local_transaction(OcppVersion::V1_6).await;
  peer.expect_status_report("Charging").await;
  let _hold = peer.handle.heartbeat().unwrap();
  let beat = peer.frame().await;
  assert_eq!(beat[2], "Heartbeat");
  let change = peer
    .handle
    .set_connector_status(1, ocppsim::ConnectorStatus::SuspendedEv)
    .unwrap();
  peer.wait_queued(change.id()).await;
  let gate = peer.handle.heartbeat().unwrap();
  peer.wait_queued(gate.id()).await;
  let mut stop = peer.handle.stop_transaction(1, None).unwrap();
  peer.wait_queued(stop.id()).await;
  interrupt_after_boot(&mut peer, &beat, Some("SuspendedEV")).await;
  let failure = wait_operation(&mut stop).await.unwrap_err();
  assert_eq!(failure.delivery(), Delivery::NotSent);
  peer.expect_heartbeat_next().await;
  peer.finish().await;
}

#[tokio::test]
async fn an_unsent_start_does_not_split_an_idle_release_from_its_baseline() {
  use ocppsim::ConnectorStatus::{Available, Faulted};

  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for (boot, offline_change) in [(false, false), (true, false), (false, true)]
    {
      let mut peer = Csms::connect(protocol, 3).await;
      peer.expect_reservation("Accepted").await;
      peer.expect_status_report("Reserved").await;
      let _held = peer.handle.heartbeat().unwrap();
      assert_eq!(peer.frame().await[2], "Heartbeat");
      peer.cancel_reservation().await;
      let mut start = peer.handle.start_transaction(1, "driver").unwrap();
      peer.wait_queued(start.id()).await;
      if boot {
        let request = peer.handle.boot().unwrap();
        peer.wait_queued(request.id()).await;
      }
      peer.handle.disconnect().unwrap().wait().await.unwrap();
      let failure = start.wait_for(DEADLINE).await.unwrap().unwrap_err();
      assert_eq!(failure.delivery(), Delivery::NotSent);
      if offline_change {
        for status in [Faulted, Available] {
          let mut change = peer.handle.set_connector_status(1, status).unwrap();
          wait_operation(&mut change).await.unwrap();
        }
      }
      reconnect(&mut peer).await;
      if boot {
        let request = peer.frame().await;
        assert_eq!(request[2], "BootNotification");
        peer.reply(&request, boot_response()).await;
        peer
          .expect_registration(BootRegistrationStatus::Accepted)
          .await;
        peer.handle.stop_heartbeat().unwrap().wait().await.unwrap();
      }
      peer.expect_status_report("Available").await;
      if offline_change && protocol == OcppVersion::V2_0_1 {
        peer.expect_status_report("Available").await;
      }
      peer.expect_heartbeat_next().await;
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn a_trigger_queued_before_boot_acceptance_cannot_replace_a_release() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for limit in 1..=3 {
      let mut peer = Csms::connect(protocol, limit).await;
      peer.occupy_reserved_connector().await;
      // Interrupt both the boot and the release queued behind it.
      let mut boot = peer.handle.boot().unwrap();
      assert_eq!(peer.frame().await[2], "BootNotification");
      peer.cancel_reservation().await;
      peer.handle.disconnect().unwrap().wait().await.unwrap();
      wait_operation(&mut boot).await.unwrap_err();

      reconnect(&mut peer).await;
      let request = peer.frame().await;
      assert_eq!(request[2], "BootNotification");
      peer.trigger_connector_status().await;
      peer.reply(&request, boot_response()).await;
      peer
        .expect_registration(BootRegistrationStatus::Accepted)
        .await;
      peer.handle.stop_heartbeat().unwrap().wait().await.unwrap();

      peer.expect_status_report("Available").await;
      peer.expect_status_report("Occupied").await;
      peer.expect_status_report("Occupied").await;
      peer.expect_heartbeat_next().await;
      peer.handle.disconnect().unwrap().wait().await.unwrap();
      reconnect(&mut peer).await;
      peer.expect_heartbeat_next().await;
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn a_queued_trigger_yields_to_a_release_even_when_the_queue_is_full() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for (limit, fillers) in [(1, 0), (2, 0), (2, 1), (4, 2), (4, 3)] {
      let mut peer = Csms::connect(protocol, limit).await;
      peer.occupy_reserved_connector().await;
      let mut held = peer.handle.heartbeat().unwrap();
      let heartbeat = peer.frame().await;
      peer.trigger_connector_status().await;
      let mut queued = Vec::new();
      for _ in 0..fillers {
        let beat = peer.handle.heartbeat().unwrap();
        peer.wait_queued(beat.id()).await;
        queued.push(beat);
      }
      peer.cancel_reservation().await;
      assert_eq!(peer.handle.observations().snapshot().queue_depth, limit);
      peer.reply_background(&heartbeat).await;
      wait_operation(&mut held).await.unwrap();

      // Only the relative order of reports for this connector matters.
      let mut statuses = Vec::new();
      for remaining in (0..(fillers + 3)).rev() {
        let frame = peer.frame().await;
        // A live sample that yielded its slot still counts once.
        let snapshot = peer.handle.observations().snapshot();
        assert_eq!(snapshot.pending.unwrap().message_id, frame[1]);
        assert_eq!(snapshot.queue_depth, remaining.min(limit));
        assert_eq!(snapshot.deferred_statuses, remaining.saturating_sub(limit));
        if frame[2] == "StatusNotification" {
          statuses.push(frame[3]["connectorStatus"].clone());
        }
        peer.reply_background(&frame).await;
      }
      assert_eq!(statuses, ["Available", "Occupied", "Occupied"]);
      for mut beat in queued {
        wait_operation(&mut beat).await.unwrap();
      }
      peer.expect_heartbeat_next().await;
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn an_outage_supersedes_only_the_correction_for_a_release() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for limit in [1, 3] {
      let mut peer = Csms::connect(protocol, limit).await;
      peer.occupy_reserved_connector().await;
      let mut held = peer.handle.heartbeat().unwrap();
      let heartbeat = peer.frame().await;
      peer.trigger_connector_status().await;
      peer.cancel_reservation().await;
      peer.reply_background(&heartbeat).await;
      wait_operation(&mut held).await.unwrap();
      expect_outage_after_release(peer, true).await;
    }
  }
}

#[tokio::test]
async fn a_new_baseline_keeps_the_release_correction_replaceable() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for (limit, queued) in [(1, false), (3, false), (4, true)] {
      let mut peer = Csms::connect(protocol, limit).await;
      peer.occupy_reserved_connector().await;
      // A release can already hold a slot when the boot gates traffic,
      // or wait for registration before it can enter the queue.
      let mut boot = if queued {
        let mut held = peer.handle.heartbeat().unwrap();
        let heartbeat = peer.frame().await;
        peer.cancel_reservation().await;
        let boot = peer.handle.boot().unwrap();
        peer.wait_queued(boot.id()).await;
        peer.reply_background(&heartbeat).await;
        wait_operation(&mut held).await.unwrap();
        boot
      } else {
        peer.handle.boot().unwrap()
      };
      let request = peer.frame().await;
      assert_eq!(request[2], "BootNotification");
      if !queued {
        peer.cancel_reservation().await;
      }
      peer.trigger_connector_status().await;
      peer.reply(&request, boot_response()).await;
      wait_operation(&mut boot).await.unwrap();
      peer.handle.stop_heartbeat().unwrap().wait().await.unwrap();
      expect_outage_after_release(peer, true).await;
    }
  }
}

/// Checks which admitted samples survive an outage while the first
/// report holds the writer. Only a pure correction should yield.
async fn check_refresh_before_outage(
  mut peer: Csms,
  first: &Value,
  expected: Option<&str>,
) {
  assert_eq!(first[2], "StatusNotification");
  peer.handle.stop_heartbeat().unwrap().wait().await.unwrap();
  assert_eq!(peer.handle.observations().snapshot().queue_depth, 1);
  peer
    .change_availability(
      AvailabilityTarget::Connector,
      "Inoperative",
      "Accepted",
    )
    .await;
  peer.acknowledge_status(first).await;
  if let Some(status) = expected {
    peer.expect_status_report(status).await;
  }
  peer.expect_status_report("Unavailable").await;
  peer.expect_heartbeat_next().await;
  peer.finish().await;
}

#[tokio::test]
async fn a_release_write_preserves_the_boot_report_after_unplug() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for limit in [1, 2, 4] {
      let mut peer = Csms::connect(protocol, limit).await;
      peer.occupy_reserved_connector().await;
      let _boot = peer.handle.boot().unwrap();
      assert_eq!(peer.frame().await[2], "BootNotification");
      peer.cancel_reservation().await;
      peer.handle.disconnect().unwrap().wait().await.unwrap();
      let mut unplug = peer
        .handle
        .set_connector_phase(1, ocppsim::ConnectorPhase::Available)
        .unwrap();
      wait_operation(&mut unplug).await.unwrap();
      reconnect(&mut peer).await;
      let request = peer.frame().await;
      assert_eq!(request[2], "BootNotification");
      peer.reply(&request, boot_response()).await;
      // With one slot the refresh enters the queue after the write.
      // With more slots it enters before the write.
      let release = peer.frame().await;
      assert_eq!(release[3]["connectorStatus"], "Available");
      check_refresh_before_outage(peer, &release, Some("Available")).await;
    }
  }
}

/// Disconnects before the online repair or its preceding release is sent.
async fn interrupt_online_repair(peer: &mut Csms) {
  for status in ["Inoperative", "Operative"] {
    peer
      .change_availability(AvailabilityTarget::Connector, status, "Accepted")
      .await;
  }
  peer.handle.disconnect().unwrap().wait().await.unwrap();
  reconnect(peer).await;
}

#[tokio::test]
async fn a_release_write_preserves_an_unacknowledged_repair_on_reconnect() {
  for limit in [1, 2, 4] {
    for confirm_reservation in [false, true] {
      let mut peer = Csms::connect(OcppVersion::V2_0_1, limit).await;
      if confirm_reservation {
        peer.expect_reservation("Accepted").await;
        peer.expect_status_report("Reserved").await;
      }
      let _hold = peer.handle.heartbeat().unwrap();
      assert_eq!(peer.frame().await[2], "Heartbeat");
      if !confirm_reservation {
        // The last confirmed value is still Available from registration.
        peer.expect_reservation("Accepted").await;
      }
      peer.cancel_reservation().await;
      interrupt_online_repair(&mut peer).await;
      let release = peer.frame().await;
      assert_eq!(release[3]["connectorStatus"], "Available");
      check_refresh_before_outage(peer, &release, Some("Available")).await;
    }
  }
}

#[tokio::test]
async fn a_release_acknowledgment_cannot_erase_an_online_repair() {
  for limit in [1, 4] {
    let settings = SimulatorSettings::builder()
      .protocol(OcppVersion::V2_0_1)
      .connectors(2);
    let mut peer = Csms::connect_with(settings, limit).await;
    let second = peer.frame().await;
    peer.acknowledge_status(&second).await;
    peer.expect_reservation("Accepted").await;
    peer.expect_status_report("Reserved").await;
    let _hold = peer.handle.heartbeat().unwrap();
    assert_eq!(peer.frame().await[2], "Heartbeat");
    peer.cancel_reservation().await;
    // EVSE 2 holds the writer between the two Available reports.
    peer
      .send(json!([2, "down", "ChangeAvailability", {
        "evse":{"id":2}, "operationalStatus":"Inoperative"
      }]))
      .await;
    assert_eq!(
      peer.frame().await,
      json!([3, "down", {"status":"Accepted"}])
    );
    interrupt_online_repair(&mut peer).await;
    peer.expect_status_report("Available").await;
    assert_eq!(peer.frame().await[3]["evseId"], 2);

    peer.handle.disconnect().unwrap().wait().await.unwrap();
    reconnect(&mut peer).await;
    let outage = peer.frame().await;
    assert_eq!(outage[3]["evseId"], 2);
    assert_eq!(outage[3]["connectorStatus"], "Unavailable");
    check_refresh_before_outage(peer, &outage, Some("Available")).await;
  }
}

#[tokio::test]
async fn a_lost_release_reply_preserves_a_new_occurrence_at_boot() {
  use ocppsim::ConnectorPhase::{Available, Occupied, Preparing};

  for limit in [1, 4] {
    for (initially_occupied, changes, expected) in [
      (true, &[Available][..], Some("Available")),
      (false, &[Occupied][..], Some("Occupied")),
      (true, &[Available, Occupied][..], Some("Occupied")),
      // Both phases map to Occupied. No independent change occurred.
      (true, &[Preparing][..], None),
    ] {
      let settings = SimulatorSettings::builder()
        .protocol(OcppVersion::V2_1)
        .outbound_queue_limit(limit)
        .connectors(2);
      let mut peer = Csms::connect_with(settings.clone(), limit).await;
      let second = peer.frame().await;
      assert_eq!(second[3]["evseId"], 2);
      peer.acknowledge_status(&second).await;
      if initially_occupied {
        peer.occupy_reserved_connector().await;
      } else {
        peer.expect_reservation("Accepted").await;
        peer.expect_status_report("Reserved").await;
      }
      peer.cancel_reservation().await;
      assert_eq!(peer.frame().await[3]["connectorStatus"], "Available");
      peer.handle.disconnect().unwrap().wait().await.unwrap();
      for &phase in changes {
        let mut change = peer.handle.set_connector_phase(1, phase).unwrap();
        wait_operation(&mut change).await.unwrap();
      }

      let request = reconnect_with_new_firmware(&mut peer, settings).await;
      // Hold the writer on EVSE 2 after registration.
      let mut fault = peer
        .handle
        .set_connector_status(2, ocppsim::ConnectorStatus::Faulted)
        .unwrap();
      wait_operation(&mut fault).await.unwrap();
      peer.reply(&request, boot_response()).await;
      let first = peer.frame().await;
      assert_eq!(first[3]["evseId"], 2);
      check_refresh_before_outage(peer, &first, expected).await;
    }
  }
}

#[tokio::test]
async fn boot_preserves_a_written_release_only_until_correction() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for settled in [true, false] {
      let mut peer = Csms::connect(protocol, 4).await;
      peer.occupy_reserved_connector().await;
      peer.cancel_reservation().await;
      let mut report = peer.frame().await;
      assert_eq!(report[3]["connectorStatus"], "Available");
      if settled {
        peer.acknowledge_status(&report).await;
        report = peer.frame().await;
        assert_eq!(report[3]["connectorStatus"], "Occupied");
      }
      // Boot takes priority over the heartbeat. The heartbeat then
      // holds the writer while the new baseline is already admitted.
      let mut hold = peer.handle.heartbeat().unwrap();
      peer.wait_queued(hold.id()).await;
      let mut boot = peer.handle.boot().unwrap();
      peer.wait_queued(boot.id()).await;
      peer.acknowledge_status(&report).await;
      let request = peer.frame().await;
      assert_eq!(request[2], "BootNotification");
      peer.reply(&request, boot_response()).await;
      wait_operation(&mut boot).await.unwrap();
      peer.handle.stop_heartbeat().unwrap().wait().await.unwrap();
      let beat = peer.frame().await;
      assert_eq!(beat[2], "Heartbeat");
      peer
        .change_availability(
          AvailabilityTarget::Connector,
          "Inoperative",
          "Accepted",
        )
        .await;
      peer.reply_background(&beat).await;
      wait_operation(&mut hold).await.unwrap();
      if settled {
        // An independent boot report keeps its admitted sample.
        peer.expect_status_report("Occupied").await;
      }
      peer.expect_status_report("Unavailable").await;
      peer.expect_heartbeat_next().await;
      peer.finish().await;
    }
  }
}

/// Leaves an earlier correction on EVSE 2 to hold the writer on resume.
async fn interrupt_second_evse_repair(peer: &mut Csms) {
  use ocppsim::ConnectorStatus::{Available, Faulted};

  let mut hold = peer.handle.heartbeat().unwrap();
  let beat = peer.frame().await;
  for status in [Faulted, Available] {
    let change = peer.handle.set_connector_status(2, status).unwrap();
    peer.wait_queued(change.id()).await;
  }
  peer.reply_background(&beat).await;
  wait_operation(&mut hold).await.unwrap();
  let fault = peer.frame().await;
  assert_eq!(fault[3]["evseId"], 2);
  assert_eq!(fault[3]["connectorStatus"], "Faulted");
  peer.acknowledge_status(&fault).await;
  let repair = peer.frame().await;
  assert_eq!(repair[3]["connectorStatus"], "Available");
  peer
    .send(json!([4, repair[1], "GenericError", "", {}]))
    .await;
}

#[tokio::test]
async fn a_historical_fault_needs_its_own_correction_after_release() {
  use ocppsim::ConnectorCondition::{Faulted, Normal};

  for acknowledge in [false, true] {
    let settings = SimulatorSettings::builder()
      .protocol(OcppVersion::V2_1)
      .connectors(2);
    let mut peer = Csms::connect_with(settings, 4).await;
    let second = peer.frame().await;
    peer.acknowledge_status(&second).await;
    peer.occupy_reserved_connector().await;
    interrupt_second_evse_repair(&mut peer).await;
    peer.cancel_reservation().await;
    let release = peer.frame().await;
    assert_eq!(release[3]["connectorStatus"], "Available");

    // The fault is already historical when written. Disconnect before
    // the independent return to Occupied can reach the CSMS.
    let fault = peer.handle.set_connector_condition(1, Faulted).unwrap();
    peer.wait_queued(fault.id()).await;
    let hold = peer.handle.heartbeat().unwrap();
    peer.wait_queued(hold.id()).await;
    let repair = peer.handle.set_connector_condition(1, Normal).unwrap();
    peer.wait_queued(repair.id()).await;
    peer.acknowledge_status(&release).await;
    let fault = peer.frame().await;
    assert_eq!(fault[3]["connectorStatus"], "Faulted");
    if acknowledge {
      peer.acknowledge_status(&fault).await;
      assert_eq!(peer.frame().await[2], "Heartbeat");
    }
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    reconnect(&mut peer).await;
    let first = peer.frame().await;
    assert_eq!(first[3]["evseId"], 2);
    check_refresh_before_outage(peer, &first, Some("Occupied")).await;
  }
}

#[tokio::test]
async fn reconnect_distinguishes_a_release_correction_from_offline_replay() {
  use ocppsim::ConnectorStatus::Available;

  for (protocol, unplug) in [
    (OcppVersion::V2_0_1, false),
    (OcppVersion::V2_1, false),
    (OcppVersion::V2_0_1, true),
    (OcppVersion::V2_1, true),
  ] {
    let settings = SimulatorSettings::builder()
      .protocol(protocol)
      .connectors(2);
    let mut peer = Csms::connect_with(settings, 3).await;
    let second = peer.frame().await;
    assert_eq!(second[3]["evseId"], 2);
    peer.acknowledge_status(&second).await;
    if unplug {
      peer.expect_reservation("Accepted").await;
      peer.expect_status_report("Reserved").await;
    } else {
      peer.occupy_reserved_connector().await;
    }

    interrupt_second_evse_repair(&mut peer).await;
    peer.cancel_reservation().await;
    let release = peer.frame().await;
    assert_eq!(release[3]["evseId"], 1);
    assert_eq!(release[3]["connectorStatus"], "Available");
    if unplug {
      // Acknowledge Available while occupied. Disconnect before the
      // occupancy report, then restore the confirmed state offline.
      let gate = peer.handle.heartbeat().unwrap();
      peer.wait_queued(gate.id()).await;
      let plug = peer
        .handle
        .set_connector_phase(1, ocppsim::ConnectorPhase::Occupied)
        .unwrap();
      peer.wait_queued(plug.id()).await;
      peer.acknowledge_status(&release).await;
      assert_eq!(peer.frame().await[2], "Heartbeat");
    }
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    if unplug {
      let mut change = peer.handle.set_connector_status(1, Available).unwrap();
      wait_operation(&mut change).await.unwrap();
    }
    reconnect(&mut peer).await;
    let first = peer.frame().await;
    assert_eq!(first[3]["evseId"], 2);
    assert_eq!(first[3]["connectorStatus"], "Available");
    peer
      .change_availability(
        AvailabilityTarget::Connector,
        "Inoperative",
        "Accepted",
      )
      .await;
    peer.acknowledge_status(&first).await;
    if unplug && protocol == OcppVersion::V2_0_1 {
      // The correction settled. The admitted B04 report is independent.
      peer.expect_status_report("Available").await;
    }
    peer.expect_status_report("Unavailable").await;
    peer.expect_heartbeat_next().await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn a_release_correction_can_be_superseded_after_a_short_or_long_outage() {
  for seconds in [0, 31] {
    let mut peer = Csms::connect(OcppVersion::V2_0_1, 1).await;
    set_offline_threshold(&mut peer, "30").await;
    peer.occupy_reserved_connector().await;
    let _held = peer.handle.heartbeat().unwrap();
    assert_eq!(peer.frame().await[2], "Heartbeat");
    peer.cancel_reservation().await;
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    advance_offline_time(seconds).await;
    reconnect(&mut peer).await;
    expect_outage_after_release(peer, false).await;
  }
}

/// The outage replaces the correction. A live sample remains independent.
async fn expect_outage_after_release(mut peer: Csms, triggered: bool) {
  let release = peer.frame().await;
  assert_eq!(release[3]["connectorStatus"], "Available");
  peer
    .change_availability(
      AvailabilityTarget::Connector,
      "Inoperative",
      "Accepted",
    )
    .await;
  peer.acknowledge_status(&release).await;
  peer.expect_status_report("Unavailable").await;
  if triggered {
    peer.expect_status_report("Unavailable").await;
  }
  peer.expect_heartbeat_next().await;
  peer.finish().await;
}

#[tokio::test]
async fn an_earlier_available_report_cannot_confirm_a_later_cancellation() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 3).await;
    let mut earlier = peer
      .handle
      .set_connector_phase(1, ocppsim::ConnectorPhase::Available)
      .unwrap();
    let report = peer.frame().await;
    assert_eq!(report[3]["connectorStatus"], "Available");
    let hold = peer.handle.heartbeat().unwrap();
    peer.wait_queued(hold.id()).await;
    peer.expect_reservation("Accepted").await;
    peer.cancel_reservation().await;

    // The reply arrives after cancellation but confirms an earlier snapshot.
    peer.acknowledge_status(&report).await;
    wait_operation(&mut earlier).await.unwrap();
    assert_eq!(peer.frame().await[2], "Heartbeat");
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    reconnect(&mut peer).await;
    peer.expect_status_report("Available").await;
    peer.expect_heartbeat_next().await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn a_release_acknowledgement_cannot_clear_a_new_transaction() {
  use ocppsim::ConnectorStatus;

  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 2).await;
    peer.expect_reservation("Accepted").await;
    peer.expect_status_report("Reserved").await;
    peer.cancel_reservation().await;
    let release = peer.frame().await;
    assert_eq!(release[3]["connectorStatus"], "Available");

    let mut start = peer.handle.start_transaction(1, "driver").unwrap();
    peer.wait_queued(start.id()).await;
    assert_eq!(
      peer.handle.observations().snapshot().connectors[&1].status,
      ConnectorStatus::Occupied
    );
    // Hold the status report generated by the start response in the queue.
    let hold = peer.handle.heartbeat().unwrap();
    peer.wait_queued(hold.id()).await;
    peer.acknowledge_status(&release).await;
    let request = peer.frame().await;
    assert_eq!(request[3]["eventType"], "Started");
    peer
      .reply(&request, accepted_start_response(protocol))
      .await;
    start.wait_for(DEADLINE).await.unwrap().unwrap();
    assert_eq!(peer.frame().await[2], "Heartbeat");
    assert_eq!(peer.handle.observations().snapshot().queue_depth, 1);
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    reconnect(&mut peer).await;
    let beat = peer.handle.heartbeat().unwrap();
    peer.expect_status_report("Occupied").await;
    peer
      .exchange(beat, "Heartbeat", json!({"currentTime": NOW}))
      .await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn local_repairs_respect_administrative_outages_and_occupancy() {
  use ocppsim::{ConnectorCondition, ConnectorPhase, ConnectorStatus};

  let mut peer = Csms::connect(OcppVersion::V2_0_1, 1).await;
  let _ = peer.start_local_transaction(OcppVersion::V2_0_1).await;
  let initial = peer.frame().await;
  peer.acknowledge_status(&initial).await;
  let change = peer
    .handle
    .set_connector_condition(1, ConnectorCondition::Faulted)
    .unwrap();
  let (_, fault) = peer.exchange(change, "StatusNotification", json!({})).await;
  assert_eq!(fault[3]["connectorStatus"], "Faulted");
  expect_transition(&mut peer, "AbnormalCondition", "SuspendedEVSE").await;
  let stop = peer.handle.stop_transaction(1, None).unwrap();
  peer.exchange(stop, "TransactionEvent", json!({})).await;
  let report = peer.frame().await;
  assert_eq!(report[3]["connectorStatus"], "Faulted");
  peer.acknowledge_status(&report).await;

  let request = |id, status| {
    json!([2, id, "ChangeAvailability", {
      "evse":{"id":1,"connectorId":1}, "operationalStatus":status
    }])
  };
  peer.send(request("down", "Inoperative")).await;
  assert_eq!(peer.response("down").await["status"], "Accepted");
  // Drain the automatic reports before requesting the operator's report.
  let beat = peer.handle.heartbeat().unwrap();
  peer
    .exchange(beat, "Heartbeat", json!({"currentTime":NOW}))
    .await;
  let repair = peer
    .handle
    .set_connector_condition(1, ConnectorCondition::Normal)
    .unwrap();
  let (_, report) =
    peer.exchange(repair, "StatusNotification", json!({})).await;
  assert_eq!(report[3]["connectorStatus"], "Unavailable");
  let snapshot = peer.handle.observations().snapshot();
  assert_eq!(snapshot.connectors[&1].phase, ConnectorPhase::Finishing);
  assert_eq!(
    snapshot.connectors[&1].condition,
    ConnectorCondition::Normal
  );
  peer.send(request("up", "Operative")).await;
  assert_eq!(peer.response("up").await["status"], "Accepted");
  let report = peer.frame().await;
  assert_eq!(report[3]["connectorStatus"], "Occupied");
  assert_eq!(
    peer.handle.observations().snapshot().connectors[&1].status,
    ConnectorStatus::Finishing
  );
  peer.acknowledge_status(&report).await;
  peer.finish().await;
}

#[tokio::test]
async fn a_denial_before_disconnect_preserves_the_offline_status_change() {
  use ocppsim::ConnectorStatus::{Available, Faulted};

  for outage in [false, true] {
    let mut peer = Csms::connect(OcppVersion::V2_0_1, 1).await;
    let mut start = peer.handle.start_transaction(1, "driver").unwrap();
    let request = peer.call("TransactionEvent").await;
    // An occupied ordinary queue must leave room for the automatic
    // end. The released connector remains available across replay.
    let earlier = peer.handle.set_connector_status(1, Available).unwrap();
    peer.wait_queued(earlier.id()).await;
    peer
      .reply(&request, json!({"idTokenInfo": {"status": "Blocked"}}))
      .await;
    let error = start.wait_for(DEADLINE).await.unwrap().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Rejected);
    check_status_origin(&mut peer, 1, "Occupied", Some(start.id())).await;
    let (_, report) = peer
      .exchange(earlier, "StatusNotification", json!({}))
      .await;
    assert_eq!(report[3]["connectorStatus"], "Available");
    let snapshot = peer.handle.observations().snapshot();
    assert_eq!(snapshot.connectors[&1].status, Available);
    assert!(
      snapshot.connectors[&1]
        .transaction
        .as_ref()
        .unwrap()
        .deauthorized
    );

    // The earlier unplug is in flight. The end has not been submitted.
    let unplug = peer.frame().await;
    assert_eq!(unplug[3]["triggerReason"], "EVCommunicationLost");
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    if outage {
      let mut fault = peer.handle.set_connector_status(1, Faulted).unwrap();
      wait_operation(&mut fault).await.unwrap();
    }
    let mut change = peer.handle.set_connector_status(1, Available).unwrap();
    wait_operation(&mut change).await.unwrap();
    reconnect(&mut peer).await;
    acknowledge_deauthorized_end(&mut peer, "Idle").await;
    // The offline change and the end confirmation are independent.
    if outage {
      peer.expect_status_report("Available").await;
    }
    peer.expect_status_report("Available").await;
    let mut heartbeat = peer.handle.heartbeat().unwrap();
    let frame = peer.frame().await;
    assert_eq!(frame[2], "Heartbeat");
    peer.reply_background(&frame).await;
    wait_operation(&mut heartbeat).await.unwrap();
    peer.finish().await;
  }
}

#[tokio::test]
async fn a_second_disconnect_excludes_an_unsent_start_from_offline_changes() {
  let mut peer = Csms::connect(OcppVersion::V2_0_1, 1).await;
  peer.handle.disconnect().unwrap().wait().await.unwrap();
  reconnect(&mut peer).await;
  let _held = peer.handle.heartbeat().unwrap();
  assert_eq!(peer.frame().await[2], "Heartbeat");
  let mut queued = peer.handle.start_transaction(1, "driver").unwrap();
  peer.wait_queued(queued.id()).await;
  peer.handle.disconnect().unwrap().wait().await.unwrap();
  let failure = queued.wait_for(DEADLINE).await.unwrap().unwrap_err();
  assert_eq!(failure.delivery(), Delivery::NotSent);

  reconnect(&mut peer).await;
  let mut heartbeat = peer.handle.heartbeat().unwrap();
  let frame = peer.frame().await;
  assert_eq!(frame[2], "Heartbeat");
  peer.reply(&frame, json!({"currentTime": NOW})).await;
  wait_operation(&mut heartbeat).await.unwrap();
  peer.finish().await;
}

async fn set_offline_threshold(peer: &mut Csms, value: &str) {
  peer
    .send(json!([2, "threshold", "SetVariables", {
      "setVariableData": [{
        "component": {"name": "OCPPCommCtrlr"},
        "variable": {"name": "OfflineThreshold"},
        "attributeValue": value
      }]
    }]))
    .await;
  let result = peer.response("threshold").await;
  assert_eq!(
    result["setVariableResult"][0]["attributeStatus"],
    "Accepted"
  );
}

/// Advances the outage clock without auto-advancing network deadlines.
async fn advance_offline_time(seconds: u64) {
  tokio::time::pause();
  tokio::time::advance(Duration::from_secs(seconds)).await;
  tokio::time::resume();
}

#[tokio::test]
async fn failed_handshakes_do_not_restart_the_2_0_1_outage() {
  let protocol = OcppVersion::V2_0_1;
  let mut peer = Csms::connect(protocol, 2).await;
  set_offline_threshold(&mut peer, "30").await;
  peer.handle.disconnect().unwrap().wait().await.unwrap();

  // Only the full outage exceeds the threshold. The connector never changes.
  advance_offline_time(20).await;
  for extra in [
    SECOND_ACCEPT,
    UNREQUESTED_EXTENSION,
    OTHER_UPGRADE,
    (SEC_WEBSOCKET_PROTOCOL, "ocpp1.6"),
  ] {
    let mut connect = peer.handle.connect().unwrap();
    let _socket =
      Csms::accept_with_extra_header(&peer.listener, protocol, Some(extra))
        .await;
    let error = wait_operation(&mut connect).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Protocol);
    assert_eq!(
      peer.handle.observations().snapshot().connection,
      ConnectionState::Disconnected
    );
  }
  advance_offline_time(20).await;
  reconnect(&mut peer).await;
  let mut heartbeat = peer.handle.heartbeat().unwrap();
  let report = peer.frame().await;
  assert_eq!(report[2], "StatusNotification");
  assert_eq!(report[3]["evseId"], 1);
  assert_eq!(report[3]["connectorStatus"], "Available");
  peer.acknowledge_status(&report).await;
  let frame = peer.frame().await;
  assert_eq!(frame[2], "Heartbeat");
  peer.reply(&frame, json!({"currentTime": NOW})).await;
  wait_operation(&mut heartbeat).await.unwrap();
  peer.finish().await;
}

#[tokio::test]
async fn long_outages_refresh_all_2_0_1_statuses_even_across_interruptions() {
  let settings = SimulatorSettings::builder()
    .protocol(OcppVersion::V2_0_1)
    .connectors(2);
  let mut peer = Csms::connect_with(settings, 1).await;
  let last = peer.frame().await;
  peer.acknowledge_status(&last).await;
  set_offline_threshold(&mut peer, "30").await;
  peer.handle.disconnect().unwrap().wait().await.unwrap();
  advance_offline_time(31).await;

  // Lose the first reply while the other report is still queued.
  reconnect(&mut peer).await;
  let first = peer.frame().await;
  assert_eq!(first[3]["evseId"], 1);
  peer.handle.disconnect().unwrap().wait().await.unwrap();
  reconnect(&mut peer).await;
  for id in 1..=2 {
    let report = peer.frame().await;
    assert_eq!(report[2], "StatusNotification");
    assert_eq!(report[3]["evseId"], id);
    assert_eq!(report[3]["connectorStatus"], "Available");
    peer.acknowledge_status(&report).await;
  }
  peer.finish().await;
}

#[tokio::test]
async fn resumed_registration_reports_the_latest_changes_in_event_order() {
  use ocppsim::ConnectorStatus::{Faulted, Preparing, Unavailable};

  for limit in [1, 10] {
    let settings = SimulatorSettings::builder()
      .protocol(OcppVersion::V1_6)
      .connectors(2);
    let mut peer = Csms::connect_with(settings, limit).await;
    let last = peer.call("StatusNotification").await;
    assert_eq!(last[3]["connectorId"], 2);
    peer.acknowledge_status(&last).await;
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    for (id, status) in
      [(1, Preparing), (2, Faulted), (1, Unavailable), (0, Faulted)]
    {
      let mut change = peer.handle.set_connector_status(id, status).unwrap();
      assert_eq!(
        wait_operation(&mut change).await.unwrap(),
        OperationOutcome::Local
      );
    }

    reconnect(&mut peer).await;
    for (id, status) in [(2, "Faulted"), (1, "Unavailable"), (0, "Faulted")] {
      let report = peer.frame().await;
      assert_eq!(report[2], "StatusNotification");
      assert_eq!(report[3]["connectorId"], id);
      assert_eq!(report[3]["status"], status);
      peer.acknowledge_status(&report).await;
    }
    let mut heartbeat = peer.handle.heartbeat().unwrap();
    let frame = peer.frame().await;
    assert_eq!(frame[2], "Heartbeat");
    peer.reply(&frame, json!({"currentTime": NOW})).await;
    wait_operation(&mut heartbeat).await.unwrap();
    peer.finish().await;
  }
}

#[tokio::test]
async fn resumed_registration_reports_unacknowledged_1_6_statuses() {
  let protocol = OcppVersion::V1_6;
  let mut peer = Csms::connect(protocol, 10).await;
  let _ = peer.start_local_transaction(protocol).await;
  peer
    .send(json!([2, "schedule", "ChangeAvailability", {
      "connectorId": 0, "type": "Inoperative"
    }]))
    .await;
  assert_eq!(peer.response("schedule").await["status"], "Scheduled");
  peer.handle.disconnect().unwrap().wait().await.unwrap();
  peer
    .handle
    .stop_transaction(1, None)
    .unwrap()
    .wait()
    .await
    .unwrap();
  // Interrupt first the controller report and then the connector report.
  reconnect(&mut peer).await;
  for id in 0..=1 {
    for acknowledge in [false, true] {
      let report = peer.frame().await;
      assert_eq!(report[2], "StatusNotification");
      assert_eq!(report[3]["connectorId"], id);
      assert_eq!(report[3]["status"], "Unavailable");
      if acknowledge {
        peer.acknowledge_status(&report).await;
      } else {
        peer.handle.disconnect().unwrap().wait().await.unwrap();
        reconnect(&mut peer).await;
      }
    }
  }

  // Both unchanged statuses were acknowledged on the previous connections.
  peer.handle.disconnect().unwrap().wait().await.unwrap();
  reconnect(&mut peer).await;
  let mut heartbeat = peer.handle.heartbeat().unwrap();
  let frame = peer.frame().await;
  assert_eq!(frame[2], "Heartbeat");
  peer.reply(&frame, json!({"currentTime": NOW})).await;
  wait_operation(&mut heartbeat).await.unwrap();
  peer.finish().await;
}

#[tokio::test]
async fn offline_stop_receipts_survive_a_switch_to_ocpp_1_6() {
  use ocppsim::ConnectorStatus::{Available, Unavailable};

  for (scheduled, fill_queue) in
    [(false, false), (false, true), (true, false), (true, true)]
  {
    let mut peer = Csms::connect(OcppVersion::V2_1, 100).await;
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    let mut start = peer.handle.start_transaction(1, "driver").unwrap();
    let started = start.wait_for(DEADLINE).await.unwrap().unwrap();
    assert_eq!(started.message_id, None);

    let address = peer.listener.local_addr().unwrap();
    let settings = SimulatorSettings::builder()
      .protocol(OcppVersion::V1_6)
      .outbound_queue_limit(1)
      .connection(format!("ws://{address}/ocpp"), "CP-TEST")
      .build()
      .unwrap();
    let mut connect = peer.handle.connect_with(settings).unwrap();
    peer.socket = Csms::accept(&peer.listener, OcppVersion::V1_6).await;
    wait_operation(&mut connect).await.unwrap();
    peer.register(OcppVersion::V1_6).await;

    let mut online = peer.handle.stop_transaction_online(1, None).unwrap();
    let error = wait_operation(&mut online).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unavailable);
    assert_eq!(error.delivery(), Delivery::NotSent);
    assert!(!error.was_applied());
    let state = peer.handle.observations().snapshot();
    assert_eq!(state.protocol, OcppVersion::V1_6);
    let active = state.connectors[&1].transaction.as_ref().unwrap();
    assert_eq!(active, &started.transaction);

    if scheduled {
      peer
        .send(json!([2, "schedule", "ChangeAvailability", {
          "connectorId": 0, "type": "Inoperative"
        }]))
        .await;
      assert_eq!(peer.response("schedule").await["status"], "Scheduled");
    }
    let mut heartbeat = peer.handle.heartbeat().unwrap();
    let held = peer.call("Heartbeat").await;
    let queued = if fill_queue {
      let authorize = peer.handle.authorize("token").unwrap();
      peer.wait_queued(authorize.id()).await;
      Some(authorize)
    } else {
      None
    };

    let mut stop = peer.handle.stop_transaction(1, None).unwrap();
    assert_eq!(
      wait_operation(&mut stop).await.unwrap(),
      OperationOutcome::Local
    );
    let state = peer.handle.observations().snapshot();
    assert!(state.connectors[&1].transaction.is_none());
    assert_eq!(
      state.controller_status,
      Some(if scheduled { Unavailable } else { Available })
    );
    peer.reply(&held, json!({"currentTime": NOW})).await;
    wait_operation(&mut heartbeat).await.unwrap();
    if let Some(authorize) = queued {
      peer
        .exchange(
          authorize,
          "Authorize",
          json!({"idTagInfo": {"status": "Accepted"}}),
        )
        .await;
    }
    let mut report_ids = Vec::new();
    for connector in u16::from(!scheduled)..=1 {
      let report = peer.frame().await;
      assert_eq!(report[2], "StatusNotification");
      assert_eq!(report[3]["connectorId"], connector);
      let status = if scheduled {
        "Unavailable"
      } else {
        "Finishing"
      };
      assert_eq!(report[3]["status"], status);
      peer.acknowledge_status(&report).await;
      report_ids.push(report[1].as_str().unwrap().to_owned());
    }
    let history = peer.finish().await;
    for id in report_ids {
      assert!(history.iter().any(|event| matches!(&event.kind,
        EventKind::Protocol(message) if message.direction == Direction::Outgoing
          && message.message_id.as_ref() == Some(&id)
          && message.operation_id == Some(stop.id()))));
    }
  }
}

#[tokio::test]
async fn online_start_requires_a_registered_connection_at_dispatch() {
  for (protocol, action) in [
    (OcppVersion::V1_6, "StartTransaction"),
    (OcppVersion::V2_0_1, "TransactionEvent"),
    (OcppVersion::V2_1, "TransactionEvent"),
  ] {
    let mut peer = Csms::connect(protocol, 100).await;
    let before = peer.handle.observations().snapshot();

    // Both commands enter the queue while the station is still registered.
    let mut disconnect = peer.handle.disconnect().unwrap();
    let offline = peer.handle.start_transaction_online(1, "driver").unwrap();
    wait_operation(&mut disconnect).await.unwrap();

    let mut reconnect = peer.handle.connect().unwrap();
    peer.socket = Csms::accept(&peer.listener, protocol).await;
    wait_operation(&mut reconnect).await.unwrap();
    let mut boot = peer.handle.boot().unwrap();
    let request = peer.call("BootNotification").await;
    let unregistered =
      peer.handle.start_transaction_online(1, "driver").unwrap();
    for mut start in [offline, unregistered] {
      let error = start.wait_for(DEADLINE).await.unwrap().unwrap_err();
      assert_eq!(error.kind(), ErrorKind::Unavailable);
      assert_eq!(error.delivery(), Delivery::NotSent);
      assert!(!error.was_applied());
    }
    assert_eq!(
      peer.handle.observations().snapshot().connectors[&1],
      before.connectors[&1]
    );

    peer.reply(&request, boot_response()).await;
    wait_operation(&mut boot).await.unwrap();
    let mut retry = peer.handle.start_transaction_online(1, "driver").unwrap();
    let request = peer.call(action).await;
    assert!(retry.wait_for(Duration::ZERO).await.is_none());
    peer
      .reply(&request, accepted_start_response(protocol))
      .await;
    let started = retry.wait_for(DEADLINE).await.unwrap().unwrap();
    assert_eq!(started.message_id.as_deref(), request[1].as_str());
    assert_eq!(started.transaction.local_id, 1);
    peer.simulator.shutdown().await.unwrap();
  }
}

#[tokio::test]
async fn online_stop_preserves_the_transaction_for_a_registered_retry() {
  let protocol = OcppVersion::V1_6;
  let mut peer = Csms::connect(protocol, 100).await;
  let _ = peer.start_local_transaction(protocol).await;
  let before = peer.handle.observations().snapshot();
  let id = before.connectors[&1].transaction.as_ref().unwrap().local_id;

  // Both commands are submitted before the current-thread engine runs again.
  let mut disconnect = peer.handle.disconnect().unwrap();
  let mut offline = peer
    .handle
    .stop_transaction_online_if_current(1, id, None)
    .unwrap();
  wait_operation(&mut disconnect).await.unwrap();
  let mut reconnect = peer.handle.connect().unwrap();
  peer.socket = Csms::accept(&peer.listener, protocol).await;
  wait_operation(&mut reconnect).await.unwrap();

  let mut boot = peer.handle.boot().unwrap();
  let request = peer.call("BootNotification").await;
  let mut unregistered = peer
    .handle
    .stop_transaction_online_if_current(1, id, None)
    .unwrap();
  for stop in [&mut offline, &mut unregistered] {
    let error = wait_operation(stop).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unavailable);
    assert_eq!(error.delivery(), Delivery::NotSent);
    assert!(!error.was_applied());
  }
  assert_eq!(
    peer.handle.observations().snapshot().connectors[&1],
    before.connectors[&1]
  );

  peer.reply(&request, boot_response()).await;
  wait_operation(&mut boot).await.unwrap();
  let mut stale = peer
    .handle
    .stop_transaction_online_if_current(1, id + 1, None)
    .unwrap();
  let error = wait_operation(&mut stale).await.unwrap_err();
  assert_eq!(error.kind(), ErrorKind::TransactionMismatch);
  assert_eq!(error.delivery(), Delivery::NotSent);
  assert!(!error.was_applied());
  let stop = peer
    .handle
    .stop_transaction_online_if_current(1, id, None)
    .unwrap();
  let (_, request) = peer.exchange(stop, "StopTransaction", json!({})).await;
  assert_eq!(request[3]["transactionId"], 42);
  assert!(
    peer.handle.observations().snapshot().connectors[&1]
      .transaction
      .is_none()
  );
  peer.simulator.shutdown().await.unwrap();
}

#[tokio::test]
async fn cached_registration_replays_unacknowledged_security_events() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 100).await;
    peer
      .send(json!([2, "update", "UpdateFirmware", {
        "requestId": 9,
        "firmware": {
          "location": "https://csms.example/firmware.bin",
          "retrieveDateTime": NOW,
          "signingCertificate": "invalid-certificate"
        }
      }]))
      .await;
    assert_eq!(
      peer.response("update").await["status"],
      "InvalidCertificate"
    );
    let event = peer.call("SecurityEventNotification").await;
    peer.handle.disconnect().unwrap().wait().await.unwrap();

    // With heartbeats paused, reconnect alone must cause the replay.
    let mut reconnect = peer.handle.connect().unwrap();
    peer.socket = Csms::accept(&peer.listener, protocol).await;
    wait_operation(&mut reconnect).await.unwrap();
    let replay = peer.frame().await;
    assert_eq!(replay[2], "SecurityEventNotification");
    assert_eq!(replay[3], event[3]);
    peer.reply(&replay, json!({})).await;
    let beat = peer.handle.heartbeat().unwrap();
    peer
      .exchange(beat, "Heartbeat", json!({"currentTime": NOW}))
      .await;
    peer.simulator.shutdown().await.unwrap();
  }
}

/// Builds the initial Basic authentication settings for upgrade tests.
#[cfg(feature = "tls-aws-lc-rs")]
fn profile_one() -> SimulatorSettingsBuilder {
  SimulatorSettings::builder()
    .protocol(OcppVersion::V1_6)
    .security_profile(1)
    .basic_auth_password("0123456789abcdef0123456789abcdef")
}

/// Registers a profile 1 station with the prerequisites for a TLS upgrade.
#[cfg(feature = "tls-aws-lc-rs")]
async fn upgradeable_station() -> (Csms, SimulatorSettingsBuilder) {
  let settings = profile_one();
  let mut peer = Csms::connect_with(settings.clone(), 10).await;
  peer
    .send(json!([2, "root", "InstallCertificate", {
      "certificateType": "CentralSystemRootCertificate",
      "certificate": "-----BEGIN CERTIFICATE-----ROOT-----END CERTIFICATE-----"
    }]))
    .await;
  assert_eq!(peer.response("root").await["status"], "Accepted");
  let address = peer.listener.local_addr().unwrap();
  (
    peer,
    settings.connection(format!("ws://{address}/ocpp"), "CP-TEST"),
  )
}

/// Requests the transport change from the active CSMS.
#[cfg(feature = "tls-aws-lc-rs")]
async fn request_tls_upgrade(peer: &mut Csms, profile: &str) {
  peer
    .send(json!([2, "upgrade", "ChangeConfiguration", {
      "key": "SecurityProfile", "value": profile
    }]))
    .await;
  assert_eq!(peer.response("upgrade").await["status"], "Accepted");
}

/// Holds the TLS handshake open until the test drops the socket.
#[cfg(feature = "tls-aws-lc-rs")]
async fn accept_tls_attempt(peer: &Csms) -> TcpStream {
  // Require a TLS handshake on the same explicit port before failing it.
  let (mut tls, _) = timeout(DEADLINE, peer.listener.accept())
    .await
    .unwrap()
    .unwrap();
  let mut header = [0; 3];
  timeout(DEADLINE, tls.read_exact(&mut header))
    .await
    .unwrap()
    .unwrap();
  assert_eq!(&header[..2], &[0x16, 0x03]);
  tls
}

#[cfg(feature = "tls-aws-lc-rs")]
#[tokio::test]
async fn failed_profile_upgrade_attempts_tls_then_restores_the_ws_target() {
  let (mut peer, _) = upgradeable_station().await;
  let original = peer.handle.observations().snapshot();
  request_tls_upgrade(&mut peer, "2").await;
  let tls = accept_tls_attempt(&peer).await;
  let upgrade = peer.handle.observations().snapshot();
  let key = ConfigurationKey::SecurityProfile;
  assert_eq!(upgrade.configuration[&key].value.as_deref(), Some("2"));
  assert_eq!(
    upgrade.connection_url,
    original
      .connection_url
      .as_ref()
      .map(|url| url.replacen("ws:", "wss:", 1))
  );
  // An equivalent key through the alias must preserve the original fallback.
  let mut write = peer
    .handle
    .set_configuration(
      ConfigurationKey::BasicAuthPassword,
      "0123456789ABCDEF0123456789ABCDEF",
    )
    .unwrap();
  wait_operation(&mut write).await.unwrap();
  drop(tls);

  peer.socket = Csms::accept(&peer.listener, OcppVersion::V1_6).await;
  let boot = peer.frame().await;
  assert_eq!(boot[2], "BootNotification");
  let restored = peer.handle.observations().snapshot();
  assert_eq!(restored.connection_url, original.connection_url);
  assert_eq!(restored.configuration[&key], original.configuration[&key]);
  assert!(!restored.pending_reconnect);
  peer.simulator.shutdown().await.unwrap();
}

#[cfg(feature = "tls-aws-lc-rs")]
#[tokio::test]
async fn failed_offline_upgrade_keeps_the_transaction_target() {
  let (mut peer, settings) = upgradeable_station().await;
  let _ = peer.start_local_transaction(OcppVersion::V1_6).await;
  peer.handle.disconnect().unwrap().wait().await.unwrap();
  peer
    .handle
    .set_configuration(ConfigurationKey::SecurityProfile, "2")
    .unwrap()
    .wait()
    .await
    .unwrap();
  let mut connect = peer.handle.connect().unwrap();
  drop(accept_tls_attempt(&peer).await);
  wait_operation(&mut connect).await.unwrap_err();
  recover_transaction(peer, settings, "2", ConfigurationOrigin::Local).await;
}

#[cfg(feature = "tls-aws-lc-rs")]
#[tokio::test]
async fn canceled_profile_upgrade_keeps_the_transaction_target() {
  let (mut peer, settings) = upgradeable_station().await;
  let _ = peer.start_local_transaction(OcppVersion::V1_6).await;
  request_tls_upgrade(&mut peer, "2").await;
  let tls = accept_tls_attempt(&peer).await;
  peer.handle.disconnect().unwrap().wait().await.unwrap();
  drop(tls);
  recover_transaction(peer, settings, "2", ConfigurationOrigin::Csms).await;
}

/// Rejects unrelated targets and completes the original stop after recovery.
#[cfg(feature = "tls-aws-lc-rs")]
async fn recover_transaction(
  mut peer: Csms,
  settings: SimulatorSettingsBuilder,
  expected_profile: &str,
  origin: ConfigurationOrigin,
) {
  let before = peer.handle.observations().snapshot();
  assert_eq!(before.connection, ConnectionState::Disconnected);
  assert!(!before.pending_reconnect);
  let profile = &before.configuration[&ConfigurationKey::SecurityProfile];
  assert_eq!(profile.origin, origin);
  assert_eq!(profile.value.as_deref(), Some(expected_profile));
  let address = peer.listener.local_addr().unwrap();
  let url = format!("ws://{address}/ocpp/CP-TEST");
  let same_url = SimulatorSettings::builder().append_cp_id(false);
  for other in [
    settings
      .clone()
      .connection(format!("ws://{address}/other"), "CP-TEST"),
    same_url.clone().connection(&url, "OTHER"),
    same_url
      .protocol(OcppVersion::V2_0_1)
      .connection(&url, "CP-TEST"),
  ] {
    let mut attempt = peer.handle.connect_with(other.build().unwrap()).unwrap();
    let error = wait_operation(&mut attempt).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unavailable);
    assert!(!error.was_applied());
    assert_eq!(peer.handle.observations().snapshot(), before);
  }

  let mut retry = peer.handle.connect_with(settings.build().unwrap()).unwrap();
  peer.socket = tokio::select! {
    res = wait_operation(&mut retry) => panic!("recovery failed: {res:?}"),
    socket = Csms::accept(&peer.listener, OcppVersion::V1_6) => socket,
  };
  wait_operation(&mut retry).await.unwrap();
  peer.register(OcppVersion::V1_6).await;
  if origin == ConfigurationOrigin::Csms {
    let event = peer.call("SecurityEventNotification").await;
    assert_eq!(event[3]["type"], "ReconfigurationOfSecurityParameters");
    peer.reply(&event, json!({})).await;
  }
  let stop = peer.handle.stop_transaction_online(1, None).unwrap();
  let (_, request) = peer.exchange(stop, "StopTransaction", json!({})).await;
  assert_eq!(request[3]["transactionId"], 42);
  peer.finish().await;
}

/// Exercises the point where a negotiated TLS endpoint takes ownership.
#[cfg(feature = "tls-aws-lc-rs")]
mod tls_upgrade {
  use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
  use rustls::server::WebPkiClientVerifier;
  use rustls::{
    DEFAULT_VERSIONS, RootCertStore, ServerConfig, SupportedProtocolVersion,
  };
  use tokio_rustls::{TlsAcceptor, server::TlsStream};

  use super::*;

  // Each fixture holds a self-signed loopback certificate and its test key.
  const CSMS: &str = "tests/loopback-csms.pem";
  const STATION: &str = "tests/loopback-station.pem";

  const OCPP_16: ResponseHeader = (SEC_WEBSOCKET_PROTOCOL, "ocpp1.6");
  const OCPP_201: ResponseHeader = (SEC_WEBSOCKET_PROTOCOL, "ocpp2.0.1");

  /// Malformed responses to the station's OCPP 1.6 WebSocket request.
  const INVALID_HANDSHAKES: &[&[ResponseHeader]] = &[
    &[OCPP_201],
    &[OCPP_16, OCPP_201],
    &[OCPP_16, OCPP_16],
    &[OCPP_16, SECOND_ACCEPT],
    &[OCPP_16, UNREQUESTED_EXTENSION],
    &[OCPP_16, OTHER_UPGRADE],
  ];

  /// Client certificate policy advertised by the loopback server.
  #[derive(Clone, Copy)]
  enum ClientAuth {
    None,
    Required,
    Optional,
    OptionalRsa,
  }

  /// Limits the loopback server to the TLS versions under test.
  fn acceptor(
    auth: ClientAuth,
    versions: &[&'static SupportedProtocolVersion],
  ) -> TlsAcceptor {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let verifier = if matches!(auth, ClientAuth::None) {
      WebPkiClientVerifier::no_client_auth()
    } else {
      let mut roots = RootCertStore::empty();
      roots
        .add(CertificateDer::from_pem_file(STATION).unwrap())
        .unwrap();
      let mut verification = provider.clone();
      if matches!(auth, ClientAuth::OptionalRsa) {
        // The station has an EC key. Ask for a certificate but offer
        // only an incompatible signing scheme and allow an empty chain.
        let schemes = &mut verification.signature_verification_algorithms;
        let rsa = schemes
          .mapping
          .iter()
          .find(|(scheme, _)| {
            *scheme == rustls::SignatureScheme::RSA_PSS_SHA256
          })
          .unwrap();
        schemes.mapping = std::slice::from_ref(rsa);
      }
      let mut verifier = WebPkiClientVerifier::builder_with_provider(
        roots.into(),
        verification.into(),
      );
      if matches!(auth, ClientAuth::Optional | ClientAuth::OptionalRsa) {
        verifier = verifier.allow_unauthenticated();
      }
      verifier.build().unwrap()
    };
    let server = ServerConfig::builder_with_provider(provider.into())
      .with_protocol_versions(versions)
      .unwrap()
      .with_client_cert_verifier(verifier)
      .with_single_cert(
        vec![CertificateDer::from_pem_file(CSMS).unwrap()],
        PrivateKeyDer::from_pem_file(CSMS).unwrap(),
      )
      .unwrap();
    TlsAcceptor::from(std::sync::Arc::new(server))
  }

  /// Accepts an OCPP 1.6 upgrade with the requested response headers.
  async fn accept_upgrade(
    peer: &Csms,
    profile: &str,
    headers: &[ResponseHeader],
  ) -> (WebSocketStream<TlsStream<TcpStream>>, Option<HeaderValue>) {
    let auth = if profile == "3" {
      ClientAuth::Required
    } else {
      ClientAuth::None
    };
    accept_tls_websocket(
      &peer.listener,
      acceptor(auth, DEFAULT_VERSIONS),
      OcppVersion::V1_6,
      profile,
      headers,
    )
    .await
  }

  /// Checks the station identity on the wire before completing the upgrade.
  async fn accept_tls_websocket(
    listener: &TcpListener,
    server: TlsAcceptor,
    protocol: OcppVersion,
    profile: &str,
    headers: &[ResponseHeader],
  ) -> (WebSocketStream<TlsStream<TcpStream>>, Option<HeaderValue>) {
    let mut authorization = None;
    // Tungstenite requires an unboxed HTTP error response in the callback.
    #[allow(clippy::result_large_err)]
    let callback = |request: &Request, mut response: Response| {
      assert_eq!(request.method(), http::Method::GET);
      assert_eq!(request.uri().path(), "/ocpp/CP-TEST");
      assert_eq!(
        request.headers()[SEC_WEBSOCKET_PROTOCOL],
        protocol.subprotocol()
      );
      assert!(!request.headers().contains_key(SEC_WEBSOCKET_EXTENSIONS));
      let auth = request.headers().get(http::header::AUTHORIZATION);
      if profile == "2" {
        assert!(auth.unwrap().as_bytes().starts_with(b"Basic "));
      } else {
        assert!(auth.is_none());
      }
      authorization = auth.cloned();
      // Upgrade tokens are case-insensitive.
      response
        .headers_mut()
        .insert(UPGRADE, HeaderValue::from_static("WebSocket"));
      for (name, value) in headers {
        response
          .headers_mut()
          .append(name.clone(), HeaderValue::from_static(value));
      }
      Ok(response)
    };
    let socket = timeout(DEADLINE, async {
      let (stream, _) = listener.accept().await.unwrap();
      let tls = server.accept(stream).await.unwrap();
      if profile == "3" {
        assert_eq!(
          tls.get_ref().1.peer_certificates().unwrap()[0],
          CertificateDer::from_pem_file(STATION).unwrap()
        );
      }
      accept_hdr_async(tls, callback).await.unwrap()
    })
    .await
    .expect("station opens the upgraded WebSocket");
    (socket, authorization)
  }

  /// Fails the replacement handshake after a local change supersedes an
  /// automatic upgrade, then retries with the retained TLS settings.
  async fn retry_superseded_upgrade(
    key: ConfigurationKey,
    value: &str,
    profile: &str,
  ) -> Option<HeaderValue> {
    let settings = profile_one()
      .ca_certificate(CSMS)
      .client_certificate(STATION, STATION);
    let mut peer = Csms::connect_with(settings, 10).await;
    request_tls_upgrade(&mut peer, "2").await;
    let first = accept_tls_attempt(&peer).await;
    let mut change = peer.handle.set_configuration(key, value).unwrap();
    wait_operation(&mut change).await.unwrap();
    let second = accept_tls_attempt(&peer).await;
    let updated = peer.handle.observations().snapshot();
    let security = ConfigurationKey::SecurityProfile;
    assert_eq!(
      updated.configuration[&security].value.as_deref(),
      Some(profile)
    );
    assert_eq!(
      updated.configuration[&key].origin,
      ConfigurationOrigin::Local
    );
    drop(first);
    drop(second);

    peer
      .event(|event| {
        matches!(
          event.kind,
          EventKind::RuntimeError(ocppsim::RuntimeFault::ConnectionFailed)
        )
      })
      .await;
    peer
      .event(|event| {
        matches!(
          event.kind,
          EventKind::ConnectionChanged(ConnectionState::Disconnected)
        )
      })
      .await;
    let failed = peer.handle.observations().snapshot();
    assert_eq!(failed.configuration, updated.configuration);
    assert_eq!(failed.connection_url, updated.connection_url);
    assert_eq!(failed.connection, ConnectionState::Disconnected);
    assert!(!failed.pending_reconnect);

    // The next socket must be the explicit TLS retry. A plaintext fallback
    // would reach this listener first, potentially carrying the new password.
    let mut retry = peer.handle.connect().unwrap();
    let (_socket, auth) = accept_upgrade(&peer, profile, &[OCPP_16]).await;
    wait_operation(&mut retry).await.unwrap();
    peer.finish().await;
    auth
  }

  #[tokio::test]
  async fn password_change_during_upgrade_prevents_plaintext_fallback() {
    use base64::prelude::{BASE64_STANDARD, Engine as _};

    let auth = retry_superseded_upgrade(
      ConfigurationKey::AuthorizationKey,
      &"41".repeat(16),
      "2",
    )
    .await;
    let expected = BASE64_STANDARD.encode(b"CP-TEST:AAAAAAAAAAAAAAAA");
    assert_eq!(auth.unwrap(), format!("Basic {expected}"));
  }

  #[tokio::test]
  async fn profile_change_during_upgrade_prevents_stale_rollback() {
    let auth =
      retry_superseded_upgrade(ConfigurationKey::SecurityProfile, "3", "3")
        .await;
    assert!(auth.is_none());
  }

  /// Changes the profile before dialing or while the original GET is pending.
  async fn begin_upgrade(
    profile: &str,
    during_handshake: bool,
  ) -> (Csms, SimulatorSettingsBuilder, Operation) {
    let mut settings = profile_one().ca_certificate(CSMS);
    if profile == "3" {
      settings = settings.client_certificate(STATION, STATION);
    }
    let mut peer = Csms::connect_with(settings.clone(), 10).await;
    let address = peer.listener.local_addr().unwrap();
    let original =
      settings.connection(format!("ws://{address}/ocpp"), "CP-TEST");
    let _ = peer.start_local_transaction(OcppVersion::V1_6).await;
    let handle = &peer.handle;
    handle.disconnect().unwrap().wait().await.unwrap();
    let change_profile = || {
      handle
        .set_configuration(ConfigurationKey::SecurityProfile, profile)
        .unwrap()
    };
    let connect = if during_handshake {
      let connect = handle.connect().unwrap();
      let (mut old, _) = timeout(DEADLINE, peer.listener.accept())
        .await
        .unwrap()
        .unwrap();
      let mut prefix = [0; 4];
      timeout(DEADLINE, old.read_exact(&mut prefix))
        .await
        .unwrap()
        .unwrap();
      assert_eq!(&prefix, b"GET ");
      wait_operation(&mut change_profile()).await.unwrap();
      connect
    } else {
      wait_operation(&mut change_profile()).await.unwrap();
      handle.connect().unwrap()
    };
    (peer, original, connect)
  }

  /// Checks that the station closes before sending even the HTTP GET.
  async fn expect_unauthenticated_close(
    listener: &TcpListener,
    server: TlsAcceptor,
  ) {
    timeout(DEADLINE, async {
      let (stream, _) = listener.accept().await.unwrap();
      let mut tls = server.accept(stream).await.unwrap();
      assert!(tls.get_ref().1.peer_certificates().is_none());
      assert!(tls.read_u8().await.is_err());
    })
    .await
    .unwrap();
  }

  #[tokio::test]
  async fn profile_three_authenticates_each_tls_connection_independently() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("wss://{}/ocpp", listener.local_addr().unwrap());
    for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1]
    {
      let settings = SimulatorSettings::builder()
        .protocol(protocol)
        .security_profile(3)
        .connection(&url, "CP-TEST")
        .ca_certificate(CSMS)
        .client_certificate(STATION, STATION)
        .build()
        .unwrap();
      let (simulator, _) = Simulator::start(settings).unwrap();
      let handle = simulator.handle();
      for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        // Reuse the station. A successful handshake cannot authenticate
        // the next attempt, and a rejection must still allow a retry.
        for auth in
          [ClientAuth::Optional, ClientAuth::None, ClientAuth::Optional]
        {
          let server = acceptor(auth, &[version]);
          let mut connect = handle.connect().unwrap();
          if matches!(auth, ClientAuth::None) {
            expect_unauthenticated_close(&listener, server).await;
            let error = wait_operation(&mut connect).await.unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Protocol);
            assert!(error.message().contains("client certificate"));
            continue;
          }

          let (_socket, _) = accept_tls_websocket(
            &listener,
            server,
            protocol,
            "3",
            &[(SEC_WEBSOCKET_PROTOCOL, protocol.subprotocol())],
          )
          .await;
          wait_operation(&mut connect).await.unwrap();
          wait_operation(&mut handle.disconnect().unwrap())
            .await
            .unwrap();
        }
      }
      simulator.shutdown().await.unwrap();
    }
  }

  #[tokio::test]
  async fn profile_three_requires_client_authentication_before_upgrade() {
    for auth in [ClientAuth::None, ClientAuth::OptionalRsa] {
      let (peer, settings, mut connect) = begin_upgrade("3", false).await;
      expect_unauthenticated_close(
        &peer.listener,
        acceptor(auth, DEFAULT_VERSIONS),
      )
      .await;
      let error = wait_operation(&mut connect).await.unwrap_err();
      assert_eq!(error.kind(), ErrorKind::Protocol);
      assert!(error.message().contains("client certificate"));
      recover_transaction(peer, settings, "3", ConfigurationOrigin::Local)
        .await;
    }
  }

  #[tokio::test]
  async fn profile_three_falls_back_when_the_server_skips_client_auth() {
    let settings = profile_one()
      .ca_certificate(CSMS)
      .client_certificate(STATION, STATION);
    let mut peer = Csms::connect_with(settings, 10).await;
    let _ = peer.start_local_transaction(OcppVersion::V1_6).await;
    let original = peer.handle.observations().snapshot();
    request_tls_upgrade(&mut peer, "3").await;
    expect_unauthenticated_close(
      &peer.listener,
      acceptor(ClientAuth::None, DEFAULT_VERSIONS),
    )
    .await;

    peer.socket = Csms::accept(&peer.listener, OcppVersion::V1_6).await;
    peer.register(OcppVersion::V1_6).await;
    let restored = peer.handle.observations().snapshot();
    let key = ConfigurationKey::SecurityProfile;
    assert_eq!(restored.connection_url, original.connection_url);
    assert_eq!(restored.configuration[&key], original.configuration[&key]);
    let event = peer.call("SecurityEventNotification").await;
    peer.reply(&event, json!({})).await;
    let stop = peer.handle.stop_transaction_online(1, None).unwrap();
    let (_, request) = peer.exchange(stop, "StopTransaction", json!({})).await;
    assert_eq!(request[3]["transactionId"], 42);
    peer.finish().await;
  }

  #[tokio::test]
  async fn failed_negotiation_restores_the_exact_security_profile() {
    let key = ConfigurationKey::SecurityProfile;
    for profile in ["2", "3"] {
      for headers in INVALID_HANDSHAKES {
        let settings = SimulatorSettings::builder()
          .protocol(OcppVersion::V1_6)
          .configuration(key, "01")
          .basic_auth_password("ab".repeat(16))
          .ca_certificate(CSMS)
          .client_certificate(STATION, STATION);
        let mut peer = Csms::connect_with(settings, 10).await;
        let before = peer.handle.observations().snapshot();
        assert_eq!(before.configuration[&key].value.as_deref(), Some("01"));
        request_tls_upgrade(&mut peer, profile).await;
        let (_socket, _) = accept_upgrade(&peer, profile, headers).await;

        peer.socket = Csms::accept(&peer.listener, OcppVersion::V1_6).await;
        peer.register(OcppVersion::V1_6).await;
        let restored = peer.handle.observations().snapshot();
        assert_eq!(restored.connection_url, before.connection_url);
        assert_eq!(restored.configuration[&key], before.configuration[&key]);
        let event = peer.call("SecurityEventNotification").await;
        peer.reply(&event, json!({})).await;
        peer
          .send(json!([2, "read", "GetConfiguration", {
            "key": ["SecurityProfile"]
          }]))
          .await;
        let response = peer.response("read").await;
        assert_eq!(response["configurationKey"][0]["value"], "01");
        peer.finish().await;
      }
    }
  }

  #[tokio::test]
  async fn invalid_negotiation_keeps_the_original_transaction_target() {
    for profile in ["2", "3"] {
      for during_handshake in [false, true] {
        for headers in INVALID_HANDSHAKES {
          let (peer, settings, mut connect) =
            begin_upgrade(profile, during_handshake).await;
          let (mut socket, _) = accept_upgrade(&peer, profile, headers).await;
          let result = wait_operation(&mut connect).await;
          assert_eq!(
            result.as_ref().err().map(OperationError::kind),
            Some(ErrorKind::Protocol),
            "{headers:?}: {result:?}"
          );
          // Reject the handshake before sending any OCPP traffic.
          assert!(matches!(
            timeout(DEADLINE, socket.next()).await.unwrap(),
            None | Some(Err(_) | Ok(Message::Close(_)))
          ));
          recover_transaction(
            peer,
            settings,
            profile,
            ConfigurationOrigin::Local,
          )
          .await;
        }
      }
    }
  }

  #[tokio::test]
  async fn successful_upgrade_retires_the_ws_target_before_boot_acceptance() {
    for profile in ["2", "3"] {
      for during_handshake in [false, true] {
        let (peer, settings, mut connect) =
          begin_upgrade(profile, during_handshake).await;
        let (mut socket, _) = accept_upgrade(&peer, profile, &[OCPP_16]).await;
        wait_operation(&mut connect).await.unwrap();
        // Leave BootNotification unanswered. Negotiation alone commits the URL.
        let boot = timeout(DEADLINE, socket.next())
          .await
          .unwrap()
          .unwrap()
          .unwrap();
        let frame: Value =
          serde_json::from_str(boot.to_text().unwrap()).unwrap();
        assert_eq!(frame[2], "BootNotification");
        peer.handle.disconnect().unwrap().wait().await.unwrap();
        let before = peer.handle.observations().snapshot();
        let key = ConfigurationKey::SecurityProfile;
        assert_eq!(before.configuration[&key].value.as_deref(), Some(profile));
        assert_eq!(
          before.connectors[&1].transaction.as_ref().unwrap().csms_id,
          Some(42)
        );
        let mut back =
          peer.handle.connect_with(settings.build().unwrap()).unwrap();
        let error = tokio::select! {
          result = wait_operation(&mut back) => result.unwrap_err(),
          _ = peer.listener.accept() => panic!("retried the retired ws:// URL"),
        };
        assert_eq!(error.kind(), ErrorKind::Unavailable);
        assert!(!error.was_applied());
        assert_eq!(peer.handle.observations().snapshot(), before);
        peer.finish().await;
      }
    }
  }
}

#[cfg(feature = "tls-aws-lc-rs")]
#[tokio::test]
async fn password_aliases_require_tls_even_after_fallback_finishes() {
  let (mut peer, _) = upgradeable_station().await;
  request_tls_upgrade(&mut peer, "2").await;
  drop(accept_tls_attempt(&peer).await);
  peer.socket = Csms::accept(&peer.listener, OcppVersion::V1_6).await;
  let boot = peer.frame().await;
  assert_eq!(boot[2], "BootNotification");
  let before = peer.handle.observations().snapshot();
  assert_eq!(
    before.configuration[&ConfigurationKey::SecurityProfile]
      .value
      .as_deref(),
    Some("1")
  );
  for key in [
    ConfigurationKey::AuthorizationKey,
    ConfigurationKey::BasicAuthPassword,
  ] {
    let mut change =
      peer.handle.set_configuration(key, "41".repeat(16)).unwrap();
    let error = wait_operation(&mut change).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unavailable);
    assert_eq!(error.delivery(), Delivery::NotSent);
    assert!(!error.was_applied());
    assert_eq!(peer.handle.observations().snapshot(), before);
  }
  peer.reply(&boot, boot_response()).await;
  peer
    .expect_registration(BootRegistrationStatus::Accepted)
    .await;
  peer.finish().await;
}

#[tokio::test]
async fn reapplying_the_password_keeps_an_in_flight_stop_on_its_connection() {
  let password = "0123456789abcdef0123456789abcdef";
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let settings = SimulatorSettings::builder()
      .protocol(protocol)
      .security_profile(1)
      .basic_auth_password(password);
    let mut peer = Csms::connect_with(settings, 10).await;
    let _ = peer.start_local_transaction(protocol).await;
    let mut stop = peer.handle.stop_transaction_online(1, None).unwrap();
    let (action, key) = if protocol == OcppVersion::V1_6 {
      ("StopTransaction", ConfigurationKey::AuthorizationKey)
    } else {
      ("TransactionEvent", ConfigurationKey::BasicAuthPassword)
    };
    let request = peer.call(action).await;

    let mut write = peer.handle.set_configuration(key, password).unwrap();
    assert_eq!(
      wait_operation(&mut write).await.unwrap(),
      OperationOutcome::Local
    );
    let snapshot = peer.handle.observations().snapshot();
    assert!(!snapshot.pending_reconnect);
    assert_eq!(
      snapshot.registration,
      Some(BootRegistrationStatus::Accepted)
    );
    let pending = snapshot.pending.expect("the stop remains pending");
    assert_eq!(pending.message_id, request[1]);

    // A CSMS retry must also leave the in-flight stop alone. Hexadecimal
    // keys in 1.6 can encode the same password with different casing.
    if protocol == OcppVersion::V1_6 {
      peer
        .send(json!([2, "retry", "ChangeConfiguration", {
          "key": "AuthorizationKey", "value": password.to_ascii_uppercase()
        }]))
        .await;
      assert_eq!(peer.response("retry").await["status"], "Accepted");
    } else {
      peer
        .send(json!([2, "retry", "SetVariables", {
          "setVariableData": [{
            "component": {"name": "SecurityCtrlr"},
            "variable": {"name": "BasicAuthPassword"},
            "attributeValue": password
          }]
        }]))
        .await;
      let result = peer.response("retry").await;
      assert_eq!(
        result["setVariableResult"][0]["attributeStatus"],
        "Accepted"
      );
    }
    let snapshot = peer.handle.observations().snapshot();
    assert_eq!(
      snapshot.configuration[&key].origin,
      ConfigurationOrigin::Csms
    );
    assert!(snapshot.configuration[&key].value.is_none());
    assert!(!snapshot.pending_reconnect);
    assert_eq!(snapshot.pending.unwrap().message_id, request[1]);

    peer.reply(&request, json!({})).await;
    wait_operation(&mut stop).await.unwrap();
    assert!(
      peer.handle.observations().snapshot().connectors[&1]
        .transaction
        .is_none()
    );
    peer.finish().await;
  }
}

#[tokio::test]
async fn equivalent_v1_6_keys_preserve_the_original_boot_retry_deadline() {
  let protocol = OcppVersion::V1_6;
  let interval = Duration::from_hours(1);
  let key = "0123456789abcdef0123456789abcdef";
  let upper = key.to_ascii_uppercase();
  for (status, expected) in [
    ("Rejected", BootRegistrationStatus::Rejected),
    ("Pending", BootRegistrationStatus::Pending),
  ] {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let profile = SimulatorSettings::builder()
      .connection(format!("ws://{address}/ocpp"), "CP-TEST")
      .protocol(protocol)
      .security_profile(1);
    let settings = profile.clone().basic_auth_password(key).build().unwrap();
    let (simulator, events) = Simulator::start(settings).unwrap();
    let mut write = simulator
      .handle()
      .set_configuration(ConfigurationKey::AuthorizationKey, &upper)
      .unwrap();
    wait_operation(&mut write).await.unwrap();

    let mut peer =
      Csms::connect_started(listener, protocol, simulator, events).await;
    let boot = peer.call("BootNotification").await;
    peer
      .reply(
        &boot,
        json!({
          "status": status, "currentTime": NOW, "interval": interval.as_secs()
        }),
      )
      .await;
    peer.expect_registration(expected).await;
    peer.handle.disconnect().unwrap().wait().await.unwrap();

    // Reapplying the written key halfway through the wait must neither
    // trigger an early boot nor start a fresh one-hour interval.
    tokio::time::pause();
    tokio::time::advance(interval / 2).await;
    tokio::time::resume();
    let target = profile.basic_auth_password(&upper).build().unwrap();
    let mut connect = peer.handle.connect_with(target).unwrap();
    peer.socket = Csms::accept(&peer.listener, protocol).await;
    wait_operation(&mut connect).await.unwrap();
    let snapshot = peer.handle.observations().snapshot();
    assert_eq!(snapshot.registration, Some(expected));
    assert!(snapshot.pending.is_none());
    let mut early = peer.handle.boot().unwrap();
    assert_eq!(
      wait_operation(&mut early).await.unwrap_err().kind(),
      ErrorKind::Unavailable
    );

    tokio::time::pause();
    tokio::time::advance(interval / 2).await;
    tokio::time::resume();
    let retry = peer.frame().await;
    assert_eq!(retry[2], "BootNotification");
    peer.reply(&retry, boot_response()).await;
    peer
      .expect_registration(BootRegistrationStatus::Accepted)
      .await;
    let history = peer.finish().await;
    assert!(!history.iter().any(|event| {
      matches!(event.kind, EventKind::RegistrationChanged(None))
    }));
  }
}

/// Changes a lab station's transport, explicitly allowing profile 1 passwords.
fn change_lab_transport(
  handle: &SimulatorHandle,
  key: ConfigurationKey,
  value: &str,
) -> Operation {
  if key.is_sensitive() {
    handle.set_basic_auth_password(value, PasswordPolicy::AllowPlaintext)
  } else {
    handle.set_configuration(key, value)
  }
  .unwrap()
}

#[tokio::test]
async fn transport_changes_require_registration_on_reconnect() {
  let settings = SimulatorSettings::builder()
    .basic_auth_password("11111111111111111111111111111111");
  for (builder, key, value) in [
    (settings.clone(), ConfigurationKey::SecurityProfile, "1"),
    (
      settings.security_profile(1),
      ConfigurationKey::AuthorizationKey,
      "22222222222222222222222222222222",
    ),
  ] {
    for remote in [false, true] {
      let mut peer = Csms::connect_with(builder.clone(), 100).await;
      if remote {
        peer
          .send(json!([2, "change", "ChangeConfiguration", {
            "key": key.as_str(), "value": value
          }]))
          .await;
        assert_eq!(peer.response("change").await["status"], "Accepted");
        peer.socket = Csms::accept(&peer.listener, OcppVersion::V1_6).await;
      } else {
        peer.handle.disconnect().unwrap().wait().await.unwrap();
        let mut change = change_lab_transport(&peer.handle, key, value);
        wait_operation(&mut change).await.unwrap();
        assert_eq!(peer.handle.observations().snapshot().registration, None);
        let mut connect = peer.handle.connect().unwrap();
        peer.socket = Csms::accept(&peer.listener, OcppVersion::V1_6).await;
        wait_operation(&mut connect).await.unwrap();
      }
      let boot = peer.frame().await;
      assert_eq!(boot[2], "BootNotification");
      let mut beat = peer.handle.heartbeat().unwrap();
      let error = wait_operation(&mut beat).await.unwrap_err();
      assert_eq!(error.kind(), ErrorKind::Unavailable);
      peer.reply(&boot, boot_response()).await;
      peer
        .expect_registration(BootRegistrationStatus::Accepted)
        .await;
      peer.simulator.shutdown().await.unwrap();
    }
  }
}

#[tokio::test]
async fn a_transport_write_restarts_the_pending_handshake() {
  use base64::prelude::{BASE64_STANDARD, Engine as _};

  let settings = SimulatorSettings::builder()
    .basic_auth_password("11111111111111111111111111111111");
  for (settings, key, value, password_byte) in [
    (
      settings.clone(),
      ConfigurationKey::SecurityProfile,
      "1",
      0x11,
    ),
    (
      settings.security_profile(1),
      ConfigurationKey::AuthorizationKey,
      "22222222222222222222222222222222",
      0x22,
    ),
  ] {
    let mut peer = Csms::connect_with(settings, 100).await;
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    assert_eq!(
      peer.handle.observations().snapshot().registration,
      Some(BootRegistrationStatus::Accepted)
    );
    let mut connect = peer.handle.connect().unwrap();
    let (_old, _) = timeout(DEADLINE, peer.listener.accept())
      .await
      .unwrap()
      .unwrap();
    let mut change = change_lab_transport(&peer.handle, key, value);
    wait_operation(&mut change).await.unwrap();
    peer
      .event(|event| matches!(event.kind, EventKind::RegistrationChanged(None)))
      .await;
    let (new, _) = timeout(DEADLINE, peer.listener.accept())
      .await
      .unwrap()
      .unwrap();
    let mut credentials = b"CP-TEST:".to_vec();
    credentials.extend([password_byte; 16]);
    let authorization =
      format!("Basic {}", BASE64_STANDARD.encode(credentials));
    #[allow(clippy::result_large_err)]
    let accept = |request: &Request, mut response: Response| {
      assert_eq!(
        request.headers()[http::header::AUTHORIZATION],
        authorization.as_str()
      );
      response
        .headers_mut()
        .insert(SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static("ocpp1.6"));
      Ok(response)
    };
    peer.socket = timeout(DEADLINE, accept_hdr_async(new, accept))
      .await
      .unwrap()
      .unwrap();
    wait_operation(&mut connect).await.unwrap();
    let boot = peer.frame().await;
    assert_eq!(boot[2], "BootNotification");
    assert_eq!(
      peer.handle.observations().snapshot().registration,
      Some(BootRegistrationStatus::AwaitingResponse)
    );
    let error = peer.handle.heartbeat().unwrap().wait().await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unavailable);
    peer.reply(&boot, boot_response()).await;
    peer
      .event(|event| {
        matches!(
          event.kind,
          EventKind::RegistrationChanged(Some(
            BootRegistrationStatus::Accepted
          ))
        )
      })
      .await;
    peer.simulator.shutdown().await.unwrap();
  }
}

#[tokio::test]
async fn a_restarted_station_uses_a_fresh_ocpp_2_x_transaction_id() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let settings = SimulatorSettings::builder().protocol(protocol);
    let mut ids = BTreeSet::new();
    for _ in 0..2 {
      let mut peer = Csms::connect_on(listener, settings.clone(), 100).await;
      let (start, request) = peer.start_local_transaction(protocol).await;
      let id = request[3]["transactionInfo"]["transactionId"]
        .as_str()
        .unwrap();
      assert!(ids.insert(id.to_owned()), "reused transaction ID {id}");
      let uuid = uuid::Uuid::try_parse(id).unwrap();
      assert_eq!(uuid.get_version(), Some(uuid::Version::Random));
      assert_eq!(id, uuid.to_string());
      peer
        .event(|event| {
          matches!(&event.kind, EventKind::Protocol(message)
            if message.direction == Direction::Outgoing
              && message.operation_id == Some(start.id())
              && message.payload.as_ref().is_some_and(|payload|
                payload["transactionInfo"]["transactionId"] == id))
        })
        .await;
      peer.simulator.shutdown().await.unwrap();
      listener = peer.listener;
    }
  }
}

#[tokio::test]
async fn public_commands_correlate_boot_transactions_and_metering() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 100).await;
    let mut boot = peer.handle.boot().unwrap();
    let boot_request = peer.call("BootNotification").await;
    assert!(boot.wait_for(Duration::from_millis(5)).await.is_none());
    peer.reply(&boot_request, boot_response()).await;
    assert!(matches!(
      wait_operation(&mut boot).await.unwrap(),
      OperationOutcome::Acknowledged { .. }
    ));
    let mut heartbeat = peer.handle.stop_heartbeat().unwrap();
    wait_operation(&mut heartbeat).await.unwrap();
    let (mut start, start_request) =
      peer.start_local_transaction(protocol).await;
    peer.update_energy(12_000).await;
    let meter_action = if protocol == OcppVersion::V1_6 {
      "MeterValues"
    } else {
      "TransactionEvent"
    };
    let (meter, meter_request) = peer
      .exchange(
        peer
          .handle
          .send_meter(1, Measurand::EnergyActiveImportRegister)
          .unwrap(),
        meter_action,
        json!({}),
      )
      .await;
    let (stop_action, token_info) = if protocol == OcppVersion::V1_6 {
      ("StopTransaction", "idTagInfo")
    } else {
      ("TransactionEvent", "idTokenInfo")
    };
    let (stop, stop_request) = peer
      .exchange(
        peer.handle.stop_transaction_online(1, None).unwrap(),
        stop_action,
        json!({token_info: {"status": "Expired"}}),
      )
      .await;
    assert!(
      peer.handle.observations().snapshot().connectors[&1]
        .transaction
        .is_none()
    );
    let started = start.wait_for(DEADLINE).await.unwrap().unwrap();
    assert_transaction_wire(
      protocol,
      started.transaction.transaction_uid.as_deref(),
      &start_request,
      &meter_request,
      &stop_request,
    );
    let history = peer.finish().await;
    assert!(history.iter().any(|event| {
      matches!(&event.kind, EventKind::Operation(op)
        if op.id == start.id() && matches!(&op.stage,
          OperationStage::Finished(Ok(OperationOutcome::TransactionStarted {
            transaction, message_id, ..
          })) if *transaction == started.transaction
            && *message_id == started.message_id))
    }));
    assert!(history.iter().any(|event| {
      matches!(&event.kind, EventKind::Protocol(message)
        if message.direction == Direction::Incoming
          && message.operation_id == Some(stop)
          && message.payload.as_ref().is_some_and(|payload|
            payload[token_info]["status"] == "Expired"))
    }));
    assert_eq!(
      [boot.id(), start.id(), meter, stop]
        .into_iter()
        .collect::<BTreeSet<_>>()
        .len(),
      4
    );
    for (operation, frame, applied) in [
      (boot.id(), boot_request, false),
      (start.id(), start_request, true),
      (meter, meter_request, false),
      (stop, stop_request, true),
    ] {
      assert_correlated(&history, operation, &frame, applied);
    }
    assert!(history.iter().any(|event| {
      matches!(&event.kind, EventKind::Protocol(message)
        if message.action.as_deref() == Some("BootNotification")
          && message.operation_id.is_none())
    }));
    assert!(!format!("{history:?}").contains("private-test-token"));
  }
}

#[tokio::test]
async fn v1_6_ignores_unsupported_types_without_claiming_their_ids() {
  for strict in [false, true] {
    let settings = SimulatorSettings::builder()
      .protocol(OcppVersion::V1_6)
      .strict(strict);
    let mut peer = Csms::connect_with(settings, 10).await;
    let mut heartbeat = peer.handle.heartbeat().unwrap();
    let request = peer.call("Heartbeat").await;
    let id = request[1].as_str().unwrap();
    for frame in [
      json!([5, id, "GenericError", "", {}]),
      json!([6, id, "Reset", {"type": "Hard"}]),
      json!([99, id, {}]),
      // An unrecognized type has no payload schema in this dialect.
      json!([5, id]),
      json!([6, id, false, []]),
      json!([99, "x".repeat(37)]),
      json!([99]),
    ] {
      peer.send(frame).await;
    }

    // The next reply must be for this CALL, with the same ID available
    // independently for both the CSMS request and the pending heartbeat.
    peer.send(json!([2, id, "ClearCache", {}])).await;
    assert_eq!(peer.response(id).await["status"], "Accepted");
    peer.reply(&request, json!({"currentTime": NOW})).await;
    wait_operation(&mut heartbeat).await.unwrap();
    let history = peer.finish().await;
    let unsupported: Vec<_> = history
      .iter()
      .filter_map(|event| {
        let EventKind::Protocol(message) = &event.kind else {
          return None;
        };
        let MessageKind::Unsupported(kind) = message.kind else {
          return None;
        };
        assert!(message.operation_id.is_none());
        assert!(message.payload.is_none());
        Some((kind, message.message_id.as_deref()))
      })
      .collect();
    assert_eq!(
      unsupported,
      [
        (5, Some(id)),
        (6, Some(id)),
        (99, Some(id)),
        (5, Some(id)),
        (6, Some(id)),
        (99, None),
        (99, None),
      ]
    );
  }
}

#[tokio::test]
async fn overflowing_payloads_preserve_unsupported_types_and_unknown_actions() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let settings = SimulatorSettings::builder().protocol(protocol).strict(true);
    let mut peer = Csms::connect_with(settings, 10).await;
    for (unsupported, id) in [
      (r#"[99,"id",{"n":1e400}]"#, "id"),
      (r#"[99,{"n":1e400}]"#, "-1"),
    ] {
      peer.socket.send(Message::text(unsupported)).await.unwrap();
      if protocol != OcppVersion::V1_6 {
        let error = peer.frame().await;
        assert_eq!(error[0], 4);
        assert_eq!(error[1], id);
        assert_eq!(error[2], "MessageTypeNotSupported");
      }
    }

    // The unsupported type must neither claim the ID nor dispatch a CALL.
    let call = r#"[2,"id","UnknownAction",{"n":[1e400]}]"#;
    for code in ["NotImplemented", "OccurrenceConstraintViolation"] {
      peer.socket.send(Message::text(call)).await.unwrap();
      let error = peer.frame().await;
      assert_eq!(error[0], 4);
      assert_eq!(error[1], "id");
      assert_eq!(error[2], code);
    }

    let history = peer.finish().await;
    assert!(history.iter().any(|event| matches!(&event.kind,
      EventKind::Protocol(message)
        if message.kind == MessageKind::Unsupported(99)
          && message.message_id.as_deref() == Some("id")
    )));
    assert!(history.iter().any(|event| matches!(&event.kind,
      EventKind::Protocol(message)
        if message.direction == Direction::Incoming
          && message.kind == MessageKind::Call
          && message.message_id.as_deref() == Some("id")
          && message.action.is_none() && message.payload.is_none()
    )));
    assert!(
      !history
        .iter()
        .any(|event| matches!(event.kind, EventKind::MalformedFrame { .. }))
    );
  }
}

#[tokio::test]
async fn rejections_malformed_responses_and_call_errors_are_not_success() {
  let mut peer = Csms::connect(OcppVersion::V1_6, 100).await;
  for (payload, rejection) in [
    (
      json!({ "status": "Rejected", "data": "private-reply" }),
      Some(RejectionStatus::Rejected),
    ),
    (
      json!({ "status": "UnknownVendorId" }),
      Some(RejectionStatus::UnknownVendorId),
    ),
    (
      json!({ "status": "UnknownMessageId" }),
      Some(RejectionStatus::UnknownMessageId),
    ),
    (json!({ "status": 123 }), None),
    (Value::Null, None),
  ] {
    let mut operation = peer
      .handle
      .data_transfer("vendor", None, Some(json!("private-vendor-data")))
      .unwrap();
    let request = peer.call("DataTransfer").await;
    if payload.is_null() {
      peer
        .send(json!([
          4, request[1], "InternalError", "private-error-description",
          { "password": "private-error-details" }
        ]))
        .await;
    } else {
      peer.reply(&request, payload.clone()).await;
    }
    let failure = operation.wait_for(DEADLINE).await.unwrap().unwrap_err();
    assert_eq!(operation.wait().await.unwrap_err(), failure);
    let error = &failure.error;
    assert_eq!(error.rejection_status(), rejection);
    let kind = if rejection.is_some() {
      ErrorKind::Rejected
    } else {
      ErrorKind::Protocol
    };
    assert_eq!(error.kind(), kind);
    assert_eq!(error.delivery(), Delivery::Responded);
    assert_eq!(failure.data.as_ref(), payload.get("data"));
    assert!(!format!("{failure:?}").contains("private-reply"));
    assert!(!format!("{operation:?}").contains("private-reply"));
  }
  let mut invalid_frame = peer.handle.heartbeat().unwrap();
  let request = peer.call("Heartbeat").await;
  peer.send(json!([3, request[1], "invalid payload"])).await;
  let error = wait_operation(&mut invalid_frame).await.unwrap_err();
  assert_eq!(error.kind(), ErrorKind::Protocol);
  assert_eq!(error.delivery(), Delivery::Responded);
  peer.expect_protocol_error().await;
  peer
    .socket
    .send(Message::text("private-malformed-frame"))
    .await
    .unwrap();
  peer
    .event(|event| matches!(event.kind, EventKind::MalformedFrame { .. }))
    .await;
  let history = peer.finish().await;
  let diagnostics = format!("{history:?}");
  for secret in [
    "private-vendor-data",
    "private-reply",
    "private-error-description",
    "private-error-details",
    "private-malformed-frame",
  ] {
    assert!(!diagnostics.contains(secret));
  }
}

#[tokio::test]
async fn invalid_request_fields_emit_one_validation_event() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_1] {
    for strict in [false, true] {
      let settings = SimulatorSettings::builder()
        .protocol(protocol)
        .strict(strict);
      let mut peer = Csms::connect_with(settings, 1).await;
      let _pending = peer.handle.heartbeat().unwrap();
      peer.call("Heartbeat").await;
      let queued = peer.handle.heartbeat().unwrap();
      peer.wait_queued(queued.id()).await;

      let mut out_of_range = json!({"requestedMessage": "MeterValues"});
      if protocol == OcppVersion::V1_6 {
        out_of_range["connectorId"] = json!(65_536);
      } else {
        out_of_range["evse"] = json!({"id": 65_536});
      }
      for (id, payload) in
        [("range", out_of_range), ("missing-field", json!({}))]
      {
        peer.send(json!([2, id, "TriggerMessage", payload])).await;
        let reply = peer.frame().await;
        assert_eq!(reply[0], 4);
        assert_eq!(reply[1], id);
      }
      // A valid request rejected due to queue pressure is not a format error.
      for report in ["MeterValues", "Heartbeat", "StatusNotification"] {
        peer
          .send(
            json!([2, report, "TriggerMessage", {"requestedMessage": report}]),
          )
          .await;
        assert_eq!(peer.response(report).await["status"], "Rejected");
      }
      let history = peer.finish().await;
      let invalid: Vec<_> = history
        .iter()
        .filter_map(|event| {
          if let EventKind::ValidationFailed { message_id, .. } = &event.kind {
            Some(message_id.as_str())
          } else {
            None
          }
        })
        .collect();
      assert_eq!(invalid, ["range", "missing-field"]);
    }
  }
}

#[tokio::test]
async fn registration_distinguishes_a_csms_refusal_from_a_failed_retry() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 100).await;
    let mut boot = peer.handle.boot().unwrap();
    let request = peer.call("BootNotification").await;
    peer
      .reply(
        &request,
        json!({
          "status": "Rejected", "currentTime": NOW, "interval": 60
        }),
      )
      .await;
    let error = wait_operation(&mut boot).await.unwrap_err();
    assert_eq!(error.rejection_status(), Some(RejectionStatus::Rejected));
    peer
      .expect_registration(BootRegistrationStatus::Rejected)
      .await;

    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(60)).await;
    tokio::time::resume();
    let retry = peer.call("BootNotification").await;
    peer
      .send(json!([4, retry[1], "InternalError", "Try later", {}]))
      .await;
    peer
      .expect_registration(BootRegistrationStatus::Failed)
      .await;

    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::time::resume();
    let retry = peer.call("BootNotification").await;
    // A malformed response can still identify the automatic boot it answers.
    peer.send(json!([3, retry[1]])).await;
    peer
      .expect_registration(BootRegistrationStatus::Failed)
      .await;
    peer.simulator.shutdown().await.unwrap();
  }
}

#[tokio::test]
async fn deferred_statuses_follow_registration_and_queue_admission() {
  use ocppsim::ConnectorStatus::{Available, Occupied};

  const CHANGES: usize = 32;
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 1).await;
    let observations = peer.handle.observations().clone();
    let mut boot = peer.handle.boot().unwrap();
    let request = peer.frame().await;
    peer.defer_registration(&request).await;
    wait_operation(&mut boot).await.unwrap_err();
    assert_eq!(observations.snapshot().deferred_statuses, 0);

    for count in 1..=CHANGES {
      let status = if count % 2 == 1 { Occupied } else { Available };
      let mut change = peer.handle.set_connector_status(1, status).unwrap();
      assert_eq!(
        wait_operation(&mut change).await.unwrap(),
        OperationOutcome::Local
      );
      let waiting = observations.snapshot();
      assert_eq!(waiting.deferred_statuses, count);
      assert_eq!(waiting.queue_depth, 0);
      assert!(waiting.pending.is_none());
    }

    peer
      .send(json!([2, "retry", "TriggerMessage", {
        "requestedMessage":"BootNotification"
      }]))
      .await;
    assert_eq!(peer.response("retry").await["status"], "Accepted");
    let retry = peer.frame().await;
    assert_eq!(retry[2], "BootNotification");
    peer.reply(&retry, boot_response()).await;
    peer
      .expect_registration(BootRegistrationStatus::Accepted)
      .await;
    peer.handle.stop_heartbeat().unwrap().wait().await.unwrap();

    // OCPP 1.6 also refreshes the controller at boot. The first report
    // is pending and the next owns the single queue slot.
    let reports = CHANGES + usize::from(protocol == OcppVersion::V1_6);
    for remaining in (0..reports).rev() {
      let frame = peer.frame().await;
      assert_eq!(frame[2], "StatusNotification");
      let current = observations.snapshot();
      assert_eq!(current.pending.unwrap().message_id, frame[1]);
      assert_eq!(current.queue_depth, remaining.min(1));
      assert_eq!(current.deferred_statuses, remaining.saturating_sub(1));
      peer.acknowledge_status(&frame).await;
    }
    peer.expect_heartbeat_next().await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn boot_retry_drains_a_queue_blocked_on_registration() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    check_trigger_behind_queued_start(protocol).await;
  }
}

/// Checks trigger admission while a start waits for a successful boot retry.
async fn check_trigger_behind_queued_start(protocol: OcppVersion) {
  let mut peer = Csms::connect(protocol, 2).await;
  let mut hold = peer.handle.heartbeat().unwrap();
  let heartbeat = peer.call("Heartbeat").await;
  let mut start = peer.handle.start_transaction(1, "driver").unwrap();
  peer.wait_queued(start.id()).await;
  let mut boot = peer.handle.boot().unwrap();
  peer.wait_queued(boot.id()).await;
  peer.reply(&heartbeat, json!({"currentTime": NOW})).await;
  wait_operation(&mut hold).await.unwrap();
  let request = peer.call("BootNotification").await;
  let mut duplicate = peer.handle.boot().unwrap();
  let error = wait_operation(&mut duplicate).await.unwrap_err();
  assert_eq!(error.kind(), ErrorKind::Unavailable);
  assert_eq!(error.delivery(), Delivery::NotSent);
  peer
    .reply(
      &request,
      json!({"status": "Pending", "currentTime": NOW, "interval": 60}),
    )
    .await;
  let error = wait_operation(&mut boot).await.unwrap_err();
  assert_eq!(error.kind(), ErrorKind::Rejected);
  assert_eq!(error.rejection_status(), Some(RejectionStatus::Pending));
  let trigger = if protocol == OcppVersion::V1_6 {
    json!({"requestedMessage": "MeterValues", "connectorId": 1})
  } else {
    json!({"requestedMessage": "TransactionEvent", "evse": {"id": 1}})
  };
  peer
    .send(json!([2, "sample", "TriggerMessage", trigger]))
    .await;
  let (decision, depth) = if protocol == OcppVersion::V1_6 {
    ("Accepted", 2)
  } else {
    ("Rejected", 1)
  };
  assert_eq!(peer.response("sample").await["status"], decision);
  assert_eq!(peer.handle.observations().snapshot().queue_depth, depth);

  tokio::time::pause();
  tokio::time::advance(Duration::from_secs(60)).await;
  tokio::time::resume();
  let retry = peer.call("BootNotification").await;
  peer.reply(&retry, boot_response()).await;
  if protocol == OcppVersion::V1_6 {
    let request = peer.call("StartTransaction").await;
    peer
      .reply(&request, accepted_start_response(protocol))
      .await;
    start.wait_for(DEADLINE).await.unwrap().unwrap();
    let sample = peer.call("MeterValues").await;
    assert_eq!(sample[3]["transactionId"], 42);
  } else {
    let request = peer.call("TransactionEvent").await;
    assert_eq!(request[3]["eventType"], "Started");
    peer
      .reply(&request, accepted_start_response(protocol))
      .await;
    start.wait_for(DEADLINE).await.unwrap().unwrap();
    peer
      .send(json!([2, "retry", "TriggerMessage", trigger]))
      .await;
    assert_eq!(peer.response("retry").await["status"], "Accepted");
    let sample = peer.call("TransactionEvent").await;
    assert_eq!(sample[3]["eventType"], "Updated");
    assert_eq!(sample[3]["seqNo"], 2);
  }
}

#[tokio::test]
async fn failed_identity_change_preserves_established_service() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for already_pending in [true, false] {
      let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
      let address = listener.local_addr().unwrap();
      let settings = |firmware: &str| {
        SimulatorSettings::builder()
          .protocol(protocol)
          .connection(format!("ws://{address}/ocpp"), "CP-TEST")
          .identity("Vendor", "Model", firmware)
      };
      let mut peer = Csms::connect_on(listener, settings("A"), 2).await;
      if already_pending {
        let _boot = peer.handle.boot().unwrap();
        let request = peer.frame().await;
        peer.defer_registration(&request).await;
      }
      peer.handle.disconnect().unwrap().wait().await.unwrap();
      let mut attempt = peer
        .handle
        .connect_with(settings("B").build().unwrap())
        .unwrap();
      let _socket = Csms::accept_with_extra_header(
        &peer.listener,
        protocol,
        Some(SECOND_ACCEPT),
      )
      .await;
      let failure = wait_operation(&mut attempt).await.unwrap_err();
      assert_eq!(failure.kind(), ErrorKind::Protocol);
      assert!(failure.was_applied());

      let mut retry = peer
        .handle
        .connect_with(settings("A").build().unwrap())
        .unwrap();
      peer.socket = Csms::accept(&peer.listener, protocol).await;
      wait_operation(&mut retry).await.unwrap();
      if !already_pending {
        assert_eq!(
          peer.handle.observations().snapshot().registration,
          Some(BootRegistrationStatus::Accepted)
        );
        let _boot = peer.handle.boot().unwrap();
        let request = peer.frame().await;
        peer.defer_registration(&request).await;
      }
      let snapshot = peer.handle.observations().snapshot();
      assert_eq!(snapshot.registration, Some(BootRegistrationStatus::Pending));
      peer.expect_reservation("Accepted").await;
      assert_eq!(
        snapshot.connectors[&1].status,
        ocppsim::ConnectorStatus::Available
      );
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn repeat_boot_service_is_independent_of_reconnect_timing() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for retry_due in [false, true] {
      let mut peer = Csms::connect(protocol, 2).await;
      let mut boot = peer.handle.boot().unwrap();
      let request = peer.frame().await;
      peer.defer_registration(&request).await;
      let error = wait_operation(&mut boot).await.unwrap_err();
      assert_eq!(error.rejection_status(), Some(RejectionStatus::Pending));
      peer.handle.disconnect().unwrap().wait().await.unwrap();

      // The retry can be scheduled by either the ticker or the handshake.
      if !retry_due {
        reconnect(&mut peer).await;
        let waiting = peer.handle.observations().snapshot();
        assert_eq!(waiting.registration, Some(BootRegistrationStatus::Pending));
        assert_eq!(
          waiting.connectors[&1].status,
          ocppsim::ConnectorStatus::Available
        );
      }
      tokio::time::pause();
      tokio::time::advance(Duration::from_secs(61)).await;
      tokio::time::resume();
      if retry_due {
        reconnect(&mut peer).await;
      }
      let retry = peer.frame().await;
      peer.defer_registration(&retry).await;
      peer.expect_reservation("Accepted").await;
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn interrupted_repeat_boot_preserves_service_for_the_same_identity() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for changed in [false, true] {
      let mut peer = Csms::connect(protocol, 2).await;
      let _boot = peer.handle.boot().unwrap();
      peer.call("BootNotification").await;
      peer.handle.disconnect().unwrap().wait().await.unwrap();
      assert_eq!(peer.handle.observations().snapshot().registration, None);
      let retry = if changed {
        let settings = SimulatorSettings::builder().protocol(protocol);
        reconnect_with_new_firmware(&mut peer, settings).await
      } else {
        reconnect(&mut peer).await;
        peer.call("BootNotification").await
      };
      peer.defer_registration(&retry).await;
      peer
        .expect_reservation(if changed { "Unavailable" } else { "Accepted" })
        .await;
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn shutdown_removes_the_initial_registration_restriction() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let settings = SimulatorSettings::builder().protocol(protocol);
    let mut peer = Csms::open_on(listener, settings, 2).await;
    let request = peer.frame().await;
    peer.defer_registration(&request).await;
    let observations = peer.handle.observations().clone();
    assert_eq!(
      observations.snapshot().connectors[&1].status,
      ocppsim::ConnectorStatus::Unavailable
    );
    peer.finish().await;
    assert_eq!(
      observations.snapshot().connectors[&1].status,
      ocppsim::ConnectorStatus::Available
    );
  }
}

#[tokio::test]
async fn shutdown_during_a_repeat_boot_preserves_local_service() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 2).await;
    let observations = peer.handle.observations().clone();
    let mut boot = peer.handle.boot().unwrap();
    peer.call("BootNotification").await;
    let (before, sequence) = observations.snapshot_with_sequence();
    assert_eq!(
      before.connectors[&1].status,
      ocppsim::ConnectorStatus::Available
    );
    let events = peer.finish().await;
    assert_eq!(
      wait_operation(&mut boot).await.unwrap_err().kind(),
      ErrorKind::Interrupted
    );
    let after = observations.snapshot();
    assert_eq!(after.connection, ConnectionState::Shutdown);
    assert_eq!(after.registration, None);
    assert_eq!(after.connectors, before.connectors);
    assert!(!events.iter().any(|event| event.sequence > sequence
      && matches!(
        event.kind,
        EventKind::ConnectorChanged { .. }
          | EventKind::ConnectionChanged(ConnectionState::Disconnected)
      )));
  }
}

#[tokio::test]
async fn an_interrupted_boot_clears_registration_until_the_next_attempt() {
  let protocol = OcppVersion::V2_0_1;
  let mut peer = Csms::connect(protocol, 100).await;
  let _busy = peer.handle.heartbeat().unwrap();
  peer.call("Heartbeat").await;
  let mut boot = peer.handle.boot().unwrap();
  peer.wait_queued(boot.id()).await;
  peer.handle.disconnect().unwrap().wait().await.unwrap();
  assert_eq!(boot.wait().await.unwrap_err().delivery(), Delivery::NotSent);
  assert_eq!(peer.handle.observations().snapshot().registration, None);
  peer
    .event(|event| matches!(event.kind, EventKind::RegistrationChanged(None)))
    .await;

  let mut connect = peer.handle.connect().unwrap();
  peer.socket = Csms::accept(&peer.listener, protocol).await;
  wait_operation(&mut connect).await.unwrap();
  peer.call("BootNotification").await;
  peer
    .event(|event| {
      matches!(
        event.kind,
        EventKind::RegistrationChanged(Some(
          BootRegistrationStatus::AwaitingResponse
        ))
      )
    })
    .await;
  let mut duplicate = peer.handle.boot().unwrap();
  assert_eq!(
    wait_operation(&mut duplicate).await.unwrap_err().kind(),
    ErrorKind::Unavailable
  );
  peer.simulator.shutdown().await.unwrap();
  assert_eq!(peer.handle.observations().snapshot().registration, None);
}

/// Checks the report on the wire and its cause in the observation stream.
async fn check_status_origin(
  peer: &mut Csms,
  id: u16,
  status: &str,
  origin: Option<OperationId>,
) -> Value {
  let report = peer.frame().await;
  assert_eq!(report[2], "StatusNotification");
  let (target, field) = if report[3].get("evseId").is_some() {
    ("evseId", "connectorStatus")
  } else {
    ("connectorId", "status")
  };
  assert_eq!(report[3][target], id);
  assert_eq!(report[3][field], status);
  peer.acknowledge_status(&report).await;
  assert!(peer.history.iter().any(|event| matches!(
    &event.kind, EventKind::Protocol(message)
      if message.direction == Direction::Outgoing
        && message.message_id.as_deref() == report[1].as_str()
        && message.operation_id == origin
  )));
  report
}

#[tokio::test]
async fn boot_coverage_survives_start_denial_and_newer_changes() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    // Denial must reserve an end even when the ordinary queue is full.
    // A newer fault supersedes the baseline before the response arrives.
    for (slots, accepted, faulted) in [
      (2, false, false),
      (2, true, false),
      (3, false, true),
      (8, false, false),
    ] {
      let settings = SimulatorSettings::builder()
        .protocol(protocol)
        .connectors(3);
      let mut peer = Csms::connect_with(settings, slots).await;
      for id in [2, 3] {
        check_status_origin(&mut peer, id, "Available", None).await;
      }
      let mut hold = peer.handle.heartbeat().unwrap();
      let heartbeat = peer.frame().await;
      let mut start = peer.handle.start_transaction(1, "driver").unwrap();
      peer.wait_queued(start.id()).await;
      let mut boot = peer.handle.boot().unwrap();
      peer.wait_queued(boot.id()).await;
      peer.reply_background(&heartbeat).await;
      wait_operation(&mut hold).await.unwrap();
      let registration = peer.frame().await;
      assert_eq!(registration[2], "BootNotification");
      peer.reply(&registration, boot_response()).await;
      wait_operation(&mut boot).await.unwrap();
      peer.handle.stop_heartbeat().unwrap().wait().await.unwrap();

      let request = peer.frame().await;
      assert_eq!(request[3]["eventType"], "Started");
      let fault = faulted.then(|| {
        peer
          .handle
          .set_connector_condition(1, ocppsim::ConnectorCondition::Faulted)
          .unwrap()
      });
      if let Some(op) = &fault {
        peer.wait_queued(op.id()).await;
      }
      if accepted {
        peer
          .reply(&request, accepted_start_response(protocol))
          .await;
        start.wait_for(DEADLINE).await.unwrap().unwrap();
      } else {
        deny_start(&mut peer, &request, &mut start).await;
      }
      // Even when a fault supersedes the boot baseline, the original
      // occupancy still precedes the fault.
      check_status_origin(&mut peer, 1, "Occupied", Some(start.id())).await;
      for id in [2, 3] {
        check_status_origin(&mut peer, id, "Available", Some(boot.id())).await;
      }
      if let Some(mut op) = fault {
        check_status_origin(&mut peer, 1, "Faulted", Some(op.id())).await;
        wait_operation(&mut op).await.unwrap();
      }
      if faulted {
        expect_transition(&mut peer, "AbnormalCondition", "SuspendedEVSE")
          .await;
      }
      if !accepted {
        acknowledge_deauthorized_end(&mut peer, "EVConnected").await;
        if !faulted {
          check_status_origin(&mut peer, 1, "Occupied", Some(start.id())).await;
        }
      }
      peer.expect_heartbeat_next().await;
      peer.finish().await;
    }
  }
}

/// Denies the token in a valid response and checks the start receipt.
async fn deny_start(
  peer: &mut Csms,
  request: &Value,
  start: &mut StartTransactionOperation,
) {
  assert_eq!(request[3]["eventType"], "Started");
  peer
    .reply(request, json!({"idTokenInfo":{"status":"Blocked"}}))
    .await;
  let error = start.wait_for(DEADLINE).await.unwrap().unwrap_err();
  assert_eq!(error.kind(), ErrorKind::Rejected);
}

/// Checks the automatic end without skipping intervening status reports.
async fn acknowledge_deauthorized_end(peer: &mut Csms, state: &str) {
  let end = peer.frame().await;
  assert_eq!(end[2], "TransactionEvent");
  assert_eq!(end[3]["eventType"], "Ended");
  assert_eq!(end[3]["triggerReason"], "Deauthorized");
  assert_eq!(end[3]["transactionInfo"]["stoppedReason"], "DeAuthorized");
  assert_eq!(end[3]["transactionInfo"]["chargingState"], state);
  peer.reply(&end, json!({})).await;
}

/// Checks the next state change without skipping other transaction events.
async fn expect_charging_state(peer: &mut Csms, expected: &str) -> Value {
  let reason = if expected == "Idle" {
    "EVCommunicationLost"
  } else {
    "ChargingStateChanged"
  };
  expect_transition(peer, reason, expected).await
}

/// Checks the specific event cause and the resulting charging state.
async fn expect_transition(
  peer: &mut Csms,
  reason: &str,
  expected: &str,
) -> Value {
  let frame = peer.frame().await;
  assert_eq!(frame[2], "TransactionEvent", "{frame}");
  let event = &frame[3];
  assert_eq!(event["eventType"], "Updated");
  assert_eq!(event["triggerReason"], reason);
  assert_eq!(event["transactionInfo"]["chargingState"], expected);
  assert!(event["transactionInfo"].get("remoteStartId").is_none());
  assert!(event.get("idToken").is_none());
  peer.reply(&frame, json!({})).await;
  frame
}

#[tokio::test]
async fn charging_state_changes_follow_the_profile_without_an_extra_status() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 1).await;
    let (_, start) = peer.start_local_transaction(protocol).await;
    peer.expect_status_report("Occupied").await;
    suspend_with_profile(&mut peer).await;
    let pause = expect_charging_state(&mut peer, "SuspendedEVSE").await;
    clear_profile(&mut peer).await;
    let resume = expect_charging_state(&mut peer, "Charging").await;
    assert_eq!(start[3]["transactionInfo"]["chargingState"], "Charging");
    for (index, frame) in [pause, resume].iter().enumerate() {
      assert!(frame[3].get("offline").is_none());
      assert_eq!(frame[3]["evse"]["id"], 1);
      assert_eq!(frame[3]["seqNo"], index + 2);
      assert_eq!(
        frame[3]["transactionInfo"]["transactionId"],
        start[3]["transactionInfo"]["transactionId"]
      );
    }
    peer.expect_heartbeat_next().await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn vehicle_suspension_and_faults_report_their_specific_causes() {
  use ocppsim::ConnectorStatus::{Available, Charging, Faulted, SuspendedEv};

  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 1).await;
    let _ = peer.start_local_transaction(protocol).await;
    peer.expect_status_report("Occupied").await;
    for (status, wire, state) in [
      (SuspendedEv, "Occupied", Some("SuspendedEV")),
      (SuspendedEv, "Occupied", None),
      (Charging, "Occupied", Some("Charging")),
      (Faulted, "Faulted", Some("SuspendedEVSE")),
    ] {
      let mut change = peer.handle.set_connector_status(1, status).unwrap();
      let report =
        check_status_origin(&mut peer, 1, wire, Some(change.id())).await;
      assert!(matches!(
        wait_operation(&mut change).await.unwrap(),
        OperationOutcome::Acknowledged { message_id, .. }
          if message_id == report[1]
      ));
      if let Some(state) = state {
        let reason = if status == Faulted {
          "AbnormalCondition"
        } else {
          "ChargingStateChanged"
        };
        expect_transition(&mut peer, reason, state).await;
      }
    }
    // The connector stays Faulted while the transaction becomes Idle.
    let unplug = peer
      .handle
      .set_connector_phase(1, ocppsim::ConnectorPhase::Available)
      .unwrap();
    let (_, report) =
      peer.exchange(unplug, "StatusNotification", json!({})).await;
    assert_eq!(report[3]["connectorStatus"], "Faulted");
    expect_charging_state(&mut peer, "Idle").await;
    let repair = peer.handle.set_connector_status(1, Available).unwrap();
    peer.exchange(repair, "StatusNotification", json!({})).await;
    let plug = peer
      .handle
      .set_connector_phase(1, ocppsim::ConnectorPhase::Preparing)
      .unwrap();
    peer.exchange(plug, "StatusNotification", json!({})).await;
    expect_transition(&mut peer, "CablePluggedIn", "EVConnected").await;
    peer.expect_heartbeat_next().await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn charging_updates_keep_their_origin_across_registration_retries() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for interrupted in [false, true] {
      let mut peer = Csms::connect(protocol, 2).await;
      let _ = peer.start_local_transaction(protocol).await;
      peer.expect_status_report("Occupied").await;
      let _boot = peer.handle.boot().unwrap();
      let mut request = peer.call("BootNotification").await;
      let mut change = peer
        .handle
        .set_connector_phase(1, ocppsim::ConnectorPhase::SuspendedEv)
        .unwrap();
      assert_eq!(
        wait_operation(&mut change).await.unwrap(),
        OperationOutcome::Local
      );
      if interrupted {
        peer.handle.disconnect().unwrap().wait().await.unwrap();
        reconnect(&mut peer).await;
        request = peer.call("BootNotification").await;
      }
      peer.reply(&request, boot_response()).await;
      let update = peer.call("TransactionEvent").await;
      assert_eq!(update[3]["triggerReason"], "ChargingStateChanged");
      let pending = peer.handle.observations().snapshot().pending.unwrap();
      assert_eq!(pending.message_id, update[1]);
      assert_eq!(pending.operation_id, Some(change.id()));
      peer.reply(&update, json!({})).await;
      peer
        .exchange(
          peer.handle.heartbeat().unwrap(),
          "Heartbeat",
          json!({"currentTime":NOW}),
        )
        .await;
      let history = peer.finish().await;
      assert_exchange_origin(&history, change.id(), &update);
    }
  }
}

#[tokio::test]
async fn reconnect_recovers_an_unwritten_charging_change_once() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 1).await;
    let _ = peer.start_local_transaction(protocol).await;
    peer.expect_status_report("Occupied").await;
    let mut hold = peer.handle.heartbeat().unwrap();
    assert_eq!(peer.frame().await[2], "Heartbeat");
    peer.update_energy(100).await;
    suspend_with_profile(&mut peer).await;
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    assert_eq!(
      wait_operation(&mut hold).await.unwrap_err().kind(),
      ErrorKind::Interrupted
    );
    peer.update_energy(200).await;
    reconnect(&mut peer).await;
    let update = expect_charging_state(&mut peer, "SuspendedEVSE").await;
    assert_eq!(update[3]["seqNo"], 2);
    assert_eq!(update[3]["meterValue"][0]["sampledValue"][0]["value"], 100);
    assert_eq!(update[3]["offline"], true);
    peer.expect_heartbeat_next().await;
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    reconnect(&mut peer).await;
    peer.expect_heartbeat_next().await;
    peer.finish().await;
  }
}

/// Removes the governing profile while earlier calls may be outstanding.
async fn clear_profile(peer: &mut Csms) {
  peer
    .send(json!([2, "resume", "ClearChargingProfile", {
      "chargingProfileId": 1
    }]))
    .await;
  assert_eq!(
    peer.frame().await,
    json!([3,"resume",{"status":"Accepted"}])
  );
}

/// Requests a live transaction sample without draining other reports.
async fn trigger_transaction(peer: &mut Csms) {
  peer
    .send(json!([2, "live", "TriggerMessage", {
      "requestedMessage": "TransactionEvent", "evse": {"id": 1}
    }]))
    .await;
  assert_eq!(peer.frame().await, json!([3,"live",{"status":"Accepted"}]));
}

#[tokio::test]
async fn a_live_sample_cannot_hide_two_unwritten_changes_on_reconnect() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 3).await;
    let _ = peer.start_local_transaction(protocol).await;
    let occupancy = peer.frame().await;
    trigger_transaction(&mut peer).await;
    let hold = peer.handle.heartbeat().unwrap();
    peer.wait_queued(hold.id()).await;
    suspend_with_profile(&mut peer).await;
    peer.acknowledge_status(&occupancy).await;
    let trigger = peer.frame().await;
    assert_eq!(trigger[3]["triggerReason"], "Trigger");
    assert_eq!(trigger[3]["seqNo"], 3);
    assert_eq!(
      trigger[3]["transactionInfo"]["chargingState"],
      "SuspendedEVSE"
    );
    peer.reply(&trigger, json!({})).await;
    assert_eq!(peer.frame().await[2], "Heartbeat");
    clear_profile(&mut peer).await;
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    reconnect(&mut peer).await;
    for (seq, state) in [(2, "SuspendedEVSE"), (4, "Charging")] {
      let change = expect_charging_state(&mut peer, state).await;
      assert_eq!(change[3]["seqNo"], seq);
      assert_eq!(change[3]["offline"], true);
    }
    peer.expect_heartbeat_next().await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn a_retained_trigger_samples_at_write_beside_a_captured_change() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 1).await;
    let _ = peer.start_local_transaction(protocol).await;
    peer.expect_status_report("Occupied").await;
    let mut hold = peer.handle.heartbeat().unwrap();
    assert_eq!(peer.frame().await[2], "Heartbeat");
    trigger_transaction(&mut peer).await;
    peer.update_energy(100).await;
    suspend_with_profile(&mut peer).await;
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    assert_eq!(
      hold.wait().await.unwrap_err().delivery(),
      Delivery::Uncertain
    );
    peer.update_energy(200).await;
    reconnect(&mut peer).await;

    // F06.FR.07/09 requires a live sample even after an interruption.
    // E11.FR.07 applies to both events waiting at disconnect.
    let trigger = peer.frame().await;
    let live = &trigger[3];
    assert_eq!(live["triggerReason"], "Trigger");
    assert_eq!(live["transactionInfo"]["chargingState"], "SuspendedEVSE");
    assert_eq!(live["seqNo"], 3);
    assert_eq!(live["offline"], true);
    assert_eq!(live["meterValue"][0]["sampledValue"][0]["value"], 200);
    peer.reply(&trigger, json!({})).await;
    let update = expect_charging_state(&mut peer, "SuspendedEVSE").await;
    assert_eq!(update[3]["seqNo"], 2);
    assert_eq!(update[3]["offline"], true);
    assert_eq!(update[3]["meterValue"][0]["sampledValue"][0]["value"], 100);
    peer.expect_heartbeat_next().await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn reversible_stops_preserve_each_physical_change_only_on_rollback() {
  use ocppsim::ConnectorPhase::{Available, Charging};

  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for outcome in ["withdraw", "reject", "accept", "uncertain"] {
      let mut peer = Csms::connect(protocol, 8).await;
      let _ = peer.start_local_transaction(protocol).await;
      peer.expect_status_report("Occupied").await;
      let unsent = outcome == "withdraw";
      if unsent {
        let _hold = peer.handle.heartbeat().unwrap();
        assert_eq!(peer.frame().await[2], "Heartbeat");
      }
      let mut stop = peer.handle.stop_transaction(1, None).unwrap();
      let end = if unsent {
        peer.wait_queued(stop.id()).await;
        None
      } else {
        Some(peer.call("TransactionEvent").await)
      };
      let mut changes = Vec::new();
      for (wh, phase) in [(100, Available), (200, Charging)] {
        peer.update_energy(wh).await;
        let op = peer.handle.set_connector_phase(1, phase).unwrap();
        peer.wait_queued(op.id()).await;
        changes.push(op.id());
      }
      peer.update_energy(300).await;
      if matches!(outcome, "withdraw" | "uncertain") {
        peer.handle.disconnect().unwrap().wait().await.unwrap();
        let error = wait_operation(&mut stop).await.unwrap_err();
        assert_eq!(
          error.delivery(),
          if unsent {
            Delivery::NotSent
          } else {
            Delivery::Uncertain
          }
        );
        reconnect(&mut peer).await;
      } else {
        let end = end.unwrap();
        if outcome == "accept" {
          peer.reply(&end, json!({})).await;
          wait_operation(&mut stop).await.unwrap();
        } else {
          peer.send(json!([4, end[1], "InternalError", "", {}])).await;
          assert_eq!(
            wait_operation(&mut stop).await.unwrap_err().kind(),
            ErrorKind::Protocol
          );
        }
      }

      // A withdrawn end never consumed a sequence number. A rejected one did.
      if matches!(outcome, "withdraw" | "reject") {
        let first = if unsent { 2 } else { 3 };
        for (seq, reason, state, wh, origin) in [
          (first, "EVCommunicationLost", "Idle", 100, changes[0]),
          (first + 1, "CablePluggedIn", "Charging", 200, changes[1]),
        ] {
          let frame = peer.call("TransactionEvent").await;
          let event = &frame[3];
          assert_eq!(event["seqNo"], seq);
          assert_eq!(event["triggerReason"], reason);
          assert_eq!(event["transactionInfo"]["chargingState"], state);
          assert_eq!(event["meterValue"][0]["sampledValue"][0]["value"], wh);
          assert_eq!(
            event.get("offline").and_then(Value::as_bool),
            unsent.then_some(true)
          );
          let pending = peer.handle.observations().snapshot().pending.unwrap();
          assert_eq!(pending.operation_id, Some(origin));
          peer.reply(&frame, json!({})).await;
        }
      }
      // The heartbeat exchange rejects any extra transaction events.
      let beat = peer.handle.heartbeat().unwrap();
      peer
        .exchange(beat, "Heartbeat", json!({"currentTime":NOW}))
        .await;
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn disconnect_end_preserves_the_preceding_live_sample() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for offline in [false, true] {
      let mut peer = Csms::connect(protocol, 4).await;
      let _ = peer.start_local_transaction(protocol).await;
      let hold = peer.frame().await;
      trigger_transaction(&mut peer).await;
      if offline {
        peer.handle.disconnect().unwrap().wait().await.unwrap();
      }
      peer.update_energy(100).await;
      let mut stop = peer
        .handle
        .stop_transaction(1, Some(ocppsim::StopReason::EvDisconnected))
        .unwrap();
      if offline {
        assert_eq!(
          wait_operation(&mut stop).await.unwrap(),
          OperationOutcome::Local
        );
      } else {
        peer.wait_queued(stop.id()).await;
      }
      peer.update_energy(200).await;
      if offline {
        reconnect(&mut peer).await;
      } else {
        peer.acknowledge_status(&hold).await;
      }
      for (seq, reason, state) in [
        (2, "Trigger", "Charging"),
        (3, "EVCommunicationLost", "Idle"),
      ] {
        let frame = peer.call("TransactionEvent").await;
        let event = &frame[3];
        assert_eq!(event["seqNo"], seq);
        assert_eq!(event["triggerReason"], reason);
        assert_eq!(event["transactionInfo"]["chargingState"], state);
        assert_eq!(event["meterValue"][0]["sampledValue"][0]["value"], 100);
        assert_eq!(
          event.get("offline").and_then(Value::as_bool),
          offline.then_some(true)
        );
        if seq == 3 {
          assert_eq!(event["eventType"], "Ended");
          assert_eq!(
            event["transactionInfo"]["stoppedReason"],
            "EVDisconnected"
          );
        }
        peer.reply(&frame, json!({})).await;
      }
      if !offline {
        wait_operation(&mut stop).await.unwrap();
      }
      let snapshot = peer.handle.observations().snapshot();
      assert_eq!(
        snapshot.connectors[&1].phase,
        ocppsim::ConnectorPhase::Available
      );
      let beat = peer.handle.heartbeat().unwrap();
      peer
        .exchange(beat, "Heartbeat", json!({"currentTime":NOW}))
        .await;
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn offline_faults_have_a_cause_even_when_already_suspended() {
  use ocppsim::ConnectorCondition::{Faulted, Normal};

  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for suspended in [false, true] {
      let mut peer = Csms::connect(protocol, 2).await;
      let _ = peer.start_local_transaction(protocol).await;
      peer.expect_status_report("Occupied").await;
      if suspended {
        suspend_with_profile(&mut peer).await;
        expect_charging_state(&mut peer, "SuspendedEVSE").await;
      }
      peer.handle.disconnect().unwrap().wait().await.unwrap();
      for (wh, condition) in [(100, Faulted), (150, Faulted), (200, Normal)] {
        peer.update_energy(wh).await;
        let mut change =
          peer.handle.set_connector_condition(1, condition).unwrap();
        assert_eq!(
          wait_operation(&mut change).await.unwrap(),
          OperationOutcome::Local
        );
      }
      reconnect(&mut peer).await;
      let fault =
        expect_transition(&mut peer, "AbnormalCondition", "SuspendedEVSE")
          .await;
      assert_eq!(fault[3]["seqNo"], if suspended { 3 } else { 2 });
      assert_eq!(fault[3]["offline"], true);
      assert_eq!(fault[3]["meterValue"][0]["sampledValue"][0]["value"], 100);
      if !suspended {
        let repair = expect_charging_state(&mut peer, "Charging").await;
        assert_eq!(repair[3]["meterValue"][0]["sampledValue"][0]["value"], 200);
      }
      // A reconnect may also refresh the connector status.
      let beat = peer.handle.heartbeat().unwrap();
      peer
        .exchange(beat, "Heartbeat", json!({"currentTime":NOW}))
        .await;
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn observations_follow_an_offline_stop_through_replay() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 2).await;
    let observations = peer.handle.observations().clone();
    let (start, started) = peer.start_local_transaction(protocol).await;
    let live = peer.observed_request(start.id()).await;
    assert!(started[3].get("offline").is_none());
    assert!(live.get("offline").is_none());
    peer.expect_status_report("Occupied").await;
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    assert_eq!(observations.snapshot().retained_calls, 0);

    let mut pause = peer
      .handle
      .set_connector_phase(1, ocppsim::ConnectorPhase::SuspendedEv)
      .unwrap();
    assert_eq!(
      wait_operation(&mut pause).await.unwrap(),
      OperationOutcome::Local
    );
    assert_eq!(observations.snapshot().retained_calls, 1);
    let mut stop = peer.handle.stop_transaction(1, None).unwrap();
    assert_eq!(
      wait_operation(&mut stop).await.unwrap(),
      OperationOutcome::Local
    );
    let snapshot = observations.snapshot();
    assert!(snapshot.connectors[&1].transaction.is_none());
    assert_eq!(snapshot.queue_depth, 0);
    assert!(snapshot.pending.is_none());
    assert_eq!(snapshot.retained_calls, 2);

    reconnect(&mut peer).await;
    for (id, event, queued) in
      [(pause.id(), "Updated", 1), (stop.id(), "Ended", 0)]
    {
      let frame = peer.frame().await;
      assert_eq!(frame[2], "TransactionEvent");
      assert_eq!(frame[3]["eventType"], event);
      assert_eq!(frame[3]["offline"], true);
      let observed = peer.observed_request(id).await;
      assert_eq!(observed["offline"], frame[3]["offline"]);
      assert_eq!(observed["seqNo"], frame[3]["seqNo"]);
      let current = observations.snapshot();
      assert_eq!(current.retained_calls, 0);
      assert_eq!(current.queue_depth, queued);
      assert_eq!(current.pending.unwrap().operation_id, Some(id));
      peer.reply(&frame, json!({})).await;
    }
    peer.expect_heartbeat_next().await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn retained_calls_exclude_status_positions_and_clear_on_shutdown() {
  let mut peer = Csms::connect(OcppVersion::V1_6, 1).await;
  let observations = peer.handle.observations().clone();
  let _ = peer.start_local_transaction(OcppVersion::V1_6).await;
  peer.expect_status_report("Charging").await;
  let _hold = peer.handle.heartbeat().unwrap();
  assert_eq!(peer.frame().await[2], "Heartbeat");
  // The stop preserves a position for the earlier status on reconnect.
  let status = peer
    .handle
    .set_connector_status(1, ocppsim::ConnectorStatus::Charging)
    .unwrap();
  peer.wait_queued(status.id()).await;
  peer
    .send(json!([2, "stop", "RemoteStopTransaction", {"transactionId": 42}]))
    .await;
  assert_eq!(peer.response("stop").await["status"], "Accepted");
  peer.handle.disconnect().unwrap().wait().await.unwrap();
  assert_eq!(observations.snapshot().retained_calls, 1);
  peer.finish().await;
  let final_state = observations.snapshot();
  assert_eq!(final_state.connection, ConnectionState::Shutdown);
  assert_eq!(final_state.retained_calls, 0);
}

#[tokio::test]
async fn offline_end_preserves_history_independently_of_the_connector() {
  use ocppsim::ConnectorPhase::{Available, SuspendedEv};

  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 10).await;
    let (_, start) = peer.start_local_transaction(protocol).await;
    let id = &start[3]["transactionInfo"]["transactionId"];
    let held = peer.frame().await;
    assert_eq!(held[2], "StatusNotification");
    let mut meter = peer
      .handle
      .send_meter_with_update(1, MeterUpdate::Set(MeterReading::energy(100)))
      .unwrap();
    peer.wait_queued(meter.id()).await;
    trigger_transaction(&mut peer).await;
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    assert_eq!(
      meter.wait().await.unwrap_err().delivery(),
      Delivery::NotSent
    );

    peer.update_energy(200).await;
    let mut change = peer.handle.set_connector_phase(1, SuspendedEv).unwrap();
    assert_eq!(change.wait().await.unwrap(), OperationOutcome::Local);
    peer.update_energy(300).await;
    let mut stop = peer.handle.stop_transaction(1, None).unwrap();
    assert_eq!(stop.wait().await.unwrap(), OperationOutcome::Local);
    assert!(
      peer.handle.observations().snapshot().connectors[&1]
        .transaction
        .is_none()
    );

    // Even without a live transaction, history belongs to this CSMS.
    let other = SimulatorSettings::builder()
      .protocol(protocol)
      .connection("ws://127.0.0.1:1/other", "CP-OTHER")
      .build()
      .unwrap();
    let err = peer
      .handle
      .connect_with(other)
      .unwrap()
      .wait()
      .await
      .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Unavailable);
    assert!(!err.was_applied());
    let mut change = peer.handle.set_connector_phase(1, Available).unwrap();
    assert_eq!(change.wait().await.unwrap(), OperationOutcome::Local);
    peer.update_energy(400).await;
    reconnect(&mut peer).await;
    let first = peer.frame().await;
    assert_eq!(first[3]["triggerReason"], "MeterValuePeriodic");
    assert_eq!(first[3]["seqNo"], 2);
    assert_eq!(first[3]["offline"], true);
    assert_eq!(first[3]["transactionInfo"]["transactionId"], *id);
    assert_eq!(first[3]["meterValue"][0]["sampledValue"][0]["value"], 100);

    // Interrupt replay, then start another session before the old end.
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    reconnect(&mut peer).await;
    let mut next = peer.handle.start_transaction(1, "other").unwrap();
    peer.wait_queued(next.id()).await;
    for (seq, reason, state, wh) in [
      (4, "Trigger", "SuspendedEV", 300),
      (3, "ChargingStateChanged", "SuspendedEV", 200),
      (5, "StopAuthorized", "EVConnected", 300),
    ] {
      let frame = peer.frame().await;
      let event = &frame[3];
      assert_eq!(frame[2], "TransactionEvent");
      assert_eq!(event["seqNo"], seq);
      assert_eq!(event["offline"], true);
      assert_eq!(event["triggerReason"], reason);
      assert_eq!(event["transactionInfo"]["transactionId"], *id);
      assert_eq!(event["transactionInfo"]["chargingState"], state);
      assert_eq!(event["meterValue"][0]["sampledValue"][0]["value"], wh);
      if seq == 5 {
        assert_eq!(event["eventType"], "Ended");
        assert_eq!(event["transactionInfo"]["stoppedReason"], "Local");
        let pending = peer.handle.observations().snapshot().pending.unwrap();
        assert_eq!(pending.operation_id, Some(stop.id()));
      }
      peer
        .reply(&frame, json!({"idTokenInfo":{"status":"Blocked"}}))
        .await;
    }
    let started = peer.call("TransactionEvent").await;
    assert_eq!(started[3]["eventType"], "Started");
    assert_ne!(started[3]["transactionInfo"]["transactionId"], *id);
    peer
      .reply(&started, accepted_start_response(protocol))
      .await;
    let new = next.wait_for(DEADLINE).await.unwrap().unwrap();
    assert!(new.transaction.authorization_accepted);
    assert_eq!(stop.wait().await.unwrap(), OperationOutcome::Local);
    peer.finish().await;
  }
}

#[tokio::test]
async fn denial_commits_an_unwritten_end_regardless_of_its_origin() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for origin in ["automatic", "local", "remote"] {
      let mut peer = Csms::connect(protocol, 3).await;
      let mut start = peer.handle.start_transaction(1, "driver").unwrap();
      let request = peer.frame().await;
      let id = &request[3]["transactionInfo"]["transactionId"];
      let hold = peer.handle.heartbeat().unwrap();
      peer.wait_queued(hold.id()).await;
      peer.update_energy(100).await;
      let mut local = None;
      if origin == "local" {
        let stop = peer.handle.stop_transaction(1, None).unwrap();
        peer.wait_queued(stop.id()).await;
        local = Some(stop);
      } else if origin == "remote" {
        peer
          .send(json!([2, "stop", "RequestStopTransaction", {
            "transactionId": id
          }]))
          .await;
        assert_eq!(peer.response("stop").await["status"], "Accepted");
      }
      deny_start(&mut peer, &request, &mut start).await;
      assert_eq!(peer.frame().await[2], "Heartbeat");
      peer.handle.disconnect().unwrap().wait().await.unwrap();
      if let Some(mut stop) = local {
        assert_eq!(
          stop.wait().await.unwrap_err().delivery(),
          Delivery::NotSent
        );
      }
      peer.update_energy(200).await;
      reconnect(&mut peer).await;
      let end = peer.frame().await;
      assert_eq!(end[3]["eventType"], "Ended");
      assert_eq!(end[3]["seqNo"], 2);
      assert_eq!(end[3]["offline"], true);
      assert_eq!(end[3]["triggerReason"], "Deauthorized");
      assert_eq!(end[3]["transactionInfo"]["transactionId"], *id);
      assert_eq!(end[3]["transactionInfo"]["chargingState"], "EVConnected");
      assert_eq!(end[3]["meterValue"][0]["sampledValue"][0]["value"], 100);
      peer.reply(&end, json!({})).await;
      let beat = peer.handle.heartbeat().unwrap();
      peer
        .exchange(beat, "Heartbeat", json!({"currentTime":NOW}))
        .await;
      assert!(
        peer.handle.observations().snapshot().connectors[&1]
          .transaction
          .is_none()
      );
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn offline_changes_keep_each_original_sample_even_after_a_reversal() {
  use ocppsim::ConnectorPhase::{Occupied, SuspendedEv};

  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 1).await;
    let (_, start) = peer.start_local_transaction(protocol).await;
    peer.expect_status_report("Occupied").await;
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    for (wh, phase) in [(100, SuspendedEv), (200, Occupied)] {
      peer.update_energy(wh).await;
      let mut op = peer.handle.set_connector_phase(1, phase).unwrap();
      assert_eq!(
        wait_operation(&mut op).await.unwrap(),
        OperationOutcome::Local
      );
    }
    peer.update_energy(300).await;
    reconnect(&mut peer).await;
    for (seq, state, wh) in [(2, "SuspendedEV", 100), (3, "Charging", 200)] {
      let change = expect_charging_state(&mut peer, state).await;
      let body = &change[3];
      assert_eq!(body["offline"], true);
      assert_eq!(body["seqNo"], seq);
      assert_eq!(
        body["transactionInfo"]["transactionId"],
        start[3]["transactionInfo"]["transactionId"]
      );
      assert_eq!(body["meterValue"][0]["timestamp"], body["timestamp"]);
      assert_eq!(body["meterValue"][0]["sampledValue"][0]["value"], wh);
    }
    peer.expect_heartbeat_next().await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn reconnect_delivers_a_change_overtaken_by_a_pending_trigger() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 3).await;
    let _ = peer.start_local_transaction(protocol).await;
    peer.expect_status_report("Occupied").await;
    let mut boot = peer.handle.boot().unwrap();
    let request = peer.frame().await;
    peer.defer_registration(&request).await;
    wait_operation(&mut boot).await.unwrap_err();
    suspend_with_profile(&mut peer).await;
    trigger_transaction(&mut peer).await;
    let trigger = peer.frame().await;
    assert_eq!(trigger[3]["seqNo"], 3);
    assert_eq!(trigger[3]["triggerReason"], "Trigger");
    peer.reply(&trigger, json!({})).await;
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    reconnect(&mut peer).await;
    // Registration still blocks replay after the socket reconnects.
    let waiting = peer.handle.observations().snapshot();
    assert_eq!(waiting.retained_calls, 1);
    assert_eq!(waiting.queue_depth, 0);
    peer
      .send(json!([2, "retry", "TriggerMessage", {
        "requestedMessage":"BootNotification"
      }]))
      .await;
    assert_eq!(peer.response("retry").await["status"], "Accepted");
    let retry = peer.frame().await;
    assert_eq!(retry[2], "BootNotification");
    peer.reply(&retry, boot_response()).await;
    peer
      .expect_registration(BootRegistrationStatus::Accepted)
      .await;
    peer.handle.stop_heartbeat().unwrap().wait().await.unwrap();
    let change = expect_charging_state(&mut peer, "SuspendedEVSE").await;
    assert_eq!(change[3]["seqNo"], 2);
    assert_eq!(change[3]["offline"], true);
    assert_eq!(peer.handle.observations().snapshot().retained_calls, 0);
    peer.expect_status_report("Occupied").await;
    clear_profile(&mut peer).await;
    let resume = expect_charging_state(&mut peer, "Charging").await;
    assert_eq!(resume[3]["seqNo"], 4);
    peer.finish().await;
  }
}

/// Suspends charging without changing the connector's wire status.
async fn suspend_with_profile(peer: &mut Csms) {
  peer
    .send(json!([2, "limit", "SetChargingProfile", {
      "evseId": 1,
      "chargingProfile": {
        "id": 1, "stackLevel": 0,
        "chargingProfilePurpose": "TxDefaultProfile",
        "chargingProfileKind": "Absolute",
        "chargingSchedule": [{
          "id": 1, "startSchedule": NOW, "chargingRateUnit": "W",
          "chargingSchedulePeriod": [{"startPeriod": 0, "limit": 0}]
        }]
      }
    }]))
    .await;
  assert_eq!(peer.frame().await, json!([3,"limit",{"status":"Accepted"}]));
  assert_eq!(
    peer.handle.observations().snapshot().connectors[&1].phase,
    ocppsim::ConnectorPhase::SuspendedEvse
  );
}

#[tokio::test]
async fn unplug_before_denial_preserves_both_transitions() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for outage in [false, true] {
      let mut peer = Csms::connect(protocol, 2).await;
      let mut start = peer.handle.start_transaction(1, "driver").unwrap();
      let request = peer.frame().await;
      suspend_with_profile(&mut peer).await;
      if outage {
        peer
          .change_availability(
            AvailabilityTarget::Evse,
            "Inoperative",
            "Scheduled",
          )
          .await;
      }
      let mut unplug = peer
        .handle
        .set_connector_phase(1, ocppsim::ConnectorPhase::Available)
        .unwrap();
      peer.wait_queued(unplug.id()).await;
      deny_start(&mut peer, &request, &mut start).await;

      let released = if outage { "Unavailable" } else { "Available" };
      expect_charging_state(&mut peer, "SuspendedEVSE").await;
      check_status_origin(&mut peer, 1, "Occupied", Some(start.id())).await;
      check_status_origin(&mut peer, 1, released, Some(unplug.id())).await;
      wait_operation(&mut unplug).await.unwrap();
      expect_charging_state(&mut peer, "Idle").await;
      acknowledge_deauthorized_end(&mut peer, "Idle").await;
      check_status_origin(&mut peer, 1, released, Some(start.id())).await;
      peer.expect_heartbeat_next().await;
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn a_profile_leaves_room_to_end_a_denied_start() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for preparing in [false, true] {
      let mut peer = Csms::connect(protocol, 1).await;
      if preparing {
        let mut plug = peer
          .handle
          .set_connector_phase(1, ocppsim::ConnectorPhase::Preparing)
          .unwrap();
        check_status_origin(&mut peer, 1, "Occupied", Some(plug.id())).await;
        wait_operation(&mut plug).await.unwrap();
      }
      let mut start = peer.handle.start_transaction(1, "driver").unwrap();
      let request = peer.frame().await;
      suspend_with_profile(&mut peer).await;
      deny_start(&mut peer, &request, &mut start).await;

      expect_charging_state(&mut peer, "SuspendedEVSE").await;
      acknowledge_deauthorized_end(&mut peer, "EVConnected").await;
      if !preparing {
        check_status_origin(&mut peer, 1, "Occupied", Some(start.id())).await;
      }
      check_status_origin(&mut peer, 1, "Occupied", Some(start.id())).await;
      let snapshot = peer.handle.observations().snapshot();
      assert!(snapshot.connectors[&1].transaction.is_none());
      assert_eq!(
        snapshot.connectors[&1].phase,
        ocppsim::ConnectorPhase::Finishing
      );
      peer.expect_heartbeat_next().await;
      peer.finish().await;
    }
  }
}

/// Leaves the replacement credential awaiting a decision from the CSMS.
async fn pending_credential_update(
  protocol: OcppVersion,
  limit: usize,
) -> (Csms, OperationId, Value) {
  let mut peer = Csms::connect(protocol, limit).await;
  let mut start = peer.handle.start_transaction(1, "driver").unwrap();
  let request = peer.frame().await;
  assert_eq!(request[3]["eventType"], "Started");
  peer
    .send(json!([2, "remote", "RequestStartTransaction", {
      "evseId": 1, "remoteStartId": 12,
      "idToken": {"idToken": "replacement", "type": "Central"}
    }]))
    .await;
  assert_eq!(peer.frame().await[2]["status"], "Accepted");
  peer
    .reply(&request, accepted_start_response(protocol))
    .await;
  let receipt = start.wait_for(DEADLINE).await.unwrap().unwrap();
  assert!(!receipt.transaction.authorization_accepted);

  // The start's occupancy report holds one slot behind the update.
  let update = peer.frame().await;
  assert_eq!(update[3]["eventType"], "Updated");
  assert_eq!(update[3]["idToken"]["idToken"], "replacement");
  (peer, start.id(), update)
}

#[tokio::test]
async fn a_profile_leaves_room_to_end_a_denied_credential_update() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let (mut peer, start, update) =
      pending_credential_update(protocol, 2).await;
    suspend_with_profile(&mut peer).await;
    peer
      .reply(&update, json!({"idTokenInfo":{"status":"Blocked"}}))
      .await;
    check_status_origin(&mut peer, 1, "Occupied", Some(start)).await;
    expect_charging_state(&mut peer, "SuspendedEVSE").await;
    acknowledge_deauthorized_end(&mut peer, "EVConnected").await;
    check_status_origin(&mut peer, 1, "Occupied", None).await;
    let snapshot = peer.handle.observations().snapshot();
    assert!(snapshot.connectors[&1].transaction.is_none());
    peer.expect_heartbeat_next().await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn failed_end_uses_charging_samples_in_generation_order() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for trigger in ["none", "after", "before"] {
      let (mut peer, _, update) = pending_credential_update(protocol, 5).await;
      if trigger == "before" {
        trigger_transaction(&mut peer).await;
      }
      let mut change = peer
        .handle
        .set_connector_phase(1, ocppsim::ConnectorPhase::SuspendedEv)
        .unwrap();
      peer.wait_queued(change.id()).await;
      if trigger == "after" {
        trigger_transaction(&mut peer).await;
      }
      peer
        .reply(&update, json!({"idTokenInfo":{"status":"Blocked"}}))
        .await;

      // The trigger samples the denial at the stop boundary (F06.FR.07).
      // Its sequence follows the suspension in either wire order (1.3.2).
      peer.expect_status_report("Occupied").await;
      if trigger == "before" {
        let live =
          expect_transition(&mut peer, "Trigger", "SuspendedEVSE").await;
        assert_eq!(live[3]["seqNo"], 4);
      }
      peer.expect_status_report("Occupied").await;
      wait_operation(&mut change).await.unwrap();
      let pause = expect_charging_state(&mut peer, "SuspendedEV").await;
      assert_eq!(pause[3]["seqNo"], 3);
      if trigger == "after" {
        let live =
          expect_transition(&mut peer, "Trigger", "SuspendedEVSE").await;
        assert_eq!(live[3]["seqNo"], 4);
      }
      let end = peer.frame().await;
      assert_eq!(end[3]["eventType"], "Ended");
      assert_eq!(end[3]["triggerReason"], "Deauthorized");
      assert_eq!(end[3]["seqNo"], if trigger == "none" { 4 } else { 5 });
      assert_eq!(end[3]["transactionInfo"]["chargingState"], "EVConnected");
      peer.send(json!([4, end[1], "InternalError", "", {}])).await;

      // Only the case without a trigger still owes a suspension report.
      if trigger == "none" {
        let correction =
          expect_charging_state(&mut peer, "SuspendedEVSE").await;
        assert_eq!(correction[3]["seqNo"], 5);
      }
      peer.expect_status_report("Occupied").await;
      peer.expect_heartbeat_next().await;
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn a_denied_start_reports_occupancy_and_ends_at_capacity() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for profile in [false, true] {
      let settings = SimulatorSettings::builder()
        .protocol(protocol)
        .connectors(2);
      let mut peer = Csms::connect_with(settings, 1).await;
      check_status_origin(&mut peer, 2, "Available", None).await;
      let mut start = peer.handle.start_transaction(1, "driver").unwrap();
      let request = peer.frame().await;
      if profile {
        suspend_with_profile(&mut peer).await;
      }
      // A later change owns the only slot when the token is denied.
      peer
        .send(json!([2, "outage", "ChangeAvailability", {
          "evse": {"id": 2}, "operationalStatus": "Inoperative"
        }]))
        .await;
      assert_eq!(
        peer.frame().await,
        json!([3,"outage",{"status":"Accepted"}])
      );
      deny_start(&mut peer, &request, &mut start).await;
      if profile {
        expect_charging_state(&mut peer, "SuspendedEVSE").await;
      }
      check_status_origin(&mut peer, 1, "Occupied", Some(start.id())).await;
      check_status_origin(&mut peer, 2, "Unavailable", None).await;
      acknowledge_deauthorized_end(&mut peer, "EVConnected").await;
      check_status_origin(&mut peer, 1, "Occupied", Some(start.id())).await;
      peer.expect_heartbeat_next().await;
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn an_automatic_end_cannot_replace_the_initial_occupancy() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for profile in [false, true] {
      for outcome in ["accepted", "error", "invalid", "timeout"] {
        let mut peer = Csms::connect(protocol, 2).await;
        let mut start = peer.handle.start_transaction(1, "driver").unwrap();
        let request = peer.frame().await;
        if profile {
          suspend_with_profile(&mut peer).await;
        }
        peer.update_energy(100).await;
        deny_start(&mut peer, &request, &mut start).await;
        if profile {
          expect_charging_state(&mut peer, "SuspendedEVSE").await;
        }
        let end = peer.frame().await;
        assert_eq!(end[3]["eventType"], "Ended");
        assert_eq!(end[3]["triggerReason"], "Deauthorized");
        assert_eq!(end[3]["transactionInfo"]["chargingState"], "EVConnected");

        peer.update_energy(200).await;
        let mut release = peer
          .handle
          .set_connector_phase(1, ocppsim::ConnectorPhase::Available)
          .unwrap();
        peer.wait_queued(release.id()).await;
        match outcome {
          "accepted" => peer.reply(&end, json!({})).await,
          "error" => {
            peer.send(json!([4, end[1], "GenericError", "", {}])).await;
          }
          "invalid" => peer.reply(&end, Value::Null).await,
          "timeout" => {
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(5)).await;
            tokio::time::resume();
          }
          _ => unreachable!(),
        }
        check_status_origin(&mut peer, 1, "Occupied", Some(start.id())).await;
        check_status_origin(&mut peer, 1, "Available", Some(release.id()))
          .await;
        wait_operation(&mut release).await.unwrap();
        if outcome == "error" {
          if !profile {
            let pause = expect_charging_state(&mut peer, "SuspendedEVSE").await;
            assert_eq!(
              pause[3]["meterValue"][0]["sampledValue"][0]["value"],
              100
            );
          }
          let unplug = expect_charging_state(&mut peer, "Idle").await;
          assert_eq!(
            unplug[3]["meterValue"][0]["sampledValue"][0]["value"],
            200
          );
        }
        check_status_origin(&mut peer, 1, "Available", Some(start.id())).await;
        peer.expect_heartbeat_next().await;
        peer.finish().await;
      }
    }
  }
}

#[tokio::test]
async fn a_profile_cannot_claim_the_initial_occupancy() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for (slots, reboot) in [(1, false), (8, false), (1, true), (8, true)] {
      let mut peer = Csms::connect(protocol, slots).await;
      let mut start = peer.handle.start_transaction(1, "driver").unwrap();
      let request = peer.frame().await;
      assert_eq!(request[3]["eventType"], "Started");
      let boot = reboot.then(|| peer.handle.boot().unwrap());
      if let Some(op) = &boot {
        peer.wait_queued(op.id()).await;
      }
      suspend_with_profile(&mut peer).await;
      peer
        .reply(&request, accepted_start_response(protocol))
        .await;
      start.wait_for(DEADLINE).await.unwrap().unwrap();
      if let Some(mut op) = boot {
        let registration = peer.frame().await;
        assert_eq!(registration[2], "BootNotification");
        peer.reply(&registration, boot_response()).await;
        wait_operation(&mut op).await.unwrap();
        peer.handle.stop_heartbeat().unwrap().wait().await.unwrap();
      }
      expect_charging_state(&mut peer, "SuspendedEVSE").await;
      check_status_origin(&mut peer, 1, "Occupied", Some(start.id())).await;
      peer.expect_heartbeat_next().await;
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn an_acknowledged_start_precedes_later_faults() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let active = if protocol == OcppVersion::V1_6 {
      "Charging"
    } else {
      "Occupied"
    };
    for (slots, target, reboot) in [
      (1, 1, false),
      (1, 2, false),
      (8, 2, false),
      (2, 2, true),
      (8, 2, true),
    ] {
      let settings = SimulatorSettings::builder()
        .protocol(protocol)
        .connectors(target);
      let mut peer = Csms::connect_with(settings, slots).await;
      if target == 2 {
        check_status_origin(&mut peer, 2, "Available", None).await;
      }
      let mut start = peer.handle.start_transaction(1, "driver").unwrap();
      let request = peer.frame().await;
      let mut fault = peer
        .handle
        .set_connector_condition(target, ocppsim::ConnectorCondition::Faulted)
        .unwrap();
      peer.wait_queued(fault.id()).await;
      let boot = reboot.then(|| peer.handle.boot().unwrap());
      if let Some(op) = &boot {
        peer.wait_queued(op.id()).await;
      }
      peer
        .reply(&request, accepted_start_response(protocol))
        .await;
      start.wait_for(DEADLINE).await.unwrap().unwrap();
      if let Some(mut op) = boot {
        let registration = peer.frame().await;
        assert_eq!(registration[2], "BootNotification");
        peer.reply(&registration, boot_response()).await;
        wait_operation(&mut op).await.unwrap();
        peer.handle.stop_heartbeat().unwrap().wait().await.unwrap();
      }
      let first =
        check_status_origin(&mut peer, 1, active, Some(start.id())).await;
      let second =
        check_status_origin(&mut peer, target, "Faulted", Some(fault.id()))
          .await;
      assert!(
        first[3]["timestamp"].as_str() <= second[3]["timestamp"].as_str()
      );
      assert!(matches!(
        wait_operation(&mut fault).await.unwrap(),
        OperationOutcome::Acknowledged { message_id, .. }
          if message_id == second[1]
      ));
      if protocol != OcppVersion::V1_6 && target == 1 {
        expect_transition(&mut peer, "AbnormalCondition", "SuspendedEVSE")
          .await;
      }
      if reboot && protocol == OcppVersion::V1_6 {
        let controller = peer.frame().await;
        assert_eq!(controller[3]["connectorId"], 0);
        peer.acknowledge_status(&controller).await;
      }
      peer.expect_heartbeat_next().await;
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn canceling_a_start_preserves_the_surviving_wire_change() {
  use ocppsim::{ConnectorCondition, ConnectorPhase};

  for (protocol, phase, status) in [
    (OcppVersion::V1_6, ConnectorPhase::Occupied, "Charging"),
    (OcppVersion::V1_6, ConnectorPhase::Finishing, "Finishing"),
    (OcppVersion::V2_0_1, ConnectorPhase::Charging, "Occupied"),
    (OcppVersion::V2_1, ConnectorPhase::Charging, "Occupied"),
  ] {
    let settings = SimulatorSettings::builder()
      .protocol(protocol)
      .connectors(2);
    let mut peer = Csms::connect_with(settings, 3).await;
    check_status_origin(&mut peer, 2, "Available", None).await;
    let mut start = peer.handle.start_transaction(1, "driver").unwrap();
    let request = peer.frame().await;
    let stop = (phase == ConnectorPhase::Finishing)
      .then(|| peer.handle.stop_transaction(1, None).unwrap());
    if let Some(op) = &stop {
      peer.wait_queued(op.id()).await;
    }
    let mut fault = peer
      .handle
      .set_connector_condition(2, ConnectorCondition::Faulted)
      .unwrap();
    peer.wait_queued(fault.id()).await;
    // A physical change prevents rollback but preserves the wire status.
    let mut assignment = peer.handle.set_connector_phase(1, phase).unwrap();
    peer.wait_queued(assignment.id()).await;
    peer
      .send(json!([4, request[1], "GenericError", "", {}]))
      .await;
    start.wait_for(DEADLINE).await.unwrap().unwrap_err();
    let origin = if let Some(mut op) = stop {
      assert_eq!(
        wait_operation(&mut op).await.unwrap_err().kind(),
        ErrorKind::Interrupted
      );
      op.id()
    } else {
      start.id()
    };
    check_status_origin(&mut peer, 1, status, Some(origin)).await;
    check_status_origin(&mut peer, 2, "Faulted", Some(fault.id())).await;
    wait_operation(&mut fault).await.unwrap();
    check_status_origin(&mut peer, 1, status, Some(assignment.id())).await;
    wait_operation(&mut assignment).await.unwrap();
    peer.expect_heartbeat_next().await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn a_failed_start_keeps_physical_history_under_an_outage() {
  use ocppsim::{ConnectorCondition, ConnectorPhase};

  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let legacy = protocol == OcppVersion::V1_6;
    for scheduled in [false, true] {
      for physical in [false, true] {
        let mut peer = Csms::connect(protocol, 1).await;
        let mut start = peer.handle.start_transaction(1, "driver").unwrap();
        let request = peer.frame().await;
        if scheduled {
          peer
            .change_availability(
              AvailabilityTarget::Connector,
              "Inoperative",
              "Scheduled",
            )
            .await;
        } else if !legacy {
          suspend_with_profile(&mut peer).await;
        }
        let mut boot = peer.handle.boot().unwrap();
        peer.wait_queued(boot.id()).await;
        if physical {
          let phase = if legacy {
            ConnectorPhase::Occupied
          } else {
            ConnectorPhase::SuspendedEv
          };
          let mut change = peer.handle.set_connector_phase(1, phase).unwrap();
          assert_eq!(
            wait_operation(&mut change).await.unwrap(),
            OperationOutcome::Local
          );
        }
        let fault = if scheduled {
          None
        } else {
          let mut op = peer
            .handle
            .set_connector_condition(1, ConnectorCondition::Faulted)
            .unwrap();
          assert_eq!(
            wait_operation(&mut op).await.unwrap(),
            OperationOutcome::Local
          );
          Some(op.id())
        };
        peer
          .send(json!([4, request[1], "GenericError", "", {}]))
          .await;
        start.wait_for(DEADLINE).await.unwrap().unwrap_err();
        accept_queued_boot(&mut peer, &mut boot).await;
        if physical {
          let initial = if legacy { "Charging" } else { "Occupied" };
          check_status_origin(&mut peer, 1, initial, Some(start.id())).await;
        }
        if let Some(id) = fault {
          check_status_origin(&mut peer, 1, "Faulted", Some(id)).await;
          if !physical {
            check_status_origin(&mut peer, 1, "Faulted", Some(start.id()))
              .await;
          }
        } else {
          check_status_origin(&mut peer, 1, "Unavailable", Some(start.id()))
            .await;
        }
        if legacy {
          check_status_origin(&mut peer, 0, "Available", Some(boot.id())).await;
        }
        peer.expect_heartbeat_next().await;
        peer.finish().await;
      }
    }
  }
}

#[tokio::test]
async fn registration_keeps_the_unplug_and_stop_outcome_distinct() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for accepted in [false, true] {
      let mut peer = Csms::connect(protocol, 1).await;
      let _ = peer.start_local_transaction(protocol).await;
      let status = if protocol == OcppVersion::V1_6 {
        peer.expect_status_report("Charging").await;
        "Available"
      } else {
        peer.expect_status_report("Occupied").await;
        peer
          .change_availability(
            AvailabilityTarget::Connector,
            "Inoperative",
            "Scheduled",
          )
          .await;
        "Unavailable"
      };
      let mut stop = peer.handle.stop_transaction_online(1, None).unwrap();
      let end = peer.frame().await;
      let mut boot = peer.handle.boot().unwrap();
      peer.wait_queued(boot.id()).await;
      let mut unplug = peer
        .handle
        .set_connector_phase(1, ocppsim::ConnectorPhase::Available)
        .unwrap();
      assert_eq!(
        wait_operation(&mut unplug).await.unwrap(),
        OperationOutcome::Local
      );
      if accepted {
        peer.reply(&end, json!({})).await;
        wait_operation(&mut stop).await.unwrap();
      } else {
        peer.send(json!([4, end[1], "GenericError", "", {}])).await;
        wait_operation(&mut stop).await.unwrap_err();
      }
      accept_queued_boot(&mut peer, &mut boot).await;
      let confirmed = accepted && protocol == OcppVersion::V1_6;
      if !accepted && protocol != OcppVersion::V1_6 {
        expect_charging_state(&mut peer, "Idle").await;
      }
      if confirmed {
        check_status_origin(&mut peer, 1, "Finishing", Some(stop.id())).await;
      }
      check_status_origin(&mut peer, 1, status, Some(unplug.id())).await;
      if !confirmed {
        check_status_origin(&mut peer, 1, status, Some(stop.id())).await;
      }
      if protocol == OcppVersion::V1_6 {
        check_status_origin(&mut peer, 0, "Available", Some(boot.id())).await;
      }
      peer.expect_heartbeat_next().await;
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn a_queued_fault_keeps_its_receipt_during_an_earlier_write() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let settings = SimulatorSettings::builder()
      .protocol(protocol)
      .connectors(2);
    let mut peer = Csms::connect_with(settings, 1).await;
    check_status_origin(&mut peer, 2, "Available", None).await;
    let mut start = peer.handle.start_transaction(1, "driver").unwrap();
    let request = peer.frame().await;
    let mut fault = peer
      .handle
      .set_connector_condition(2, ocppsim::ConnectorCondition::Faulted)
      .unwrap();
    peer.wait_queued(fault.id()).await;
    peer
      .reply(&request, accepted_start_response(protocol))
      .await;
    start.wait_for(DEADLINE).await.unwrap().unwrap();
    let earlier = peer.frame().await;
    assert_eq!(earlier[2], "StatusNotification");
    let field = if protocol == OcppVersion::V1_6 {
      "connectorId"
    } else {
      "evseId"
    };
    assert_eq!(earlier[3][field], 1);
    assert_eq!(peer.handle.observations().snapshot().queue_depth, 1);
    let mut disconnect = peer.handle.disconnect().unwrap();
    wait_operation(&mut disconnect).await.unwrap();
    let failure = wait_operation(&mut fault).await.unwrap_err();
    assert_eq!(failure.kind(), ErrorKind::Interrupted);
    assert_eq!(failure.delivery(), Delivery::NotSent);
    peer.finish().await;
  }
}

/// Holds a 1.6 stop response until another connector's fault has queued.
async fn stop_before_fault(
  slots: usize,
) -> (Csms, Operation, Value, Operation) {
  let protocol = OcppVersion::V1_6;
  let settings = SimulatorSettings::builder()
    .protocol(protocol)
    .connectors(2);
  let mut peer = Csms::connect_with(settings, slots).await;
  check_status_origin(&mut peer, 2, "Available", None).await;
  let _ = peer.start_local_transaction(protocol).await;
  peer.expect_status_report("Charging").await;
  let stop = peer.handle.stop_transaction(1, None).unwrap();
  let request = peer.frame().await;
  assert_eq!(request[2], "StopTransaction");
  let fault = peer
    .handle
    .set_connector_condition(2, ocppsim::ConnectorCondition::Faulted)
    .unwrap();
  peer.wait_queued(fault.id()).await;
  (peer, stop, request, fault)
}

/// Checks the original transition, including its position and cause.
async fn expect_stop_then_fault(
  peer: &mut Csms,
  stop: &Operation,
  fault: &mut Operation,
) {
  check_status_origin(peer, 1, "Finishing", Some(stop.id())).await;
  check_status_origin(peer, 2, "Faulted", Some(fault.id())).await;
  wait_operation(fault).await.unwrap();
}

#[tokio::test]
async fn a_failed_stop_reports_rollback_after_the_intervening_fault() {
  let (mut peer, mut stop, request, mut fault) = stop_before_fault(1).await;
  peer
    .send(json!([4, request[1], "GenericError", "", {}]))
    .await;
  wait_operation(&mut stop).await.unwrap_err();
  check_status_origin(&mut peer, 2, "Faulted", Some(fault.id())).await;
  wait_operation(&mut fault).await.unwrap();
  check_status_origin(&mut peer, 1, "Charging", Some(stop.id())).await;
  peer.expect_heartbeat_next().await;
  peer.finish().await;
}

#[tokio::test]
async fn a_repeated_condition_keeps_the_original_stop_and_its_own_receipt() {
  for slots in [1, 2, 8] {
    let (mut peer, mut stop, request, mut fault) =
      stop_before_fault(slots).await;
    let same = (slots > 1).then(|| {
      peer
        .handle
        .set_connector_condition(1, ocppsim::ConnectorCondition::Normal)
        .unwrap()
    });
    if let Some(op) = &same {
      peer.wait_queued(op.id()).await;
    }
    peer.reply(&request, json!({})).await;
    wait_operation(&mut stop).await.unwrap();
    expect_stop_then_fault(&mut peer, &stop, &mut fault).await;
    if let Some(mut op) = same {
      let report =
        check_status_origin(&mut peer, 1, "Finishing", Some(op.id())).await;
      assert!(matches!(
        wait_operation(&mut op).await.unwrap(),
        OperationOutcome::Acknowledged { message_id, .. }
          if message_id == report[1]
      ));
    }
    peer.expect_heartbeat_next().await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn a_stop_retry_cannot_claim_the_original_transition() {
  for slots in [2, 8] {
    let (mut peer, mut stop, request, mut fault) =
      stop_before_fault(slots).await;
    let mut retry = peer.handle.stop_transaction(1, None).unwrap();
    peer.wait_queued(retry.id()).await;
    peer
      .send(json!([4, request[1], "GenericError", "", {}]))
      .await;
    wait_operation(&mut stop).await.unwrap_err();
    expect_stop_then_fault(&mut peer, &stop, &mut fault).await;
    let second = peer.frame().await;
    assert_eq!(second[2], "StopTransaction");
    peer.reply(&second, json!({})).await;
    wait_operation(&mut retry).await.unwrap();
    check_status_origin(&mut peer, 1, "Finishing", Some(retry.id())).await;
    peer.expect_heartbeat_next().await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn an_uncertain_stop_keeps_the_effective_change_before_the_fault() {
  for timeout in [false, true] {
    for slots in [1, 8] {
      let (mut peer, mut stop, request, mut fault) =
        stop_before_fault(slots).await;
      if timeout {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(5)).await;
        let error = wait_operation(&mut stop).await.unwrap_err();
        tokio::time::resume();
        assert_eq!(error.kind(), ErrorKind::Timeout);
        assert_eq!(error.delivery(), Delivery::Uncertain);
      } else {
        peer.reply(&request, Value::Null).await;
        let error = wait_operation(&mut stop).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Protocol);
        assert_eq!(error.delivery(), Delivery::Responded);
      }
      expect_stop_then_fault(&mut peer, &stop, &mut fault).await;
      peer.expect_heartbeat_next().await;
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn a_live_status_waits_for_the_start_outcome() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for accepted in [false, true] {
      let mut peer = Csms::connect(protocol, 2).await;
      let mut hold = peer.handle.heartbeat().unwrap();
      let heartbeat = peer.frame().await;
      let trigger = if protocol == OcppVersion::V1_6 {
        json!({"requestedMessage":"StatusNotification","connectorId":1})
      } else {
        json!({
          "requestedMessage":"StatusNotification",
          "evse":{"id":1,"connectorId":1}
        })
      };
      peer
        .send(json!([2, "live", "TriggerMessage", trigger]))
        .await;
      assert_eq!(peer.frame().await, json!([3,"live",{"status":"Accepted"}]));
      let mut start = peer.handle.start_transaction(1, "driver").unwrap();
      peer.wait_queued(start.id()).await;
      peer.reply_background(&heartbeat).await;
      wait_operation(&mut hold).await.unwrap();

      let request = peer.frame().await;
      let legacy = protocol == OcppVersion::V1_6;
      assert_eq!(
        request[2],
        if legacy {
          "StartTransaction"
        } else {
          "TransactionEvent"
        }
      );
      let expected = if accepted {
        peer
          .reply(&request, accepted_start_response(protocol))
          .await;
        start.wait_for(DEADLINE).await.unwrap().unwrap();
        if legacy { "Charging" } else { "Occupied" }
      } else {
        peer
          .send(json!([4, request[1], "GenericError", "", {}]))
          .await;
        start.wait_for(DEADLINE).await.unwrap().unwrap_err();
        "Available"
      };
      check_status_origin(&mut peer, 1, expected, Some(start.id())).await;
      check_status_origin(&mut peer, 1, expected, None).await;
      peer.expect_heartbeat_next().await;
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn status_triggers_follow_changes_unless_registration_is_pending() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for (slots, pending) in [(1, false), (8, false), (1, true)] {
      let mut peer = Csms::connect(protocol, slots).await;
      let mut boot = peer.handle.boot().unwrap();
      let request = peer.frame().await;
      assert_eq!(request[2], "BootNotification");
      peer
        .change_availability(
          AvailabilityTarget::Connector,
          "Inoperative",
          "Accepted",
        )
        .await;
      if !pending {
        peer
          .change_availability(
            AvailabilityTarget::Connector,
            "Operative",
            "Accepted",
          )
          .await;
      }
      let trigger = if protocol == OcppVersion::V1_6 {
        json!({"requestedMessage":"StatusNotification", "connectorId":1})
      } else {
        json!({"requestedMessage":"StatusNotification",
               "evse":{"id":1, "connectorId":1}})
      };
      peer
        .send(json!([2, "live", "TriggerMessage", trigger]))
        .await;
      assert_eq!(peer.frame().await, json!([3,"live",{"status":"Accepted"}]));
      let registration = if pending {
        // Only the trigger can pass. Sample the state after the request.
        peer
          .change_availability(
            AvailabilityTarget::Connector,
            "Operative",
            "Accepted",
          )
          .await;
        peer
          .reply(
            &request,
            json!({
              "currentTime":NOW, "status":"Pending", "interval":60
            }),
          )
          .await;
        assert_eq!(
          wait_operation(&mut boot).await.unwrap_err().kind(),
          ErrorKind::Rejected
        );
        peer.expect_status_report("Available").await;
        peer
          .send(json!([2, "retry", "TriggerMessage", {
            "requestedMessage":"BootNotification"
          }]))
          .await;
        assert_eq!(peer.response("retry").await["status"], "Accepted");
        peer.call("BootNotification").await
      } else {
        request
      };
      peer.reply(&registration, boot_response()).await;
      if pending {
        peer
          .expect_registration(BootRegistrationStatus::Accepted)
          .await;
      } else {
        wait_operation(&mut boot).await.unwrap();
      }
      peer.handle.stop_heartbeat().unwrap().wait().await.unwrap();
      for expected in ["Unavailable", "Available"] {
        peer.expect_status_report(expected).await;
      }
      if !pending {
        peer.expect_status_report("Available").await;
      }
      if protocol == OcppVersion::V1_6 {
        let controller = peer.frame().await;
        assert_eq!(controller[3]["connectorId"], 0);
        peer.acknowledge_status(&controller).await;
      }
      peer.expect_heartbeat_next().await;
      peer.finish().await;
    }
  }
}

/// Accepts registration without consuming any intervening status reports.
async fn accept_queued_boot(peer: &mut Csms, boot: &mut Operation) {
  let request = peer.frame().await;
  assert_eq!(request[2], "BootNotification");
  peer.reply(&request, boot_response()).await;
  wait_operation(boot).await.unwrap();
  peer.handle.stop_heartbeat().unwrap().wait().await.unwrap();
}

#[tokio::test]
async fn a_failed_start_transition_also_covers_boot() {
  for (protocol, denied) in [
    (OcppVersion::V1_6, true),
    (OcppVersion::V1_6, false),
    (OcppVersion::V2_0_1, false),
    (OcppVersion::V2_1, false),
  ] {
    let mut peer = Csms::connect(protocol, 1).await;
    let mut start = peer.handle.start_transaction(1, "driver").unwrap();
    let request = peer.frame().await;
    // Boot occupies the only slot, so a denial cannot queue a stop.
    let mut boot = peer.handle.boot().unwrap();
    peer.wait_queued(boot.id()).await;
    let (status, error) = if denied {
      peer
        .reply(
          &request,
          json!({"transactionId":42, "idTagInfo":{"status":"Blocked"}}),
        )
        .await;
      ("SuspendedEVSE", ErrorKind::Rejected)
    } else {
      peer
        .send(json!([4, request[1], "GenericError", "", {}]))
        .await;
      ("Available", ErrorKind::Protocol)
    };
    let failure = start.wait_for(DEADLINE).await.unwrap().unwrap_err();
    assert_eq!(failure.kind(), error);
    accept_queued_boot(&mut peer, &mut boot).await;
    check_status_origin(&mut peer, 1, status, Some(start.id())).await;
    if protocol == OcppVersion::V1_6 {
      check_status_origin(&mut peer, 0, "Available", Some(boot.id())).await;
    }
    peer.expect_heartbeat_next().await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn a_stop_rollback_covers_boot_only_if_the_wire_status_changes() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 1).await;
    let _ = peer.start_local_transaction(protocol).await;
    let legacy = protocol == OcppVersion::V1_6;
    let status = if legacy { "Charging" } else { "Occupied" };
    peer.expect_status_report(status).await;
    let mut stop = peer.handle.stop_transaction(1, None).unwrap();
    let request = peer.frame().await;
    let mut boot = peer.handle.boot().unwrap();
    peer.wait_queued(boot.id()).await;
    peer
      .send(json!([4, request[1], "GenericError", "", {}]))
      .await;
    let error = wait_operation(&mut stop).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Protocol);
    accept_queued_boot(&mut peer, &mut boot).await;
    check_status_origin(&mut peer, 1, status, Some(stop.id())).await;
    if legacy {
      check_status_origin(&mut peer, 0, "Available", Some(boot.id())).await;
    } else {
      // Both charging and finishing were already Occupied.
      check_status_origin(&mut peer, 1, status, Some(boot.id())).await;
    }
    peer.expect_heartbeat_next().await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn repeated_occupancy_keeps_stop_and_boot_reports_independent() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let settings = SimulatorSettings::builder()
      .protocol(protocol)
      .connectors(2);
    let mut peer = Csms::connect_with(settings, 1).await;
    let second = peer.frame().await;
    assert_eq!(second[3]["evseId"], 2);
    peer.acknowledge_status(&second).await;
    let _ = peer.start_local_transaction(protocol).await;
    peer.expect_status_report("Occupied").await;
    let mut stop = peer.handle.stop_transaction(1, None).unwrap();
    let ended = peer.frame().await;
    assert_eq!(ended[3]["eventType"], "Ended");
    let mut boot = peer.handle.boot().unwrap();
    peer.wait_queued(boot.id()).await;
    peer
      .send(json!([2,"outage","ChangeAvailability",{
        "evse":{"id":2}, "operationalStatus":"Inoperative"
      }]))
      .await;
    assert_eq!(
      peer.frame().await,
      json!([3,"outage",{"status":"Accepted"}])
    );
    peer.reply(&ended, json!({})).await;
    wait_operation(&mut stop).await.unwrap();
    accept_queued_boot(&mut peer, &mut boot).await;

    // Reusing the acknowledged start's order would jump ahead of EVSE 2.
    let outage = peer.frame().await;
    assert_eq!(outage[3]["evseId"], 2);
    assert_eq!(outage[3]["connectorStatus"], "Unavailable");
    peer.acknowledge_status(&outage).await;
    for origin in [stop.id(), boot.id()] {
      assert_eq!(peer.observed_request(origin).await["evseId"], 1);
      peer.expect_status_report("Occupied").await;
    }
    peer.expect_heartbeat_next().await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn registration_preserves_a_scheduled_outage_followed_by_a_fault() {
  use ocppsim::{ConnectorCondition, ConnectorPhase, ConnectorStatus};

  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 1).await;
    let _ = peer.start_local_transaction(protocol).await;
    peer.expect_status_report("Occupied").await;
    peer
      .change_availability(AvailabilityTarget::Evse, "Inoperative", "Scheduled")
      .await;

    let mut boot = peer.handle.boot().unwrap();
    let request = peer.frame().await;
    assert_eq!(request[2], "BootNotification");
    let mut unplug = peer
      .handle
      .set_connector_phase(1, ConnectorPhase::Available)
      .unwrap();
    assert_eq!(
      wait_operation(&mut unplug).await.unwrap(),
      OperationOutcome::Local
    );
    assert_eq!(
      peer.handle.observations().snapshot().connectors[&1].status,
      ConnectorStatus::Unavailable
    );
    peer
      .reply(
        &request,
        json!({"currentTime":NOW,"status":"Pending","interval":60}),
      )
      .await;
    assert_eq!(
      wait_operation(&mut boot).await.unwrap_err().kind(),
      ErrorKind::Rejected
    );
    let mut fault = peer
      .handle
      .set_connector_condition(1, ConnectorCondition::Faulted)
      .unwrap();
    assert_eq!(
      wait_operation(&mut fault).await.unwrap(),
      OperationOutcome::Local
    );

    // The only slot must still be available for an explicit trigger.
    peer
      .send(json!([2, "retry", "TriggerMessage", {
        "requestedMessage": "BootNotification"
      }]))
      .await;
    assert_eq!(peer.frame().await, json!([3,"retry",{"status":"Accepted"}]));
    let retry = peer.frame().await;
    assert_eq!(retry[2], "BootNotification");
    peer.reply(&retry, boot_response()).await;
    peer
      .expect_registration(BootRegistrationStatus::Accepted)
      .await;
    peer.handle.stop_heartbeat().unwrap().wait().await.unwrap();
    expect_charging_state(&mut peer, "Idle").await;
    assert_eq!(
      peer.observed_request(unplug.id()).await["triggerReason"],
      "EVCommunicationLost"
    );
    expect_transition(&mut peer, "AbnormalCondition", "Idle").await;
    assert_eq!(
      peer.observed_request(fault.id()).await["triggerReason"],
      "AbnormalCondition"
    );
    for (origin, status) in
      [(unplug.id(), "Unavailable"), (fault.id(), "Faulted")]
    {
      assert_eq!(
        peer.observed_request(origin).await["connectorStatus"],
        status
      );
      peer.expect_status_report(status).await;
    }
    peer.expect_heartbeat_next().await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn a_full_queue_preserves_each_accepted_change_and_reversal() {
  const CYCLES: usize = 5;
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for booking in [false, true] {
      let mut peer = Csms::connect(protocol, 1).await;
      let mut hold = peer.handle.heartbeat().unwrap();
      let first = peer.frame().await;
      let mut block = peer.handle.heartbeat().unwrap();
      peer.wait_queued(block.id()).await;
      for _ in 0..CYCLES {
        if booking {
          peer.expect_reservation("Accepted").await;
          peer.cancel_reservation().await;
        } else {
          for state in ["Inoperative", "Operative"] {
            peer
              .change_availability(
                AvailabilityTarget::Connector,
                state,
                "Accepted",
              )
              .await;
          }
        }
      }
      peer
        .change_availability(
          AvailabilityTarget::Connector,
          "Operative",
          "Accepted",
        )
        .await;
      assert_eq!(peer.handle.observations().snapshot().queue_depth, 1);
      peer.reply_background(&first).await;
      wait_operation(&mut hold).await.unwrap();
      let second = peer.frame().await;
      assert_eq!(second[2], "Heartbeat");
      peer.reply_background(&second).await;
      wait_operation(&mut block).await.unwrap();
      for _ in 0..CYCLES {
        peer
          .expect_status_report(if booking {
            "Reserved"
          } else {
            "Unavailable"
          })
          .await;
        peer.expect_status_report("Available").await;
      }
      peer.expect_heartbeat_next().await;
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn a_reversal_supersedes_only_its_deferred_boot_refresh() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let settings = SimulatorSettings::builder()
      .protocol(protocol)
      .connectors(4);
    let mut peer = Csms::connect_with(settings, 1).await;
    // Hold 2 while 3 occupies the only slot and 4 waits for space.
    let second = peer.frame().await;
    let (target, status) = if protocol == OcppVersion::V1_6 {
      ("connectorId", "status")
    } else {
      ("evseId", "connectorStatus")
    };
    assert_eq!(second[3][target], 2);
    for change in ["Inoperative", "Operative"] {
      let request = if protocol == OcppVersion::V1_6 {
        json!({"connectorId":4, "type":change})
      } else {
        json!({"evse":{"id":4}, "operationalStatus":change})
      };
      peer
        .send(json!([2, change, "ChangeAvailability", request]))
        .await;
      assert_eq!(peer.frame().await, json!([3,change,{"status":"Accepted"}]));
    }
    peer.acknowledge_status(&second).await;
    for (id, expected) in
      [(3, "Available"), (4, "Unavailable"), (4, "Available")]
    {
      let report = peer.frame().await;
      assert_eq!(report[3][target], id);
      assert_eq!(report[3][status], expected);
      peer.acknowledge_status(&report).await;
    }
    peer.expect_heartbeat_next().await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn delayed_boot_statuses_keep_the_boot_operation_id() {
  let mut peer = Csms::connect(OcppVersion::V1_6, 1).await;
  let boot = peer.handle.boot().unwrap();
  let (origin, _) = peer
    .exchange(boot, "BootNotification", boot_response())
    .await;
  for connector in [0, 1] {
    let report = peer.call("StatusNotification").await;
    assert_eq!(report[3]["connectorId"], connector);
    peer
      .event(|event| {
        matches!(&event.kind, EventKind::Protocol(message)
        if message.direction == Direction::Outgoing
          && message.message_id.as_deref() == report[1].as_str()
          && message.operation_id == Some(origin))
      })
      .await;
    peer.reply_background(&report).await;
  }
  peer.finish().await;
}

/// Checks local meter requests and CSMS triggers after a possibly final stop.
async fn assert_no_transaction_updates(peer: &mut Csms, protocol: OcppVersion) {
  let mut meter = peer
    .handle
    .send_meter(1, Measurand::EnergyActiveImportRegister)
    .unwrap();
  if protocol == OcppVersion::V1_6 {
    let (_, sample) = peer.exchange(meter, "MeterValues", json!({})).await;
    assert!(sample[3].get("transactionId").is_none());
    peer
      .send(json!([2, "trigger", "TriggerMessage", {
        "requestedMessage":"MeterValues", "connectorId":1
      }]))
      .await;
    assert_eq!(peer.response("trigger").await["status"], "Accepted");
    let sample = peer.call("MeterValues").await;
    assert!(sample[3].get("transactionId").is_none());
    peer.reply(&sample, json!({})).await;
  } else {
    assert_eq!(
      wait_operation(&mut meter).await.unwrap_err().kind(),
      ErrorKind::Unavailable
    );
    peer
      .send(json!([2, "trigger", "TriggerMessage", {
        "requestedMessage":"TransactionEvent"
      }]))
      .await;
    assert_eq!(peer.response("trigger").await["status"], "Rejected");
  }
}

#[tokio::test]
async fn an_uncertain_stop_allows_retry_but_no_later_transaction_updates() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 100).await;
    let _ = peer.start_local_transaction(protocol).await;
    let mut first = peer.handle.stop_transaction(1, None).unwrap();
    let action = if protocol == OcppVersion::V1_6 {
      "StopTransaction"
    } else {
      "TransactionEvent"
    };
    let _ = peer.call(action).await;
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    assert_eq!(
      first.wait().await.unwrap_err().delivery(),
      Delivery::Uncertain
    );

    let mut connect = peer.handle.connect().unwrap();
    peer.socket = Csms::accept(&peer.listener, protocol).await;
    wait_operation(&mut connect).await.unwrap();
    assert_no_transaction_updates(&mut peer, protocol).await;
    let _heartbeat = peer.handle.heartbeat().unwrap();
    peer.call("Heartbeat").await;
    let mut retry = peer.handle.stop_transaction(1, None).unwrap();
    peer.wait_queued(retry.id()).await;
    if protocol != OcppVersion::V1_6 {
      // An uncertain stop permits just one outstanding end retry.
      let mut duplicate = peer.handle.stop_transaction(1, None).unwrap();
      let error = wait_operation(&mut duplicate).await.unwrap_err();
      assert_eq!(error.kind(), ErrorKind::Unavailable);
      assert_eq!(error.delivery(), Delivery::NotSent);
    }
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    assert_eq!(
      retry.wait().await.unwrap_err().delivery(),
      Delivery::NotSent
    );
    assert_eq!(
      peer.handle.observations().snapshot().connectors[&1].status,
      ocppsim::ConnectorStatus::Finishing
    );

    let mut connect = peer.handle.connect().unwrap();
    peer.socket = Csms::accept(&peer.listener, protocol).await;
    wait_operation(&mut connect).await.unwrap();
    peer
      .exchange(
        peer.handle.stop_transaction(1, None).unwrap(),
        action,
        json!({}),
      )
      .await;
    assert!(
      peer.handle.observations().snapshot().connectors[&1]
        .transaction
        .is_none()
    );
    peer.finish().await;
  }
}

#[tokio::test]
async fn remote_stops_keep_their_place_even_when_the_queue_is_full() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 1).await;
    let (_, start) = peer.start_local_transaction(protocol).await;
    let (action, id, report) = if protocol == OcppVersion::V1_6 {
      ("RemoteStopTransaction", json!(42), "StopTransaction")
    } else {
      (
        "RequestStopTransaction",
        start[3]["transactionInfo"]["transactionId"].clone(),
        "TransactionEvent",
      )
    };
    let stop = json!({"transactionId": id});
    let status = peer.call("StatusNotification").await;
    let mut heartbeat = peer.handle.heartbeat().unwrap();
    peer.wait_queued(heartbeat.id()).await;
    peer.send(json!([2, "stop", action, stop])).await;
    assert_eq!(peer.response("stop").await["status"], "Accepted");

    peer.reply_background(&status).await;
    let request = peer.call("Heartbeat").await;
    peer.reply_background(&request).await;
    wait_operation(&mut heartbeat).await.unwrap();
    let ended = peer.call(report).await;
    if protocol == OcppVersion::V1_6 {
      assert_eq!(ended[3]["transactionId"], id);
    } else {
      assert_eq!(ended[3]["eventType"], "Ended");
      assert_eq!(ended[3]["transactionInfo"]["transactionId"], id);
    }
    peer.reply(&ended, json!({})).await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn reconnect_preserves_an_accepted_stop_and_its_original_sample() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for shared in [false, true] {
      let mut peer = Csms::connect(protocol, 1).await;
      let (_, start) = peer.start_local_transaction(protocol).await;
      let (action, id) = if protocol == OcppVersion::V1_6 {
        ("RemoteStopTransaction", json!(42))
      } else {
        (
          "RequestStopTransaction",
          start[3]["transactionInfo"]["transactionId"].clone(),
        )
      };
      let _blocked = peer.call("StatusNotification").await;
      peer.update_energy(120).await;
      let mut queued = if shared {
        peer.handle.stop_transaction(1, None).unwrap()
      } else {
        peer.handle.heartbeat().unwrap()
      };
      peer.wait_queued(queued.id()).await;
      for message in ["stop", "duplicate"] {
        peer
          .send(json!([2, message, action, {"transactionId":id}]))
          .await;
        assert_eq!(peer.response(message).await["status"], "Accepted");
      }
      peer.handle.disconnect().unwrap().wait().await.unwrap();
      assert_eq!(
        queued.wait().await.unwrap_err().delivery(),
        Delivery::NotSent
      );
      let mut offline = peer.handle.stop_transaction(1, None).unwrap();
      let error = offline.wait().await.unwrap_err();
      assert_eq!(error.kind(), ErrorKind::Unavailable);
      assert!(!error.was_applied());
      peer.update_energy(240).await;
      reconnect(&mut peer).await;
      let end = peer.frame().await;
      if protocol == OcppVersion::V1_6 {
        assert_eq!(end[2], "StopTransaction");
        assert_eq!(end[3]["transactionId"], id);
        assert_eq!(end[3]["meterStop"], 120);
        assert_eq!(end[3]["reason"], if shared { "Local" } else { "Remote" });
      } else {
        assert_eq!(end[2], "TransactionEvent");
        assert_eq!(end[3]["eventType"], "Ended");
        assert_eq!(end[3]["transactionInfo"]["transactionId"], id);
        assert_eq!(end[3]["seqNo"], 2);
        assert_eq!(end[3]["transactionInfo"]["chargingState"], "EVConnected");
        assert_eq!(end[3]["offline"], true);
        assert_eq!(end[3]["meterValue"][0]["sampledValue"][0]["value"], 120);
        assert_eq!(
          end[3]["triggerReason"],
          if shared {
            "StopAuthorized"
          } else {
            "RemoteStop"
          }
        );
      }
      peer.reply(&end, json!({})).await;
      let status = if protocol == OcppVersion::V1_6 {
        "Finishing"
      } else {
        "Occupied"
      };
      peer.expect_status_report(status).await;
      assert!(
        peer.handle.observations().snapshot().connectors[&1]
          .transaction
          .is_none()
      );
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn a_retained_disconnect_reports_the_release_before_the_current_status() {
  use ocppsim::ConnectorStatus::{Faulted, Preparing};

  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for accepted in [true, false] {
      for (change, offline) in [
        (None, false),
        (Some(Preparing), false),
        (Some(Preparing), true),
        (Some(Faulted), false),
        (Some(Faulted), true),
      ] {
        let mut peer = Csms::connect(protocol, 4).await;
        let (_, start) = peer.start_local_transaction(protocol).await;
        peer.expect_status_report("Occupied").await;
        let _hold = peer.handle.heartbeat().unwrap();
        assert_eq!(peer.frame().await[2], "Heartbeat");
        let stop = peer
          .handle
          .stop_transaction(1, Some(ocppsim::StopReason::EvDisconnected))
          .unwrap();
        peer.wait_queued(stop.id()).await;
        peer
          .send(json!([2, "stop", "RequestStopTransaction", {
            "transactionId": start[3]["transactionInfo"]["transactionId"]
          }]))
          .await;
        assert_eq!(peer.response("stop").await["status"], "Accepted");

        if let Some(status) = change.filter(|_| !offline) {
          let op = peer.handle.set_connector_status(1, status).unwrap();
          peer.wait_queued(op.id()).await;
        }
        peer.handle.disconnect().unwrap().wait().await.unwrap();
        if let Some(status) = change.filter(|_| offline) {
          let mut op = peer.handle.set_connector_status(1, status).unwrap();
          wait_operation(&mut op).await.unwrap();
        }
        reconnect(&mut peer).await;
        let end = peer.frame().await;
        assert_eq!(end[3]["eventType"], "Ended");
        assert_eq!(end[3]["triggerReason"], "EVCommunicationLost");
        if accepted {
          peer.reply(&end, json!({})).await;
        } else {
          peer.send(json!([4, end[1], "InternalError", "", {}])).await;
        }

        // The end can also release transaction updates on rejection.
        // Check every status, including the last one before the heartbeat.
        let mut frame = peer.frame().await;
        let mut beat = peer.handle.heartbeat().unwrap();
        let mut reports = Vec::new();
        while frame[2] != "Heartbeat" {
          if frame[2] == "StatusNotification" {
            reports.push(frame[3]["connectorStatus"].clone());
          } else {
            assert!(!accepted);
            assert_eq!(frame[2], "TransactionEvent");
            assert_eq!(frame[3]["eventType"], "Updated");
          }
          peer.reply(&frame, json!({})).await;
          frame = peer.frame().await;
        }
        peer.reply_background(&frame).await;
        wait_operation(&mut beat).await.unwrap();
        let mut expected = vec![json!("Available")];
        if let Some(status) = change {
          expected.push(if status == Faulted {
            json!("Faulted")
          } else {
            json!("Occupied")
          });
        }
        assert_eq!(reports, expected, "{protocol:?} {accepted} {offline}");
        peer.handle.disconnect().unwrap().wait().await.unwrap();
        reconnect(&mut peer).await;
        peer.expect_heartbeat_next().await;
        peer.finish().await;
      }
    }
  }
}

#[tokio::test]
async fn rolling_back_an_unwritten_start_discards_its_meter_sample() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 2).await;
    let _hold = peer.handle.heartbeat().unwrap();
    assert_eq!(peer.frame().await[2], "Heartbeat");
    let mut start = peer.handle.start_transaction(1, "driver").unwrap();
    peer.wait_queued(start.id()).await;
    let mut meter = peer
      .handle
      .send_meter(1, Measurand::EnergyActiveImportRegister)
      .unwrap();
    peer.wait_queued(meter.id()).await;
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    let error = start.wait_for(DEADLINE).await.unwrap().unwrap_err();
    assert_eq!(error.delivery(), Delivery::NotSent);
    let error = wait_operation(&mut meter).await.unwrap_err();
    assert_eq!(error.delivery(), Delivery::NotSent);
    let snapshot = peer.handle.observations().snapshot();
    assert!(snapshot.connectors[&1].transaction.is_none());
    assert_eq!(snapshot.retained_calls, 0);
    reconnect(&mut peer).await;
    peer.expect_heartbeat_next().await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn reconnect_keeps_transaction_samples_before_an_accepted_stop() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let legacy = protocol == OcppVersion::V1_6;
    let mut peer = Csms::connect(protocol, if legacy { 1 } else { 2 }).await;
    let (_, start) = peer.start_local_transaction(protocol).await;
    let _held = peer.call("StatusNotification").await;
    peer.update_energy(110).await;
    let mut meter = peer
      .handle
      .send_meter(1, Measurand::EnergyActiveImportRegister)
      .unwrap();
    peer.wait_queued(meter.id()).await;
    let (action, id) = if legacy {
      ("RemoteStopTransaction", json!(42))
    } else {
      peer
        .send(json!([2, "sample", "TriggerMessage", {
          "requestedMessage":"TransactionEvent", "evse":{"id":1}
        }]))
        .await;
      assert_eq!(peer.response("sample").await["status"], "Accepted");
      (
        "RequestStopTransaction",
        start[3]["transactionInfo"]["transactionId"].clone(),
      )
    };
    peer.update_energy(120).await;
    peer
      .send(json!([2, "end", action, {"transactionId":id}]))
      .await;
    assert_eq!(peer.response("end").await["status"], "Accepted");
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    assert_eq!(
      meter.wait().await.unwrap_err().delivery(),
      Delivery::NotSent
    );
    let retained = if legacy { 2 } else { 3 };
    assert_eq!(
      peer.handle.observations().snapshot().retained_calls,
      retained
    );
    peer.update_energy(240).await;
    reconnect(&mut peer).await;

    let sample = peer.frame().await;
    let value = &sample[3]["meterValue"][0]["sampledValue"][0]["value"];
    if legacy {
      assert_eq!(sample[2], "MeterValues");
      assert_eq!(sample[3]["transactionId"], id);
      assert_eq!(value, "110");
    } else {
      assert_eq!(sample[3]["eventType"], "Updated");
      assert_eq!(sample[3]["seqNo"], 2);
      assert_eq!(sample[3]["offline"], true);
      assert_eq!(value, 110);
    }
    // A lost reply must not duplicate the attempted sample or erase
    // its still unwritten successors.
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    assert_eq!(
      peer.handle.observations().snapshot().retained_calls,
      retained - 1
    );
    reconnect(&mut peer).await;
    if !legacy {
      let trigger = peer.frame().await;
      assert_eq!(trigger[3]["triggerReason"], "Trigger");
      assert_eq!(trigger[3]["seqNo"], 3);
      assert_eq!(trigger[3]["offline"], true);
      assert_eq!(trigger[3]["meterValue"][0]["sampledValue"][0]["value"], 120);
      peer.reply(&trigger, json!({})).await;
    }
    let end = peer.frame().await;
    if legacy {
      assert_eq!(end[2], "StopTransaction");
      assert_eq!(end[3]["transactionId"], id);
      assert_eq!(end[3]["meterStop"], 120);
    } else {
      assert_eq!(end[3]["eventType"], "Ended");
      assert_eq!(end[3]["seqNo"], 4);
      assert_eq!(end[3]["offline"], true);
      assert_eq!(end[3]["transactionInfo"]["transactionId"], id);
    }
    peer.reply(&end, json!({})).await;
    peer
      .expect_status_report(if legacy { "Finishing" } else { "Occupied" })
      .await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn remote_authorization_keeps_its_slot_until_the_decision() {
  for decision in ["Accepted", "Blocked"] {
    let mut peer = Csms::connect(OcppVersion::V1_6, 1).await;
    peer
      .send(json!([
        2, "go", "RemoteStartTransaction",
        {"connectorId": 1, "idTag": "driver"}
      ]))
      .await;
    assert_eq!(peer.response("go").await["status"], "Accepted");
    let authorize = peer.call("Authorize").await;
    let mut competing = peer.handle.heartbeat().unwrap();
    let error = wait_operation(&mut competing).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::QueueFull);
    peer
      .reply(&authorize, json!({"idTagInfo": {"status": decision}}))
      .await;
    if decision == "Accepted" {
      let start = peer.call("StartTransaction").await;
      assert_eq!(start[3]["idTag"], "driver");
      peer
        .reply(&start, accepted_start_response(OcppVersion::V1_6))
        .await;
      let status = peer.call("StatusNotification").await;
      peer.reply_background(&status).await;
    } else {
      peer
        .event(|event| {
          matches!(&event.kind, EventKind::Protocol(message)
            if message.direction == Direction::Incoming
              && message.message_id.as_deref() == authorize[1].as_str())
        })
        .await;
    }
    let heartbeat = peer.handle.heartbeat().unwrap();
    peer
      .exchange(heartbeat, "Heartbeat", json!({"currentTime": NOW}))
      .await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn queue_overflow_and_disconnect_preserve_delivery_evidence() {
  let mut peer = Csms::connect(OcppVersion::V1_6, 1).await;
  let mut sent = peer.handle.heartbeat().unwrap();
  let request = peer.call("Heartbeat").await;
  let mut queued = peer.handle.start_transaction(1, "queued-token").unwrap();
  peer.wait_queued(queued.id()).await;
  let mut overflow = peer.handle.authorize("overflow-token").unwrap();
  let error = wait_operation(&mut overflow).await.unwrap_err();
  assert_eq!(error.kind(), ErrorKind::QueueFull);
  assert_eq!(error.delivery(), Delivery::NotSent);
  let mut status = peer
    .handle
    .set_connector_status(1, ocppsim::ConnectorStatus::Faulted)
    .unwrap();
  let error = wait_operation(&mut status).await.unwrap_err();
  assert_eq!(error.kind(), ErrorKind::QueueFull);
  let snapshot = peer.handle.observations().snapshot();
  assert_eq!(snapshot.queue_depth, 1);
  assert_eq!(
    snapshot.connectors[&1].status,
    ocppsim::ConnectorStatus::Charging
  );
  let mut disconnect = peer.handle.disconnect().unwrap();
  assert_eq!(
    wait_operation(&mut disconnect).await.unwrap(),
    OperationOutcome::Local
  );
  for (error, delivery) in [
    (
      wait_operation(&mut sent).await.unwrap_err(),
      Delivery::Uncertain,
    ),
    (
      queued.wait_for(DEADLINE).await.unwrap().unwrap_err(),
      Delivery::NotSent,
    ),
  ] {
    assert_eq!(error.kind(), ErrorKind::Interrupted);
    assert_eq!(error.delivery(), delivery);
  }
  let snapshot = peer.handle.observations().snapshot();
  assert_eq!(snapshot.connection, ConnectionState::Disconnected);
  assert!(snapshot.pending.is_none());
  assert_eq!(snapshot.queue_depth, 0);
  assert!(snapshot.connectors[&1].transaction.is_none());
  assert_eq!(
    snapshot.connectors[&1].status,
    ocppsim::ConnectorStatus::Available
  );
  let mut reconnect = peer.handle.connect().unwrap();
  peer.socket = Csms::accept(&peer.listener, OcppVersion::V1_6).await;
  wait_operation(&mut reconnect).await.unwrap();
  let _ = peer.start_local_transaction(OcppVersion::V1_6).await;
  let history = peer.finish().await;
  assert!(history.iter().any(|event| {
    matches!(&event.kind, EventKind::Protocol(message)
      if message.message_id.as_deref() == request[1].as_str()
        && message.operation_id == Some(sent.id()))
  }));
  assert!(!history.iter().any(|event| {
    matches!(&event.kind, EventKind::Protocol(message)
      if message.operation_id == Some(overflow.id()))
  }));
}

#[tokio::test]
async fn interrupted_meter_receipts_retain_local_application() {
  let mut peer = Csms::connect(OcppVersion::V1_6, 100).await;
  let _pending = peer.handle.heartbeat().unwrap();
  peer.call("Heartbeat").await;
  drop(peer.events);

  let delta =
    MeterUpdate::Adjust(Measurand::EnergyActiveImportRegister, 5.into());
  let mut queued = peer
    .handle
    .send_meter_with_update(1, delta.clone())
    .unwrap();
  let mut authorize = peer.handle.authorize("driver").unwrap();
  // This local command completes after both network requests are queued.
  peer.handle.stop_heartbeat().unwrap().wait().await.unwrap();
  let mut unprocessed = peer.handle.send_meter_with_update(1, delta).unwrap();
  // The current-thread runtime cannot process the second delta before drop.
  drop(peer.simulator);
  for (operation, applied) in [
    (&mut queued, true),
    (&mut authorize, false),
    (&mut unprocessed, false),
  ] {
    let error = wait_operation(operation).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Interrupted);
    assert_eq!(error.delivery(), Delivery::NotSent);
    assert_eq!(error.was_applied(), applied);
    assert_eq!(operation.wait().await.unwrap_err(), error);
  }
  let snapshot = peer.handle.observations().snapshot();
  assert_eq!(
    snapshot.connectors[&1].readings[0].value().as_i64(),
    Some(5)
  );
}

#[tokio::test]
async fn response_timeout_and_peer_loss_leave_remote_effect_uncertain() {
  let mut peer = Csms::connect(OcppVersion::V2_0_1, 100).await;
  let mut operation = peer.handle.start_transaction(1, "driver").unwrap();
  let request = peer.call("TransactionEvent").await;
  assert_eq!(request[3]["eventType"], "Started");
  let uid = request[3]["transactionInfo"]["transactionId"]
    .as_str()
    .unwrap();
  tokio::time::pause();
  assert!(operation.wait_for(Duration::from_millis(5)).await.is_none());
  tokio::time::advance(Duration::from_secs(5)).await;
  let error = operation.wait_for(DEADLINE).await.unwrap().unwrap_err();
  tokio::time::resume();
  assert_eq!(error.kind(), ErrorKind::Timeout);
  assert_eq!(error.delivery(), Delivery::Uncertain);
  assert_eq!(error.message_id(), request[1].as_str());
  assert_eq!(error.transaction_uid(), Some(uid));
  assert_eq!(operation.wait().await.unwrap_err(), error);
  assert!(
    peer.handle.observations().snapshot().connectors[&1]
      .transaction
      .is_none()
  );
  peer
    .event(|event| {
      matches!(&event.kind, EventKind::RequestTimedOut(pending)
        if pending.operation_id == Some(operation.id())
          && pending.message_id == request[1])
    })
    .await;

  let mut disconnected = peer.handle.heartbeat().unwrap();
  let heartbeat = peer.call("Heartbeat").await;
  peer.socket.close(None).await.unwrap();
  let error = wait_operation(&mut disconnected).await.unwrap_err();
  assert_eq!(error.kind(), ErrorKind::Interrupted);
  assert_eq!(error.delivery(), Delivery::Uncertain);
  assert_eq!(error.message_id(), heartbeat[1].as_str());
  assert_eq!(error.transaction_uid(), None);
  assert!(matches!(
    timeout(DEADLINE, peer.socket.next()).await.unwrap(),
    Some(Ok(Message::Close(_)))
  ));
  let history = peer.finish().await;
  assert!(history.iter().any(|event| matches!(
    event.kind,
    EventKind::ConnectionChanged(ConnectionState::Disconnected)
  )));
  assert!(
    !history
      .iter()
      .any(|event| matches!(event.kind, EventKind::RuntimeError(_)))
  );
}

#[tokio::test]
async fn unsolicited_remote_transactions_are_typed_uncorrelated_and_redacted() {
  let mut peer = Csms::connect(OcppVersion::V1_6, 100).await;
  let mut configuration = peer
    .handle
    .set_configuration(ConfigurationKey::AuthorizeRemoteTxRequests, "false")
    .unwrap();
  wait_operation(&mut configuration).await.unwrap();
  peer
    .send(json!([
      2, "remote-start", "RemoteStartTransaction",
      { "connectorId": 1, "idTag": "private-remote-token" }
    ]))
    .await;
  assert_eq!(peer.response("remote-start").await["status"], "Accepted");
  let start = peer.call("StartTransaction").await;
  assert_eq!(start[3]["idTag"], "private-remote-token");
  peer
    .reply(
      &start,
      json!({
        "transactionId": 99, "idTagInfo": { "status": "Accepted" }
      }),
    )
    .await;
  peer
    .event(|event| {
      matches!(&event.kind, EventKind::TransactionChanged {
        connector: 1, transaction: Some(transaction), ..
      } if transaction.csms_id == Some(99))
    })
    .await;
  peer
    .send(json!([
      2, "remote-stop", "RemoteStopTransaction", { "transactionId": 99 }
    ]))
    .await;
  assert_eq!(peer.response("remote-stop").await["status"], "Accepted");
  let stop = peer.call("StopTransaction").await;
  assert_eq!(stop[3]["transactionId"], 99);
  peer.reply(&stop, json!({})).await;
  peer
    .event(|event| {
      matches!(
        event.kind,
        EventKind::TransactionChanged {
          connector: 1,
          transaction: None,
          ..
        }
      )
    })
    .await;
  let password = "0123456789abcdef0123456789abcdef";
  peer
    .send(json!([
      2, "remote-config", "ChangeConfiguration",
      { "key": "AuthorizationKey", "value": password }
    ]))
    .await;
  assert_eq!(peer.response("remote-config").await["status"], "Accepted");
  assert!(
    peer.handle.observations().snapshot().configuration
      [&ConfigurationKey::AuthorizationKey]
      .value
      .is_none()
  );
  let history = peer.finish().await;
  for id in ["remote-start", "remote-stop", "remote-config"] {
    for direction in [Direction::Incoming, Direction::Outgoing] {
      assert!(history.iter().any(|event| {
        matches!(&event.kind, EventKind::Protocol(message)
          if message.message_id.as_deref() == Some(id)
            && message.direction == direction
            && message.operation_id.is_none())
      }));
    }
  }
  assert!(
    history
      .iter()
      .filter_map(|event| match &event.kind {
        EventKind::Protocol(message) if message.kind == MessageKind::Call =>
          Some(message),
        _ => None,
      })
      .all(|message| message.operation_id.is_none())
  );
  let diagnostics = format!("{history:?}");
  assert!(!diagnostics.contains("private-remote-token"));
  assert!(!diagnostics.contains(password));
}

#[tokio::test]
async fn a_pending_start_blocks_only_transaction_triggers_that_include_it() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let settings = SimulatorSettings::builder()
      .protocol(protocol)
      .connectors(2);
    let mut peer = Csms::connect_with(settings, 8).await;
    let (_, first) = peer.start_local_transaction(protocol).await;
    let mut start = peer.handle.start_transaction(2, "second").unwrap();
    let second = peer.call("TransactionEvent").await;
    assert_eq!(second[3]["evse"]["id"], 2);
    for (id, evse, decision, depth) in [
      ("both", None, "Rejected", 0),
      ("starting", Some(2), "Rejected", 0),
      ("active", Some(1), "Accepted", 1),
    ] {
      let mut payload = json!({"requestedMessage": "TransactionEvent"});
      if let Some(target) = evse {
        payload["evse"] = json!({"id": target});
      }
      peer.send(json!([2, id, "TriggerMessage", payload])).await;
      assert_eq!(peer.frame().await, json!([3, id, {"status": decision}]));
      assert_eq!(peer.handle.observations().snapshot().queue_depth, depth);
    }
    peer
      .send(json!([4, second[1], "GenericError", "", {}]))
      .await;
    let error = start.wait_for(DEADLINE).await.unwrap().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Protocol);
    let update = peer.frame().await;
    assert_eq!(update[2], "TransactionEvent");
    assert_eq!(update[3]["evse"]["id"], 1);
    assert_eq!(update[3]["eventType"], "Updated");
    assert_eq!(update[3]["triggerReason"], "Trigger");
    assert_eq!(update[3]["seqNo"], 2);
    assert_eq!(
      update[3]["transactionInfo"]["transactionId"],
      first[3]["transactionInfo"]["transactionId"]
    );
    peer.reply(&update, json!({})).await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn overflowing_start_response_releases_the_queued_heartbeat() {
  let mut peer = Csms::connect(OcppVersion::V1_6, 100).await;
  let mut start = peer.handle.start_transaction(1, "driver").unwrap();
  let request = peer.call("StartTransaction").await;
  let heartbeat = peer.handle.heartbeat().unwrap();
  peer.wait_queued(heartbeat.id()).await;

  let reply = format!(
    r#"[3,{},{{"transactionId":1e400,"idTagInfo":{{"status":"Accepted"}}}}]"#,
    request[1]
  );
  peer.socket.send(Message::text(reply)).await.unwrap();
  let error = start.wait_for(DEADLINE).await.unwrap().unwrap_err();
  assert_eq!(error.kind(), ErrorKind::Protocol);
  assert_eq!(error.delivery(), Delivery::Responded);
  assert_eq!(error.message_id(), request[1].as_str());
  assert!(
    peer.handle.observations().snapshot().connectors[&1]
      .transaction
      .is_none()
  );
  peer
    .exchange(heartbeat, "Heartbeat", json!({"currentTime": NOW}))
    .await;
  peer.finish().await;
}

#[tokio::test]
async fn invalid_start_responses_roll_back_unsent_transaction_requests() {
  let accepted = json!({"status": "Accepted"});
  let extra_field = json!({"idTokenInfo": accepted, "invalid": true});
  for (protocol, strict, response) in [
    (
      OcppVersion::V1_6,
      false,
      json!({
        "transactionId": 123, "idTagInfo": accepted, "invalid": true
      }),
    ),
    (
      OcppVersion::V1_6,
      false,
      json!({"transactionId": u64::MAX, "idTagInfo": accepted}),
    ),
    (OcppVersion::V2_0_1, false, extra_field.clone()),
    (OcppVersion::V2_1, false, extra_field),
    (OcppVersion::V2_0_1, false, json!({})),
    (OcppVersion::V2_0_1, true, json!({})),
    (OcppVersion::V2_1, false, json!({})),
    (OcppVersion::V2_1, true, json!({})),
  ] {
    let settings = SimulatorSettings::builder()
      .protocol(protocol)
      .strict(strict);
    let mut peer = Csms::connect_with(settings, 100).await;
    let mut start = peer.handle.start_transaction(1, "token").unwrap();
    let (action, status_field) = if protocol == OcppVersion::V1_6 {
      ("StartTransaction", "status")
    } else {
      ("TransactionEvent", "connectorStatus")
    };
    let request = peer.call(action).await;
    let mut dependents = [
      peer
        .handle
        .send_meter(1, Measurand::EnergyActiveImportRegister)
        .unwrap(),
      peer.handle.stop_transaction(1, None).unwrap(),
    ];
    let heartbeat = peer.handle.heartbeat().unwrap();
    peer.wait_queued(heartbeat.id()).await;

    peer.reply(&request, response).await;
    for operation in &mut dependents {
      let error = wait_operation(operation).await.unwrap_err();
      assert_eq!(error.kind(), ErrorKind::Interrupted);
      assert_eq!(error.delivery(), Delivery::NotSent);
    }
    assert!(
      peer.handle.observations().snapshot().connectors[&1]
        .transaction
        .is_none()
    );
    let error = start.wait_for(DEADLINE).await.unwrap().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Protocol);
    assert_eq!(error.delivery(), Delivery::Responded);
    assert_eq!(error.message_id(), request[1].as_str());
    assert_eq!(
      error.transaction_uid(),
      request[3]["transactionInfo"]["transactionId"].as_str()
    );
    if strict && protocol == OcppVersion::V2_1 {
      let correction = peer.frame().await;
      assert_eq!(correction[0], 5);
      assert_eq!(correction[1], request[1]);
      assert_eq!(correction[2], "FormatViolation");
    }

    peer
      .exchange(heartbeat, "Heartbeat", json!({"currentTime": NOW}))
      .await;
    let status = peer.call("StatusNotification").await;
    assert_eq!(status[3][status_field], "Available");
    peer.reply(&status, json!({})).await;
    let history = peer.finish().await;
    assert!(history.iter().any(|event| {
      matches!(&event.kind, EventKind::Protocol(message)
        if message.message_id.as_deref() == status[1].as_str()
          && message.operation_id == Some(start.id()))
    }));
    assert!(!history.iter().any(|event| {
      matches!(&event.kind, EventKind::Protocol(message)
        if dependents.iter().any(|op| message.operation_id == Some(op.id())))
    }));
  }
}

#[tokio::test]
async fn remote_start_correlates_the_next_unsent_start() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 100).await;
    let mut hold = peer.handle.heartbeat().unwrap();
    let heartbeat = peer.call("Heartbeat").await;
    let mut start = peer.handle.start_transaction(1, "driver").unwrap();
    peer.wait_queued(start.id()).await;
    let response = accept_remote_start(&mut peer, 12).await;
    // Another request must not overwrite the accepted start on the wire.
    peer
      .send(json!([2, "another", "RequestStartTransaction", {
        "evseId": 1, "remoteStartId": 13,
        "idToken": {"idToken": "another-token", "type": "Central"}
      }]))
      .await;
    assert_eq!(peer.response("another").await["status"], "Rejected");
    peer.reply(&heartbeat, json!({"currentTime": NOW})).await;
    wait_operation(&mut hold).await.unwrap();

    let started = peer.call("TransactionEvent").await;
    let id = response["transactionId"].as_str().unwrap();
    assert_remote_start(&started, id, 12);
    assert!(started[3].get("offline").is_none());
    peer
      .reply(&started, accepted_start_response(protocol))
      .await;
    let receipt = start.wait_for(DEADLINE).await.unwrap().unwrap();
    assert_eq!(receipt.transaction.remote_start_id, Some(12));
    assert!(receipt.transaction.authorization_accepted);
    assert_eq!(receipt.message_id.as_deref(), started[1].as_str());
    let (_, end) = peer
      .exchange(
        peer.handle.stop_transaction_online(1, None).unwrap(),
        "TransactionEvent",
        json!({}),
      )
      .await;
    assert_eq!(end[3]["eventType"], "Ended");
    assert_eq!(end[3]["seqNo"], 2);
    assert!(end[3]["transactionInfo"].get("remoteStartId").is_none());
    let history = peer.finish().await;
    assert_correlated(&history, start.id(), &started, true);
  }
}

/// Accepts a remote start while an earlier call holds the writer.
async fn accept_remote_start(peer: &mut Csms, remote_id: i64) -> Value {
  peer
    .send(json!([2, "remote", "RequestStartTransaction", {
      "evseId": 1, "remoteStartId": remote_id,
      "idToken": {"idToken": "remote-token", "type": "ISO14443"}
    }]))
    .await;
  let response = peer.response("remote").await;
  assert_eq!(response["status"], "Accepted");
  response
}

/// Checks the first event against the accepted request and transaction.
fn assert_remote_start(frame: &Value, id: &str, remote_id: i64) {
  assert_eq!(frame[2], "TransactionEvent");
  let event = &frame[3];
  assert_eq!(event["eventType"], "Started");
  assert_eq!(event["seqNo"], 1);
  assert_eq!(event["triggerReason"], "RemoteStart");
  assert_eq!(event["transactionInfo"]["transactionId"], id);
  assert_eq!(event["transactionInfo"]["remoteStartId"], remote_id);
  assert_eq!(event["idToken"]["idToken"], "remote-token");
  assert_eq!(event["idToken"]["type"], "ISO14443");
}

#[tokio::test]
async fn accepted_remote_start_keeps_the_adopted_start_and_its_samples() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 3).await;
    let _hold = peer.handle.heartbeat().unwrap();
    assert_eq!(peer.frame().await[2], "Heartbeat");
    peer.update_energy(100).await;
    let mut start = peer.handle.start_transaction(1, "driver").unwrap();
    peer.wait_queued(start.id()).await;
    peer.update_energy(200).await;
    let mut meter = peer
      .handle
      .send_meter(1, Measurand::EnergyActiveImportRegister)
      .unwrap();
    peer.wait_queued(meter.id()).await;
    let response = accept_remote_start(&mut peer, 12).await;
    let id = response["transactionId"].as_str().unwrap();

    // Accepting the start does not commit an independent local stop.
    let mut stop = peer.handle.stop_transaction(1, None).unwrap();
    peer.wait_queued(stop.id()).await;
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    let error = start.wait_for(DEADLINE).await.unwrap().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Interrupted);
    assert_eq!(error.delivery(), Delivery::NotSent);
    for operation in [&mut meter, &mut stop] {
      let error = wait_operation(operation).await.unwrap_err();
      assert_eq!(error.delivery(), Delivery::NotSent);
    }
    let snapshot = peer.handle.observations().snapshot();
    assert_eq!(snapshot.retained_calls, 2);
    let tx = snapshot.connectors[&1].transaction.as_ref().unwrap();
    assert_eq!(tx.transaction_uid.as_deref(), Some(id));
    assert_eq!(tx.remote_start_id, Some(12));
    assert!(!tx.authorization_accepted);
    peer.update_energy(300).await;
    reconnect(&mut peer).await;

    let first = peer.frame().await;
    assert_remote_start(&first, id, 12);
    assert_eq!(first[3]["offline"], true);
    assert_eq!(first[3]["meterValue"][0]["sampledValue"][0]["value"], 100);
    assert_eq!(peer.observed_request(start.id()).await["seqNo"], 1);
    peer.reply(&first, accepted_start_response(protocol)).await;
    let sample = peer.call("TransactionEvent").await;
    assert_eq!(sample[3]["eventType"], "Updated");
    assert_eq!(sample[3]["offline"], true);
    assert_eq!(sample[3]["seqNo"], 2);
    assert_eq!(sample[3]["transactionInfo"]["transactionId"], id);
    assert!(sample[3]["transactionInfo"].get("remoteStartId").is_none());
    assert_eq!(sample[3]["meterValue"][0]["sampledValue"][0]["value"], 200);
    peer.reply(&sample, json!({})).await;
    peer.expect_status_report("Occupied").await;
    peer.expect_heartbeat_next().await;
    let snapshot = peer.handle.observations().snapshot();
    let tx = snapshot.connectors[&1].transaction.as_ref().unwrap();
    assert!(tx.authorization_accepted);
    peer.finish().await;
  }
}

#[tokio::test]
async fn accepted_remote_start_survives_registration_and_offline_completion() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for strict in [false, true] {
      for status in [Some("Accepted"), Some("Blocked"), None] {
        check_completed_remote_start(protocol, strict, status).await;
      }
    }
  }
}

/// Checks that validating a late start reply preserves the completed history.
async fn check_completed_remote_start(
  protocol: OcppVersion,
  strict: bool,
  status: Option<&str>,
) {
  let settings = SimulatorSettings::builder()
    .protocol(protocol)
    .strict(strict);
  let mut peer = Csms::connect_with(settings, 3).await;
  let _hold = peer.handle.heartbeat().unwrap();
  assert_eq!(peer.frame().await[2], "Heartbeat");
  accept_remote_start(&mut peer, 0).await;
  let snapshot = peer.handle.observations().snapshot();
  let tx = snapshot.connectors[&1].transaction.as_ref().unwrap();
  let id = tx.transaction_uid.as_deref().unwrap();
  let boot = peer.handle.boot().unwrap();
  peer.wait_queued(boot.id()).await;
  peer.handle.disconnect().unwrap().wait().await.unwrap();
  assert_eq!(peer.handle.observations().snapshot().retained_calls, 1);
  reconnect(&mut peer).await;
  let request = peer.frame().await;
  peer.defer_registration(&request).await;
  // A trigger would depend on a start that can still fail.
  peer
    .send(json!([2, "live", "TriggerMessage", {
      "requestedMessage": "TransactionEvent", "evse": {"id": 1}
    }]))
    .await;
  assert_eq!(peer.response("live").await["status"], "Rejected");
  peer.handle.disconnect().unwrap().wait().await.unwrap();
  peer.update_energy(100).await;
  let mut pause = peer
    .handle
    .set_connector_phase(1, ocppsim::ConnectorPhase::SuspendedEv)
    .unwrap();
  assert_eq!(
    wait_operation(&mut pause).await.unwrap(),
    OperationOutcome::Local
  );
  peer.update_energy(200).await;
  let mut stop = peer.handle.stop_transaction(1, None).unwrap();
  assert_eq!(stop.wait().await.unwrap(), OperationOutcome::Local);
  let completed = peer.handle.observations().snapshot();
  assert!(completed.connectors[&1].transaction.is_none());
  assert_eq!(completed.retained_calls, 3);
  reconnect(&mut peer).await;
  peer
    .send(json!([2, "retry", "TriggerMessage", {
      "requestedMessage": "BootNotification"
    }]))
    .await;
  assert_eq!(peer.response("retry").await["status"], "Accepted");
  let retry = peer.frame().await;
  assert_eq!(retry[2], "BootNotification");
  peer.reply(&retry, boot_response()).await;
  let first = peer.call("TransactionEvent").await;
  assert_remote_start(&first, id, 0);
  assert_eq!(first[3]["offline"], true);
  let response = match status {
    Some(status) => json!({"idTokenInfo": {"status": status}}),
    None => json!({}),
  };
  peer.reply(&first, response).await;
  if status.is_none() && strict && protocol == OcppVersion::V2_1 {
    let correction = peer.frame().await;
    assert_eq!(correction[0], 5);
    assert_eq!(correction[1], first[1]);
    assert_eq!(correction[2], "FormatViolation");
  }

  // E05.FR.10 applies only while the transaction is ongoing.
  let update = expect_charging_state(&mut peer, "SuspendedEV").await;
  assert_eq!(update[3]["seqNo"], 2);
  assert_eq!(update[3]["offline"], true);
  assert_eq!(update[3]["transactionInfo"]["transactionId"], id);
  assert_eq!(update[3]["meterValue"][0]["sampledValue"][0]["value"], 100);
  let end = peer.call("TransactionEvent").await;
  assert_eq!(end[3]["eventType"], "Ended");
  assert_eq!(end[3]["seqNo"], 3);
  assert_eq!(end[3]["offline"], true);
  assert_eq!(end[3]["triggerReason"], "StopAuthorized");
  assert_eq!(end[3]["transactionInfo"]["stoppedReason"], "Local");
  assert_eq!(end[3]["meterValue"][0]["sampledValue"][0]["value"], 200);
  assert_eq!(end[3]["transactionInfo"]["transactionId"], id);
  assert!(end[3]["transactionInfo"].get("remoteStartId").is_none());
  peer.reply(&end, json!({})).await;
  // Drain through a fresh request so a second end cannot go unnoticed.
  peer
    .exchange(
      peer.handle.heartbeat().unwrap(),
      "Heartbeat",
      json!({"currentTime": NOW}),
    )
    .await;
  let replayed = peer.handle.observations().snapshot();
  assert!(replayed.connectors[&1].transaction.is_none());
  assert_eq!(replayed.retained_calls, 0);
  let history = peer.finish().await;
  assert_eq!(
    validation_failures(&history, &first),
    usize::from(status.is_none())
  );
}

#[tokio::test]
async fn accepted_remote_start_cannot_hide_a_later_status_on_reconnect() {
  use ocppsim::ConnectorStatus::{Available, Faulted};

  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for (status, expected) in [(Available, "Available"), (Faulted, "Faulted")] {
      let mut peer = Csms::connect(protocol, 3).await;
      let _hold = peer.handle.heartbeat().unwrap();
      assert_eq!(peer.frame().await[2], "Heartbeat");
      accept_remote_start(&mut peer, 12).await;
      peer.handle.disconnect().unwrap().wait().await.unwrap();
      let mut change = peer.handle.set_connector_status(1, status).unwrap();
      wait_operation(&mut change).await.unwrap();
      reconnect(&mut peer).await;
      let first = peer.frame().await;
      assert_eq!(first[3]["eventType"], "Started");
      peer.reply(&first, accepted_start_response(protocol)).await;
      let update = peer.frame().await;
      assert_eq!(update[3]["eventType"], "Updated");
      assert_eq!(update[3]["seqNo"], 2);
      assert_eq!(update[3]["offline"], true);
      peer.reply(&update, json!({})).await;
      peer.expect_status_report("Occupied").await;
      peer.expect_status_report(expected).await;
      peer.expect_heartbeat_next().await;
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn reconnect_preserves_only_unattempted_remote_start_updates() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 1).await;
    let mut start = peer.handle.start_transaction(1, "driver").unwrap();
    let started = peer.call("TransactionEvent").await;
    peer
      .send(json!([2, "remote", "RequestStartTransaction", {
        "evseId":1, "remoteStartId":12,
        "idToken":{"idToken":"remote-token", "type":"Central"}
      }]))
      .await;
    let tx = &started[3]["transactionInfo"]["transactionId"];
    assert_eq!(peer.response("remote").await["transactionId"], *tx);
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    assert_eq!(
      start.wait().await.unwrap_err().delivery(),
      Delivery::Uncertain
    );

    // The remote update was queued behind the local start.
    let mut connect = peer.handle.connect().unwrap();
    peer.socket = Csms::accept(&peer.listener, protocol).await;
    wait_operation(&mut connect).await.unwrap();
    let update = peer.call("TransactionEvent").await;
    assert_eq!(update[3]["seqNo"], 2);
    assert_eq!(update[3]["triggerReason"], "RemoteStart");
    assert_eq!(update[3]["transactionInfo"]["transactionId"], *tx);
    assert_eq!(update[3]["transactionInfo"]["remoteStartId"], 12);
    assert_eq!(update[3]["idToken"]["idToken"], "remote-token");

    // Losing the response to an attempted update must not repeat it.
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    let mut connect = peer.handle.connect().unwrap();
    peer.socket = Csms::accept(&peer.listener, protocol).await;
    wait_operation(&mut connect).await.unwrap();
    peer
      .send(json!([2, "trigger", "TriggerMessage", {
        "requestedMessage":"TransactionEvent"
      }]))
      .await;
    assert_eq!(peer.response("trigger").await["status"], "Accepted");
    let next = peer.call("TransactionEvent").await;
    assert_eq!(next[3]["seqNo"], 3);
    assert_eq!(next[3]["triggerReason"], "Trigger");
    assert!(next[3]["transactionInfo"].get("remoteStartId").is_none());
    peer.reply(&next, json!({})).await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn pending_registration_keeps_remote_start_ahead_of_triggers() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let settings = SimulatorSettings::builder()
      .protocol(protocol)
      .connectors(2);
    let mut peer = Csms::connect_with(settings, 100).await;
    // EVSE 1 has already reported its remote start. Its ID stays on
    // the transaction, but subsequent triggers are free to pass.
    peer
      .send(json!([2, "earlier", "RequestStartTransaction", {
        "evseId": 1, "remoteStartId": 11,
        "idToken": {"idToken": "earlier", "type": "Central"}
      }]))
      .await;
    assert_eq!(peer.response("earlier").await["status"], "Accepted");
    let earlier = peer.call("TransactionEvent").await;
    assert_eq!(earlier[3]["transactionInfo"]["remoteStartId"], 11);
    peer
      .reply(&earlier, accepted_start_response(protocol))
      .await;

    let mut start = peer.handle.start_transaction(2, "driver").unwrap();
    let started = peer.call("TransactionEvent").await;
    peer
      .send(json!([2, "remote", "RequestStartTransaction", {
        "evseId":2, "remoteStartId":12,
        "idToken":{"idToken":"remote-token", "type":"Central"}
      }]))
      .await;
    assert_eq!(peer.response("remote").await["status"], "Accepted");
    let mut boot = peer.handle.boot().unwrap();
    peer.wait_queued(boot.id()).await;
    peer
      .reply(&started, accepted_start_response(protocol))
      .await;
    start.wait_for(DEADLINE).await.unwrap().unwrap();
    let request = peer.call("BootNotification").await;
    peer
      .reply(
        &request,
        json!({
          "currentTime":NOW, "interval":60, "status":"Pending"
        }),
      )
      .await;
    assert_eq!(
      wait_operation(&mut boot)
        .await
        .unwrap_err()
        .rejection_status(),
      Some(RejectionStatus::Pending)
    );

    // In both batches, only EVSE 1 can pass the queued remote start.
    for (id, seq) in [("first", 2), ("second", 3)] {
      peer
        .send(json!([2, id, "TriggerMessage", {
          "requestedMessage":"TransactionEvent"
        }]))
        .await;
      assert_eq!(peer.response(id).await["status"], "Accepted");
      let trigger = peer.frame().await;
      assert_eq!(trigger[2], "TransactionEvent");
      assert_eq!(trigger[3]["evse"]["id"], 1);
      assert_eq!(trigger[3]["seqNo"], seq);
      assert_eq!(trigger[3]["triggerReason"], "Trigger");
      peer.reply(&trigger, json!({})).await;
    }
    peer
      .send(json!([2, "heartbeat", "TriggerMessage", {
        "requestedMessage":"Heartbeat"
      }]))
      .await;
    assert_eq!(peer.response("heartbeat").await["status"], "Accepted");
    let heartbeat = peer.call("Heartbeat").await;
    peer.reply_background(&heartbeat).await;
    peer
      .send(json!([2, "retry", "TriggerMessage", {
        "requestedMessage":"BootNotification"
      }]))
      .await;
    assert_eq!(peer.response("retry").await["status"], "Accepted");
    let retry = peer.call("BootNotification").await;
    peer.reply(&retry, boot_response()).await;

    let remote = peer.call("TransactionEvent").await;
    assert_eq!(remote[3]["evse"]["id"], 2);
    assert_eq!(remote[3]["seqNo"], 2);
    assert_eq!(remote[3]["triggerReason"], "RemoteStart");
    assert_eq!(remote[3]["transactionInfo"]["remoteStartId"], 12);
    peer.reply(&remote, accepted_start_response(protocol)).await;
    for seq in [3, 4] {
      let trigger = peer.call("TransactionEvent").await;
      assert_eq!(trigger[3]["evse"]["id"], 2);
      assert_eq!(trigger[3]["seqNo"], seq);
      assert_eq!(trigger[3]["triggerReason"], "Trigger");
      peer.reply(&trigger, json!({})).await;
    }
    peer.finish().await;
  }
}

#[tokio::test]
async fn remote_start_updates_also_require_token_info() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 100).await;
    let mut start = peer.handle.start_transaction(1, "driver").unwrap();
    let started = peer.call("TransactionEvent").await;
    let meter = peer
      .handle
      .send_meter(1, Measurand::EnergyActiveImportRegister)
      .unwrap();
    peer.wait_queued(meter.id()).await;
    // A remote start during authorization supplies a token in an update.
    peer
      .send(json!([2, "remote", "RequestStartTransaction", {
        "evseId": 1, "remoteStartId": 12,
        "idToken": {"idToken": "remote-token", "type": "Central"}
      }]))
      .await;
    assert_eq!(peer.response("remote").await["status"], "Accepted");
    peer
      .reply(&started, accepted_start_response(protocol))
      .await;
    let receipt = start.wait_for(DEADLINE).await.unwrap().unwrap();
    assert!(!receipt.transaction.authorization_accepted);
    let update = peer.call("TransactionEvent").await;
    assert_eq!(update[3]["eventType"], "Updated");
    assert_eq!(update[3]["seqNo"], 3);
    assert_eq!(update[3]["triggerReason"], "RemoteStart");
    assert_eq!(update[3]["transactionInfo"]["remoteStartId"], 12);
    assert_eq!(update[3]["idToken"]["idToken"], "remote-token");
    peer.reply(&update, json!({})).await;
    peer
      .event(|event| {
        matches!(&event.kind, EventKind::ValidationFailed { message_id, .. }
          if message_id == update[1].as_str().unwrap())
      })
      .await;
    let (id, sample) =
      peer.exchange(meter, "TransactionEvent", json!({})).await;
    assert_eq!(sample[3]["triggerReason"], "MeterValuePeriodic");
    assert_eq!(sample[3]["seqNo"], 2);
    let snapshot = peer.handle.observations().snapshot();
    let tx = snapshot.connectors[&1].transaction.as_ref().unwrap();
    assert!(!tx.authorization_accepted);
    let history = peer.finish().await;
    assert_correlated(&history, id, &sample, false);
  }
}

#[tokio::test]
async fn queued_samples_cannot_replay_a_replaced_remote_start_id() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 10).await;
    let request = |token: &str, id: i64| {
      json!([2, token, "RequestStartTransaction", {
        "evseId":1, "remoteStartId":id,
        "idToken":{"idToken":token, "type":"Central"}
      }])
    };
    peer.send(request("first", 11)).await;
    assert_eq!(peer.response("first").await["status"], "Accepted");
    let first = peer.call("TransactionEvent").await;
    let tx = &first[3]["transactionInfo"]["transactionId"];
    assert_eq!(first[3]["transactionInfo"]["remoteStartId"], 11);

    // The second start must pass both samples without changing their data.
    let mut samples = Vec::new();
    for wh in [10, 20] {
      let update = MeterUpdate::Set(MeterReading::energy(wh));
      let meter = peer.handle.send_meter_with_update(1, update).unwrap();
      peer.wait_queued(meter.id()).await;
      samples.push(meter);
    }
    peer.send(request("second", 12)).await;
    assert_eq!(peer.response("second").await["transactionId"], *tx);
    peer.reply(&first, accepted_start_response(protocol)).await;
    let second = peer.call("TransactionEvent").await;
    assert_eq!(second[3]["seqNo"], 4);
    assert_eq!(second[3]["triggerReason"], "RemoteStart");
    assert_eq!(second[3]["transactionInfo"]["transactionId"], *tx);
    assert_eq!(second[3]["transactionInfo"]["remoteStartId"], 12);
    assert_eq!(second[3]["idToken"]["idToken"], "second");
    peer.reply(&second, accepted_start_response(protocol)).await;

    for (meter, (seq, wh)) in samples.into_iter().zip([(2, 10), (3, 20)]) {
      let (_, frame) =
        peer.exchange(meter, "TransactionEvent", json!({})).await;
      let event = &frame[3];
      assert_eq!(event["seqNo"], seq);
      assert_eq!(event["triggerReason"], "MeterValuePeriodic");
      assert_eq!(event["meterValue"][0]["sampledValue"][0]["value"], wh);
      assert_eq!(event["transactionInfo"]["transactionId"], *tx);
      assert!(event["transactionInfo"].get("remoteStartId").is_none());
      assert!(event.get("idToken").is_none());
    }
    let snapshot = peer.handle.observations().snapshot();
    let transaction = snapshot.connectors[&1].transaction.as_ref().unwrap();
    assert_eq!(transaction.remote_start_id, Some(12));
    assert!(transaction.authorization_accepted);
    peer.finish().await;
  }
}

#[tokio::test]
async fn only_the_current_token_can_authorize_a_remote_start() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 10).await;
    // Reuse the remote ID so it cannot stand in for the credential.
    let request = |token: &str| {
      json!([2, token, "RequestStartTransaction", {
        "evseId": 1, "remoteStartId": 12,
        "idToken": {"idToken": token, "type": "Central"}
      }])
    };
    peer.send(request("first")).await;
    assert_eq!(peer.response("first").await["status"], "Accepted");
    let first = peer.call("TransactionEvent").await;
    peer.send(request("second")).await;
    assert_eq!(peer.response("second").await["status"], "Accepted");
    // The first write does not release the queued replacement.
    peer.send(request("duplicate")).await;
    assert_eq!(peer.response("duplicate").await["status"], "Rejected");
    peer.reply(&first, accepted_start_response(protocol)).await;
    let second = peer.call("TransactionEvent").await;
    assert_eq!(second[3]["idToken"]["idToken"], "second");
    let snapshot = peer.handle.observations().snapshot();
    let tx = snapshot.connectors[&1].transaction.as_ref().unwrap();
    assert!(!tx.authorization_accepted);
    peer
      .send(json!([4, second[1], "GenericError", "", {}]))
      .await;

    // A later sample belongs to the same session but supplied no credential.
    let meter = peer
      .handle
      .send_meter(1, Measurand::EnergyActiveImportRegister)
      .unwrap();
    let (_, sample) = peer
      .exchange(meter, "TransactionEvent", accepted_start_response(protocol))
      .await;
    assert!(sample[3].get("idToken").is_none());
    let snapshot = peer.handle.observations().snapshot();
    let tx = snapshot.connectors[&1].transaction.as_ref().unwrap();
    assert!(!tx.authorization_accepted);

    peer.send(request("retry")).await;
    assert_eq!(peer.response("retry").await["status"], "Accepted");
    let retry = peer.call("TransactionEvent").await;
    assert_eq!(retry[3]["idToken"]["idToken"], "retry");
    peer.reply(&retry, accepted_start_response(protocol)).await;
    peer.send(request("another")).await;
    assert_eq!(peer.response("another").await["status"], "Rejected");
    let snapshot = peer.handle.observations().snapshot();
    let tx = snapshot.connectors[&1].transaction.as_ref().unwrap();
    assert!(tx.authorization_accepted);
    peer.finish().await;
  }
}

#[tokio::test]
async fn overflowing_results_preserve_observations_before_rejection() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 10).await;
    let unsolicited = r#"[3,"unsolicited",{"n":1e400}]"#;
    peer.socket.send(Message::text(unsolicited)).await.unwrap();
    let mut boot = peer.handle.boot().unwrap();
    let request = peer.call("BootNotification").await;
    let id = request[1].as_str().unwrap();
    let invalid = r#"[3,"bad",[1e400]]"#;
    for frame in [r#"[3,"other",{"n":1e400}]"#, invalid] {
      peer.socket.send(Message::text(frame)).await.unwrap();
    }
    peer.expect_protocol_error().await;
    let reply = format!(
      r#"[3,"{id}",{{
        "interval":1e400,"status":"Accepted","currentTime":"{NOW}"
      }}]"#
    );
    peer.socket.send(Message::text(reply)).await.unwrap();
    let error = wait_operation(&mut boot).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Protocol);
    assert_eq!(error.delivery(), Delivery::Responded);
    assert_eq!(error.message_id(), Some(id));

    let history = peer.finish().await;
    let mut seen = Vec::new();
    let mut malformed = Vec::new();
    for event in &history {
      match &event.kind {
        EventKind::Protocol(message)
          if message.direction == Direction::Incoming
            && message.kind == MessageKind::CallResult =>
        {
          match message.message_id.as_deref() {
            Some("unsolicited" | "other") => {
              assert!(message.action.is_none());
              assert!(message.operation_id.is_none());
            }
            Some("bad") => panic!("array payload is not a result object"),
            Some(value) if value == id => {
              assert_eq!(message.action.as_deref(), Some("BootNotification"));
              assert_eq!(message.operation_id, Some(boot.id()));
              if serde_json::from_str::<Value>("1e400").is_err() {
                assert!(message.payload.is_none());
              }
            }
            _ => continue,
          }
          seen.push(message.message_id.as_deref().unwrap());
        }
        EventKind::MalformedFrame { bytes, .. } => malformed.push(*bytes),
        EventKind::ValidationFailed { message_id, .. } if message_id == id => {
          seen.push("rejected");
        }
        _ => {}
      }
    }
    assert_eq!(seen, ["unsolicited", "other", id, "rejected"]);
    assert_eq!(malformed, [invalid.len()]);
  }
}

#[tokio::test]
async fn overflowing_numbers_keep_request_and_response_ids_independent() {
  let settings = SimulatorSettings::builder()
    .protocol(OcppVersion::V2_1)
    .strict(true);
  let mut peer = Csms::connect_with(settings, 100).await;
  let mut boot = peer.handle.boot().unwrap();
  let request = peer.call("BootNotification").await;
  let id = &request[1];

  // A CSMS request may use the same ID as our outstanding call.
  let call = format!(
    r#"[2,{id},"ChangeAvailability",{{
      "evse":{{"id":1e400}},"operationalStatus":"Inoperative"
    }}]"#
  );
  peer.socket.send(Message::text(call)).await.unwrap();
  let rejection = peer.frame().await;
  assert_eq!(rejection[0], 4);
  assert_eq!(rejection[1], *id);
  assert_eq!(rejection[2], "FormatViolation");
  let state = peer.handle.observations().snapshot();
  assert_eq!(state.pending.unwrap().operation_id, Some(boot.id()));
  assert_eq!(
    state.connectors[&1].status,
    ocppsim::ConnectorStatus::Available
  );

  let reply = format!(
    r#"[3,{id},{{"interval":1e400,"status":"Accepted","currentTime":"{NOW}"}}]"#
  );
  peer.socket.send(Message::text(reply)).await.unwrap();
  let correction = peer.frame().await;
  assert_eq!(correction[0], 5);
  assert_eq!(correction[1], *id);
  assert_eq!(correction[2], "FormatViolation");
  let error = wait_operation(&mut boot).await.unwrap_err();
  assert_eq!(error.kind(), ErrorKind::Protocol);
  assert_eq!(error.delivery(), Delivery::Responded);
  let state = peer.handle.observations().snapshot();
  assert!(state.pending.is_none());
  assert_eq!(state.registration, Some(BootRegistrationStatus::Failed));
  let history = peer.finish().await;
  assert!(history.iter().any(|event| matches!(&event.kind,
    EventKind::Protocol(message)
      if message.kind == MessageKind::CallResultError
        && message.operation_id == Some(boot.id())
        && message.action.as_deref() == Some("BootNotification")
  )));
}

#[tokio::test]
async fn strict_response_correction_retains_its_operation() {
  let settings = SimulatorSettings::builder()
    .protocol(OcppVersion::V2_1)
    .strict(true);
  let mut peer = Csms::connect_with(settings, 100).await;
  let mut heartbeat = peer.handle.heartbeat().unwrap();
  let request = peer.call("Heartbeat").await;
  peer.reply(&request, json!({})).await;
  let error = wait_operation(&mut heartbeat).await.unwrap_err();
  assert_eq!(error.kind(), ErrorKind::Protocol);
  assert_eq!(error.delivery(), Delivery::Responded);

  let correction = peer.frame().await;
  assert_eq!(correction[0], 5);
  assert_eq!(correction[1], request[1]);
  let history = peer.finish().await;
  assert!(history.iter().any(|event| {
    matches!(&event.kind, EventKind::Protocol(message)
      if message.kind == MessageKind::CallResultError
        && message.direction == Direction::Outgoing
        && message.message_id.as_deref() == request[1].as_str()
        && message.action.as_deref() == Some("Heartbeat")
        && message.operation_id == Some(heartbeat.id()))
  }));
}

#[tokio::test]
async fn denied_start_preserves_earlier_reports_and_corrects_the_phase() {
  use ocppsim::ConnectorStatus;

  let mut peer = Csms::connect(OcppVersion::V1_6, 10).await;
  let mut start = peer.handle.start_transaction(1, "driver").unwrap();
  let request = peer.call("StartTransaction").await;
  let earlier = peer
    .handle
    .set_connector_status(1, ConnectorStatus::Charging)
    .unwrap();
  let mut stop = peer.handle.stop_transaction(1, None).unwrap();
  peer.wait_queued(stop.id()).await;
  peer
    .reply(
      &request,
      json!({"transactionId":42, "idTagInfo":{"status":"Invalid"}}),
    )
    .await;
  let error = start.wait_for(DEADLINE).await.unwrap().unwrap_err();
  assert_eq!(error.kind(), ErrorKind::Rejected);
  // A denial cannot rewrite the charging report queued before the stop.
  let (_, previous) = peer
    .exchange(earlier, "StatusNotification", json!({}))
    .await;
  assert_eq!(previous[3]["status"], "Charging");
  assert!(previous[3]["timestamp"].is_string());
  let end = peer.frame().await;
  assert_eq!(end[2], "StopTransaction");
  assert_eq!(end[3]["reason"], "DeAuthorized");
  peer.send(json!([4, end[1], "GenericError", "", {}])).await;
  let error = wait_operation(&mut stop).await.unwrap_err();
  assert_eq!(error.kind(), ErrorKind::Protocol);

  // The start reply observed the pending stop. Its rejection then
  // reveals the suspension on the still occupied connector.
  for expected in ["Finishing", "SuspendedEVSE"] {
    peer.expect_status_report(expected).await;
  }
  let mut heartbeat = peer.handle.heartbeat().unwrap();
  let frame = peer.frame().await;
  assert_eq!(frame[2], "Heartbeat");
  peer.reply_background(&frame).await;
  wait_operation(&mut heartbeat).await.unwrap();
  let snapshot = peer.handle.observations().snapshot();
  let state = &snapshot.connectors[&1];
  assert_eq!(state.status, ConnectorStatus::SuspendedEvse);
  assert!(state.transaction.as_ref().unwrap().deauthorized);
  peer.finish().await;
}

#[tokio::test]
async fn v1_6_meter_triggers_survive_a_failed_start() {
  let mut peer = Csms::connect(OcppVersion::V1_6, 3).await;
  let mut start = peer.handle.start_transaction(1, "driver").unwrap();
  let request = peer.call("StartTransaction").await;
  let soc = MeterUpdate::Set(MeterReading::soc(75.5).unwrap());
  let mut local = peer.handle.send_meter_with_update(1, soc).unwrap();
  peer.wait_queued(local.id()).await;
  for action in ["TriggerMessage", "ExtendedTriggerMessage"] {
    peer
      .send(json!([2, action, action, {"requestedMessage":"MeterValues"}]))
      .await;
    assert_eq!(peer.response(action).await["status"], "Accepted");
  }
  peer.update_energy(12_000).await;
  peer
    .send(json!([4, request[1], "GenericError", "", {}]))
    .await;
  let error = start.wait_for(DEADLINE).await.unwrap().unwrap_err();
  assert_eq!(error.kind(), ErrorKind::Protocol);
  let error = wait_operation(&mut local).await.unwrap_err();
  assert_eq!(error.kind(), ErrorKind::Interrupted);
  assert_eq!(error.delivery(), Delivery::NotSent);

  // The connector register survives rollback. The session's SoC expires.
  for _ in 0..2 {
    let report = peer.frame().await;
    assert_eq!(report[2], "MeterValues");
    assert_eq!(report[3]["connectorId"], 1);
    assert!(report[3].get("transactionId").is_none());
    let samples = report[3]["meterValue"][0]["sampledValue"]
      .as_array()
      .unwrap();
    assert_eq!(samples.len(), 1);
    assert_eq!(samples[0]["context"], "Trigger");
    assert_eq!(samples[0]["measurand"], "Energy.Active.Import.Register");
    assert_eq!(samples[0]["value"], "12000");
    peer.reply(&report, json!({})).await;
  }
  peer.expect_status_report("Available").await;
  peer.finish().await;
}

#[tokio::test]
async fn v1_6_only_samples_before_a_queued_stop_receive_the_start_id() {
  let mut peer = Csms::connect(OcppVersion::V1_6, 100).await;
  let mut start = peer.handle.start_transaction(1, "driver").unwrap();
  let request = peer.call("StartTransaction").await;
  let sample = |wh| MeterUpdate::Set(MeterReading::energy(wh));
  let first = peer.handle.send_meter_with_update(1, sample(10)).unwrap();
  peer.wait_queued(first.id()).await;
  peer
    .send(json!([2, "trigger", "TriggerMessage", {
      "requestedMessage":"MeterValues", "connectorId":1
    }]))
    .await;
  assert_eq!(peer.response("trigger").await["status"], "Accepted");
  let stop = peer.handle.stop_transaction(1, None).unwrap();
  let last = peer.handle.send_meter_with_update(1, sample(20)).unwrap();
  peer.wait_queued(last.id()).await;
  peer
    .reply(&request, accepted_start_response(OcppVersion::V1_6))
    .await;
  start.wait_for(DEADLINE).await.unwrap().unwrap();
  let (_, first) = peer.exchange(first, "MeterValues", json!({})).await;
  // The trigger preceded the stop, but its reading was taken afterwards.
  let triggered = peer.call("MeterValues").await;
  assert!(triggered[3].get("transactionId").is_none());
  let reading = &triggered[3]["meterValue"][0]["sampledValue"][0];
  assert_eq!(reading["value"], "20");
  assert_eq!(reading["context"], "Trigger");
  peer.reply(&triggered, json!({})).await;
  let (_, stop) = peer.exchange(stop, "StopTransaction", json!({})).await;
  let (_, last) = peer.exchange(last, "MeterValues", json!({})).await;
  assert_eq!(first[3]["transactionId"], 42);
  assert_eq!(stop[3]["transactionId"], 42);
  assert_eq!(stop[3]["meterStop"], 10);
  assert!(last[3].get("transactionId").is_none());
  for (frame, value) in [(first, "10"), (last, "20")] {
    assert_eq!(frame[3]["meterValue"][0]["sampledValue"][0]["value"], value);
  }
  peer.finish().await;
}

#[tokio::test]
async fn v1_6_samples_during_an_outstanding_stop_omit_the_known_id() {
  let mut peer = Csms::connect(OcppVersion::V1_6, 100).await;
  let _ = peer.start_local_transaction(OcppVersion::V1_6).await;
  let mut stop = peer.handle.stop_transaction(1, None).unwrap();
  let request = peer.call("StopTransaction").await;
  assert_eq!(request[3]["transactionId"], 42);
  let energy = Measurand::EnergyActiveImportRegister;
  let sample = peer.handle.send_meter(1, energy).unwrap();
  peer.wait_queued(sample.id()).await;

  // A fault hides the pending stop, but the stop still separates the
  // triggered reading from the transaction.
  let status = peer
    .handle
    .set_connector_status(1, ocppsim::ConnectorStatus::Faulted)
    .unwrap();
  peer.wait_queued(status.id()).await;
  peer
    .send(json!([2, "trigger", "TriggerMessage", {
      "requestedMessage": "MeterValues", "connectorId": 1
    }]))
    .await;
  assert_eq!(peer.response("trigger").await["status"], "Accepted");
  peer.reply(&request, json!({})).await;
  wait_operation(&mut stop).await.unwrap();
  let (_, local) = peer.exchange(sample, "MeterValues", json!({})).await;
  assert!(local[3].get("transactionId").is_none());
  check_status_origin(&mut peer, 1, "Finishing", Some(stop.id())).await;
  let (_, fault) = peer.exchange(status, "StatusNotification", json!({})).await;
  assert_eq!(fault[3]["status"], "Faulted");
  let triggered = peer.call("MeterValues").await;
  assert!(triggered[3].get("transactionId").is_none());
  peer.reply(&triggered, json!({})).await;
  peer.finish().await;
}

#[tokio::test]
async fn shutdown_rolls_back_only_starts_that_have_not_been_written() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_1] {
    let settings = SimulatorSettings::builder()
      .connectors(2)
      .protocol(protocol);
    let mut peer = Csms::connect_with(settings, 100).await;
    let mut sent = peer.handle.start_transaction(1, "first").unwrap();
    let action = if protocol == OcppVersion::V1_6 {
      "StartTransaction"
    } else {
      "TransactionEvent"
    };
    peer.call(action).await;
    let mut queued = peer.handle.start_transaction(2, "second").unwrap();
    peer.wait_queued(queued.id()).await;
    peer.simulator.shutdown().await.unwrap();
    assert_eq!(
      sent
        .wait_for(DEADLINE)
        .await
        .unwrap()
        .unwrap_err()
        .delivery(),
      Delivery::Uncertain
    );
    let error = queued.wait_for(DEADLINE).await.unwrap().unwrap_err();
    assert_eq!(error.delivery(), Delivery::NotSent);
    assert_eq!(error.message_id(), None);
    assert_eq!(error.transaction_uid(), None);
    let snapshot = peer.handle.observations().snapshot();
    assert_eq!(snapshot.connection, ConnectionState::Shutdown);
    assert!(snapshot.connectors[&1].transaction.is_some());
    assert!(snapshot.connectors[&2].transaction.is_none());
  }
}

#[tokio::test]
async fn triggered_reports_mark_every_sample_with_the_trigger_context() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 100).await;
    let _ = peer.start_local_transaction(protocol).await;
    let soc = MeterUpdate::Set(MeterReading::soc(75.5).unwrap());
    peer
      .handle
      .update_meter(1, soc)
      .unwrap()
      .wait()
      .await
      .unwrap();

    let second = if protocol == OcppVersion::V1_6 {
      ("ExtendedTriggerMessage", "MeterValues")
    } else {
      ("TriggerMessage", "TransactionEvent")
    };
    for (action, report) in [("TriggerMessage", "MeterValues"), second] {
      let id = format!("{action}-{report}");
      peer
        .send(json!([2, id, action, {"requestedMessage": report}]))
        .await;
      assert_eq!(peer.response(&id).await["status"], "Accepted");
      let frame = peer.call(report).await;
      let samples = frame[3]["meterValue"][0]["sampledValue"]
        .as_array()
        .unwrap();
      assert_eq!(samples.len(), 2);
      for sample in samples {
        assert_eq!(sample["context"], "Trigger", "{protocol:?} {report}");
      }
      peer.reply(&frame, json!({})).await;
    }
    peer.finish().await;
  }
}

/// Holds the post-start status while both reading requests are accepted.
async fn queue_reading_triggers(peer: &mut Csms, reports: [&str; 2]) -> Value {
  let held = peer.call("StatusNotification").await;
  for report in reports {
    peer
      .send(json!([2, report, "TriggerMessage", {"requestedMessage":report}]))
      .await;
    assert_eq!(
      peer.frame().await,
      json!([3, report, {"status":"Accepted"}])
    );
  }
  held
}

#[tokio::test]
async fn delayed_triggers_take_their_sequence_when_sampled() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 3).await;
    let (_, start) = peer.start_local_transaction(protocol).await;
    let held =
      queue_reading_triggers(&mut peer, ["MeterValues", "TransactionEvent"])
        .await;
    peer.update_energy(12_000).await;
    peer.acknowledge_status(&held).await;
    let meter = peer.frame().await;
    assert_eq!(meter[2], "MeterValues");
    let sample = &meter[3]["meterValue"][0]["sampledValue"][0];
    assert_eq!(sample["value"], 12_000);
    assert_eq!(sample["context"], "Trigger");

    // The later local sample reserves another number and keeps its reading.
    let local = peer
      .handle
      .send_meter(1, Measurand::EnergyActiveImportRegister)
      .unwrap();
    peer.wait_queued(local.id()).await;
    let mut unplug = peer
      .handle
      .set_connector_phase(1, ocppsim::ConnectorPhase::Available)
      .unwrap();
    peer.wait_queued(unplug.id()).await;
    // A stop that cannot reserve a slot must not freeze the update.
    let mut stop = peer.handle.stop_transaction(1, None).unwrap();
    let error = wait_operation(&mut stop).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::QueueFull);
    peer.update_energy(13_000).await;
    peer.reply(&meter, json!({})).await;

    let event = peer.frame().await;
    assert_eq!(event[2], "TransactionEvent");
    assert_eq!(event[3]["eventType"], "Updated");
    assert_eq!(event[3]["triggerReason"], "Trigger");
    assert_eq!(event[3]["seqNo"], 4);
    let info = &event[3]["transactionInfo"];
    assert_eq!(
      info["transactionId"],
      start[3]["transactionInfo"]["transactionId"]
    );
    assert_eq!(info["chargingState"], "Idle");
    let sample = &event[3]["meterValue"][0];
    assert_eq!(sample["timestamp"], event[3]["timestamp"]);
    assert_eq!(sample["sampledValue"][0]["value"], 13_000);
    assert_eq!(sample["sampledValue"][0]["context"], "Trigger");
    peer.reply(&event, json!({})).await;
    let (_, captured) =
      peer.exchange(local, "TransactionEvent", json!({})).await;
    assert_eq!(captured[3]["seqNo"], 2);
    assert_eq!(
      captured[3]["meterValue"][0]["sampledValue"][0]["value"],
      12_000
    );
    peer.expect_status_report("Available").await;
    wait_operation(&mut unplug).await.unwrap();
    let change = expect_charging_state(&mut peer, "Idle").await;
    assert_eq!(change[3]["seqNo"], 3);
    assert_eq!(
      change[3]["meterValue"][0]["sampledValue"][0]["value"],
      12_000
    );
    peer.finish().await;
  }
}

#[tokio::test]
async fn a_queued_end_closes_only_the_transaction_sample() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 3).await;
    let _ = peer.start_local_transaction(protocol).await;
    let held =
      queue_reading_triggers(&mut peer, ["TransactionEvent", "MeterValues"])
        .await;
    peer.update_energy(12_000).await;
    let mut stop = peer.handle.stop_transaction(1, None).unwrap();
    peer.wait_queued(stop.id()).await;
    peer.update_energy(13_000).await;
    peer.acknowledge_status(&held).await;

    let update = peer.frame().await;
    assert_eq!(update[2], "TransactionEvent");
    assert_eq!(update[3]["seqNo"], 2);
    assert_eq!(update[3]["transactionInfo"]["chargingState"], "Charging");
    let sample = &update[3]["meterValue"][0];
    assert_eq!(sample["sampledValue"][0]["value"], 12_000);
    assert_eq!(sample["sampledValue"][0]["context"], "Trigger");
    peer.reply(&update, json!({})).await;
    let meter = peer.frame().await;
    assert_eq!(meter[2], "MeterValues");
    assert_eq!(
      meter[3]["meterValue"][0]["sampledValue"][0]["value"],
      13_000
    );
    peer.reply(&meter, json!({})).await;
    let end = peer.frame().await;
    assert_eq!(end[2], "TransactionEvent");
    assert_eq!(end[3]["eventType"], "Ended");
    assert_eq!(end[3]["seqNo"], 3);
    assert_eq!(end[3]["timestamp"], update[3]["timestamp"]);
    assert_eq!(end[3]["timestamp"], sample["timestamp"]);
    assert_eq!(end[3]["meterValue"][0]["sampledValue"][0]["value"], 12_000);

    // A definitive stop failure reopens the session for new samples.
    peer.send(json!([4, end[1], "GenericError", "", {}])).await;
    let error = wait_operation(&mut stop).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Protocol);
    peer
      .send(json!([2, "retry", "TriggerMessage", {
        "requestedMessage":"TransactionEvent"
      }]))
      .await;
    assert_eq!(peer.response("retry").await["status"], "Accepted");
    let update = peer.call("TransactionEvent").await;
    assert_eq!(update[3]["seqNo"], 4);
    assert_eq!(
      update[3]["meterValue"][0]["sampledValue"][0]["value"],
      13_000
    );
    peer.reply(&update, json!({})).await;
    peer.finish().await;
  }
}

#[tokio::test]
async fn duplicate_stops_keep_their_error_when_the_queue_is_full() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for limit in [1, 2] {
      let mut peer = Csms::connect(protocol, limit).await;
      let _ = peer.start_local_transaction(protocol).await;
      let held = peer.call("StatusNotification").await;
      let mut stop = peer.handle.stop_transaction(1, None).unwrap();
      peer.wait_queued(stop.id()).await;
      let mut duplicate = peer.handle.stop_transaction(1, None).unwrap();
      let error = wait_operation(&mut duplicate).await.unwrap_err();
      assert_eq!(error.kind(), ErrorKind::Unavailable);
      assert_eq!(error.delivery(), Delivery::NotSent);
      assert!(!error.was_applied());
      peer.acknowledge_status(&held).await;
      let end = peer.frame().await;
      assert_eq!(end[3]["eventType"], "Ended");
      peer.reply(&end, json!({})).await;
      wait_operation(&mut stop).await.unwrap();
      peer.expect_status_report("Occupied").await;
      peer.expect_heartbeat_next().await;
      peer.finish().await;
    }
  }
}

#[tokio::test]
async fn ending_transactions_reject_later_events() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 100).await;
    let _ = peer.start_local_transaction(protocol).await;
    let mut busy = peer.handle.heartbeat().unwrap();
    let heartbeat = peer.call("Heartbeat").await;
    let mut stop = peer.handle.stop_transaction(1, None).unwrap();
    peer.wait_queued(stop.id()).await;
    let reading = Measurand::EnergyActiveImportRegister;
    let mut meter = peer.handle.send_meter(1, reading).unwrap();
    assert_eq!(
      wait_operation(&mut meter).await.unwrap_err().kind(),
      ErrorKind::Unavailable
    );
    peer.reply(&heartbeat, json!({"currentTime": NOW})).await;
    wait_operation(&mut busy).await.unwrap();
    let end = peer.call("TransactionEvent").await;
    assert_eq!(end[3]["eventType"], "Ended");
    peer
      .send(json!([2, "trigger", "TriggerMessage", {
        "requestedMessage": "TransactionEvent", "evse": {"id": 1}
      }]))
      .await;
    assert_eq!(peer.response("trigger").await["status"], "Rejected");
    for mut op in [
      peer.handle.send_meter(1, reading).unwrap(),
      peer.handle.stop_transaction(1, None).unwrap(),
    ] {
      let error = wait_operation(&mut op).await.unwrap_err();
      assert_eq!(error.kind(), ErrorKind::Unavailable);
      assert_eq!(error.delivery(), Delivery::NotSent);
    }
    peer.reply(&end, json!({})).await;
    wait_operation(&mut stop).await.unwrap();
    peer
      .exchange(
        peer.handle.send_meter(1, reading).unwrap(),
        "MeterValues",
        json!({}),
      )
      .await;
  }
}

/// Counts validation failures for a particular message ID.
fn validation_failures(history: &[Event], frame: &Value) -> usize {
  history
    .iter()
    .filter(|event| {
      matches!(
        &event.kind, EventKind::ValidationFailed { message_id, .. }
          if message_id == &frame[1]
      )
    })
    .count()
}

#[tokio::test]
async fn invalid_unicode_in_error_details_leaves_the_stop_pending() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 100).await;
    let _ = peer.start_local_transaction(protocol).await;
    let mut stop = peer.handle.stop_transaction(1, None).unwrap();
    let request = peer.call("TransactionEvent").await;
    for details in [r#"{"info":"\uD800"}"#, r#"{"n":1e400,"info":"\uD800"}"#] {
      let reply = format!(r#"[4,{},"GenericError","",{details}]"#, request[1]);
      peer.socket.send(Message::text(reply)).await.unwrap();
      peer.expect_protocol_error().await;
    }
    peer
      .send(json!([2, "trigger", "TriggerMessage", {
        "requestedMessage":"TransactionEvent"
      }]))
      .await;
    assert_eq!(peer.response("trigger").await["status"], "Rejected");
    peer.reply(&request, json!({})).await;
    wait_operation(&mut stop).await.unwrap();
    let history = peer.finish().await;
    assert_eq!(validation_failures(&history, &request), 0);
  }
}

#[tokio::test]
async fn opaque_error_details_preserve_a_definitive_stop_rejection() {
  let overflow = r#"{"extra":[{"n":1e400,
    "pair":"\uD83D\uDE00","text":"a\"b\\uD800"}]}"#;
  let deep = format!(r#"{{"info":{}0{}}}"#, "[".repeat(130), "]".repeat(130));
  assert!(serde_json::from_str::<Value>(&deep).is_err());
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    for details in [overflow, &deep] {
      let mut peer = Csms::connect(protocol, 100).await;
      let _ = peer.start_local_transaction(protocol).await;
      let before = peer.handle.observations().snapshot().connectors[&1].status;
      let mut stop = peer.handle.stop_transaction(1, None).unwrap();
      let action = if protocol == OcppVersion::V1_6 {
        "StopTransaction"
      } else {
        "TransactionEvent"
      };
      let request = peer.call(action).await;
      let reply = format!(r#"[4,{},"GenericError","",{details}]"#, request[1]);
      peer.socket.send(Message::text(reply)).await.unwrap();
      let error = wait_operation(&mut stop).await.unwrap_err();
      assert_eq!(error.kind(), ErrorKind::Protocol);
      assert_eq!(error.delivery(), Delivery::Responded);
      assert_eq!(error.message_id(), request[1].as_str());
      assert_eq!(
        peer.handle.observations().snapshot().connectors[&1].status,
        before
      );
      assert!(error.message().contains("GenericError"));
      if protocol != OcppVersion::V1_6 {
        peer
          .send(json!([2, "trigger", "TriggerMessage", {
            "requestedMessage":"TransactionEvent"
          }]))
          .await;
        assert_eq!(peer.response("trigger").await["status"], "Accepted");
        let update = peer.call("TransactionEvent").await;
        assert_eq!(update[3]["triggerReason"], "Trigger");
        peer.reply(&update, json!({})).await;
      }

      let history = peer.finish().await;
      assert_eq!(validation_failures(&history, &request), 0);
      assert!(history.iter().any(|event| matches!(&event.kind,
        EventKind::Protocol(message)
          if message.kind == MessageKind::CallError
            && message.operation_id == Some(stop.id())
            && message.error_code.as_deref() == Some("GenericError")
      )));
      assert!(
        !history
          .iter()
          .any(|event| matches!(event.kind, EventKind::MalformedFrame { .. }))
      );
    }
  }
}

#[tokio::test]
async fn call_result_error_length_checks_leave_a_same_id_stop_pending() {
  for (length, failures, details) in [
    (255, 0, "{}"),
    (256, 1, "{}"),
    (255, 0, r#"{"n":1e400}"#),
    (256, 1, r#"{"n":1e400}"#),
  ] {
    let protocol = OcppVersion::V2_1;
    let mut peer = Csms::connect(protocol, 100).await;
    let _ = peer.start_local_transaction(protocol).await;
    let mut stop = peer.handle.stop_transaction(1, None).unwrap();
    let request = peer.call("TransactionEvent").await;
    let description = "\u{10437}".repeat(length);
    let reply = format!(
      r#"[5,{},"GenericError","{description}",{details}]"#,
      request[1]
    );
    peer.socket.send(Message::text(reply)).await.unwrap();
    peer.reply(&request, json!({})).await;
    wait_operation(&mut stop).await.unwrap();

    let history = peer.finish().await;
    assert_eq!(validation_failures(&history, &request), failures);
    assert!(history.iter().any(|event| matches!(&event.kind,
      EventKind::Protocol(message)
        if message.kind == MessageKind::CallResultError
          && message.direction == Direction::Incoming
          && message.message_id.as_deref() == request[1].as_str()
          && message.operation_id.is_none()
    )));
  }
}

#[tokio::test]
async fn invalid_stop_replies_allow_only_a_stop_retry_for_the_transaction() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let long = "x".repeat(256);
    let mut cases = vec![
      (false, None),
      (true, None),
      (false, Some(("GenericError", "", "null"))),
      (true, Some(("Unknown", "", "{}"))),
      (true, Some(("Unknown", "", r#"{"n":1e400}"#))),
      (false, Some(("GenericError", "", "[1e400]"))),
      (true, Some(("GenericError", "", "1e400"))),
    ];
    if protocol != OcppVersion::V1_6 {
      for strict in [false, true] {
        cases.push((strict, Some(("GenericError", &long, "{}"))));
        cases.push((strict, Some(("GenericError", &long, r#"{"n":1e400}"#))));
      }
    }
    for (strict, call_error) in cases {
      let settings = SimulatorSettings::builder()
        .protocol(protocol)
        .strict(strict);
      let mut peer = Csms::connect_with(settings, 100).await;
      let _ = peer.start_local_transaction(protocol).await;
      let action = if protocol == OcppVersion::V1_6 {
        "StopTransaction"
      } else {
        "TransactionEvent"
      };
      let mut stop = peer.handle.stop_transaction_online(1, None).unwrap();
      let request = peer.call(action).await;
      if let Some((code, description, details)) = &call_error {
        let reply =
          format!(r#"[4,{},"{code}","{description}",{details}]"#, request[1]);
        peer.socket.send(Message::text(reply)).await.unwrap();
      } else if protocol == OcppVersion::V1_6 {
        peer.reply(&request, Value::Null).await;
      } else {
        assert_eq!(request[3]["eventType"], "Ended");
        peer.reply(&request, json!({"extension":true})).await;
      }
      let error = wait_operation(&mut stop).await.unwrap_err();
      assert_eq!(error.kind(), ErrorKind::Protocol);
      assert_eq!(error.delivery(), Delivery::Responded);
      assert_eq!(error.message_id(), request[1].as_str());
      assert_eq!(
        peer.handle.observations().snapshot().connectors[&1].status,
        ocppsim::ConnectorStatus::Finishing
      );
      if matches!(call_error, Some((_, _, "[1e400]" | "1e400"))) {
        peer.expect_protocol_error().await;
      }
      if strict && protocol == OcppVersion::V2_1 && call_error.is_none() {
        let correction = peer.frame().await;
        assert_eq!(correction[0], 5);
        assert_eq!(correction[1], request[1]);
      }

      // A definitive error for a retry cannot settle the first attempt.
      let mut retry = peer.handle.stop_transaction(1, None).unwrap();
      let sent = peer.call(action).await;
      peer.send(json!([4, sent[1], "GenericError", "", {}])).await;
      wait_operation(&mut retry).await.unwrap_err();
      let state = &peer.handle.observations().snapshot().connectors[&1];
      assert_eq!(state.status, ocppsim::ConnectorStatus::Finishing);
      assert_no_transaction_updates(&mut peer, protocol).await;

      let (_, ack) = peer
        .exchange(
          peer.handle.stop_transaction(1, None).unwrap(),
          action,
          json!({}),
        )
        .await;
      if protocol == OcppVersion::V1_6 {
        assert_eq!(ack[3]["transactionId"], 42);
      } else {
        assert_eq!(ack[3]["eventType"], "Ended");
        assert_eq!(
          ack[3]["transactionInfo"]["transactionId"],
          request[3]["transactionInfo"]["transactionId"]
        );
      }
      assert!(
        peer.handle.observations().snapshot().connectors[&1]
          .transaction
          .is_none()
      );
      let history = peer.finish().await;
      assert_eq!(validation_failures(&history, &request), 1);
    }
  }
}

#[tokio::test]
async fn data_transfer_preserves_the_vendor_json_type() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 100).await;
    for data in [
      None,
      Some(json!("text")),
      Some(Value::Null),
      Some(json!(true)),
      Some(json!(42)),
      Some(json!(1.5)),
      Some(json!({"evseId": 1.5, "remoteStartId": 9_007_199_254_740_993_i64})),
      Some(json!([1, 2])),
      Some(json!({"channels": [1, 2]})),
    ] {
      let mut operation = peer
        .handle
        .data_transfer("vendor", None, data.clone())
        .unwrap();
      if protocol == OcppVersion::V1_6
        && data.as_ref().is_some_and(|v| !v.is_string())
      {
        let error = operation.wait_for(DEADLINE).await.unwrap().unwrap_err();
        assert!(error.data.is_none());
        let error = error.error;
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert_eq!(error.delivery(), Delivery::NotSent);
      } else {
        let frame = peer.call("DataTransfer").await;
        assert_eq!(frame[3].get("data"), data.as_ref());
        assert!(operation.wait_for(Duration::from_millis(1)).await.is_none());
        let mut reply = json!({"status": "Accepted"});
        if let Some(data) = &data {
          reply["data"] = data.clone();
        }
        peer.reply(&frame, reply).await;
        let reply = operation.wait_for(DEADLINE).await.unwrap().unwrap();
        assert_eq!(Some(reply.message_id.as_str()), frame[1].as_str());
        assert_eq!(reply.data, data);
        assert_eq!(operation.wait().await.unwrap(), reply);
      }
    }
  }
}

#[tokio::test]
async fn an_interrupted_meter_sample_survives_a_canceled_local_stop() {
  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 100).await;
    let _ = peer.start_local_transaction(protocol).await;
    let energy = Measurand::EnergyActiveImportRegister;
    let mut sent = peer.handle.send_meter(1, energy).unwrap();
    let last = peer.call("TransactionEvent").await;
    let mut sample = peer.handle.send_meter(1, energy).unwrap();
    let mut stop = peer.handle.stop_transaction(1, None).unwrap();
    peer.wait_queued(stop.id()).await;
    peer.handle.disconnect().unwrap().wait().await.unwrap();
    assert_eq!(
      sent.wait().await.unwrap_err().delivery(),
      Delivery::Uncertain
    );
    assert_eq!(
      sample.wait().await.unwrap_err().delivery(),
      Delivery::NotSent
    );
    assert_eq!(stop.wait().await.unwrap_err().delivery(), Delivery::NotSent);
    let state = peer.handle.observations().snapshot();
    assert_eq!(
      state.connectors[&1].status,
      ocppsim::ConnectorStatus::Occupied
    );
    assert!(state.connectors[&1].transaction.is_some());
    assert!(state.pending.is_none());
    assert_eq!(state.queue_depth, 0);

    let mut connect = peer.handle.connect().unwrap();
    peer.socket = Csms::accept(&peer.listener, protocol).await;
    wait_operation(&mut connect).await.unwrap();
    let replay = peer.frame().await;
    assert_eq!(replay[3]["eventType"], "Updated");
    assert_eq!(replay[3]["offline"], true);
    assert_eq!(replay[3]["seqNo"], last[3]["seqNo"].as_u64().unwrap() + 1);
    peer.reply(&replay, json!({})).await;
    let (_, end) = peer
      .exchange(
        peer.handle.stop_transaction(1, None).unwrap(),
        "TransactionEvent",
        json!({}),
      )
      .await;
    assert_eq!(end[3]["eventType"], "Ended");
    assert_eq!(end[3]["seqNo"], last[3]["seqNo"].as_u64().unwrap() + 2);
  }
}

#[tokio::test]
async fn signed_meter_zero_agrees_on_the_wire_and_in_snapshots() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 100).await;
    for value in [0.0, -0.0] {
      let reading = MeterReading::new(Measurand::Voltage, value).unwrap();
      let operation = peer
        .handle
        .send_meter_with_update(1, MeterUpdate::Set(reading))
        .unwrap();
      let (_, frame) = peer.exchange(operation, "MeterValues", json!({})).await;
      let sample = &frame[3]["meterValue"][0]["sampledValue"][0]["value"];
      if protocol == OcppVersion::V1_6 {
        assert_eq!(sample, "0.0");
      } else {
        assert_eq!(sample.as_f64().unwrap().to_bits(), 0);
      }
      let state = peer.handle.observations().snapshot();
      let voltage = state.connectors[&1]
        .readings
        .iter()
        .find(|r| r.measurand() == Measurand::Voltage)
        .unwrap();
      assert_eq!(voltage.value().as_f64().unwrap().to_bits(), 0);
    }
    let history = peer.finish().await;
    let changes = history.iter().filter(|event| matches!(&event.kind,
      EventKind::ConnectorChanged { state: Some(state), .. }
        if state.readings.iter().any(|r| r.measurand() == Measurand::Voltage)
    )).count();
    assert_eq!(changes, 1);
  }
}

#[tokio::test]
async fn observations_preserve_meter_values_across_protocols() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 100).await;
    for (value, expected) in [
      (
        MeterValue::from(9_007_199_254_740_993_i64),
        json!(9_007_199_254_740_993_i64),
      ),
      (u64::MAX.into(), json!(u64::MAX)),
      (i64::MIN.into(), json!(i64::MIN)),
      (230.5.into(), json!(230.5)),
      (1e-100.into(), json!(1e-100)),
      (f64::MAX.into(), json!(f64::MAX)),
    ] {
      let reading = MeterReading::new(Measurand::Voltage, value).unwrap();
      let operation = peer
        .handle
        .send_meter_with_update(1, MeterUpdate::Set(reading.clone()))
        .unwrap();
      let (id, frame) =
        peer.exchange(operation, "MeterValues", json!({})).await;
      let snapshot = peer.handle.observations().snapshot();
      assert!(snapshot.connectors[&1].readings.contains(&reading));
      peer
        .event(|event| {
          matches!(&event.kind, EventKind::ConnectorChanged {
            connector: 1, state: Some(state), ..
          } if state.readings.contains(&reading))
        })
        .await;
      let path = "/meterValue/0/sampledValue/0/value";
      let sample = frame[3].pointer(path).unwrap();
      if protocol == OcppVersion::V1_6 {
        assert_eq!(
          serde_json::from_str::<Value>(sample.as_str().unwrap()).unwrap(),
          expected
        );
      } else {
        assert_eq!(sample, &expected);
      }
      assert_eq!(peer.observed_request(id).await.pointer(path), Some(sample));
    }
    peer.finish().await;
  }
}

#[tokio::test]
async fn observed_meter_reports_retain_the_units_on_the_wire() {
  let mut peer = Csms::connect(OcppVersion::V2_1, 100).await;
  for (measurand, unit) in [
    (Measurand::Frequency, "Hz"),
    (Measurand::EnergyApparentImport, "VAh"),
    (Measurand::DisplayRemainingTimeToTargetSoc, "s"),
  ] {
    let reading = MeterReading::new(measurand, 50).unwrap();
    let operation = peer
      .handle
      .send_meter_with_update(1, MeterUpdate::Set(reading))
      .unwrap();
    let (id, frame) = peer.exchange(operation, "MeterValues", json!({})).await;
    let path = "/meterValue/0/sampledValue/0/unitOfMeasure/unit";
    assert_eq!(frame[3].pointer(path), Some(&json!(unit)));
    assert_eq!(
      peer.observed_request(id).await.pointer(path),
      frame[3].pointer(path)
    );
  }
}

#[tokio::test]
async fn full_queue_preserves_the_next_transaction_event_sequence() {
  let protocol = OcppVersion::V2_0_1;
  let mut peer = Csms::connect(protocol, 1).await;
  let (_, started) = peer.start_local_transaction(protocol).await;
  let status = peer.call("StatusNotification").await;

  let mut queued = peer.handle.authorize("token").unwrap();
  peer
    .event(|event| {
      matches!(&event.kind, EventKind::Operation(operation)
        if operation.id == queued.id()
          && matches!(operation.stage, OperationStage::Queued { .. }))
    })
    .await;
  let measurand = Measurand::EnergyActiveImportRegister;
  let mut overflow = peer.handle.send_meter(1, measurand).unwrap();
  assert_eq!(
    wait_operation(&mut overflow).await.unwrap_err().kind(),
    ErrorKind::QueueFull
  );
  peer.reply(&status, json!({})).await;
  let auth = peer.call("Authorize").await;
  peer
    .reply(&auth, json!({"idTokenInfo": {"status": "Accepted"}}))
    .await;
  wait_operation(&mut queued).await.unwrap();

  let mut report = peer
    .handle
    .send_meter_with_update(1, MeterUpdate::Adjust(measurand, 10.into()))
    .unwrap();
  let updated = peer.call("TransactionEvent").await;
  assert_eq!(
    updated[3]["seqNo"].as_u64(),
    started[3]["seqNo"].as_u64().map(|n| n + 1)
  );
  peer.reply(&updated, json!({})).await;
  wait_operation(&mut report).await.unwrap();
  let history = peer.finish().await;
  assert_correlated(&history, report.id(), &updated, true);
}

#[tokio::test]
async fn disconnect_cancels_security_reconnect_after_local_settings_complete() {
  let mut peer = Csms::connect(OcppVersion::V1_6, 100).await;
  let password = "0123456789abcdef0123456789abcdef";
  let mut settings = peer
    .handle
    .set_basic_auth_password(password, PasswordPolicy::AllowPlaintext)
    .unwrap();
  assert_eq!(
    wait_operation(&mut settings).await.unwrap(),
    OperationOutcome::Local
  );

  // Accept the new TCP connection but withhold the WebSocket handshake.
  // A settings receipt must not wait for this independent reconnect.
  let (mut pending, _) = timeout(DEADLINE, peer.listener.accept())
    .await
    .expect("security change starts a reconnect")
    .unwrap();
  peer
    .event(|event| {
      matches!(
        event.kind,
        EventKind::ConnectionChanged(ConnectionState::Connecting)
      )
    })
    .await;
  let snapshot = peer.handle.observations().snapshot();
  assert_eq!(snapshot.connection, ConnectionState::Connecting);
  let key = &snapshot.configuration[&ConfigurationKey::AuthorizationKey];
  assert_eq!(key.origin, ConfigurationOrigin::Local);
  assert!(key.value.is_none());

  let mut disconnect = peer.handle.disconnect().unwrap();
  assert_eq!(
    wait_operation(&mut disconnect).await.unwrap(),
    OperationOutcome::Local
  );
  let snapshot = peer.handle.observations().snapshot();
  assert_eq!(snapshot.connection, ConnectionState::Disconnected);
  assert!(!snapshot.pending_reconnect);
  let mut received = Vec::new();
  let closed = timeout(DEADLINE, pending.read_to_end(&mut received))
    .await
    .expect("disconnect closes the unfinished security handshake");
  if let Err(error) = closed {
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
  }
  assert!(!String::from_utf8_lossy(&received).contains("BootNotification"));
  assert!(
    timeout(Duration::from_millis(100), peer.listener.accept())
      .await
      .is_err(),
    "canceling the reconnect must not initiate another connection"
  );
  assert_eq!(
    wait_operation(&mut settings).await.unwrap(),
    OperationOutcome::Local
  );
  let history = peer.finish().await;
  assert!(!history.iter().any(|event| {
    matches!(&event.kind, EventKind::Protocol(message)
      if message.operation_id == Some(settings.id()))
  }));
  assert!(!format!("{history:?}").contains(password));
}

#[tokio::test]
async fn resizing_cannot_add_reports_to_a_full_offline_backlog() {
  use ocppsim::ConnectorPhase::{Charging, SuspendedEv};

  for protocol in [OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let mut peer = Csms::connect(protocol, 1).await;
    let _ = peer.start_local_transaction(protocol).await;
    peer.expect_status_report("Occupied").await;
    // The per-connector share rounds down to zero on a second connector.
    peer
      .send(json!([2, "cap", "SetChargingProfile", {
        "evseId": 0,
        "chargingProfile": {
          "id": 1, "stackLevel": 0,
          "chargingProfilePurpose": "ChargingStationMaxProfile",
          "chargingProfileKind": "Absolute",
          "chargingSchedule": [{
            "id": 1, "startSchedule": NOW, "chargingRateUnit": "W",
            "chargingSchedulePeriod": [{"startPeriod": 0, "limit": 0.1}]
          }]
        }
      }]))
      .await;
    assert_eq!(peer.frame().await, json!([3,"cap",{"status":"Accepted"}]));
    peer.handle.disconnect().unwrap().wait().await.unwrap();

    for phase in [SuspendedEv, Charging].into_iter().cycle().take(1_002) {
      let mut change = peer.handle.set_connector_phase(1, phase).unwrap();
      assert_eq!(
        wait_operation(&mut change).await.unwrap(),
        OperationOutcome::Local
      );
    }
    let mut extra = peer.handle.set_connector_phase(1, SuspendedEv).unwrap();
    assert_eq!(
      wait_operation(&mut extra).await.unwrap_err().kind(),
      ErrorKind::QueueFull
    );
    let original = peer.handle.observations().snapshot();
    let address = peer.listener.local_addr().unwrap();
    let settings = |count| {
      SimulatorSettings::builder()
        .connection(format!("ws://{address}/ocpp"), "CP-TEST")
        .protocol(protocol)
        .connectors(count)
        .outbound_queue_limit(1)
        .build()
        .unwrap()
    };

    for _ in 0..8 {
      let mut resize = peer.handle.connect_with(settings(2)).unwrap();
      let error = tokio::select! {
        result = wait_operation(&mut resize) => result.unwrap_err(),
        _ = peer.listener.accept() => panic!("resize reached the handshake"),
      };
      assert_eq!(error.kind(), ErrorKind::QueueFull);
      assert!(!error.was_applied());
      assert_eq!(peer.handle.observations().snapshot(), original);
    }

    // An unchanged target must still be able to drain the original events.
    let mut connect = peer.handle.connect_with(settings(1)).unwrap();
    peer.socket = Csms::accept(&peer.listener, protocol).await;
    wait_operation(&mut connect).await.unwrap();
    for seq in 2..=1_003 {
      let state = if seq % 2 == 0 {
        "SuspendedEV"
      } else {
        "Charging"
      };
      let event = expect_charging_state(&mut peer, state).await;
      assert_eq!(event[3]["seqNo"], seq);
      assert_eq!(event[3]["offline"], true);
    }
    peer.expect_heartbeat_next().await;
    peer.simulator.shutdown().await.unwrap();
  }
}

#[tokio::test]
async fn reconnect_refuses_to_remove_a_busy_connector_before_applying_settings()
{
  let mut peer =
    Csms::connect_with(SimulatorSettings::builder().connectors(2), 100).await;
  let mut start = peer.handle.start_transaction(2, "driver").unwrap();
  let request = peer.call("StartTransaction").await;
  peer
    .reply(
      &request,
      json!({"transactionId": 42, "idTagInfo": {"status": "Accepted"}}),
    )
    .await;
  start.wait_for(DEADLINE).await.unwrap().unwrap();
  peer.handle.disconnect().unwrap().wait().await.unwrap();
  let original = peer.handle.observations().snapshot();
  assert_eq!(
    original.connectors[&2]
      .transaction
      .as_ref()
      .unwrap()
      .csms_id,
    Some(42)
  );
  let address = peer.listener.local_addr().unwrap();
  for id in ["CP-TEST", "CP-OTHER"] {
    let settings = SimulatorSettings::builder()
      .connection(format!("ws://{address}/ocpp"), id)
      .build()
      .unwrap();
    let mut attempt = peer.handle.connect_with(settings).unwrap();
    let error = wait_operation(&mut attempt).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unavailable);
    assert!(!error.was_applied());
    assert_eq!(peer.handle.observations().snapshot(), original);
  }
  peer.simulator.shutdown().await.unwrap();
}

#[tokio::test]
async fn automatic_and_submitted_boots_share_registration_validation() {
  for protocol in [OcppVersion::V1_6, OcppVersion::V2_0_1, OcppVersion::V2_1] {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut peer = Csms::open_on(
      listener,
      SimulatorSettings::builder().protocol(protocol),
      100,
    )
    .await;
    let incomplete = json!({"status": "Accepted", "interval": 30});
    let automatic = peer.call("BootNotification").await;
    peer.reply(&automatic, incomplete.clone()).await;
    peer
      .expect_registration(BootRegistrationStatus::Failed)
      .await;
    let retry = peer.call("BootNotification").await;
    peer.reply(&retry, boot_response()).await;
    peer
      .expect_registration(BootRegistrationStatus::Accepted)
      .await;
    let mut boot = peer.handle.boot().unwrap();
    let submitted = peer.call("BootNotification").await;
    peer.reply(&submitted, incomplete).await;
    let error = wait_operation(&mut boot).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Protocol);
    assert_eq!(error.delivery(), Delivery::Responded);
    peer
      .expect_registration(BootRegistrationStatus::Failed)
      .await;
    peer.simulator.shutdown().await.unwrap();
  }
}
