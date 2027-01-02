//! Translate private engine state and wire messages into public observations.

use std::collections::BTreeSet;
use std::time::Duration;

use serde_json::Value;

use super::types::Authorization;
use super::{
  Engine, OcppFrame, OcppVersion, PendingCall, QueuedCall, TransactionState,
};
use crate::ocpp::{
  ConfigurationKey, IncomingAction_V1_6, IncomingAction_V2_X, OcppErrorCode,
  OutgoingAction,
};
use crate::sensitive::sanitize_log_text;
use crate::simulator::events::{
  ConfigurationValue, ConnectionState, Connector, Direction, EventKind,
  MessageKind, PendingRequest, ProtocolObservation, Publisher, RuntimeFault,
  Snapshot, Transaction,
};
use crate::simulator::operation::OperationId;

/// Connector and configuration writes since the last published milestone.
#[derive(Default)]
pub(super) struct SnapshotChanges {
  /// Whether to refresh all state, including removed connectors.
  pub(super) all: bool,
  /// Connector IDs whose status, transaction, or readings may have changed.
  pub(super) connectors: BTreeSet<u16>,
  /// Configuration entries to copy into the next snapshot.
  pub(super) configuration: BTreeSet<ConfigurationKey>,
}

impl SnapshotChanges {
  /// Requests a full refresh on the next publication.
  pub(super) fn all() -> Self {
    Self {
      all: true,
      ..Self::default()
    }
  }
}

impl TransactionState {
  /// Captures the public transaction data for a snapshot or start receipt.
  pub(super) fn snapshot(&self) -> Transaction {
    Transaction {
      local_id: self.local_id,
      transaction_uid: (self.start_protocol != OcppVersion::V1_6)
        .then(|| self.transaction_uid.clone()),
      csms_id: self.v1_6_transaction_id.assigned(),
      remote_start_id: self.remote_start_id,
      authorization_accepted: self.authorization == Authorization::Accepted,
      deauthorized: self.authorization == Authorization::Denied,
    }
  }
}

impl Engine {
  /// Seeds the state before any caller can submit work or receive events.
  pub(super) fn initialize_observations(&mut self, publisher: Publisher) {
    let changes = std::mem::take(&mut self.snapshot_changes);
    publisher
      .update(|snapshot, _| self.update_snapshot(snapshot, changes, None));
    self.observations = Some(publisher);
  }

  /// Publishes the current state before any corresponding receipt resolves.
  pub(crate) fn publish_state(&mut self) {
    if let Some(observer) = &self.observations {
      let changes = std::mem::take(&mut self.snapshot_changes);
      observer.update(|snapshot, events| {
        self.update_snapshot(snapshot, changes, Some(events));
      });
    }
  }

  /// Supplies a full diagnostic snapshot even without a public observer.
  pub(super) fn diagnostic_snapshot(&self) -> std::sync::Arc<Snapshot> {
    if let Some(observer) = &self.observations {
      return observer.latest();
    }
    let mut snapshot = Snapshot::empty(self.config.protocol);
    self.update_snapshot(&mut snapshot, SnapshotChanges::all(), None);
    std::sync::Arc::new(snapshot)
  }

  /// Copies changed state into a snapshot and optionally records transitions.
  fn update_snapshot(
    &self,
    snapshot: &mut Snapshot,
    mut changes: SnapshotChanges,
    mut events: Option<&mut Vec<EventKind>>,
  ) {
    if changes.all {
      snapshot.profile.clone_from(&self.config.profile);
      snapshot.cp_id.clone_from(&self.config.cp_id);
      snapshot.protocol = self.config.protocol;
      snapshot.connection_url = self.config.connection_url().map_or_else(
        |_| {
          self
            .config
            .ws_url
            .as_deref()
            .map(crate::sensitive::redact_url_secrets)
        },
        |url| Some(crate::sensitive::redact_url_secrets(url.as_str())),
      );
      // Include old IDs so removed connectors also get a transition.
      changes.connectors.extend(snapshot.connectors.keys());
      changes.connectors.extend(self.connectors.keys());
      changes.configuration.extend(self.configuration.keys());
    }

    // Recompute local service as soon as the transport goes away.
    // Only a return to offline operation publishes Disconnected. During
    // shutdown the publisher closes the stream after outstanding receipts.
    if self.connected != (snapshot.connection == ConnectionState::Connected) {
      changes.connectors.extend(self.connectors.keys());
    }
    let connection = match snapshot.connection {
      _ if self.connected => ConnectionState::Connected,
      ConnectionState::Connected if self.disconnected_at.is_some() => {
        ConnectionState::Disconnected
      }
      previous => previous,
    };
    if snapshot.connection != connection {
      snapshot.connection = connection;
      if let Some(events) = &mut events {
        events.push(EventKind::ConnectionChanged(connection));
      }
    }
    let registration = self
      .last_boot_notification_payload
      .as_ref()
      .map(|_| self.boot_registration_status);
    if snapshot.registration != registration {
      changes.connectors.extend(self.connectors.keys());
      snapshot.registration = registration;
      if let Some(events) = &mut events {
        events.push(EventKind::RegistrationChanged(registration));
      }
    }
    snapshot.heartbeat_interval = self
      .heartbeat
      .as_ref()
      .map(|heartbeat| Duration::from_secs(heartbeat.seconds));
    snapshot.queue_depth = self.queue.len();
    snapshot.deferred_statuses = self.deferred_status_count();
    snapshot.retained_calls = self.retained_calls.transaction_calls;
    snapshot.pending = self.pending.as_ref().map(pending_request);
    snapshot.pending_reconnect = self.security.pending_reconnect.is_some();
    snapshot.requires_tls = self.security.requires_tls();
    let controller = (self.config.protocol == OcppVersion::V1_6)
      .then(|| self.controller.status());
    if controller != snapshot.controller_status {
      snapshot.controller_status = controller;
      if let Some(events) = &mut events {
        events.push(EventKind::ControllerStatusChanged(controller));
      }
    }
    for id in changes.connectors {
      let next = self.connectors.get(&id).map(|state| Connector {
        status: self.service_status(id, state),
        phase: state.phase(),
        condition: state.condition(),
        reservation_id: state.reservation_id(),
        readings: state.meter_values.snapshot(),
        transaction: state.transaction.as_ref().map(TransactionState::snapshot),
      });
      snapshot.set_connector(id, next, events.as_deref_mut());
    }
    for key in changes.configuration {
      let Some(entry) = self.configuration.get(&key) else {
        // Switching protocols can remove version-specific settings.
        snapshot.configuration.remove(&key);
        continue;
      };
      snapshot.configuration.insert(
        key,
        ConfigurationValue {
          value: (!key.is_sensitive()).then(|| sanitize_log_text(&entry.value)),
          origin: entry.origin,
          read_only: entry.read_only,
        },
      );
    }
  }

  /// Publishes the current stage of a connection attempt or teardown.
  pub(super) fn observe_connection(&self, state: ConnectionState) {
    if let Some(publisher) = &self.observations {
      publisher.set_connection(state);
    }
  }

  /// Reports a runtime failure to subscribers.
  pub(super) fn observe_fault(&self, fault: RuntimeFault) {
    if let Some(publisher) = &self.observations {
      publisher.emit(EventKind::RuntimeError(fault));
    }
  }

  /// Identifies the outstanding request whose deadline expired.
  pub(super) fn observe_timeout(&self, pending: &PendingCall) {
    if let Some(publisher) = &self.observations {
      publisher.emit(EventKind::RequestTimedOut(pending_request(pending)));
    }
  }

  /// Reports a validation failure with a sanitized message ID.
  pub(super) fn observe_invalid(&self, message_id: &str) {
    if let Some(publisher) = &self.observations {
      publisher.emit(EventKind::ValidationFailed {
        message_id: sanitize_log_text(message_id),
      });
    }
  }

  /// Publishes a call with its originating operation and filtered payload.
  pub(super) fn observe_outgoing_call(
    &self,
    message_id: &str,
    call: &QueuedCall,
  ) {
    if let Some(publisher) = &self.observations {
      let event = protocol_message(
        self.config.protocol,
        Direction::Outgoing,
        MessageKind::Call,
        Some(message_id),
        (Some(&call.action), call.operation_id),
        None,
        Some(&call.payload),
      );
      publisher.emit(EventKind::Protocol(event));
    }
  }

  /// Keeps the request metadata for replies written during inbound dispatch.
  pub(super) fn begin_incoming_call(&mut self, message_id: &str, action: &str) {
    if let Some(publisher) = &mut self.observations {
      publisher.reply_to = known_action(action).map(|action| PendingRequest {
        message_id: message_id.to_owned(),
        action: action.to_owned(),
        operation_id: None,
      });
    }
  }

  /// OCPP IDs are independent in each direction. Match the referenced CALL.
  fn response_origin(
    &self,
    direction: Direction,
    kind: MessageKind,
    id: &str,
  ) -> (Option<&str>, Option<OperationId>) {
    if direction == Direction::Outgoing {
      self
        .observations
        .as_ref()
        .and_then(|publisher| publisher.reply_to.as_ref())
        .filter(|request| request.message_id == id)
        .map_or((None, None), |request| {
          (Some(request.action.as_str()), request.operation_id)
        })
    } else if matches!(kind, MessageKind::CallResult | MessageKind::CallError) {
      self
        .pending
        .as_ref()
        .filter(|p| p.message_id == id)
        .map_or((None, None), |p| {
          (Some(p.call.action.as_str()), p.call.operation_id)
        })
    } else {
      (None, None)
    }
  }

  /// Observes a request even when only the envelope could be decoded.
  pub(super) fn observe_request(
    &self,
    direction: Direction,
    kind: MessageKind,
    id: &str,
    action: &str,
    payload: Option<&Value>,
  ) {
    if let Some(publisher) = &self.observations {
      publisher.emit(EventKind::Protocol(protocol_message(
        self.config.protocol,
        direction,
        kind,
        Some(id),
        (Some(action), None),
        None,
        payload,
      )));
    }
  }

  /// Correlates a result before validation can consume the pending request.
  pub(super) fn observe_call_result(
    &self,
    direction: Direction,
    id: &str,
    payload: Option<&Value>,
  ) {
    if let Some(publisher) = &self.observations {
      let kind = MessageKind::CallResult;
      publisher.emit(EventKind::Protocol(protocol_message(
        self.config.protocol,
        direction,
        kind,
        Some(id),
        self.response_origin(direction, kind, id),
        None,
        payload,
      )));
    }
  }

  /// Translates a frame into an observation and correlates replies to calls.
  pub(super) fn observe_frame(&self, direction: Direction, frame: &OcppFrame) {
    let Some(publisher) = &self.observations else {
      return;
    };
    let event = match frame {
      OcppFrame::Call {
        message_id,
        action,
        payload,
      }
      | OcppFrame::Send {
        message_id,
        action,
        payload,
      } => {
        let kind = if matches!(frame, OcppFrame::Call { .. }) {
          MessageKind::Call
        } else {
          MessageKind::Send
        };
        self.observe_request(
          direction,
          kind,
          message_id,
          action,
          Some(payload),
        );
        return;
      }
      OcppFrame::CallResult {
        message_id,
        payload,
      } => {
        self.observe_call_result(direction, message_id, Some(payload));
        return;
      }
      OcppFrame::CallError {
        message_id, code, ..
      }
      | OcppFrame::CallResultError {
        message_id, code, ..
      } => {
        let kind = if matches!(frame, OcppFrame::CallError { .. }) {
          MessageKind::CallError
        } else {
          MessageKind::CallResultError
        };
        protocol_message(
          self.config.protocol,
          direction,
          kind,
          Some(message_id),
          self.response_origin(direction, kind, message_id),
          Some(code),
          None,
        )
      }
      OcppFrame::Unsupported {
        message_type,
        message_id,
      } => protocol_message(
        self.config.protocol,
        direction,
        MessageKind::Unsupported(*message_type),
        message_id.as_deref(),
        (None, None),
        None,
        None,
      ),
    };
    publisher.emit(EventKind::Protocol(event));
  }
}

/// Extracts identifiers without exposing the queued payload.
pub(super) fn pending_request(pending: &PendingCall) -> PendingRequest {
  PendingRequest {
    action: pending.call.action.clone(),
    message_id: pending.message_id.clone(),
    operation_id: pending.call.operation_id,
  }
}

/// Filters action names, error codes, and payloads for public observation.
fn protocol_message(
  protocol: OcppVersion,
  direction: Direction,
  kind: MessageKind,
  message_id: Option<&str>,
  origin: (Option<&str>, Option<OperationId>),
  code: Option<&str>,
  payload: Option<&Value>,
) -> ProtocolObservation {
  let (action, operation_id) = origin;
  let action = action.and_then(known_action);
  ProtocolObservation {
    direction,
    kind,
    message_id: message_id.map(sanitize_log_text),
    action: action.map(str::to_owned),
    operation_id,
    error_code: code
      .and_then(OcppErrorCode::parse)
      .map(|code| code.as_str().to_owned()),
    payload: action.zip(payload).and_then(|(action, value)| {
      super::redaction::observed_payload(
        protocol, direction, kind, action, value,
      )
    }),
  }
}

/// Allows only recognized OCPP names through to observers.
fn known_action(action: &str) -> Option<&str> {
  // Unknown actions can contain arbitrary user-supplied text.
  (OutgoingAction::parse(action).is_some()
    || IncomingAction_V1_6::parse(action).is_some()
    || IncomingAction_V2_X::parse(action).is_some()
    || IncomingAction_V2_X::is_known_unsupported(action, OcppVersion::V2_1))
  .then_some(action)
}
