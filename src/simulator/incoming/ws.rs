//! Decodes, validates, and routes incoming WebSocket frames.

use std::collections::btree_map::Entry;

use futures_util::SinkExt;

use crate::ocpp::{
  RecoveredEnvelope, checked_error_description, parse_frame_for_protocol,
  recover_envelope,
};
use crate::simulator::events::{Direction, EventKind, MessageKind};
use crate::simulator::observation::pending_request;

use super::super::support::{boot_interval_seconds, payload_integer};
use super::super::{
  BootRegistrationStatus, Engine, LogLevel, MAX_INBOUND_MESSAGE_IDS, Message,
  OcppErrorCode, OcppFrame, OcppVersion, PendingContext, Result, Value,
  WsMessageSink, anyhow, build_call_error, json, sanitized_trace_details,
  sanitized_trace_frame, sanitized_trace_payload,
};
use super::request::CompositeScheduleRequestV1_6;

/// Non-error outcomes of looking up and validating a CALL payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IncomingRequestSchemaValidation {
  /// The payload conforms to its request schema.
  Valid,
  /// The active dialect has no bundled schema for this request.
  MissingSchema,
}

/// Non-error outcomes of looking up and validating a CALLRESULT payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IncomingResponseSchemaValidation {
  /// The payload conforms to its response schema.
  Valid,
  /// The active dialect has no bundled schema for this response.
  MissingSchema,
}

impl Engine {
  /// Handles an inbound WebSocket frame and returns true when the peer closes.
  pub(in crate::simulator) async fn handle_ws_message(
    &mut self,
    frame: Message,
    write: &mut impl WsMessageSink,
  ) -> Result<bool> {
    match frame {
      Message::Text(text) => {
        self.handle_ws_text(text.to_string(), write).await?;
      }
      Message::Close(close) => {
        let reason = close.as_ref().map_or_else(
          || "No reason".to_string(),
          |item| item.reason.to_string(),
        );
        self.log(
          LogLevel::Info,
          format!("Connection closed by CSMS: {reason}"),
        );
        // Tungstenite queues the close reply when it reads the peer's frame.
        self.finish_ws_write(async |_| write.flush().await).await?;
        return Ok(true);
      }
      Message::Ping(payload) => {
        self.send_ws_message(write, Message::Pong(payload)).await?;
      }
      Message::Pong(_) | Message::Binary(_) | Message::Frame(_) => {}
    }
    Ok(false)
  }

  /// Parses inbound OCPP text frames and dispatches protocol-level handlers.
  pub(in crate::simulator) async fn handle_ws_text(
    &mut self,
    text: String,
    write: &mut impl WsMessageSink,
  ) -> Result<()> {
    let result = match parse_frame_for_protocol(self.config.protocol, &text) {
      Ok(frame) => self.handle_parsed_ws_frame(frame, write).await,
      Err(error) => self.handle_undecodable_frame(write, &text, &error).await,
    };
    if let Some(observer) = &mut self.observations {
      observer.reply_to = None;
    }
    result?;
    self.emit_runtime_state();
    Ok(())
  }

  /// Routes frames and applies registration and duplicate checks to requests.
  async fn handle_parsed_ws_frame(
    &mut self,
    frame: OcppFrame,
    write: &mut impl WsMessageSink,
  ) -> Result<()> {
    self.observe_frame(Direction::Incoming, &frame);
    if self.config.trace_frames {
      self.log_trace(LogLevel::Rx, sanitized_trace_frame(&frame));
    }
    match frame {
      OcppFrame::Call {
        message_id,
        action,
        payload,
      } => {
        if !self
          .accept_inbound_call(write, &message_id, &action)
          .await?
        {
          return Ok(());
        }
        self.log(LogLevel::Rx, format!("CALL {message_id} {action}"));
        self
          .handle_incoming_call(write, &message_id, &action, payload)
          .await?;
      }
      OcppFrame::CallResult {
        message_id,
        payload,
      } => {
        self
          .handle_call_result_frame(write, &message_id, &payload)
          .await?;
      }
      OcppFrame::CallError {
        message_id,
        code,
        description,
        details,
      } => {
        self.handle_call_error_frame(
          &message_id,
          &code,
          &description,
          details.as_ref(),
        )?;
      }
      OcppFrame::CallResultError {
        message_id,
        code,
        description,
        details,
      } => {
        self.handle_call_result_error_frame(
          &message_id,
          &code,
          &description,
          details.as_ref(),
        );
      }
      OcppFrame::Send {
        message_id,
        action,
        payload,
      } => {
        if !self.accept_unique_inbound_send_id(&message_id)? {
          return Ok(());
        }
        self.handle_send_frame(&message_id, &action, &payload);
      }
      OcppFrame::Unsupported {
        message_type,
        message_id,
      } => {
        self.log(
          LogLevel::Warn,
          format!("Unsupported message type {message_type}."),
        );
        if self.config.protocol == OcppVersion::V1_6 {
          return Ok(());
        }
        let id = message_id.unwrap_or_else(|| "-1".to_string());
        let error = build_call_error(
          &id,
          OcppErrorCode::MessageTypeNotSupported.as_str(),
          "Unsupported OCPP message type",
          &json!({}),
        );
        self
          .send_text(write, error, LogLevel::Tx, "CALLERROR".to_string())
          .await?;
      }
    }
    Ok(())
  }

  /// Logs the peer's error and applies it to the matching pending call.
  fn handle_call_error_frame(
    &mut self,
    message_id: &str,
    code: &str,
    description: &str,
    details: Option<&Value>,
  ) -> Result<()> {
    // A malformed error cannot establish that the peer rejected a stop.
    if !self.valid_error_fields(code, description, details) {
      self.log(LogLevel::Warn, format!("Invalid CALLERROR {message_id}"));
      self.reject_response(message_id);
      return Ok(());
    }
    self.log(
      LogLevel::Rx,
      format!("CALLERROR {message_id} {code} {description}"),
    );
    if self.config.trace_frames
      && let Some(details) = details
    {
      self.log_trace(
        LogLevel::Rx,
        format!("CALLERROR details={}", sanitized_trace_details(details)),
      );
    }
    self.handle_call_error(message_id, code, description)
  }

  /// Checks the error fields against the negotiated OCPP dialect.
  fn valid_error_fields(
    &self,
    code: &str,
    description: &str,
    details: Option<&Value>,
  ) -> bool {
    // None denotes a verified object whose members could not be decoded.
    details.is_none_or(Value::is_object)
      && OcppErrorCode::is_valid_for(self.config.protocol, code)
      && checked_error_description(self.config.protocol, description).is_some()
  }

  /// Checks registration and tracks CALL IDs for the WebSocket session.
  async fn accept_inbound_call(
    &mut self,
    write: &mut impl WsMessageSink,
    message_id: &str,
    action: &str,
  ) -> Result<bool> {
    self.begin_incoming_call(message_id, action);
    match (self.config.protocol, self.boot_registration_status) {
      (
        OcppVersion::V1_6,
        BootRegistrationStatus::Rejected | BootRegistrationStatus::Failed,
      ) => {
        self.log(
          LogLevel::Warn,
          format!(
            "Ignoring inbound CALL {action} while boot registration is {:?}.",
            self.boot_registration_status
          ),
        );
        return Ok(false);
      }
      // OCPP 2.x B03.FR.08 also applies to triggers for an early boot.
      (_, BootRegistrationStatus::Rejected) => {
        // SecurityError takes precedence even for duplicates, but a retry
        // after registration must still be recognized on this connection.
        self.record_inbound_message_id(message_id)?;
        self
          .send_call_error(
            write,
            message_id,
            OcppErrorCode::SecurityError.as_str(),
            "Boot registration was rejected.",
            json!({}),
          )
          .await?;
        return Ok(false);
      }
      _ => {}
    }
    if self.record_inbound_message_id(message_id)? {
      return Ok(true);
    }
    self.observe_invalid(message_id);
    self.log_duplicate_inbound_message_id(message_id);
    self
      .send_call_error(
        write,
        message_id,
        OcppErrorCode::OccurrenceConstraintViolation.as_str(),
        "Duplicate OCPP messageId",
        json!({}),
      )
      .await?;
    Ok(false)
  }

  /// Records a new SEND ID and drops duplicates without replying.
  fn accept_unique_inbound_send_id(
    &mut self,
    message_id: &str,
  ) -> Result<bool> {
    if self.record_inbound_message_id(message_id)? {
      return Ok(true);
    }
    self.observe_invalid(message_id);
    self.log_duplicate_inbound_message_id(message_id);
    Ok(false)
  }

  /// Records a message ID for this session or fails at the tracking limit.
  fn record_inbound_message_id(&mut self, message_id: &str) -> Result<bool> {
    if self.incoming_message_ids.contains(message_id) {
      return Ok(false);
    }
    // End this connection instead of forgetting earlier IDs and allowing
    // their requests to be dispatched again within the same OCPP session.
    if self.incoming_message_ids.len() >= MAX_INBOUND_MESSAGE_IDS {
      return Err(anyhow!(
        "Inbound OCPP message ID limit {MAX_INBOUND_MESSAGE_IDS} reached; \
        reconnect to start a new connection."
      ));
    }
    Ok(self.incoming_message_ids.insert(message_id.to_string()))
  }

  /// Reports an ID reused within the current connection.
  fn log_duplicate_inbound_message_id(&mut self, message_id: &str) {
    self.log(
      LogLevel::Warn,
      format!("Duplicate inbound OCPP messageId {message_id}."),
    );
  }

  /// Validates replies and sends corrections in strict OCPP 2.1 mode.
  async fn handle_call_result_frame(
    &mut self,
    write: &mut impl WsMessageSink,
    message_id: &str,
    payload: &Value,
  ) -> Result<()> {
    self.log(LogLevel::Rx, format!("CALLRESULT {message_id}"));
    let Some((action, error)) =
      self.call_result_schema_error(message_id, payload)
    else {
      self.handle_call_result(message_id, payload)?;
      return Ok(());
    };

    self.log(
      LogLevel::Warn,
      format!("Response schema validation failed for {action}: {error}"),
    );
    self.reject_call_result(write, message_id, &error).await
  }

  /// Completes a matching invalid reply before writing any correction.
  async fn reject_call_result(
    &mut self,
    write: &mut impl WsMessageSink,
    message_id: &str,
    error: &str,
  ) -> Result<()> {
    let send_correction =
      self.config.strict && self.config.protocol == OcppVersion::V2_1;
    if send_correction && let Some(observer) = &mut self.observations {
      observer.reply_to = self.pending.as_ref().map(pending_request);
    }
    // The response has already arrived. Apply its failure even if writing
    // the correction times out or the connection closes.
    self.reject_response(message_id);
    if send_correction {
      self
        .send_call_result_error(
          write,
          message_id,
          OcppErrorCode::format_violation_for(self.config.protocol).as_str(),
          error,
          json!({}),
        )
        .await?;
    }
    Ok(())
  }

  /// Logs an OCPP 2.1 error about a previously sent result.
  fn handle_call_result_error_frame(
    &mut self,
    message_id: &str,
    code: &str,
    description: &str,
    details: Option<&Value>,
  ) {
    // This refers to a reply we sent, even if our pending call has the same ID.
    if !self.valid_error_fields(code, description, details) {
      self.observe_invalid(message_id);
      self.log(
        LogLevel::Warn,
        format!("Invalid CALLRESULTERROR {message_id}"),
      );
      return;
    }
    self.log(
      LogLevel::Warn,
      format!("Received CALLRESULTERROR {message_id} {code} {description}"),
    );
    if self.config.trace_frames
      && let Some(details) = details
    {
      self.log_trace(
        LogLevel::Warn,
        format!(
          "CALLRESULTERROR details={}",
          sanitized_trace_details(details)
        ),
      );
    }
  }

  /// Traces a one-way OCPP 2.1 message without sending a reply.
  fn handle_send_frame(
    &mut self,
    message_id: &str,
    action: &str,
    payload: &Value,
  ) {
    self.log(
      LogLevel::Warn,
      format!("Received SEND {message_id} {action} (no response expected)"),
    );
    if self.config.trace_frames {
      self.log_trace(
        LogLevel::Rx,
        format!("SEND payload={}", sanitized_trace_payload(action, payload)),
      );
    }
  }

  /// Reports a malformed frame without exposing any of its raw contents.
  fn report_malformed_frame(&self, bytes: usize, error: &str) {
    if let Some(observer) = &self.observations {
      observer.emit(EventKind::MalformedFrame { bytes });
    }
    if self.config.trace_frames {
      self.log(LogLevel::Rx, "Malformed OCPP frame omitted from trace.");
    }
    self.log(LogLevel::Warn, format!("Malformed OCPP frame: {error}"));
  }

  /// Logs a recovered envelope without exposing the skipped payload.
  fn log_undecodable_payload(&self, kind: &str, message_id: &str) {
    if self.config.trace_frames {
      self.log(
        LogLevel::Rx,
        format!("{kind} {message_id} (payload omitted)"),
      );
    }
    self.log(
      LogLevel::Warn,
      format!("{kind} {message_id} payload could not be decoded."),
    );
  }

  /// Dispatches decisions that require only the envelope. Never supplies
  /// an invented payload to schema validation or an action handler.
  async fn handle_undecodable_frame(
    &mut self,
    write: &mut impl WsMessageSink,
    text: &str,
    error: &str,
  ) -> Result<()> {
    use RecoveredEnvelope as Envelope;
    match recover_envelope(self.config.protocol, text) {
      Some(Envelope::Frame(frame)) => {
        return self.handle_parsed_ws_frame(frame, write).await;
      }
      Some(Envelope::Request {
        message_id,
        action,
        send,
      }) => {
        let (kind, name) = if send {
          (MessageKind::Send, "SEND")
        } else {
          (MessageKind::Call, "CALL")
        };
        self.observe_request(
          Direction::Incoming,
          kind,
          &message_id,
          &action,
          None,
        );
        self.log_undecodable_payload(name, &message_id);
        if send {
          self.accept_unique_inbound_send_id(&message_id)?;
          return Ok(());
        }
        if !self
          .accept_inbound_call(write, &message_id, &action)
          .await?
        {
          return Ok(());
        }
        // Strict schema validation takes precedence over action lookup.
        if self.config.strict
          && crate::embedded_schemas::incoming_request_schema_text(
            self.config.protocol,
            &action,
          )
          .is_some()
        {
          return self.reject_invalid_request(write, &message_id, error).await;
        }
        return self
          .dispatch_incoming_call(write, &message_id, &action, Err(error))
          .await;
      }
      Some(Envelope::CallResult(message_id)) => {
        self.observe_call_result(Direction::Incoming, &message_id, None);
        self.log_undecodable_payload("CALLRESULT", &message_id);
        if self
          .pending
          .as_ref()
          .is_some_and(|p| p.message_id == message_id)
        {
          self.reject_call_result(write, &message_id, error).await?;
        }
        return Ok(());
      }
      malformed => {
        self.report_malformed_frame(text.len(), error);
        if let Some(Envelope::MalformedResponse(id)) = malformed
          && self.pending.as_ref().is_some_and(|p| {
            p.requires_response_validation() && p.message_id == id
          })
        {
          self.reject_response(&id);
        }
      }
    }

    let call_error = build_call_error(
      "-1",
      OcppErrorCode::ProtocolError.as_str(),
      "Malformed OCPP frame",
      &json!({ "reason": error.to_string() }),
    );
    self
      .send_text(write, call_error, LogLevel::Tx, "CALLERROR".to_string())
      .await
  }

  /// Dispatches an inbound CALL to the active protocol-version handler.
  pub(in crate::simulator) async fn handle_incoming_call(
    &mut self,
    write: &mut impl WsMessageSink,
    message_id: &str,
    action: &str,
    payload: Value,
  ) -> Result<()> {
    if self
      .handle_get_composite_schedule_unit_error(
        write, message_id, action, &payload,
      )
      .await?
    {
      return Ok(());
    }

    if self.config.strict {
      match self.validate_incoming_request_schema(action, &payload) {
        Ok(IncomingRequestSchemaValidation::Valid) => {}
        Ok(IncomingRequestSchemaValidation::MissingSchema) => {
          self.log(
            LogLevel::Warn,
            format!(
              "Strict schema coverage is missing for {} request {action}; \
              payload validation skipped.",
              self.config.protocol.label()
            ),
          );
        }
        Err(error) => {
          self.log(
            LogLevel::Warn,
            format!("Strict schema validation failed for {action}: {error}"),
          );
          self
            .reject_invalid_request(write, message_id, &error.to_string())
            .await?;
          return Ok(());
        }
      }
    }

    self
      .dispatch_incoming_call(write, message_id, action, Ok(&payload))
      .await
  }

  /// Classifies the action before requiring a decoded body for its handler.
  async fn dispatch_incoming_call(
    &mut self,
    write: &mut impl WsMessageSink,
    message_id: &str,
    action: &str,
    payload: Result<&Value, &str>,
  ) -> Result<()> {
    match self.config.protocol {
      OcppVersion::V1_6 => {
        self
          .handle_incoming_call_v1_6(write, message_id, action, payload)
          .await
      }
      OcppVersion::V2_0_1 | OcppVersion::V2_1 => {
        self
          .handle_incoming_call_v2_x(write, message_id, action, payload)
          .await
      }
    }
  }

  /// Handles invalid 1.6 schedule units before general schema validation.
  async fn handle_get_composite_schedule_unit_error(
    &mut self,
    write: &mut impl WsMessageSink,
    message_id: &str,
    action: &str,
    payload: &Value,
  ) -> Result<bool> {
    if self.config.protocol != OcppVersion::V1_6
      || action != "GetCompositeSchedule"
    {
      return Ok(false);
    }

    let invalid_unit =
      match CompositeScheduleRequestV1_6::invalid_charging_rate_unit(payload) {
        Ok(value) => value,
        Err(error) => {
          self
            .reject_invalid_request(write, message_id, &error.to_string())
            .await?;
          return Ok(true);
        }
      };
    let Some(unit) = invalid_unit else {
      return Ok(false);
    };

    self.observe_invalid(message_id);
    self
      .send_call_error(
        write,
        message_id,
        OcppErrorCode::PropertyConstraintViolation.as_str(),
        &format!("Invalid chargingRateUnit `{unit}`."),
        json!({}),
      )
      .await?;
    Ok(true)
  }

  /// Validates an inbound CALL payload against the checked-in request schema.
  fn validate_incoming_request_schema(
    &mut self,
    action: &str,
    payload: &Value,
  ) -> Result<IncomingRequestSchemaValidation> {
    let protocol = self.config.protocol;
    let cache_key = incoming_request_validator_cache_key(protocol, action);
    let validator = match self.incoming_request_validators.entry(cache_key) {
      Entry::Occupied(entry) => entry.into_mut(),
      Entry::Vacant(entry) => {
        let Some(schema_text) =
          crate::embedded_schemas::incoming_request_schema_text(
            protocol, action,
          )
        else {
          return Ok(IncomingRequestSchemaValidation::MissingSchema);
        };
        let schema: Value = serde_json::from_str(schema_text)?;
        let validator = jsonschema::validator_for(&schema)?;
        entry.insert(validator)
      }
    };

    let errors = validator
      .iter_errors(payload)
      .take(5)
      .map(|error| error.masked_with("<redacted>").to_string())
      .collect::<Vec<_>>();
    if errors.is_empty() {
      return Ok(IncomingRequestSchemaValidation::Valid);
    }

    Err(anyhow!(errors.join("; ")))
  }

  /// Checks matching replies against the request and applicable schema.
  fn call_result_schema_error(
    &mut self,
    message_id: &str,
    payload: &Value,
  ) -> Option<(String, String)> {
    let pending = self.pending.as_ref()?;
    if pending.message_id != message_id {
      return None;
    }
    // The response schema cannot express a requirement that depends on
    // whether this particular transaction event carried an idToken.
    if matches!(
      pending.call.context,
      PendingContext::TxEvent { .. } | PendingContext::CompletedTxEvent { .. }
    ) && pending.call.payload.get("idToken").is_some()
      && !payload["idTokenInfo"]["status"].is_string()
    {
      return Some((
        pending.call.action.clone(),
        "A TransactionEvent with idToken requires idTokenInfo.status.".into(),
      ));
    }
    let required = pending.requires_response_validation();
    if !self.config.strict && !required {
      return None;
    }
    let action = pending.call.action.clone();

    match self.validate_incoming_response_schema(&action, payload) {
      Ok(IncomingResponseSchemaValidation::Valid) => None,
      Ok(IncomingResponseSchemaValidation::MissingSchema) if required => {
        Some((action, "No response schema is available.".to_owned()))
      }
      Ok(IncomingResponseSchemaValidation::MissingSchema) => {
        self.log(
          LogLevel::Warn,
          format!(
            "Strict schema coverage is missing for {} response {action}; \
            payload validation skipped.",
            self.config.protocol.label()
          ),
        );
        None
      }
      Err(error) => Some((action, error.to_string())),
    }
  }

  /// Validates an inbound CALLRESULT against its schema and engine limits.
  fn validate_incoming_response_schema(
    &mut self,
    action: &str,
    payload: &Value,
  ) -> Result<IncomingResponseSchemaValidation> {
    let protocol = self.config.protocol;
    let cache_key = incoming_validator_cache_key(protocol, action);
    let validator = match self.incoming_response_validators.entry(cache_key) {
      Entry::Occupied(entry) => entry.into_mut(),
      Entry::Vacant(entry) => {
        let Some(schema_text) =
          crate::embedded_schemas::incoming_response_schema_text(
            protocol, action,
          )
        else {
          return Ok(IncomingResponseSchemaValidation::MissingSchema);
        };
        let schema: Value = serde_json::from_str(schema_text)?;
        let validator = jsonschema::validator_for(&schema)?;
        entry.insert(validator)
      }
    };

    let errors = validator
      .iter_errors(payload)
      .take(5)
      .map(|error| error.masked_with("<redacted>").to_string())
      .collect::<Vec<_>>();
    if !errors.is_empty() {
      return Err(anyhow!(errors.join("; ")));
    }
    // Schema validation alone does not enforce the protocol's integer range.
    if action == crate::ocpp::OutgoingAction::BootNotification.as_str()
      && boot_interval_seconds(protocol, &payload["interval"]).is_none()
    {
      return Err(anyhow!("interval must be a whole number of seconds."));
    }
    // The 1.6 schema leaves transactionId unbounded. A start can only
    // succeed if subsequent messages can reference the assigned ID.
    if action == crate::ocpp::OutgoingAction::StartTransaction.as_str()
      && payload_integer::<i64>(&payload["transactionId"]).is_none()
    {
      return Err(anyhow!(
        "transactionId must fit in a signed 64-bit integer."
      ));
    }
    Ok(IncomingResponseSchemaValidation::Valid)
  }
}

/// Builds the request validator lookup key for the active dialect.
fn incoming_request_validator_cache_key(
  protocol: OcppVersion,
  action: &str,
) -> String {
  incoming_validator_cache_key(protocol, action)
}

/// Combines subprotocol and action to isolate cached schemas by version.
fn incoming_validator_cache_key(protocol: OcppVersion, action: &str) -> String {
  format!("{}:{action}", protocol.subprotocol())
}
