//! Schedules heartbeats, writes WebSocket messages, and emits diagnostics.

use super::super::{
  Diagnostic, DisconnectRequested, Duration, Engine, EngineMessage,
  HeartbeatTask, Instant, LogLevel, Message, MissedTickBehavior, OcppErrorCode,
  QueuedCall, Result, SinkExt, Value, WorkState, WsError, WsMessageSink,
  build_call, build_call_error, build_call_result, build_call_result_error,
  json, sanitized_trace_frame_text,
};
use crate::ocpp::{checked_error_description, validate_heartbeat_interval};

impl Engine {
  /// Starts or restarts periodic heartbeat scheduling.
  pub(in crate::simulator) fn start_heartbeat(&mut self, seconds: u64) {
    if let Err(error) = validate_heartbeat_interval(seconds) {
      self.log(LogLevel::Warn, error);
      return;
    }

    self.replace_heartbeat_timer(Some(seconds));
    self.emit_snapshot();
  }

  /// Stops the periodic heartbeat task if one is active.
  pub(in crate::simulator) fn stop_heartbeat(&mut self) {
    if self.heartbeat.is_some() {
      self.replace_heartbeat_timer(None);
      self.emit_snapshot();
    }
  }

  /// Applies a validated interval without publishing a partial profile change.
  pub(in crate::simulator) fn replace_heartbeat_timer(
    &mut self,
    interval: Option<u64>,
  ) {
    if self.heartbeat.take().is_some() {
      self.mark_operation_applied();
      self.log(LogLevel::Info, "Periodic heartbeat stopped.");
    }
    let Some(seconds) = interval else {
      return;
    };

    let tx = self.self_cmd_tx.clone();
    let handle = tokio::spawn(async move {
      let mut ticker = tokio::time::interval(Duration::from_secs(seconds));
      ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
      loop {
        ticker.tick().await;
        if tx.send(EngineMessage::HeartbeatTick).is_err() {
          break;
        }
      }
    });
    self.heartbeat = Some(HeartbeatTask { seconds, handle });
    self.log(
      LogLevel::Info,
      format!("Periodic heartbeat started: every {seconds}s"),
    );
  }

  /// Sends a CALLRESULT frame for an inbound CALL.
  pub(in crate::simulator) async fn send_call_result(
    &mut self,
    write: &mut impl WsMessageSink,
    message_id: &str,
    payload: Value,
  ) -> Result<()> {
    let text = build_call_result(message_id, &payload);
    self
      .send_text(
        write,
        text,
        LogLevel::Tx,
        format!("CALLRESULT {message_id}"),
      )
      .await
  }

  /// Sends a CALLERROR frame for an inbound CALL.
  pub(in crate::simulator) async fn send_call_error(
    &mut self,
    write: &mut impl WsMessageSink,
    message_id: &str,
    code: &str,
    description: &str,
    details: Value,
  ) -> Result<()> {
    let description =
      checked_error_description(self.config.protocol, description)
        .unwrap_or_default();
    let text = build_call_error(message_id, code, description, &details);
    self
      .send_text(
        write,
        text,
        LogLevel::Tx,
        format!("CALLERROR {message_id} {code}"),
      )
      .await
  }

  /// Sends a CALLRESULTERROR frame for an invalid inbound CALLRESULT.
  pub(in crate::simulator) async fn send_call_result_error(
    &mut self,
    write: &mut impl WsMessageSink,
    message_id: &str,
    code: &str,
    description: &str,
    details: Value,
  ) -> Result<()> {
    let description =
      checked_error_description(self.config.protocol, description)
        .unwrap_or_default();
    let text = build_call_result_error(message_id, code, description, &details);
    self
      .send_text(
        write,
        text,
        LogLevel::Tx,
        format!("CALLRESULTERROR {message_id} {code}"),
      )
      .await
  }

  /// Records a payload validation failure before attempting its reply.
  pub(in crate::simulator) async fn reject_invalid_request(
    &mut self,
    write: &mut impl WsMessageSink,
    message_id: &str,
    description: &str,
  ) -> Result<()> {
    self.observe_invalid(message_id);
    self
      .send_format_violation(write, message_id, description)
      .await
  }

  /// Sends the protocol-specific format-violation CALLERROR.
  pub(in crate::simulator) async fn send_format_violation(
    &mut self,
    write: &mut impl WsMessageSink,
    message_id: &str,
    description: &str,
  ) -> Result<()> {
    self
      .send_call_error(
        write,
        message_id,
        OcppErrorCode::format_violation_for(self.config.protocol).as_str(),
        description,
        json!({}),
      )
      .await
  }

  /// Sends a reply and publishes the resulting state before its observation.
  pub(in crate::simulator) async fn send_text(
    &mut self,
    write: &mut impl WsMessageSink,
    text: String,
    level: LogLevel,
    summary: String,
  ) -> Result<()> {
    self
      .send_ws_message(write, Message::Text(text.clone().into()))
      .await?;
    if self.observations.is_some()
      && let Ok(frame) = crate::ocpp::parse_frame(&text)
    {
      // An outgoing reply can acknowledge a change made by its handler.
      self.publish_state();
      self.observe_frame(crate::simulator::events::Direction::Outgoing, &frame);
    }
    self.log_sent_text(level, &text, summary);
    Ok(())
  }

  /// Submits the selected CALL and flushes it under one write deadline.
  pub(in crate::simulator) async fn send_call_frame(
    &mut self,
    write: &mut impl WsMessageSink,
    call: QueuedCall,
  ) -> Result<()> {
    use tokio_tungstenite::tungstenite::Utf8Bytes;
    use tokio_tungstenite::tungstenite::error::ProtocolError;

    let message_id = self.next_message_id();
    let text =
      Utf8Bytes::from(build_call(&message_id, &call.action, &call.payload));
    // Keep the CALL in engine state across both waits. Disconnect and
    // task cancellation unwind queued and attempted calls differently.
    self.insert_queued_call(0, call);
    self
      .finish_ws_write(async |engine| {
        std::future::poll_fn(|cx| write.poll_ready_unpin(cx)).await?;
        let result = write.start_send_unpin(Message::Text(text.clone()));
        // Tungstenite refuses these frames before buffering them. An I/O
        // error during submission can already have exposed part of a CALL.
        if matches!(
          result,
          Err(
            WsError::WriteBufferFull(_)
              | WsError::AlreadyClosed
              | WsError::Protocol(ProtocolError::SendAfterClosing)
          )
        ) {
          return result;
        }
        engine.begin_call_write(message_id);
        result?;
        write.flush().await
      })
      .await?;
    let pending = self.pending.as_mut().expect("submitted CALL");
    // The response deadline starts only once the frame has flushed.
    pending.sent_at = Instant::now();
    let summary =
      format!("CALL {} {}", pending.message_id, pending.call.action);
    self.log_sent_text(LogLevel::Tx, &text, summary);
    Ok(())
  }

  /// Logs a flushed frame at the configured level of detail.
  fn log_sent_text(&self, level: LogLevel, text: &str, summary: String) {
    if self.config.trace_frames {
      self.log_trace(level, sanitized_trace_frame_text(text));
    } else {
      self.log(level, summary);
    }
  }

  /// Flushes one WebSocket message within the configured request deadline.
  ///
  /// A timeout can interrupt a partial write, so callers must discard the
  /// connection instead of retrying this message on the same transport.
  pub(in crate::simulator) async fn send_ws_message(
    &mut self,
    write: &mut impl WsMessageSink,
    message: Message,
  ) -> Result<()> {
    self
      .finish_ws_write(async |_| write.send(message).await)
      .await
  }

  /// Bounds a frame write or a flush of Tungstenite's queued close reply.
  pub(in crate::simulator) async fn finish_ws_write(
    &mut self,
    write: impl AsyncFnOnce(&mut Self) -> Result<(), WsError>,
  ) -> Result<()> {
    let timeout = self.config.request_timeout;
    let interrupt = self.interrupt_write.clone();
    let write = tokio::time::timeout(timeout, write(self));
    let result = if let Some(mut interrupt) = interrupt {
      // Prefer a ready write so a healthy connection sends its close frame.
      // A stalled write may be partial and the connection must be discarded.
      tokio::select! {
        biased;
        result = write => result,
        Ok(()) = interrupt.changed() => return Err(DisconnectRequested.into()),
      }
    } else {
      write.await
    };
    result.map_err(|_| {
      crate::OperationError::new(
        crate::ErrorKind::Timeout,
        format!(
          "WebSocket write timed out after {}s.",
          timeout.as_secs_f64()
        ),
      )
    })??;
    Ok(())
  }

  /// Allocates the next monotonic local OCPP message ID.
  fn next_message_id(&mut self) -> String {
    let message_id = format!("m{}", self.next_message_id);
    self.next_message_id = self.next_message_id.saturating_add(1);
    message_id
  }

  /// Publishes the same snapshot to diagnostic and state observers.
  pub(in crate::simulator) fn emit_snapshot(&mut self) {
    self.publish_state();
    if self.diagnostics.is_closed() {
      return;
    }
    let snapshot = self.diagnostic_snapshot();
    let _ = self
      .diagnostics
      .send(Diagnostic::Snapshot(snapshot, self.diagnostic_work()));
  }

  /// Reports state changes without a full diagnostic snapshot.
  pub(in crate::simulator) fn emit_runtime_state(&mut self) {
    self.publish_state();
    self.emit_diagnostic_work();
  }

  /// Reports intermediate work counts without copying the full state.
  pub(in crate::simulator) fn emit_diagnostic_work(&self) {
    if !self.diagnostics.is_closed() {
      let _ = self
        .diagnostics
        .send(Diagnostic::RuntimeState(self.diagnostic_work()));
    }
  }

  /// Describes unfinished work without counting deferred reports as
  /// occupied queue slots or scanning the backlog.
  fn diagnostic_work(&self) -> WorkState {
    let deferred_statuses =
      self.deferred_statuses.len() + self.waiting_status_triggers.len();
    WorkState {
      connected: self.connected,
      queue_depth: self.queue.len(),
      deferred_statuses,
      // A new transition can replace a deferred refresh in place.
      deferred_revision: if deferred_statuses == 0 {
        0
      } else {
        self.next_status_sequence
      },
      pending: self
        .pending
        .as_ref()
        .map(super::super::observation::pending_request),
      active_transactions: self
        .connectors
        .values()
        .filter(|connector| connector.transaction.is_some())
        .count(),
      pending_reconnect: self.security.pending_reconnect.is_some(),
    }
  }

  /// Emits a trace whose fields were redacted before JSON serialization.
  pub(in crate::simulator) fn log_trace(&self, level: LogLevel, text: String) {
    let _ = self.diagnostics.send(Diagnostic::Log {
      level,
      message: crate::sensitive::escape_control_characters(text),
    });
  }

  /// Emits one sanitized diagnostic log entry.
  pub(in crate::simulator) fn log<S: Into<String>>(
    &self,
    level: LogLevel,
    message: S,
  ) {
    if self.diagnostics.is_closed() {
      return;
    }
    let _ = self
      .diagnostics
      .send(Diagnostic::log(level, &message.into()));
  }
}
