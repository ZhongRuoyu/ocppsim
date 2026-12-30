//! Correlates inbound results and errors with the outstanding call.

use crate::{ErrorKind, OperationError, OperationOutcome};

use super::super::types::StopState;
use super::super::{
  Engine, LogLevel, OcppErrorCode, PendingContext, Result, TxEventType, Value,
};

impl Engine {
  /// Applies a CALLRESULT to the current pending request context.
  pub(in crate::simulator) fn handle_call_result(
    &mut self,
    message_id: &str,
    payload: &Value,
  ) -> Result<()> {
    let Some(pending) = &self.pending else {
      self.log(
        LogLevel::Warn,
        format!("Unexpected CALLRESULT {message_id} (no pending request)."),
      );
      return Ok(());
    };
    if pending.message_id != message_id {
      self.log(
        LogLevel::Warn,
        format!(
          "CALLRESULT {} does not match pending {}.",
          message_id, pending.message_id
        ),
      );
      return Ok(());
    }

    let pending = self.pending.take().expect("pending exists");
    let call = pending.call;
    let status = call.operation.as_ref().map(|operation| {
      operation.mark_responded();
      self.operation_response_status(&call, payload)
    });
    let result = self.with_response_origin(call.operation_id, |engine| {
      engine.apply_call_result_context(&call.context, payload)
    });
    if result.is_ok() {
      self.emit_runtime_state();
    } else {
      self.publish_state();
    }
    if let (Some(operation), Some(status)) = (call.operation, status) {
      let outcome = match status {
        Err(error) => Err(error),
        Ok(()) if result.is_ok() => Ok(match call.context {
          PendingContext::StartTxV1_6 { connector, .. }
          | PendingContext::TxEvent {
            connector,
            event_type: TxEventType::Started,
            ..
          } => self
            .transaction_started_outcome(connector, Some(pending.message_id)),
          _ => OperationOutcome::Acknowledged {
            action: call.action,
            message_id: pending.message_id,
          },
        }),
        Ok(()) => Err(OperationError::new(
          ErrorKind::Interrupted,
          "Could not apply the OCPP response locally.",
        )),
      };
      let data = match call.context {
        PendingContext::DataTransfer => payload.get("data"),
        _ => None,
      };
      operation.finish_response(outcome, data);
    }
    result
  }

  /// Applies failure handling for a matching response that failed validation.
  pub(in crate::simulator) fn reject_response(&mut self, message_id: &str) {
    let Some(pending) = &self.pending else {
      self.log(
        LogLevel::Warn,
        format!(
          "Unexpected invalid response {message_id} (no pending request)."
        ),
      );
      return;
    };
    if pending.message_id != message_id {
      self.log(
        LogLevel::Warn,
        format!(
          "Invalid response {} does not match pending {}.",
          message_id, pending.message_id
        ),
      );
      return;
    }

    self.observe_invalid(message_id);
    let pending = self.pending.take().expect("pending exists");
    // A malformed reply proves the peer responded, but it may already have
    // applied a stop.
    let _ = self.with_response_origin(pending.call.operation_id, |engine| {
      engine.handle_pending_failure_context(
        &pending.call.context,
        StopState::Uncertain,
      )
    });
    self.emit_runtime_state();
    if let Some(operation) = pending.call.operation {
      operation.mark_responded();
      operation.fail(
        ErrorKind::Protocol,
        format!("Invalid OCPP response to {}.", pending.call.action),
      );
    }
  }

  /// Handles CALLERROR for the current pending request and performs rollback.
  pub(in crate::simulator) fn handle_call_error(
    &mut self,
    message_id: &str,
    code: &str,
    description: &str,
  ) -> Result<()> {
    let Some(pending) = &self.pending else {
      self.log(
        LogLevel::Warn,
        format!("Unexpected CALLERROR {message_id}: {code} {description}"),
      );
      return Ok(());
    };
    if pending.message_id != message_id {
      self.log(
        LogLevel::Warn,
        format!(
          "CALLERROR {} does not match pending {}.",
          message_id, pending.message_id
        ),
      );
      return Ok(());
    }

    let pending = self.pending.take().expect("pending exists");
    self.log(
      LogLevel::Error,
      format!("{} failed: {} {}", pending.call.action, code, description),
    );

    let result =
      self.with_response_origin(pending.call.operation_id, |engine| {
        engine.handle_pending_failure_context(
          &pending.call.context,
          StopState::Idle,
        )
      });
    if result.is_ok() {
      self.emit_runtime_state();
    } else {
      self.publish_state();
    }
    if let Some(operation) = pending.call.operation {
      operation.mark_responded();
      // Raw peer descriptions and arbitrary error codes can contain secrets.
      let code =
        OcppErrorCode::parse(code).map_or("unknown", OcppErrorCode::as_str);
      operation.fail(ErrorKind::Protocol, format!("OCPP CALLERROR: {code}."));
    }
    result
  }
}
