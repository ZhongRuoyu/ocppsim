//! Correlates inbound results and errors with the outstanding call.

use crate::{ErrorKind, OperationError, OperationOutcome};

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
    let result = self.with_response_origin(
      call.operation_id,
      &call.context,
      |engine, context| engine.apply_call_result_context(context, payload),
    );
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

  /// Rolls back a request whose response failed validation.
  pub(in crate::simulator) fn reject_call_result(&mut self, message_id: &str) {
    let Some(pending) = &self.pending else {
      self.log(
        LogLevel::Warn,
        format!(
          "Unexpected invalid CALLRESULT {message_id} (no pending request)."
        ),
      );
      return;
    };
    if pending.message_id != message_id {
      self.log(
        LogLevel::Warn,
        format!(
          "Invalid CALLRESULT {} does not match pending {}.",
          message_id, pending.message_id
        ),
      );
      return;
    }

    let pending = self.pending.take().expect("pending exists");
    let _ = self.with_response_origin(
      pending.call.operation_id,
      &pending.call.context,
      Self::handle_pending_failure_context,
    );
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

    let result = self.with_response_origin(
      pending.call.operation_id,
      &pending.call.context,
      Self::handle_pending_failure_context,
    );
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
