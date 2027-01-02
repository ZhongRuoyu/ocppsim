//! Connect caller receipts to the engine's local and protocol transitions.

use crate::ocpp::RejectionStatus;
use crate::simulator::operation::{
  ErrorKind, OperationError, OperationId, OperationOutcome, PendingOperation,
};

use super::super::{
  Command, Engine, LogLevel, OcppVersion, PendingContext, QueuedCall,
  ResponseStatus, TxEventType, Value,
};

/// Exists only during synchronous dispatch of a caller's command.
pub(in crate::simulator) struct Dispatch {
  /// Receipt associated with the command being processed.
  pub(super) operation: PendingOperation,
  /// Whether dispatch has already changed local state.
  applied: bool,
  /// Rejection recorded by a handler that reports a diagnostic and returns.
  failure: Option<OperationError>,
}

impl Engine {
  /// Publishes local effects before reporting completion or queueing.
  pub(in crate::simulator) fn handle_operation(
    &mut self,
    command: Command,
    connected: bool,
    operation: PendingOperation,
  ) {
    if let Command::StopTransaction {
      reason: Some(reason),
      ..
    } = &command
    {
      let supported = match self.config.protocol {
        OcppVersion::V1_6 => reason.as_v1_6(),
        version => reason.as_v2_x(version),
      };
      if supported.is_none() {
        operation.fail(ErrorKind::Unsupported, "Unsupported OCPP stop reason.");
        return;
      }
    }
    self.dispatch = Some(Dispatch {
      operation,
      applied: false,
      failure: None,
    });
    let local_start = match command {
      Command::StartTransaction { connector, .. } if !connected => {
        Some(connector)
      }
      _ => None,
    };
    let result = self.handle_common_command(command, connected);
    let dispatch = self.dispatch.take().expect("active command dispatch");
    let operation = dispatch.operation;
    self.publish_state();
    if dispatch.applied {
      operation.applied();
    }
    if let Some(error) = dispatch.failure {
      operation.fail(error.kind(), error.message());
    } else if let Err(error) = result {
      let kind = error
        .downcast_ref::<OperationError>()
        .map_or(ErrorKind::InvalidInput, OperationError::kind);
      operation.fail(
        kind,
        crate::sensitive::sanitize_log_text(&error.to_string()),
      );
      // Keep command errors in the ordered diagnostic stream as well.
      self.log(LogLevel::Error, format!("Command failed: {error}"));
    } else if let Some(call) = self
      .queue
      .iter()
      .rev()
      .take_while(|call| call.operation_id == Some(operation.id()))
      .find(|call| call.operation.is_some())
    {
      operation.queued(&call.action);
    } else if let Some(connector) = local_start {
      operation.complete(self.transaction_started_outcome(connector, None));
    } else {
      operation.complete_local();
    }
  }

  /// Captures a successful start before the engine processes another command.
  pub(in crate::simulator) fn transaction_started_outcome(
    &self,
    connector: u16,
    message_id: Option<String>,
  ) -> OperationOutcome {
    let transaction = self.connectors[&connector]
      .transaction
      .as_ref()
      .expect("a successful start has an active transaction")
      .snapshot();
    OperationOutcome::TransactionStarted {
      transaction,
      message_id,
    }
  }

  /// Records application of the local part of a submitted command.
  pub(in crate::simulator) fn mark_operation_applied(&mut self) {
    if let Some(dispatch) = &mut self.dispatch {
      dispatch.applied = true;
    }
  }

  /// Records a command failure on paths that report a warning to the terminal.
  pub(in crate::simulator) fn reject_operation(
    &mut self,
    kind: ErrorKind,
    message: &'static str,
  ) {
    if let Some(dispatch) = &mut self.dispatch {
      dispatch.failure = Some(OperationError::new(kind, message));
    }
  }

  /// Finds the submission behind a command or a reply's follow-up calls.
  pub(in crate::simulator) fn operation_origin(&self) -> Option<OperationId> {
    self
      .dispatch
      .as_ref()
      .map(|dispatch| dispatch.operation.id())
      .or(self.response_origin)
  }

  /// Runs the existing side effects, preserving their causal relation to the
  /// original submission even when its receipt is already terminal.
  pub(in crate::simulator) fn with_response_origin<T>(
    &mut self,
    operation_id: Option<OperationId>,
    f: impl FnOnce(&mut Self) -> T,
  ) -> T {
    let previous = self.response_origin;
    self.response_origin = operation_id;
    let result = f(self);
    self.response_origin = previous;
    result
  }

  /// Extracts an action's decision from its validated response.
  pub(in crate::simulator) fn operation_response_status(
    &self,
    call: &QueuedCall,
    payload: &Value,
  ) -> Result<(), OperationError> {
    let status = match call.context {
      PendingContext::Boot | PendingContext::DataTransfer => {
        payload.get("status")
      }
      PendingContext::Authorize { .. } => match self.config.protocol {
        OcppVersion::V1_6 => payload.pointer("/idTagInfo/status"),
        _ => payload.pointer("/idTokenInfo/status"),
      },
      PendingContext::StartTxV1_6 { .. } => {
        payload.pointer("/idTagInfo/status")
      }
      // A stop confirmation can report a token decision after charging ends.
      PendingContext::TxEvent {
        event_type: TxEventType::Started | TxEventType::Updated,
        ..
      } => payload.pointer("/idTokenInfo/status"),
      _ => None,
    };
    if let Some(status) = status.and_then(Value::as_str)
      && status != ResponseStatus::Accepted.as_str()
    {
      let status = RejectionStatus::parse(status).ok_or_else(|| {
        OperationError::new(
          ErrorKind::Protocol,
          "Unrecognized response status.",
        )
      })?;
      return Err(OperationError::rejected(&call.action, status));
    }
    Ok(())
  }
}
