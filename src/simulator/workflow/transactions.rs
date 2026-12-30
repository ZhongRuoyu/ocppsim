//! Manages local sessions and their outstanding transaction requests.

use super::super::connector::ConnectorChange;
use super::super::payloads::{
  StartTransactionV1_6Request, StopTransactionV1_6Request, to_value,
};
use super::super::types::{Authorization, StopState, TransactionIdV1_6};
use super::super::{
  ConnectorStatus, Engine, IdTokenType, LogLevel, OcppVersion, OutgoingAction,
  PendingContext, QueuedCall, REDACTED_SENSITIVE_VALUE, Result, StopReason,
  TransactionEventRequest, TransactionState, TransactionTriggerReason,
  TxEventType, anyhow, map_stop_reason_v1_6, map_stop_reason_v2_x,
  now_timestamp, validate_outbound_id_token,
};

impl Engine {
  /// Starts a local transaction and enqueues protocol-specific start messages.
  pub(in crate::simulator) fn start_transaction(
    &mut self,
    connector: u16,
    id_token: String,
    remote_start: bool,
    remote_start_id: Option<i64>,
    is_connected: bool,
  ) -> Result<()> {
    self.start_transaction_with_token_type(
      connector,
      id_token,
      IdTokenType::Central.as_str().to_string(),
      remote_start,
      remote_start_id,
      is_connected,
    )
  }

  /// Starts a transaction while preserving the supplied token namespace.
  pub(in crate::simulator) fn start_transaction_with_token_type(
    &mut self,
    connector: u16,
    id_token: String,
    id_token_type: String,
    remote_start: bool,
    remote_start_id: Option<i64>,
    is_connected: bool,
  ) -> Result<()> {
    self.validate_start_connector(connector)?;
    self.validate_transaction_id_token(&id_token)?;

    let start_protocol = self.config.protocol;
    if is_connected {
      let action = match start_protocol {
        OcppVersion::V1_6 => OutgoingAction::StartTransaction.as_str(),
        OcppVersion::V2_0_1 | OcppVersion::V2_1 => {
          OutgoingAction::TransactionEvent.as_str()
        }
      };
      self.ensure_outbound_queue_capacity(action)?;
    }

    let phase = self.charging_phase(connector);

    let local_tx_id = self.next_tx_id;
    self.next_tx_id = self.next_tx_id.saturating_add(1);

    let connector_state = self.connector_mut(connector)?;
    connector_state.start(
      TransactionState {
        charging_profile: None,
        started_online: is_connected,
        start_protocol,
        stop: StopState::Idle,
        end_sample: None,
        local_id: local_tx_id,
        transaction_uid: uuid::Uuid::new_v4().to_string(),
        id_token: id_token.clone(),
        id_token_type,
        credential_generation: 0,
        attempted_credential_generation: None,
        authorization: Authorization::Pending,
        v1_6_transaction_id: if is_connected
          && start_protocol == OcppVersion::V1_6
        {
          TransactionIdV1_6::Pending
        } else {
          TransactionIdV1_6::Unavailable
        },
        remote_start_id,
        seq_no: 0,
        highest_attempted_seq_no: 0,
      },
      phase,
    );
    let status = connector_state.status();
    // Preserve the change even for an offline start or a lost start reply.
    self.remember_status(connector, status);

    self.log(
      LogLevel::Info,
      format!(
        "Transaction started locally on connector {connector} with \
        idToken {REDACTED_SENSITIVE_VALUE}"
      ),
    );
    // Online dispatch publishes after the start and any remote profile
    // have both taken effect. Publishing here would expose the default
    // phase to subscribers even when the start overrides that default.
    if !is_connected {
      self.emit_runtime_state();
      self.log(
        LogLevel::Warn,
        "Not connected. Transaction state updated locally only.",
      );
      return Ok(());
    }

    let result = match start_protocol {
      OcppVersion::V1_6 => {
        let meter_start =
          self.connector_ref(connector)?.meter_values.energy_wh();
        let timestamp = now_timestamp();
        let payload = to_value(&StartTransactionV1_6Request {
          connector_id: connector,
          id_tag: &id_token,
          meter_start,
          timestamp: &timestamp,
        });
        self.try_enqueue_call(
          OutgoingAction::StartTransaction.as_str(),
          payload,
          PendingContext::StartTxV1_6 {
            connector,
            local_tx_id,
          },
        )
      }
      OcppVersion::V2_0_1 | OcppVersion::V2_1 => {
        let trigger_reason = if remote_start {
          TransactionTriggerReason::RemoteStart
        } else {
          TransactionTriggerReason::Authorized
        };
        self.enqueue_transaction_event(&TransactionEventRequest {
          connector,
          local_tx_id,
          event_type: TxEventType::Started,
          trigger_reason,
          id_token: Some(id_token),
          stopped_reason: None,
        })
      }
    };
    if result.is_err() {
      self.cancel_transaction_start(connector, local_tx_id)?;
    }
    result
  }

  /// Restores an accepted remote start before later events can pass it.
  ///
  /// A reconnect can reduce the queue limit. Keep each original sample
  /// and token until a slot opens, unless the session ended offline.
  pub(in crate::simulator) fn restore_remote_starts(&mut self) {
    while self.has_outbound_queue_capacity(1)
      && let Some(call) = self.retained_remote_starts.pop_front()
    {
      let PendingContext::TxEvent {
        connector,
        local_tx_id,
        seq_no,
        ..
      } = call.context
      else {
        unreachable!("retained remote start must be a transaction event");
      };
      if let Ok(tx) = self.transaction_mut(connector, local_tx_id) {
        // A trigger may have passed the sample whose slot this update took.
        // Keep the original payload without reissuing an attempted number.
        tx.seq_no = tx.seq_no.max(tx.highest_attempted_seq_no).max(seq_no);
        self.queue.push_back(call);
      }
    }
  }

  /// Finds the first event for this session whose write has not begun.
  pub(in crate::simulator) fn next_queued_transaction_event(
    &self,
    connector: u16,
    local_tx_id: u64,
  ) -> Option<(usize, TxEventType)> {
    self
      .queue
      .iter()
      .enumerate()
      .find_map(|(index, call)| match call.context {
        PendingContext::TxEvent {
          connector: target,
          local_tx_id: id,
          event_type,
          ..
        } if target == connector && id == local_tx_id => {
          Some((index, event_type))
        }
        _ => None,
      })
  }

  /// Moves the newly queued remote start ahead of this session's updates.
  pub(in crate::simulator) fn prioritize_remote_start_update(
    &mut self,
    index: usize,
    connector: u16,
    local_tx_id: u64,
  ) {
    let mut update = self.queue.pop_back().expect("queued remote start");
    let PendingContext::TxEvent { seq_no, .. } = &mut update.context else {
      unreachable!("remote start queued a transaction event");
    };
    // Rotate only this transaction's unsent sequence numbers. Reports retain
    // their own receipts and samples, even with other EVSEs interleaved.
    for call in self.queue.range_mut(index..).rev() {
      if let PendingContext::TxEvent {
        connector: target,
        local_tx_id: id,
        seq_no: previous,
        ..
      } = &mut call.context
        && *target == connector
        && *id == local_tx_id
      {
        std::mem::swap(seq_no, previous);
        // A trigger builds its payload from the rotated number at write.
        if !call.triggered_by_csms {
          call.payload["seqNo"] = (*previous).into();
        }
      }
    }
    update.payload["seqNo"] = (*seq_no).into();
    self.queue.insert(index, update);
  }

  /// Checks the credential length against the active protocol's limit.
  fn validate_transaction_id_token(&self, id_token: &str) -> Result<()> {
    validate_outbound_id_token(self.config.protocol, id_token)
      .map_err(anyhow::Error::msg)
  }

  /// Stops an active transaction and enqueues protocol-specific stop messages.
  pub(in crate::simulator) fn stop_transaction(
    &mut self,
    connector: u16,
    reason: Option<&str>,
    remote_stop: bool,
    is_connected: bool,
  ) -> Result<()> {
    let state = self.connector_ref(connector)?;
    let Some(transaction) = state.transaction.as_ref() else {
      return Err(anyhow!("No active transaction on connector {connector}."));
    };
    let local_tx_id = transaction.local_id;
    if !is_connected {
      return self.stop_transaction_offline(connector, local_tx_id);
    }
    let v1_6_tx_id = transaction.v1_6_transaction_id;
    let token = transaction.id_token.clone();

    match self.config.protocol {
      OcppVersion::V1_6 => self.stop_transaction_v1_6(
        connector,
        local_tx_id,
        v1_6_tx_id,
        token.as_str(),
        reason,
        remote_stop,
      )?,
      OcppVersion::V2_0_1 | OcppVersion::V2_1 => self.stop_transaction_v2_x(
        connector,
        local_tx_id,
        reason,
        remote_stop,
      )?,
    }
    let state = self.connector_mut(connector)?;
    let previous = state.status();
    state.begin_stop();
    let status = state.status();
    if previous != status {
      self.remember_status(connector, status);
    }
    self.log_transaction_stopped(connector);
    self.emit_runtime_state();
    Ok(())
  }

  /// Completes the local stop and warns that the CSMS was not contacted.
  fn stop_transaction_offline(
    &mut self,
    connector: u16,
    local_tx_id: u64,
  ) -> Result<()> {
    self.complete_transaction_stop(connector, local_tx_id)?;
    self.log_transaction_stopped(connector);
    self.log(LogLevel::Warn, "Transaction stop is local only.");
    self.emit_runtime_state();
    Ok(())
  }

  /// Captures a 1.6 stop even if the start has yet to supply its CSMS ID.
  fn stop_transaction_v1_6(
    &mut self,
    connector: u16,
    local_tx_id: u64,
    v1_6_tx_id: TransactionIdV1_6,
    token: &str,
    reason: Option<&str>,
    remote_stop: bool,
  ) -> Result<()> {
    self.ensure_outbound_queue_capacity(
      OutgoingAction::StopTransaction.as_str(),
    )?;
    let connector_state = self.connector_ref(connector)?;
    if v1_6_tx_id == TransactionIdV1_6::Unavailable {
      return Err(anyhow!(
        "Transaction on connector {connector} has no CSMS transaction ID \
        or pending StartTransaction request."
      ));
    }
    // The queued snapshot preserves the stop time and meter reading. Its
    // temporary unknown ID is replaced before transmission after start ACK.
    let tx_id = v1_6_tx_id.assigned().unwrap_or(-1);
    let timestamp = now_timestamp();
    let stop_reason =
      if connector_state
        .transaction
        .as_ref()
        .is_some_and(|transaction| {
          transaction.authorization == Authorization::Denied
        })
      {
        StopReason::DeAuthorized
      } else {
        map_stop_reason_v1_6(reason, remote_stop)
      };
    let reason_str =
      stop_reason.as_v1_6().unwrap_or(StopReason::Local.as_str());
    let payload = to_value(&StopTransactionV1_6Request {
      transaction_id: tx_id,
      timestamp: &timestamp,
      meter_stop: connector_state.meter_values.energy_wh(),
      id_tag: token,
      reason: reason_str,
    });
    if !self.enqueue_call(
      OutgoingAction::StopTransaction.as_str(),
      payload,
      PendingContext::StopTxV1_6 {
        connector,
        local_tx_id,
      },
    ) {
      return Err(anyhow!(
        "Outbound OCPP queue limit {} reached; cannot queue \
        StopTransaction request.",
        self.config.outbound_queue_limit
      ));
    }
    Ok(())
  }

  /// Iterates over the in-flight request followed by queued calls.
  pub(in crate::simulator) fn outstanding_calls(
    &self,
  ) -> impl Iterator<Item = &QueuedCall> {
    self
      .pending
      .iter()
      .map(|pending| &pending.call)
      .chain(self.queue.iter())
  }

  /// Holds a connector until its remote authorization leaves the queue
  /// and the pending exchange finishes, including failure or disconnect.
  pub(in crate::simulator) fn remote_start_pending(
    &self,
    connector: u16,
  ) -> bool {
    self.outstanding_calls().any(|call| {
      matches!(
        call.context,
        PendingContext::RemoteStartAuthorizeV1_6 { connector: target, .. }
          if target == connector
      )
    })
  }

  /// Includes both a queued end and one already awaiting its response.
  pub(in crate::simulator) fn transaction_end_pending(
    &self,
    connector: u16,
    local_tx_id: u64,
  ) -> bool {
    self
      .outstanding_calls()
      .any(|call| call.context.stop_target() == Some((connector, local_tx_id)))
  }

  /// Resolves transaction-dependent payloads and checks session identity.
  pub(in crate::simulator) fn prepare_transaction_write(
    &mut self,
    call: &mut QueuedCall,
  ) -> Result<()> {
    self.sample_triggered_readings(call)?;
    match call.context {
      PendingContext::StopTxV1_6 {
        connector,
        local_tx_id,
        ..
      } => {
        let tx = self.transaction_mut(connector, local_tx_id)?;
        call.payload["transactionId"] = tx
          .v1_6_transaction_id
          .assigned()
          .ok_or_else(|| anyhow!("The transaction has no CSMS ID."))?
          .into();
      }
      PendingContext::TxEvent {
        connector,
        local_tx_id,
        ..
      } => {
        self.transaction_mut(connector, local_tx_id)?;
      }
      _ => {}
    }
    Ok(())
  }

  /// Retains sequence and credential evidence even if the flush fails.
  pub(in crate::simulator) fn record_transaction_write(
    &mut self,
    context: &PendingContext,
  ) {
    if let PendingContext::TxEvent {
      connector,
      local_tx_id,
      seq_no,
      credential_generation,
      ..
    } = *context
    {
      let tx = self
        .transaction_mut(connector, local_tx_id)
        .expect("session checked before submission");
      // A trigger can pass older events during pending registration.
      tx.highest_attempted_seq_no = tx.highest_attempted_seq_no.max(seq_no);
      if let Some(generation) = credential_generation {
        tx.attempted_credential_generation = Some(generation);
      }
    }
  }

  /// Queues the final event with the effective trigger and stop reason.
  fn stop_transaction_v2_x(
    &mut self,
    connector: u16,
    local_tx_id: u64,
    reason: Option<&str>,
    remote_stop: bool,
  ) -> Result<()> {
    let deauthorized = self
      .connector_ref(connector)?
      .transaction
      .as_ref()
      .is_some_and(|transaction| {
        transaction.authorization == Authorization::Denied
      });
    let (trigger_reason, stopped_reason) = if deauthorized {
      (
        TransactionTriggerReason::Deauthorized,
        StopReason::DeAuthorized,
      )
    } else {
      let trigger_reason = if remote_stop {
        TransactionTriggerReason::RemoteStop
      } else {
        TransactionTriggerReason::StopAuthorized
      };
      (
        trigger_reason,
        map_stop_reason_v2_x(self.config.protocol, reason, remote_stop),
      )
    };
    self.enqueue_transaction_event(&TransactionEventRequest {
      connector,
      local_tx_id,
      event_type: TxEventType::Ended,
      trigger_reason,
      id_token: None,
      stopped_reason: Some(stopped_reason),
    })
  }

  /// Identifies the connector whose transaction stopped locally.
  fn log_transaction_stopped(&mut self, connector: u16) {
    self.log(
      LogLevel::Info,
      format!("Transaction stopped locally on connector {connector}"),
    );
  }

  /// Parses terminal input in command order.
  #[cfg(any(feature = "terminal", test))]
  pub(in crate::simulator) fn set_connector_status(
    &mut self,
    connector: u16,
    status: &str,
    is_connected: bool,
  ) -> Result<()> {
    let status = ConnectorStatus::parse_local(status).ok_or_else(|| {
      anyhow!(
        "Invalid status. Use one of: Available, Preparing, Charging, \
         SuspendedEVSE, SuspendedEV, Finishing, Reserved, Unavailable, \
         Faulted, Occupied."
      )
    })?;
    self.change_connector(
      connector,
      ConnectorChange::Status(status),
      is_connected,
    )
  }

  /// Applies an operator action and reports its effective status.
  pub(in crate::simulator) fn change_connector(
    &mut self,
    connector: u16,
    change: ConnectorChange,
    is_connected: bool,
  ) -> Result<()> {
    let notify = is_connected && self.post_boot_ocpp_requests_allowed();
    if notify {
      self.ensure_operation_capacity(
        OutgoingAction::StatusNotification.as_str(),
      )?;
    }
    let status = if connector == 0 && self.config.protocol == OcppVersion::V1_6
    {
      match change {
        ConnectorChange::Status(status)
          if ConnectorStatus::CONTROLLER_V1_6.contains(&status) =>
        {
          self.controller.set_local_status(status);
        }
        ConnectorChange::Condition(condition) => {
          self.controller.condition = condition;
        }
        _ => {
          return Err(anyhow!(
            "The controller status must be Available, Unavailable or Faulted."
          ));
        }
      }
      self.controller.status()
    } else {
      let protocol = self.config.protocol;
      let state = self.connector_mut(connector)?;
      state.operate(change, protocol)?;
      state.status()
    };
    self.mark_operation_applied();
    self.log(
      LogLevel::Info,
      format!("Connector {} status set to {}", connector, status.as_str()),
    );
    if notify {
      self.enqueue_status_notification(connector)?;
    } else {
      self.remember_status(connector, status);
    }
    if connector == 0 {
      self.reconcile_reservations(notify);
    }
    Ok(())
  }
}
