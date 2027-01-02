//! Manages local sessions and their outstanding transaction requests.

use super::super::connector::{ConnectorChange, TransactionEnd};
use super::super::payloads::{
  StartTransactionV1_6Request, StopTransactionV1_6Request, to_value,
};
use super::super::types::{
  Authorization, ChargingReport, StopState, StoredChargingProfile,
  TransactionIdV1_6,
};
use super::super::{
  ConnectorPhase, ConnectorStatus, Engine, IdTokenType, LogLevel, OcppVersion,
  OutgoingAction, PendingContext, QueuedCall, REDACTED_SENSITIVE_VALUE, Result,
  StopReason, TransactionEventRequest, TransactionState,
  TransactionTriggerReason, TxEventType, anyhow, map_stop_reason_v1_6,
  map_stop_reason_v2_x, now_timestamp, validate_outbound_id_token,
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
    self.begin_transaction(
      connector,
      (id_token, IdTokenType::Central.as_str().to_string()),
      remote_start,
      remote_start_id,
      is_connected,
      None,
    )
  }

  /// Starts a remote session with its validated profile already in effect.
  pub(in crate::simulator) fn start_remote_transaction(
    &mut self,
    connector: u16,
    id_token: String,
    id_token_type: Option<String>,
    remote_start_id: Option<i64>,
    profile: Option<StoredChargingProfile>,
  ) -> Result<()> {
    let kind =
      id_token_type.unwrap_or_else(|| IdTokenType::Central.as_str().into());
    self.begin_transaction(
      connector,
      (id_token, kind),
      true,
      remote_start_id,
      true,
      profile,
    )
  }

  /// Creates the local session before publishing or reporting its status.
  fn begin_transaction(
    &mut self,
    connector: u16,
    (id_token, id_token_type): (String, String),
    remote_start: bool,
    remote_start_id: Option<i64>,
    is_connected: bool,
    profile: Option<StoredChargingProfile>,
  ) -> Result<()> {
    self.validate_start_connector(connector)?;
    self.validate_transaction_id_token(&id_token)?;
    if is_connected && !remote_start {
      self.ensure_status_capacity(Some(connector))?;
    }

    let start_protocol = self.config.protocol;
    // OCPP 1.6 reserves a remote start at request admission. An
    // intervening remote stop must not consume the Authorize slot.
    if is_connected && !(remote_start && start_protocol == OcppVersion::V1_6) {
      let action = match start_protocol {
        OcppVersion::V1_6 => OutgoingAction::StartTransaction.as_str(),
        OcppVersion::V2_0_1 | OcppVersion::V2_1 => {
          OutgoingAction::TransactionEvent.as_str()
        }
      };
      self.ensure_outbound_queue_capacity(action)?;
    }

    let phase = self.charging_phase(connector);
    let has_override = profile.is_some();

    let local_tx_id = self.next_tx_id;
    self.next_tx_id = self.next_tx_id.saturating_add(1);

    let connector_state = self.connector_mut(connector)?;
    let previous = connector_state.status();
    connector_state.start(
      TransactionState {
        charging_profile: profile,
        started_online: is_connected,
        start_protocol,
        stop: StopState::Idle,
        start_status: None,
        stop_status: None,
        end_sample: None,
        provisional_changes: Vec::new(),
        latest_charging_state: None,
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
        pending_triggers: 0,
      },
      phase,
    );
    self.active_transactions += 1;
    // The transaction's override becomes visible to the existing schedule
    // calculation only after the session owns it. Capture just the result.
    if has_override {
      let phase = self.charging_phase(connector);
      self.connector_mut(connector)?.apply_limit(phase);
    }
    let status = self.connector_ref(connector)?.status();
    if is_connected {
      self.record_start_status(connector, local_tx_id, previous, status)?;
    } else {
      self.remember_status(connector, status);
    }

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

    let result =
      self.enqueue_start(connector, local_tx_id, id_token, remote_start);
    if result.is_err() {
      self.cancel_transaction_start(connector, local_tx_id)?;
    }
    result
  }

  /// Queues the version-specific start for the initialized session.
  fn enqueue_start(
    &mut self,
    connector: u16,
    local_tx_id: u64,
    id_token: String,
    remote_start: bool,
  ) -> Result<()> {
    match self.config.protocol {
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
        self.enqueue_reserved_call(
          OutgoingAction::StartTransaction.as_str(),
          payload,
          PendingContext::StartTxV1_6 {
            connector,
            local_tx_id,
          },
        );
        Ok(())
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
    }
  }

  /// Reconciliation supplies the surviving reports. Restore their places
  /// and transaction order ahead of work queued during registration.
  pub(super) fn admit_recovered_calls(&mut self) {
    let before = self.queue.len();
    // The whole prefix was already admitted before the outage. Do not
    // let a reduced limit put newer reports ahead of retained events.
    self.restore_retained_calls(self.retained_calls.len());
    self.queue.rotate_right(self.queue.len() - before);
    self.enqueue_deferred_status_notifications();
  }

  /// Restores unwritten calls in order, even after a queue limit reduction.
  /// Reserved predecessors retain their slots across registration.
  pub(in crate::simulator) fn restore_retained_calls(
    &mut self,
    reserved: usize,
  ) {
    for index in 0..self.retained_calls.len() {
      if index >= reserved
        && !self.retained_calls[0].context.is_charging_change()
        && !self.has_outbound_queue_capacity(1)
      {
        break;
      }
      let mut call = self.retained_calls.pop_front().expect("retained call");
      if let PendingContext::StatusNotification { report, .. } = call.context {
        // A status slot survives only if the same occurrence is still
        // due. A new offline state takes its own place in the backlog.
        let Some(status) = self.admit_deferred_status(report.sequence) else {
          continue;
        };
        call = status;
      }
      self.insert_queued_call(self.queue.len(), call);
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

  /// Gives the remote credential the next transmission (F01.FR.25).
  /// Section 1.3.2 allows delivery to differ from generation order.
  pub(in crate::simulator) fn prioritize_remote_start_update(
    &mut self,
    index: usize,
  ) {
    let update = self.queue.pop_back().expect("queued remote start");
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
    report: bool,
  ) -> Result<()> {
    let Some(transaction) = self.connector_ref(connector)?.transaction.as_ref()
    else {
      return Err(anyhow!("No active transaction on connector {connector}."));
    };
    let local_tx_id = transaction.local_id;
    let target = Some((connector, local_tx_id));
    if report {
      // Share the first attempt. Only an unwritten end can be replayed,
      // including when the CSMS adopts a stop queued by a local caller.
      if remote_stop {
        if self
          .pending
          .as_ref()
          .is_some_and(|pending| pending.call.context.stop_target() == target)
        {
          return Ok(());
        }
        if let Some(index) = self.queued_stop_index(connector, local_tx_id) {
          self.queue[index].committed_stop = true;
          return Ok(());
        }
      }
      if self.config.protocol == OcppVersion::V1_6 {
        if transaction.v1_6_transaction_id == TransactionIdV1_6::Unavailable {
          return Err(anyhow!(
            "Transaction on connector {connector} has no CSMS transaction ID \
             or pending StartTransaction request."
          ));
        }
      } else {
        self.ensure_transaction_can_queue_event(
          connector,
          local_tx_id,
          TxEventType::Ended,
        )?;
      }
    } else if self.transaction_end_pending(connector, local_tx_id) {
      return Err(
        crate::OperationError::new(
          crate::ErrorKind::Unavailable,
          "A transaction end is waiting for reconnection.",
        )
        .into(),
      );
    }
    if report && remote_stop {
      let last = self
        .retained_calls
        .positions((connector, local_tx_id))
        .next_back();
      if let Some(index) = last {
        self.restore_retained_calls(index + 1);
      }
      // A failed end can replenish one report on every retry. Drain
      // that much plus one whenever earlier work is waiting, including
      // while the restoration itself still needs to reach the wire.
      for _ in 0..2 {
        self.admit_oldest_status();
      }
    } else if self.connected {
      // Even a local-only stop can change status on a live connection.
      self.ensure_status_capacity(Some(connector))?;
    }
    if !report {
      return self.stop_transaction_offline(connector, local_tx_id, reason);
    }
    self.enqueue_stop(connector, local_tx_id, reason, remote_stop)
  }

  /// Queues an eligible stop. A denial settles an existing start and
  /// therefore needs no admission against the local status budget.
  pub(super) fn enqueue_stop(
    &mut self,
    connector: u16,
    local_tx_id: u64,
    reason: Option<&str>,
    remote_stop: bool,
  ) -> Result<()> {
    // E05.FR.10 is mandatory even at capacity. Like a remote stop,
    // it can own only one unsubmitted end per transaction.
    let end = (self.config.protocol != OcppVersion::V1_6)
      .then(|| self.end_event(connector, local_tx_id, reason, remote_stop));
    let committed = remote_stop
      || (end.is_some()
        && self
          .connector_ref(connector)?
          .transaction
          .as_ref()
          .is_some_and(|tx| tx.authorization == Authorization::Denied));
    let unplug = end
      .as_ref()
      .is_some_and(TransactionEventRequest::ends_disconnected);
    if !committed {
      let action = if self.config.protocol == OcppVersion::V1_6 {
        OutgoingAction::StopTransaction
      } else {
        OutgoingAction::TransactionEvent
      };
      self.ensure_outbound_queue_capacity(action.as_str())?;
    }
    if let Some(end) = end {
      self.enqueue_transaction_event(&end)?;
    } else {
      self.stop_transaction_v1_6(
        connector,
        local_tx_id,
        reason,
        remote_stop,
      )?;
    }
    self.queue.back_mut().expect("queued stop").committed_stop = committed;
    // Accept and reserve a matching retry immediately. A 1.6 stop
    // would otherwise hide the rollback behind another provisional
    // Finishing before a waiting trigger could sample it.
    if remote_stop
      && self.config.protocol == OcppVersion::V1_6
      && self.status_trigger_waiting(connector)
    {
      let tx = self.transaction_mut(connector, local_tx_id)?;
      if tx.stop == StopState::Idle {
        tx.stop = StopState::Queued;
      }
    } else {
      self.begin_stop(connector, local_tx_id, committed, unplug)?;
    }
    self.log_transaction_stopped(connector);
    self.emit_runtime_state();
    Ok(())
  }

  /// Applies the provisional indication at the point the stop takes effect.
  fn begin_stop(
    &mut self,
    connector: u16,
    local_tx_id: u64,
    reserved: bool,
    unplug: bool,
  ) -> Result<()> {
    let protocol = self.config.protocol;
    let state = self.connector_mut(connector)?;
    let previous = state.status();
    state.begin_stop();
    if unplug {
      // Earlier live triggers own the pre-disconnect sample. The physical
      // release itself survives even a withdrawal of the stop request.
      state
        .operate(ConnectorChange::Phase(ConnectorPhase::Available), protocol);
    }
    let status = state.status();
    if previous != status {
      let mut stop = self.pending_status(connector, previous, status);
      if let Some(pending) = &mut stop {
        pending.reserved = reserved;
        if unplug {
          // The physical release establishes this status independently
          // of the outcome of the end, even if the vehicle returns.
          pending.replaced_by = Some(status.wire_status(protocol));
        }
      }
      self.update_transaction_statuses(connector, local_tx_id, |tx| {
        tx.stop_status = stop;
      })?;
      self.reconcile_status(connector);
    }
    // Denial or an explicit disconnect can coincide with the stop.
    // Keep that occurrence in case the CSMS rejects the end.
    self.report_charging_change(connector, previous)
  }

  /// Completes the local receipt independently of outstanding delivery.
  fn stop_transaction_offline(
    &mut self,
    connector: u16,
    local_tx_id: u64,
    reason: Option<&str>,
  ) -> Result<()> {
    let end = (self.config.protocol != OcppVersion::V1_6)
      .then(|| self.end_event(connector, local_tx_id, reason, false));
    let mut outcome = TransactionEnd::Stopped;
    let mut replay = false;
    if let Some(end) = end {
      replay = self.transaction_mut(connector, local_tx_id)?.started_online;
      if replay {
        self.retain_completed_transaction(&end)?;
      }
      if end.ends_disconnected() {
        outcome = TransactionEnd::Disconnected;
      }
    }
    self.clear_transaction(connector, local_tx_id, outcome)?;
    self.log_transaction_stopped(connector);
    if !replay {
      self.log(LogLevel::Warn, "Transaction stop is local only.");
    }
    self.emit_runtime_state();
    Ok(())
  }

  /// Captures a 1.6 stop even if the start has yet to supply its CSMS ID.
  fn stop_transaction_v1_6(
    &mut self,
    connector: u16,
    local_tx_id: u64,
    reason: Option<&str>,
    remote_stop: bool,
  ) -> Result<()> {
    let connector_state = self.connector_ref(connector)?;
    let transaction = connector_state
      .transaction
      .as_ref()
      .expect("validated stop");
    // The queued snapshot preserves the stop time and meter reading. Its
    // temporary unknown ID is replaced before transmission after start ACK.
    let tx_id = transaction.v1_6_transaction_id.assigned().unwrap_or(-1);
    let timestamp = now_timestamp();
    let stop_reason = if transaction.authorization == Authorization::Denied {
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
      id_tag: &transaction.id_token,
      reason: reason_str,
    });
    self.enqueue_reserved_call(
      OutgoingAction::StopTransaction.as_str(),
      payload,
      PendingContext::StopTxV1_6 {
        connector,
        local_tx_id,
      },
    );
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

  /// Skips unrelated stops while still matching the exact session when
  /// a connector has a queued end.
  fn queued_stop_index(
    &self,
    connector: u16,
    local_tx_id: u64,
  ) -> Option<usize> {
    if !self.waiting_status_triggers.has_stop(connector) {
      return None;
    }
    self.queue.iter().position(|call| {
      #[cfg(test)]
      {
        let count = &self.waiting_status_triggers.stop_candidates;
        count.set(count.get() + 1);
      }
      call.context.stop_target() == Some((connector, local_tx_id))
    })
  }

  /// Includes retained, queued and already submitted ends.
  pub(in crate::simulator) fn transaction_end_pending(
    &self,
    connector: u16,
    local_tx_id: u64,
  ) -> bool {
    let target = Some((connector, local_tx_id));
    self
      .pending
      .as_ref()
      .is_some_and(|pending| pending.call.context.stop_target() == target)
      || self.queued_stop_index(connector, local_tx_id).is_some()
      || self
        .retained_calls
        .positions((connector, local_tx_id))
        .any(|index| self.retained_calls[index].context.stop_target() == target)
  }

  /// Resolves transaction-dependent payloads and checks session identity.
  pub(in crate::simulator) fn prepare_transaction_write(
    &mut self,
    call: &mut QueuedCall,
  ) -> Result<()> {
    self.sample_triggered_report(call)?;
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

  /// Activates a deferred stop or records event evidence before flushing.
  pub(in crate::simulator) fn record_transaction_write(
    &mut self,
    context: &PendingContext,
  ) {
    if let PendingContext::StopTxV1_6 {
      connector,
      local_tx_id,
    } = *context
      && self
        .transaction_mut(connector, local_tx_id)
        .is_ok_and(|tx| tx.stop == StopState::Queued)
    {
      self
        .begin_stop(connector, local_tx_id, true, false)
        .expect("session checked before submission");
    }
    if let PendingContext::TxEvent {
      connector,
      local_tx_id,
      event_type,
      credential_generation,
      charging,
      ..
    } = *context
    {
      let tx = self
        .transaction_mut(connector, local_tx_id)
        .expect("session checked before submission");
      // Before submission a live trigger can still be resampled, and
      // an uncommitted local end can still be withdrawn.
      if let ChargingReport::Trigger(state) = charging {
        tx.finalize_trigger(state.expect("sampled before submission"));
      } else if event_type == TxEventType::Ended {
        debug_assert_eq!(tx.pending_triggers, 0);
        tx.seq_no += 1;
      }
      if let Some(generation) = credential_generation {
        tx.attempted_credential_generation = Some(generation);
      }
    }
  }

  /// Describes the same stop boundary for online and offline delivery.
  fn end_event(
    &self,
    connector: u16,
    local_tx_id: u64,
    reason: Option<&str>,
    remote_stop: bool,
  ) -> TransactionEventRequest {
    use TransactionTriggerReason as Trigger;

    let stopped_reason =
      map_stop_reason_v2_x(self.config.protocol, reason, remote_stop);
    let v2_1 = self.config.protocol == OcppVersion::V2_1;
    // E06.FR.15-16: prefer a known cause to a generic driver stop.
    let trigger_reason = match stopped_reason {
      StopReason::EvDisconnected => Trigger::EvCommunicationLost,
      StopReason::DeAuthorized => Trigger::Deauthorized,
      StopReason::Remote => Trigger::RemoteStop,
      StopReason::EmergencyStop
      | StopReason::GroundFault
      | StopReason::OvercurrentFault
      | StopReason::PowerLoss
      | StopReason::PowerQuality
      | StopReason::Reboot
      | StopReason::ReqEnergyTransferRejected => Trigger::AbnormalCondition,
      StopReason::EnergyLimitReached => Trigger::EnergyLimitReached,
      StopReason::TimeLimitReached => Trigger::TimeLimitReached,
      // Treat an explicit credit stop as a simulated cost limit (E16.FR.06).
      StopReason::LocalOutOfCredit if v2_1 => Trigger::CostLimitReached,
      StopReason::SocLimitReached if v2_1 => Trigger::SocLimitReached,
      StopReason::ImmediateReset => Trigger::ResetCommand,
      StopReason::Timeout => Trigger::EvConnectTimeout,
      _ => Trigger::StopAuthorized,
    };
    TransactionEventRequest {
      connector,
      local_tx_id,
      event_type: TxEventType::Ended,
      trigger_reason,
      id_token: None,
      stopped_reason: Some(stopped_reason),
    }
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
    let previous = self.status_for_report(connector)?;
    let registered = is_connected && self.post_boot_ocpp_requests_allowed();
    let protocol = self.config.protocol;
    let controller = if connector == 0 && protocol == OcppVersion::V1_6 {
      let mut controller = self.controller;
      match change {
        ConnectorChange::Status(status)
          if ConnectorStatus::CONTROLLER_V1_6.contains(&status) =>
        {
          controller.set_local_status(status);
        }
        ConnectorChange::Condition(condition) => {
          controller.condition = condition;
        }
        _ => {
          return Err(anyhow!(
            "The controller status must be Available, Unavailable or Faulted."
          ));
        }
      }
      Some(controller)
    } else {
      self.connector_ref(connector)?.validate_change(change)?;
      None
    };
    // An online transaction can still generate reports while disconnected.
    // Preserve local controls that do not add to the offline backlog.
    if is_connected {
      self.ensure_status_capacity(Some(connector))?;
    } else if protocol != OcppVersion::V1_6 && self.status_backlog_full() {
      let mut proposed = self.connector_ref(connector)?.clone();
      proposed.operate(change, protocol);
      if proposed.charging_change_target(previous).is_some() {
        self.ensure_status_capacity(Some(connector))?;
      }
    }
    if registered {
      self.ensure_operation_capacity(
        OutgoingAction::StatusNotification.as_str(),
      )?;
    }
    let status = if let Some(controller) = controller {
      self.controller = controller;
      controller.status()
    } else {
      self
        .update_service(connector, |state| state.operate(change, protocol))?;
      let state = self.connector_ref(connector)?;
      let status = self.service_status(connector, state);
      // OCPP 1.6 section 4.9 permits Finishing to go directly out of
      // service (F8). From Preparing, report the actual unplug (B1)
      // before the scheduled outage takes effect (A8).
      if is_connected
        && protocol == OcppVersion::V1_6
        && previous == ConnectorStatus::Preparing
        && state.phase() == ConnectorPhase::Available
        && status == ConnectorStatus::Unavailable
      {
        self.defer_status_notification(connector, ConnectorStatus::Available);
      }
      status
    };
    self.mark_operation_applied();
    self.log(
      LogLevel::Info,
      format!("Connector {} status set to {}", connector, status.as_str()),
    );
    // A registered operation owns a report even for a repeated assignment.
    // During registration its receipt is local, but visible changes still
    // need reporting once ordinary traffic is allowed.
    if registered {
      self.report_operator_status(connector, status);
    } else if is_connected
      && previous.wire_status(protocol) != status.wire_status(protocol)
    {
      self.defer_status_notification(connector, status);
    } else {
      self.remember_status(connector, status);
    }
    if connector == 0 {
      self.reconcile_reservations(is_connected);
    } else {
      self.report_charging_change(connector, previous)?;
    }
    // Admission normally publishes work. A local command can instead
    // leave reports waiting for registration or queue capacity.
    if is_connected && !self.deferred_statuses.is_empty() {
      self.emit_diagnostic_work();
    }
    Ok(())
  }
}
