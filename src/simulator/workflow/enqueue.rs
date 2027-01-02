//! Builds version-specific request payloads and queues outbound calls.

use crate::metering::MeterReading;

use super::super::payloads::{
  Authorize_V2_X_Request, AuthorizeV1_6Request, BootNotification_V2_X_Request,
  BootNotificationV1_6Request, ChargingStationInfo, DataTransferRequestPayload,
  EvsePayload, FirmwareStatus_V2_X_Payload, HeartbeatRequest, IdTokenPayload,
  LogStatusPayload, MeterValueEntry, MeterValues_V2_X_Request,
  MeterValuesV1_6Request, SampledValue_V2_X, SampledValueV1_6, StatusPayload,
  TransactionEvent_V2_X_Request, TransactionInfoPayload, to_value,
};
use super::super::types::{
  Authorization, ChargingChange, ChargingReport, RetryOrder, StopState,
  TransactionSample,
};
use super::super::{
  BootReason, ConnectorStatus, Engine, IdTokenType, LogLevel, OcppVersion,
  OutgoingAction, PendingContext, QueuedCall, ReadingContext, ResponseStatus,
  Result, StopReason, TransactionEventRequest, TransactionState,
  TransactionTriggerReason, TxEventType, Value, anyhow, now_timestamp,
  validate_boot_notification_fields, validate_data_transfer_fields,
  validate_outbound_id_token,
};

impl Engine {
  /// Enqueues a CALL with its payload and post-response context.
  pub(in crate::simulator) fn enqueue_call(
    &mut self,
    action: &str,
    payload: Value,
    context: PendingContext,
  ) -> bool {
    if let Some(limit) = self.outbound_queue_limit_reached(action) {
      self.log_outbound_queue_limit_reached(action, limit);
      return false;
    }

    self.enqueue_reserved_call(action, payload, context);
    true
  }

  /// Uses capacity already checked by the caller or owned by a session.
  pub(super) fn enqueue_reserved_call(
    &mut self,
    action: &str,
    payload: Value,
    context: PendingContext,
  ) {
    self.enqueue_from(action, payload, context, self.operation_origin());
  }

  /// Preserves the origin of a sample released by a later operation.
  fn enqueue_from(
    &mut self,
    action: &str,
    payload: Value,
    context: PendingContext,
    operation_id: Option<crate::OperationId>,
  ) {
    // A state change inherits the initiating operation ID, but the
    // operator's receipt still belongs to its StatusNotification.
    let operation = self
      .dispatch
      .as_ref()
      .filter(|_| !context.is_charging_change())
      .map(|dispatch| dispatch.operation.clone());
    let mut call = QueuedCall {
      operation_id,
      operation,
      action: action.to_string(),
      payload,
      context,
      triggered_by_csms: false,
      committed_stop: false,
    };
    if !self.connected && call.context.is_charging_change() {
      // E11.FR.01-02: keep the timestamp and readings at the transition.
      call.payload["offline"] = true.into();
      self.retained_calls.push_back(call);
      self.emit_diagnostic_work();
    } else {
      self.admit_call(call);
    }
  }

  /// Consumes an available slot after the admission check.
  pub(super) fn admit_call(&mut self, call: QueuedCall) {
    self.admit_call_at(self.queue.len(), call);
  }

  /// Inserts a call at its delivery position after checking capacity.
  pub(super) fn admit_call_at(&mut self, index: usize, call: QueuedCall) {
    let limit = self.config.outbound_queue_limit;
    let ordinary = !call.context.is_charging_change();
    self.insert_queued_call(index, call);
    if ordinary && limit != 0 && self.ordinary_queue_depth() == limit {
      self.log(
        LogLevel::Warn,
        format!(
          "Outbound OCPP queue reached limit {limit}; later messages may be \
          deferred or dropped until the CSMS responds."
        ),
      );
    }
    self.emit_diagnostic_work();
  }

  /// Accounts for queue membership, including a selected call returned
  /// to its position while the transport waits for write readiness.
  pub(super) fn insert_queued_call(&mut self, index: usize, call: QueuedCall) {
    if let Some((id, _)) = call.context.stop_target() {
      self.waiting_status_triggers.queue_stop(id);
    }
    // A later report in the queue ends the ordered batch. The next
    // admission may need to precede it.
    if let RetryOrder::Draining { limit, .. } = self.retry_order
      && let PendingContext::StatusNotification { ref report, .. } =
        call.context
      && report.sequence >= limit
    {
      self.retry_order = RetryOrder::Unknown;
    }
    self.queued_status_count +=
      usize::from(call.action == OutgoingAction::StatusNotification.as_str());
    self.queued_charging_changes +=
      usize::from(call.context.is_charging_change());
    self.queue.insert(index, call);
  }

  /// Releases a slot even if the selected report is superseded before writing.
  pub(in crate::simulator) fn remove_queued_call(
    &mut self,
    index: usize,
  ) -> Option<QueuedCall> {
    let call = self.queue.remove(index)?;
    if let Some((id, _)) = call.context.stop_target() {
      self.waiting_status_triggers.remove_stop(id);
    }
    self.queued_status_count -=
      usize::from(call.action == OutgoingAction::StatusNotification.as_str());
    self.queued_charging_changes -=
      usize::from(call.context.is_charging_change());
    Some(call)
  }

  /// Rejects new local work before it can grow the status backlog.
  pub(in crate::simulator) fn ensure_status_capacity(
    &mut self,
    connector: Option<u16>,
  ) -> Result<()> {
    if !self.status_work_blocked(connector) {
      return Ok(());
    }
    let message = "Earlier status reports must drain before this operation.";
    self.reject_operation(crate::ErrorKind::QueueFull, message);
    Err(anyhow!(message))
  }

  /// A submitted operation must reserve capacity before a local change that
  /// requires reporting. The single state owner keeps this check atomic.
  pub(in crate::simulator) fn ensure_operation_capacity(
    &mut self,
    action: &str,
  ) -> Result<()> {
    if self.dispatch.is_some() {
      self.ensure_outbound_queue_capacity(action)?;
    }
    Ok(())
  }

  /// Reports a full queue before a command changes local state.
  pub(in crate::simulator) fn ensure_outbound_queue_capacity(
    &mut self,
    action: &str,
  ) -> Result<()> {
    if let Some(limit) = self.outbound_queue_limit_reached(action) {
      self.log_outbound_queue_limit_reached(action, limit);
      return Err(anyhow!(
        "Outbound OCPP queue limit {limit} reached; cannot queue {action} \
        request."
      ));
    }
    Ok(())
  }

  /// Turns a dropped request into an error for callers that require queueing.
  pub(super) fn try_enqueue_call(
    &mut self,
    action: &str,
    payload: Value,
    context: PendingContext,
  ) -> Result<()> {
    if self.enqueue_call(action, payload, context) {
      return Ok(());
    }
    Err(anyhow!(
      "Outbound OCPP queue limit {} reached; cannot queue {action} request.",
      self.config.outbound_queue_limit
    ))
  }

  /// Automatic updates occupy the status budget, preserving ordinary
  /// capacity for operator requests.
  fn ordinary_queue_depth(&self) -> usize {
    self.queue.len() - self.queued_charging_changes
  }

  /// Checks whether a batch fits without using the reserved boot retry slot.
  pub(in crate::simulator) fn has_outbound_queue_capacity(
    &self,
    count: usize,
  ) -> bool {
    let limit = self.config.outbound_queue_limit;
    // Keep the slot freed by a remote Authorize for its StartTransaction.
    // Taking the pending call releases it before processing the response.
    let reserved = self.pending.as_ref().is_some_and(|pending| {
      matches!(
        pending.call.context,
        PendingContext::RemoteStartAuthorizeV1_6 { .. }
      )
    });
    // Registration keeps the retained prefix separate until status
    // reconciliation. Its slots are still occupied during that time.
    let mut used = self.ordinary_queue_depth() + usize::from(reserved);
    if !self.post_boot_ocpp_requests_allowed() {
      used += self.retained_calls.len() - self.retained_calls.charging_changes;
    }
    limit == 0 || count <= limit.saturating_sub(used)
  }

  /// Returns the blocking capacity limit while allowing a necessary boot retry.
  fn outbound_queue_limit_reached(&self, action: &str) -> Option<usize> {
    if self.has_outbound_queue_capacity(1) {
      return None;
    }
    // Registration can gate every ordinary call in a full queue. One boot
    // retry must still be able to run before those calls can drain.
    let reserved = action == OutgoingAction::BootNotification.as_str()
      && self.registration_needs_retry()
      && !self.boot_request_pending_or_queued();
    (!reserved).then_some(self.config.outbound_queue_limit)
  }

  /// Rejects the operation and reports the dropped action and queue depth.
  fn log_outbound_queue_limit_reached(&mut self, action: &str, limit: usize) {
    self.reject_operation(
      crate::ErrorKind::QueueFull,
      "Outbound OCPP queue is full.",
    );
    self.log(
      LogLevel::Warn,
      format!(
        "Outbound OCPP queue limit {limit} reached; dropping {action} \
        request."
      ),
    );
    self.emit_diagnostic_work();
  }

  /// Enqueues a protocol-version-specific `BootNotification` request.
  pub(in crate::simulator) fn enqueue_boot_notification(
    &mut self,
  ) -> Result<bool> {
    let payload = self.boot_notification_payload()?;
    let queued = self.enqueue_call(
      OutgoingAction::BootNotification.as_str(),
      payload.clone(),
      PendingContext::Boot,
    );
    if queued {
      self.last_boot_notification_payload = Some(payload);
    }
    Ok(queued)
  }

  /// Compares the current boot identity with the last queued registration.
  pub(in crate::simulator) fn boot_notification_changed(&self) -> Result<bool> {
    let payload = self.boot_notification_payload()?;
    Ok(
      self
        .last_boot_notification_payload
        .as_ref()
        .is_none_or(|last_payload| last_payload != &payload),
    )
  }

  /// Enqueues an `Authorize` request for the provided ID token.
  pub(in crate::simulator) fn enqueue_authorize(
    &mut self,
    id_token: String,
  ) -> Result<()> {
    validate_outbound_id_token(self.config.protocol, &id_token)
      .map_err(anyhow::Error::msg)?;
    let payload = match self.config.protocol {
      OcppVersion::V1_6 => Self::authorize_v1_6_payload(&id_token),
      OcppVersion::V2_0_1 => Self::authorize_v2_0_1_payload(&id_token),
      OcppVersion::V2_1 => Self::authorize_v2_1_payload(&id_token),
    };
    self.enqueue_call(
      OutgoingAction::Authorize.as_str(),
      payload,
      PendingContext::Authorize { id_token },
    );
    Ok(())
  }

  /// Enqueues the authorization step required before OCPP 1.6 remote start.
  pub(in crate::simulator) fn enqueue_remote_start_authorize_v1_6(
    &mut self,
    connector: u16,
    id_token: String,
    charging_profile: Option<&Value>,
  ) -> Result<()> {
    validate_outbound_id_token(self.config.protocol, &id_token)
      .map_err(anyhow::Error::msg)?;
    let charging_profile =
      self.remote_start_profile(connector, charging_profile)?;
    let payload = Self::authorize_v1_6_payload(&id_token);
    self.try_enqueue_call(
      OutgoingAction::Authorize.as_str(),
      payload,
      PendingContext::RemoteStartAuthorizeV1_6 {
        connector,
        id_token,
        charging_profile,
      },
    )
  }

  /// Enqueues a one-shot `Heartbeat` request.
  pub(in crate::simulator) fn enqueue_heartbeat(&mut self) {
    self.enqueue_call(
      OutgoingAction::Heartbeat.as_str(),
      to_value(&HeartbeatRequest {}),
      PendingContext::Heartbeat,
    );
  }

  /// Enqueues a charge-point initiated `DataTransfer` request.
  pub(in crate::simulator) fn enqueue_data_transfer(
    &mut self,
    vendor_id: &str,
    message_id: Option<&str>,
    data: Option<&Value>,
  ) -> Result<()> {
    validate_data_transfer_fields(vendor_id, message_id)
      .map_err(anyhow::Error::msg)?;
    if self.config.protocol == OcppVersion::V1_6
      && data.is_some_and(|value| !value.is_string())
    {
      return Err(anyhow!("OCPP 1.6 DataTransfer data must be a string."));
    }
    let payload = to_value(&DataTransferRequestPayload {
      vendor_id,
      message_id,
      data,
    });
    self.enqueue_call(
      OutgoingAction::DataTransfer.as_str(),
      payload,
      PendingContext::DataTransfer,
    );
    Ok(())
  }

  /// Queues both progress reports for a log or diagnostics upload.
  /// Only OCPP 1.6 diagnostics omit the request ID.
  pub(in crate::simulator) fn enqueue_upload_progress(
    &mut self,
    request_id: Option<i64>,
  ) -> bool {
    let statuses = [ResponseStatus::Uploading, ResponseStatus::Uploaded];
    if !self.has_outbound_queue_capacity(statuses.len()) {
      return false;
    }
    for status in statuses {
      if request_id.is_some() {
        self.enqueue_log_status_notification(status.as_str(), request_id);
      } else {
        self.enqueue_diagnostics_status_notification(status.as_str());
      }
    }
    true
  }

  /// Enqueues an OCPP 1.6 `DiagnosticsStatusNotification` request.
  pub(in crate::simulator) fn enqueue_diagnostics_status_notification(
    &mut self,
    status: &str,
  ) {
    self.enqueue_call(
      OutgoingAction::DiagnosticsStatusNotification.as_str(),
      to_value(&StatusPayload { status }),
      PendingContext::DiagnosticsStatusNotification,
    );
  }

  /// Enqueues a protocol-version-specific `FirmwareStatusNotification`.
  pub(in crate::simulator) fn enqueue_firmware_status_notification(
    &mut self,
    status: &str,
    request_id: Option<i64>,
  ) {
    let payload = match self.config.protocol {
      OcppVersion::V1_6 => Self::firmware_status_v1_6_payload(status),
      OcppVersion::V2_0_1 => {
        Self::firmware_status_v2_0_1_payload(status, request_id)
      }
      OcppVersion::V2_1 => {
        Self::firmware_status_v2_1_payload(status, request_id)
      }
    };
    self.enqueue_call(
      OutgoingAction::FirmwareStatusNotification.as_str(),
      payload,
      PendingContext::FirmwareStatusNotification,
    );
  }

  /// Enqueues a protocol-version-specific `LogStatusNotification` request.
  pub(in crate::simulator) fn enqueue_log_status_notification(
    &mut self,
    status: &str,
    request_id: Option<i64>,
  ) {
    let payload = to_value(&LogStatusPayload { status, request_id });
    self.enqueue_call(
      OutgoingAction::LogStatusNotification.as_str(),
      payload,
      PendingContext::LogStatusNotification,
    );
  }

  /// Enqueues an OCPP 1.6 security `SignedFirmwareStatusNotification`.
  pub(in crate::simulator) fn enqueue_signed_firmware_status_notification(
    &mut self,
    status: &str,
    request_id: Option<i64>,
  ) {
    let payload = to_value(&FirmwareStatus_V2_X_Payload { status, request_id });
    self.enqueue_call(
      OutgoingAction::SignedFirmwareStatusNotification.as_str(),
      payload,
      PendingContext::SignedFirmwareStatusNotification,
    );
  }

  /// Reserves a connector report in response to a CSMS trigger.
  pub(in crate::simulator) fn enqueue_triggered_meter_values(
    &mut self,
    connector: u16,
  ) -> Result<()> {
    self.connector_ref(connector)?;
    // OCPP 1.6 section 5.17 and 2.x F06.FR.06 require current readings.
    self.try_enqueue_call(
      OutgoingAction::MeterValues.as_str(),
      Value::Null,
      PendingContext::TriggeredMeterValues { connector },
    )
  }

  /// Selects the OCPP 1.6 session active at the time of a reading.
  /// A local stop closes the interval even before the start is acknowledged.
  pub(in crate::simulator) fn v1_6_meter_transaction(
    &self,
    connector: u16,
  ) -> Option<&TransactionState> {
    if self.config.protocol != OcppVersion::V1_6 {
      return None;
    }
    let tx = self.connectors.get(&connector)?.transaction.as_ref()?;
    (tx.stop == StopState::Idle).then_some(tx)
  }

  /// Resolves each accepted live request when its turn arrives.
  pub(in crate::simulator) fn sample_triggered_report(
    &self,
    call: &mut QueuedCall,
  ) -> Result<()> {
    match call.context {
      PendingContext::TriggeredStatus { connector, order } => {
        self.sample_triggered_status(call, connector, order)?;
      }
      PendingContext::TriggeredMeterValues { connector } => {
        call.payload = self.triggered_meter_values_payload(connector)?;
      }
      PendingContext::TxEvent {
        connector,
        local_tx_id,
        charging: ChargingReport::Trigger(ref mut state),
        ..
      } => {
        let (payload, sample) =
          self.triggered_transaction_payload(connector, local_tx_id)?;
        *state = Some(sample);
        call.payload = payload;
        if !call.triggered_by_csms {
          // A trigger from a previous connection now awaits registration.
          call.payload["offline"] = true.into();
        }
      }
      _ => {}
    }
    Ok(())
  }

  /// Samples the connector and its applicable transaction ID together.
  fn triggered_meter_values_payload(&self, connector: u16) -> Result<Value> {
    let readings = self
      .connector_ref(connector)?
      .meter_values
      .for_protocol(self.config.protocol);
    Ok(self.meter_values_payload(
      connector,
      self.v1_6_meter_transaction(connector),
      &readings,
      ReadingContext::Trigger,
    ))
  }

  /// Formats the readings and transaction ID at the time of sampling.
  fn meter_values_payload(
    &self,
    connector: u16,
    transaction: Option<&TransactionState>,
    readings: &[MeterReading],
    context: ReadingContext,
  ) -> Value {
    let timestamp = now_timestamp();
    match self.config.protocol {
      OcppVersion::V1_6 => Self::meter_values_v1_6_payload(
        connector,
        transaction.and_then(|tx| tx.v1_6_transaction_id.assigned()),
        readings,
        &timestamp,
        context,
      ),
      OcppVersion::V2_0_1 | OcppVersion::V2_1 => {
        Self::meter_values_v2_x_payload(
          connector, readings, &timestamp, context,
        )
      }
    }
  }

  /// Captures a sample and its dependency on any outstanding start.
  pub(super) fn enqueue_meter_values(
    &mut self,
    connector: u16,
    readings: &[MeterReading],
  ) -> Result<()> {
    let transaction = self.v1_6_meter_transaction(connector);
    let payload = self.meter_values_payload(
      connector,
      transaction,
      readings,
      ReadingContext::SamplePeriodic,
    );
    self.try_enqueue_call(
      OutgoingAction::MeterValues.as_str(),
      payload,
      PendingContext::MeterValues {
        connector,
        local_tx_id: transaction.map(|tx| tx.local_id),
      },
    )
  }

  /// Releases a withdrawn or rejected end's samples after earlier calls
  /// have been restored. Recovery never samples the connector anew.
  pub(in crate::simulator) fn recover_charging_changes(
    &mut self,
    connector: u16,
  ) -> Result<()> {
    let Some(tx) = &self.connector_ref(connector)?.transaction else {
      return Ok(());
    };
    if tx.provisional_changes.is_empty() {
      return Ok(());
    }
    let id = tx.local_id;
    if tx.stop == StopState::Pending {
      // A committed end can stay pending over an outage (E11.FR.07).
      for change in
        &mut self.transaction_mut(connector, id)?.provisional_changes
      {
        change.offline = true;
      }
      return Ok(());
    }
    debug_assert_eq!(tx.stop, StopState::Idle);
    let latest = tx.latest_charging_state;
    let changes = self.update_transaction_statuses(connector, id, |tx| {
      std::mem::take(&mut tx.provisional_changes)
    })?;
    for (index, change) in changes.into_iter().enumerate() {
      // A preceding live trigger may have reported the suspension at
      // the stop boundary. Faults always have their own occurrence.
      if index == 0
        && change.reason == TransactionTriggerReason::ChargingStateChanged
        && latest == Some(change.sample.charging_state)
      {
        continue;
      }
      self.enqueue_charging_change(connector, id, change)?;
    }
    Ok(())
  }

  /// Captures each transaction-related occurrence at its source. A pending
  /// end defers the decision to report the sample, never the sampling itself.
  pub(in crate::simulator) fn report_charging_change(
    &mut self,
    connector: u16,
    previous: ConnectorStatus,
  ) -> Result<()> {
    if self.config.protocol == OcppVersion::V1_6 {
      return Ok(());
    }
    let state = self.connector_ref(connector)?;
    let Some((tx, reason)) = state.charging_change_target(previous) else {
      return Ok(());
    };
    let id = tx.local_id;
    let change = ChargingChange {
      reason,
      sample: state.transaction_sample(self.config.protocol),
      operation_id: self.operation_origin(),
      offline: !self.connected,
    };
    if tx.stop == StopState::Pending {
      self.update_transaction_statuses(connector, id, |tx| {
        tx.provisional_changes.push(change);
      })?;
      Ok(())
    } else {
      self.enqueue_charging_change(connector, id, change)
    }
  }

  /// Assigns a sequence only when the occurrence belongs to this session.
  fn enqueue_charging_change(
    &mut self,
    connector: u16,
    local_tx_id: u64,
    change: ChargingChange,
  ) -> Result<()> {
    let request = TransactionEventRequest {
      connector,
      local_tx_id,
      event_type: TxEventType::Updated,
      trigger_reason: change.reason,
      id_token: None,
      stopped_reason: None,
    };
    let (mut payload, context) = self.capture_event(&request, change.sample)?;
    if change.offline {
      payload["offline"] = true.into();
    }
    self.enqueue_from(
      OutgoingAction::TransactionEvent.as_str(),
      payload,
      context,
      change.operation_id,
    );
    Ok(())
  }

  /// Enqueues an OCPP 2.x `TransactionEvent` request.
  ///
  /// Inputs describe event semantics plus optional ID token and stop reason.
  pub(in crate::simulator) fn enqueue_transaction_event(
    &mut self,
    request: &TransactionEventRequest,
  ) -> Result<()> {
    let readings = self
      .connector_ref(request.connector)?
      .meter_values
      .for_protocol(self.config.protocol);
    self.enqueue_transaction_event_with_readings(request, readings)
  }

  /// Enqueues a transaction event with an explicit snapshot of meter readings.
  pub(super) fn enqueue_transaction_event_with_readings(
    &mut self,
    request: &TransactionEventRequest,
    readings: Vec<MeterReading>,
  ) -> Result<()> {
    let sample = TransactionSample {
      timestamp: now_timestamp(),
      charging_state: self.connector_ref(request.connector)?.charging_state(),
      readings,
    };
    let (payload, context) = self.capture_event(request, sample)?;
    self.enqueue_reserved_call(
      OutgoingAction::TransactionEvent.as_str(),
      payload,
      context,
    );
    Ok(())
  }

  /// Captures immutable event data independently of the delivery queue.
  fn capture_event(
    &mut self,
    request: &TransactionEventRequest,
    sample: TransactionSample,
  ) -> Result<(Value, PendingContext)> {
    let protocol = self.config.protocol;
    let charging = if request.event_type == TxEventType::Started
      || request.is_charging_change()
    {
      ChargingReport::Scheduled
    } else {
      ChargingReport::None
    };
    let (context, transaction) = self.reserve_transaction_event(
      request.connector,
      request.local_tx_id,
      request.event_type,
      request.id_token.is_some(),
      charging,
    )?;
    let seq_no = transaction.capture_sequence(request.event_type);
    // A captured transition survives reconnects. Its later transmission
    // cannot supersede a live sample generated with a higher sequence.
    if matches!(charging, ChargingReport::Scheduled) {
      transaction.latest_charging_state = Some(sample.charging_state);
    }
    let payload = Self::transaction_event_v2_x_payload(
      request,
      transaction,
      seq_no,
      &sample,
      protocol,
    );
    if request.event_type == TxEventType::Ended {
      transaction.end_sample = Some(sample);
    }
    Ok((payload, context))
  }

  /// Freezes the remaining history before releasing the connector.
  /// The end owns one slot per terminating online session (E11/E12).
  pub(super) fn retain_completed_transaction(
    &mut self,
    end: &TransactionEventRequest,
  ) -> Result<()> {
    let state = self.connector_ref(end.connector)?;
    let sample = state.transaction_sample(self.config.protocol);
    let (mut payload, _) = self.capture_event(end, sample)?;
    payload["offline"] = true.into();
    let mut calls = std::mem::take(&mut self.retained_calls);
    calls.freeze((end.connector, end.local_tx_id), |call| {
      // F06 requires a current sample. The last possible sampling point
      // is the stop, even if this EVSE is reused before reconnection.
      self
        .sample_triggered_report(call)
        .expect("session still active");
      let PendingContext::TxEvent {
        event_type,
        charging,
        ..
      } = call.context
      else {
        unreachable!("only transaction events belong to an OCPP 2.x session");
      };
      if let ChargingReport::Trigger(Some(state)) = charging {
        self
          .transaction_mut(end.connector, end.local_tx_id)
          .expect("session still active")
          .finalize_trigger(state);
      }
      call.context = PendingContext::CompletedTxEvent {
        connector: end.connector,
        event_type,
        charging_change: call.context.is_charging_change(),
      };
    });
    calls.push_back(QueuedCall {
      operation_id: self.operation_origin(),
      operation: None,
      action: OutgoingAction::TransactionEvent.as_str().into(),
      payload,
      context: PendingContext::CompletedTxEvent {
        connector: end.connector,
        event_type: TxEventType::Ended,
        charging_change: false,
      },
      triggered_by_csms: false,
      committed_stop: false,
    });
    self.retained_calls = calls;
    Ok(())
  }

  /// Reserves capacity for a live sample. Its sequence is assigned
  /// with its readings, so intervening events keep their own identities.
  pub(super) fn enqueue_triggered_transaction_event(
    &mut self,
    connector: u16,
    local_tx_id: u64,
  ) -> Result<()> {
    let (context, tx) = self.reserve_transaction_event(
      connector,
      local_tx_id,
      TxEventType::Updated,
      false,
      ChargingReport::Trigger(None),
    )?;
    tx.pending_triggers += 1;
    self.enqueue_reserved_call(
      OutgoingAction::TransactionEvent.as_str(),
      Value::Null,
      context,
    );
    Ok(())
  }

  /// Reserves an event only after checking the session and queue capacity.
  fn reserve_transaction_event(
    &mut self,
    connector: u16,
    local_tx_id: u64,
    event_type: TxEventType,
    sends_token: bool,
    charging: ChargingReport,
  ) -> Result<(PendingContext, &mut TransactionState)> {
    self.ensure_transaction_can_queue_event(
      connector,
      local_tx_id,
      event_type,
    )?;
    // Ends have already passed stop admission. Automatic changes
    // share the status budget with the transition that generated them.
    let change = event_type == TxEventType::Updated
      && matches!(charging, ChargingReport::Scheduled);
    if event_type != TxEventType::Ended && !change {
      self.ensure_outbound_queue_capacity(
        OutgoingAction::TransactionEvent.as_str(),
      )?;
    }
    let transaction = self.transaction_mut(connector, local_tx_id)?;
    let context = PendingContext::TxEvent {
      connector,
      local_tx_id,
      event_type,
      credential_generation: sends_token
        .then_some(transaction.credential_generation),
      charging,
    };
    Ok((context, transaction))
  }

  /// Samples a triggered update at transmission or the transaction end,
  /// whichever comes first (F06.FR.07 and F06.FR.09).
  fn triggered_transaction_payload(
    &self,
    connector: u16,
    local_tx_id: u64,
  ) -> Result<(Value, &'static str)> {
    let state = self.connector_ref(connector)?;
    let tx = state
      .transaction
      .as_ref()
      .filter(|tx| tx.local_id == local_tx_id)
      .ok_or_else(|| anyhow!("The triggered transaction ended."))?;
    let current;
    let sample = if let Some(sample) = &tx.end_sample {
      sample
    } else {
      current = state.transaction_sample(self.config.protocol);
      &current
    };
    let request = TransactionEventRequest {
      connector,
      local_tx_id,
      event_type: TxEventType::Updated,
      trigger_reason: TransactionTriggerReason::Trigger,
      id_token: None,
      stopped_reason: None,
    };
    let payload = Self::transaction_event_v2_x_payload(
      &request,
      tx,
      tx.seq_no + 1,
      sample,
      self.config.protocol,
    );
    Ok((payload, sample.charging_state))
  }

  /// Encodes the flat charge point identity used by OCPP 1.6.
  fn boot_notification_v1_6_payload(&self) -> Value {
    to_value(&BootNotificationV1_6Request {
      charge_point_vendor: &self.config.vendor,
      charge_point_model: &self.config.model,
      firmware_version: &self.config.firmware,
    })
  }

  /// Checks identity field lengths before constructing a boot request.
  fn boot_notification_payload(&self) -> Result<Value> {
    validate_boot_notification_fields(
      self.config.protocol,
      &self.config.vendor,
      &self.config.model,
      &self.config.firmware,
    )
    .map_err(anyhow::Error::msg)?;
    Ok(match self.config.protocol {
      OcppVersion::V1_6 => self.boot_notification_v1_6_payload(),
      OcppVersion::V2_0_1 => self.boot_notification_v2_0_1_payload(),
      OcppVersion::V2_1 => self.boot_notification_v2_1_payload(),
    })
  }

  /// Encodes an OCPP 2.0.1 power-up with nested station details.
  fn boot_notification_v2_0_1_payload(&self) -> Value {
    to_value(&BootNotification_V2_X_Request {
      reason: BootReason::PowerUp.as_str(),
      charging_station: ChargingStationInfo {
        vendor_name: &self.config.vendor,
        model: &self.config.model,
        firmware_version: &self.config.firmware,
      },
    })
  }

  /// Encodes an OCPP 2.1 power-up with nested station details.
  fn boot_notification_v2_1_payload(&self) -> Value {
    to_value(&BootNotification_V2_X_Request {
      reason: BootReason::PowerUp.as_str(),
      charging_station: ChargingStationInfo {
        vendor_name: &self.config.vendor,
        model: &self.config.model,
        firmware_version: &self.config.firmware,
      },
    })
  }

  /// Places the credential in the OCPP 1.6 `idTag` field.
  fn authorize_v1_6_payload(id_token: &str) -> Value {
    to_value(&AuthorizeV1_6Request { id_tag: id_token })
  }

  /// Wraps the credential as an OCPP 2.0.1 central token.
  fn authorize_v2_0_1_payload(id_token: &str) -> Value {
    to_value(&Authorize_V2_X_Request {
      id_token: IdTokenPayload {
        id_token,
        token_type: IdTokenType::Central.as_str(),
      },
    })
  }

  /// Wraps the credential as an OCPP 2.1 central token.
  fn authorize_v2_1_payload(id_token: &str) -> Value {
    to_value(&Authorize_V2_X_Request {
      id_token: IdTokenPayload {
        id_token,
        token_type: IdTokenType::Central.as_str(),
      },
    })
  }

  /// Encodes firmware progress as a status alone for OCPP 1.6.
  fn firmware_status_v1_6_payload(status: &str) -> Value {
    to_value(&StatusPayload { status })
  }

  /// Builds the OCPP 2.0.1 update report with optional request correlation.
  fn firmware_status_v2_0_1_payload(
    status: &str,
    request_id: Option<i64>,
  ) -> Value {
    Self::firmware_status_v2_x_payload(status, request_id)
  }

  /// Builds the OCPP 2.1 update report with optional request correlation.
  fn firmware_status_v2_1_payload(
    status: &str,
    request_id: Option<i64>,
  ) -> Value {
    Self::firmware_status_v2_x_payload(status, request_id)
  }

  /// Serializes a firmware status and any originating 2.x request ID.
  fn firmware_status_v2_x_payload(
    status: &str,
    request_id: Option<i64>,
  ) -> Value {
    to_value(&FirmwareStatus_V2_X_Payload { status, request_id })
  }

  /// Encodes string samples and includes the CSMS transaction ID when known.
  fn meter_values_v1_6_payload(
    connector: u16,
    transaction_id: Option<i64>,
    readings: &[MeterReading],
    timestamp: &str,
    context: ReadingContext,
  ) -> Value {
    to_value(&MeterValuesV1_6Request {
      connector_id: connector,
      transaction_id,
      meter_value: vec![MeterValueEntry {
        timestamp,
        sampled_value: readings
          .iter()
          .map(|reading| SampledValueV1_6::new(reading, context.as_str()))
          .collect(),
      }],
    })
  }

  /// Encodes numeric samples sharing one EVSE and timestamp.
  fn meter_values_v2_x_payload(
    connector: u16,
    readings: &[MeterReading],
    timestamp: &str,
    context: ReadingContext,
  ) -> Value {
    to_value(&MeterValues_V2_X_Request {
      evse_id: connector,
      meter_value: vec![MeterValueEntry {
        timestamp,
        sampled_value: Self::sampled_values_v2_x(readings, context),
      }],
    })
  }

  /// Attaches the same reading context to each numeric sample.
  fn sampled_values_v2_x(
    readings: &[MeterReading],
    context: ReadingContext,
  ) -> Vec<SampledValue_V2_X<'_>> {
    readings
      .iter()
      .map(|reading| SampledValue_V2_X::new(reading, context.as_str()))
      .collect()
  }

  /// Combines the event sequence, session identity, and readings for OCPP 2.x.
  fn transaction_event_v2_x_payload(
    request: &TransactionEventRequest,
    transaction: &TransactionState,
    seq_no: u64,
    sample: &TransactionSample,
    protocol: OcppVersion,
  ) -> Value {
    let triggered = request.trigger_reason == TransactionTriggerReason::Trigger;
    let changed = request.is_charging_change();
    let context = match request.event_type {
      TxEventType::Started => ReadingContext::TransactionBegin,
      TxEventType::Updated if triggered => ReadingContext::Trigger,
      TxEventType::Updated if changed => ReadingContext::Other,
      TxEventType::Updated => ReadingContext::SamplePeriodic,
      TxEventType::Ended => ReadingContext::TransactionEnd,
    };
    // F01.FR.25 correlates the remote start on its own event. Queued
    // samples can be overtaken by a replacement with a different ID.
    let remote_start_id =
      if request.trigger_reason == TransactionTriggerReason::RemoteStart {
        transaction.remote_start_id
      } else {
        None
      };
    // E05.FR.10 overrides the end reason even on a retry. A physical
    // disconnect still applies, without changing an earlier live sample.
    let (trigger_reason, stopped_reason) = if request.event_type
      == TxEventType::Ended
      && transaction.authorization == Authorization::Denied
    {
      (
        TransactionTriggerReason::Deauthorized,
        Some(StopReason::DeAuthorized),
      )
    } else {
      (request.trigger_reason, request.stopped_reason)
    };
    let stopped_reason =
      stopped_reason.and_then(|reason| reason.as_v2_x(protocol));
    let charging_state = if request.event_type == TxEventType::Ended {
      Some(
        if request.ends_disconnected() || sample.charging_state == "Idle" {
          "Idle"
        } else {
          "EVConnected"
        },
      )
    } else if triggered || changed || request.event_type == TxEventType::Started
    {
      Some(sample.charging_state)
    } else {
      None
    };

    to_value(&TransactionEvent_V2_X_Request {
      event_type: request.event_type.as_str(),
      timestamp: &sample.timestamp,
      trigger_reason: trigger_reason.as_str(),
      seq_no,
      transaction_info: TransactionInfoPayload {
        transaction_id: &transaction.transaction_uid,
        charging_state,
        remote_start_id,
        stopped_reason,
      },
      evse: EvsePayload {
        id: request.connector,
        connector_id: 1,
      },
      meter_value: vec![MeterValueEntry {
        timestamp: &sample.timestamp,
        sampled_value: Self::sampled_values_v2_x(&sample.readings, context),
      }],
      id_token: request.id_token.as_deref().map(|token| IdTokenPayload {
        id_token: token,
        token_type: &transaction.id_token_type,
      }),
    })
  }
}
