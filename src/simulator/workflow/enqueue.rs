//! Builds version-specific request payloads and queues outbound calls.

use std::time::Duration;

use crate::metering::MeterReading;

use super::super::payloads::{
  Authorize_V2_X_Request, AuthorizeV1_6Request, BootNotification_V2_X_Request,
  BootNotificationV1_6Request, ChargingStationInfo, DataTransferRequestPayload,
  EvsePayload, FirmwareStatus_V2_X_Payload, HeartbeatRequest, IdTokenPayload,
  LogStatusPayload, MeterValueEntry, MeterValues_V2_X_Request,
  MeterValuesV1_6Request, SampledValue_V2_X, SampledValueV1_6,
  StatusNotification_V2_X_Request, StatusNotificationV1_6Request,
  StatusPayload, TransactionEvent_V2_X_Request, TransactionInfoPayload,
  to_value,
};
use super::super::types::{
  StatusReport, StopState, TransactionIdV1_6, TransactionSample,
};
use super::super::{
  BootReason, ConfigurationKey, ConnectorStatus, Engine, IdTokenType, LogLevel,
  OcppVersion, OutgoingAction, PendingContext, QueuedCall, ReadingContext,
  ResponseStatus, Result, StatusNotificationErrorCode, TransactionEventRequest,
  TransactionState, TransactionTriggerReason, TxEventType, Value, anyhow,
  now_timestamp, validate_boot_notification_fields,
  validate_data_transfer_fields, validate_outbound_id_token,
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

    let limit = self.config.outbound_queue_limit;
    self.queue.push_back(QueuedCall {
      operation_id: self.operation_origin(),
      operation: self
        .dispatch
        .as_ref()
        .map(|dispatch| dispatch.operation.clone()),
      action: action.to_string(),
      payload,
      context,
      triggered_by_csms: false,
    });
    if limit != 0 && self.queue.len() == limit {
      self.log(
        LogLevel::Warn,
        format!(
          "Outbound OCPP queue reached limit {limit}; later messages may be \
          deferred or dropped until the CSMS responds."
        ),
      );
    }
    self.emit_diagnostic_work();
    true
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
    limit == 0
      || count <= limit.saturating_sub(self.queue.len() + usize::from(reserved))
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

  /// Reports one physical connector or the OCPP 1.6 main controller.
  pub(in crate::simulator) fn enqueue_status_notification(
    &mut self,
    connector: u16,
  ) -> Result<()> {
    let status = self.status_for_report(connector)?;
    // A stop can defer both controller and connector changes before its
    // acknowledgment requests the connector report again. Drain in order.
    if self.dispatch.is_none()
      && (!self.has_outbound_queue_capacity(1)
        || !self.deferred_statuses.is_empty())
    {
      self.defer_status_notification(connector, status);
      self.enqueue_deferred_status_notifications();
    } else {
      self.queue_current_status(connector, status);
    }
    Ok(())
  }

  /// Sends a requested snapshot independently of outstanding transitions.
  /// The trigger handler has already reserved room for the whole batch.
  pub(super) fn enqueue_triggered_status(
    &mut self,
    connector: u16,
  ) -> Result<()> {
    let status = self.status_for_report(connector)?;
    self.queue_current_status(connector, status);
    Ok(())
  }

  /// Gives each requested report its own timestamp and operation.
  fn queue_current_status(&mut self, connector: u16, status: ConnectorStatus) {
    let timestamp = now_timestamp();
    self.record_transition(connector, status, &timestamp);
    self.queue_status_report(connector, Some(&timestamp));
  }

  /// Resolves a report target to its current local status.
  fn status_for_report(&self, connector: u16) -> Result<ConnectorStatus> {
    if connector == 0 && self.config.protocol == OcppVersion::V1_6 {
      Ok(self.controller.status())
    } else {
      Ok(self.connector_ref(connector)?.status())
    }
  }

  /// Lists the targets shared by boot and unscoped status triggers.
  pub(super) fn status_targets(&self) -> Vec<u16> {
    (self.config.protocol == OcppVersion::V1_6)
      .then_some(0)
      .into_iter()
      .chain(self.connectors.keys().copied())
      .collect()
  }

  /// Starts a fresh reporting baseline after boot or a long outage.
  pub(in crate::simulator) fn enqueue_all_status_notifications(
    &mut self,
  ) -> Result<()> {
    self.reported_statuses.clear();
    self.latest_statuses.clear();
    self.deferred_statuses.clear();
    for connector in self.status_targets() {
      self.enqueue_status_notification(connector)?;
    }
    Ok(())
  }

  /// Resumes status reporting when registration survives a disconnect.
  pub(in crate::simulator) fn enqueue_unreported_statuses(
    &mut self,
    offline: Duration,
  ) -> Result<()> {
    let protocol = self.config.protocol;
    if protocol == OcppVersion::V2_1 {
      // B04 uses NotifyEvent in 2.1, which is not implemented.
      return Ok(());
    }
    if protocol == OcppVersion::V2_0_1 {
      let seconds = self.configuration[&ConfigurationKey::OfflineThreshold]
        .value
        .parse::<i32>()?;
      if offline > Duration::from_secs(seconds.try_into()?) {
        return self.enqueue_all_status_notifications();
      }
    }
    for id in self.status_targets() {
      let status = self.status_for_report(id)?;
      if self.reported_statuses.get(&id) != Some(&status.wire_status(protocol))
      {
        // Preserve occurrence order (1.6 section 4.9) without linking
        // the replay to the original operation's receipt.
        let sequence = self.record_transition(id, status, &now_timestamp());
        self.deferred_statuses.insert(sequence, (id, None));
      }
    }
    self.enqueue_deferred_status_notifications();
    Ok(())
  }

  /// Records a transition that may precede its report or happen offline.
  pub(in crate::simulator) fn remember_status(
    &mut self,
    connector: u16,
    status: ConnectorStatus,
  ) {
    if self.config.protocol == OcppVersion::V1_6
      || (self.config.protocol == OcppVersion::V2_0_1 && connector != 0)
    {
      self.record_transition(connector, status, &now_timestamp());
    }
  }

  /// Advances history only for a change the CSMS can see. A repeated
  /// report must not move a deferred change or replace its timestamp.
  fn record_transition(
    &mut self,
    connector: u16,
    status: ConnectorStatus,
    timestamp: &str,
  ) -> u64 {
    let protocol = self.config.protocol;
    if let Some(previous) = self.latest_statuses.get(&connector)
      && previous.status.wire_status(protocol) == status.wire_status(protocol)
    {
      return previous.sequence;
    }
    if protocol == OcppVersion::V2_0_1 && self.disconnected_at.is_some() {
      // B04.FR.02 includes a connector that changes while offline and
      // later returns to its previously acknowledged wire status.
      self.reported_statuses.remove(&connector);
    }
    let sequence = self.next_status_sequence;
    self.next_status_sequence += 1;
    let report = StatusReport {
      sequence,
      timestamp: timestamp.to_owned(),
      status,
    };
    if let Some(previous) = self.latest_statuses.insert(connector, report) {
      self.deferred_statuses.remove(&previous.sequence);
    }
    sequence
  }

  /// Retains the latest automatic report and its causal operation ID.
  pub(in crate::simulator) fn defer_status_notification(
    &mut self,
    connector: u16,
    status: ConnectorStatus,
  ) {
    let sequence = self.record_transition(connector, status, &now_timestamp());
    let origin = self.operation_origin();
    self
      .deferred_statuses
      .entry(sequence)
      .or_insert((connector, origin));
  }

  /// Fills newly available slots without inheriting another call's origin.
  pub(in crate::simulator) fn enqueue_deferred_status_notifications(&mut self) {
    while self.has_outbound_queue_capacity(1)
      && let Some((_, (connector, origin))) = self.deferred_statuses.pop_first()
    {
      self.with_response_origin(origin, |engine| {
        engine.queue_status_report(connector, None);
      });
    }
  }

  /// Queues the recorded state and timestamp in the active protocol's format.
  fn queue_status_report(
    &mut self,
    connector: u16,
    requested_at: Option<&str>,
  ) {
    let change = &self.latest_statuses[&connector];
    let status = change.status;
    let wire = status.wire_status(self.config.protocol).as_str();
    let timestamp = requested_at.unwrap_or(&change.timestamp);
    let payload = match self.config.protocol {
      OcppVersion::V1_6 => to_value(&StatusNotificationV1_6Request {
        connector_id: connector,
        error_code: StatusNotificationErrorCode::NoError.as_str(),
        status: wire,
        timestamp,
      }),
      OcppVersion::V2_0_1 | OcppVersion::V2_1 => {
        to_value(&StatusNotification_V2_X_Request {
          timestamp,
          connector_status: wire,
          evse_id: connector,
          connector_id: 1,
        })
      }
    };
    self.enqueue_call(
      OutgoingAction::StatusNotification.as_str(),
      payload,
      PendingContext::StatusNotification { connector, status },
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

  /// Resolves each accepted reading request when its turn arrives.
  pub(in crate::simulator) fn sample_triggered_readings(
    &self,
    call: &mut QueuedCall,
  ) -> Result<()> {
    match call.context {
      PendingContext::TriggeredMeterValues { connector } => {
        call.payload = self.triggered_meter_values_payload(connector)?;
      }
      PendingContext::TxEvent {
        connector,
        local_tx_id,
        seq_no,
        ..
      } if call.triggered_by_csms => {
        call.payload =
          self.triggered_transaction_payload(connector, local_tx_id, seq_no)?;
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
    let pending_start = transaction.and_then(|tx| {
      (tx.v1_6_transaction_id == TransactionIdV1_6::Pending)
        .then_some(tx.local_id)
    });
    self.try_enqueue_call(
      OutgoingAction::MeterValues.as_str(),
      payload,
      PendingContext::MeterValues {
        connector,
        pending_start,
      },
    )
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
    let protocol = self.config.protocol;
    let (context, transaction) = self.reserve_transaction_event(
      request.connector,
      request.local_tx_id,
      request.event_type,
      request.id_token.is_some(),
    )?;
    let payload = Self::transaction_event_v2_x_payload(
      request,
      transaction,
      transaction.seq_no,
      &sample,
      protocol,
    );
    if request.event_type == TxEventType::Ended
      && transaction.stop == StopState::Idle
    {
      // Earlier triggers share this boundary even if the register or
      // charging state changes before the queue drains. An uncertain
      // stop cannot admit any more updates before a retry.
      transaction.end_sample = Some(sample);
    }
    self.try_enqueue_call(
      OutgoingAction::TransactionEvent.as_str(),
      payload,
      context,
    )
  }

  /// Reserves a sequence number without sampling a triggered update.
  pub(super) fn enqueue_triggered_transaction_event(
    &mut self,
    connector: u16,
    local_tx_id: u64,
  ) -> Result<()> {
    let (context, _) = self.reserve_transaction_event(
      connector,
      local_tx_id,
      TxEventType::Updated,
      false,
    )?;
    self.try_enqueue_call(
      OutgoingAction::TransactionEvent.as_str(),
      Value::Null,
      context,
    )
  }

  /// Reserves an event only after checking the session and queue capacity.
  fn reserve_transaction_event(
    &mut self,
    connector: u16,
    local_tx_id: u64,
    event_type: TxEventType,
    sends_token: bool,
  ) -> Result<(PendingContext, &mut TransactionState)> {
    self.ensure_transaction_can_queue_event(
      connector,
      local_tx_id,
      event_type,
    )?;
    self.ensure_outbound_queue_capacity(
      OutgoingAction::TransactionEvent.as_str(),
    )?;
    let transaction = self.transaction_mut(connector, local_tx_id)?;
    transaction.seq_no = transaction.seq_no.saturating_add(1);
    let context = PendingContext::TxEvent {
      connector,
      local_tx_id,
      event_type,
      seq_no: transaction.seq_no,
      credential_generation: sends_token
        .then_some(transaction.credential_generation),
    };
    Ok((context, transaction))
  }

  /// Samples a triggered update at transmission or the transaction end,
  /// whichever comes first (F06.FR.07 and F06.FR.09).
  fn triggered_transaction_payload(
    &self,
    connector: u16,
    local_tx_id: u64,
    seq_no: u64,
  ) -> Result<Value> {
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
      current = TransactionSample {
        timestamp: now_timestamp(),
        charging_state: state.charging_state(),
        readings: state.meter_values.for_protocol(self.config.protocol),
      };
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
    Ok(Self::transaction_event_v2_x_payload(
      &request,
      tx,
      seq_no,
      sample,
      self.config.protocol,
    ))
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
    let context = match request.event_type {
      TxEventType::Started => ReadingContext::TransactionBegin,
      TxEventType::Updated if triggered => ReadingContext::Trigger,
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
    let stopped_reason = request
      .stopped_reason
      .and_then(|reason| reason.as_v2_x(protocol));

    to_value(&TransactionEvent_V2_X_Request {
      event_type: request.event_type.as_str(),
      timestamp: &sample.timestamp,
      trigger_reason: request.trigger_reason.as_str(),
      seq_no,
      transaction_info: TransactionInfoPayload {
        transaction_id: &transaction.transaction_uid,
        charging_state: triggered.then_some(sample.charging_state),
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
