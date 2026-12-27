//! Builds version-specific request payloads and queues outbound calls.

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
use super::super::types::StopState;
use super::super::{
  BootReason, ConnectorState, ConnectorStatus, Engine, IdTokenType, LogLevel,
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
  fn try_enqueue_call(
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
    charging_profile: Option<Value>,
  ) -> Result<()> {
    validate_outbound_id_token(self.config.protocol, &id_token)
      .map_err(anyhow::Error::msg)?;
    Self::validate_remote_start_charging_profile(charging_profile.as_ref())?;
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

  /// Enqueues a `StatusNotification` for one connector.
  pub(in crate::simulator) fn enqueue_status_notification(
    &mut self,
    connector: u16,
  ) -> Result<()> {
    let status = self.connector_ref(connector)?.status;
    self.enqueue_status_notification_with_status(connector, status);
    Ok(())
  }

  /// Enqueues the initial status report required after an accepted boot.
  pub(in crate::simulator) fn enqueue_boot_status_notifications(
    &mut self,
  ) -> Result<()> {
    if self.config.protocol == OcppVersion::V1_6 {
      self.enqueue_status_notification_with_status(
        0,
        self.charge_point_status_v1_6(),
      );
    }
    let connectors: Vec<u16> = self.connectors.keys().copied().collect();
    for connector in connectors {
      self.enqueue_status_notification(connector)?;
    }
    Ok(())
  }

  /// Fills newly available slots without inheriting another call's origin.
  pub(in crate::simulator) fn enqueue_deferred_status_notifications(&mut self) {
    while self.has_outbound_queue_capacity(1)
      && let Some((connector, (status, origin))) =
        self.deferred_statuses.pop_first()
    {
      self.with_response_origin(origin, |engine| {
        engine.enqueue_status_notification_with_status(connector, status);
      });
    }
  }

  /// Queues the supplied state in the active protocol's status format.
  fn enqueue_status_notification_with_status(
    &mut self,
    connector: u16,
    status: ConnectorStatus,
  ) {
    // Local operations and CSMS triggers check capacity before acting.
    // Boot and other automatic reports can span multiple queue drains.
    if self.dispatch.is_none() && !self.has_outbound_queue_capacity(1) {
      self
        .deferred_statuses
        .insert(connector, (status, self.operation_origin()));
      return;
    }
    self.deferred_statuses.remove(&connector);
    let payload = match self.config.protocol {
      OcppVersion::V1_6 => {
        Self::status_notification_v1_6_payload(connector, status)
      }
      OcppVersion::V2_0_1 => {
        Self::status_notification_v2_0_1_payload(connector, status)
      }
      OcppVersion::V2_1 => {
        Self::status_notification_v2_1_payload(connector, status)
      }
    };
    self.enqueue_call(
      OutgoingAction::StatusNotification.as_str(),
      payload,
      PendingContext::StatusNotification { connector },
    );
  }

  /// Derives the station status, giving faults priority over unavailability.
  fn charge_point_status_v1_6(&self) -> ConnectorStatus {
    if self
      .connectors
      .values()
      .any(|connector| connector.status == ConnectorStatus::Faulted)
    {
      ConnectorStatus::Faulted
    } else if self
      .connectors
      .values()
      .all(|connector| connector.status == ConnectorStatus::Unavailable)
    {
      ConnectorStatus::Unavailable
    } else {
      ConnectorStatus::Available
    }
  }

  /// Queues all known readings for a connector in response to a CSMS trigger.
  pub(in crate::simulator) fn enqueue_triggered_meter_values(
    &mut self,
    connector: u16,
  ) -> Result<()> {
    let readings = self
      .connector_ref(connector)?
      .meter_values
      .for_protocol(self.config.protocol);
    self.enqueue_meter_values(connector, &readings, ReadingContext::Trigger)
  }

  /// Enqueues selected readings in a protocol-specific `MeterValues` request.
  pub(in crate::simulator) fn enqueue_meter_values(
    &mut self,
    connector: u16,
    readings: &[MeterReading],
    context: ReadingContext,
  ) -> Result<()> {
    let state = self.connector_ref(connector)?;
    let timestamp = now_timestamp();
    let payload = match self.config.protocol {
      OcppVersion::V1_6 => Self::meter_values_v1_6_payload(
        connector, state, readings, &timestamp, context,
      ),
      OcppVersion::V2_0_1 | OcppVersion::V2_1 => {
        Self::meter_values_v2_x_payload(
          connector, readings, &timestamp, context,
        )
      }
    };
    let pending_start = state.transaction.as_ref().and_then(|tx| {
      (self.config.protocol == OcppVersion::V1_6
        && tx.v1_6_transaction_id.is_none()
        && self.has_pending_v1_6_start(connector, tx.local_id))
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
    self.enqueue_transaction_event_with_readings(request, &readings)
  }

  /// Enqueues a transaction event with an explicit snapshot of meter readings.
  pub(in crate::simulator) fn enqueue_transaction_event_with_readings(
    &mut self,
    request: &TransactionEventRequest,
    readings: &[MeterReading],
  ) -> Result<()> {
    self.ensure_transaction_can_queue_event(
      request.connector,
      request.local_tx_id,
      request.event_type,
    )?;
    let action = OutgoingAction::TransactionEvent.as_str();
    self.ensure_outbound_queue_capacity(action)?;
    let protocol = self.config.protocol;
    let status = self.connector_ref(request.connector)?.status;
    let transaction =
      self.transaction_mut(request.connector, request.local_tx_id)?;
    transaction.seq_no = transaction.seq_no.saturating_add(1);
    let payload = Self::transaction_event_v2_x_payload(
      request,
      transaction,
      status,
      readings,
      protocol,
    );
    let context = PendingContext::TxEvent {
      connector: request.connector,
      local_tx_id: request.local_tx_id,
      event_type: request.event_type,
      seq_no: transaction.seq_no,
      credential_generation: request
        .id_token
        .as_ref()
        .map(|_| transaction.credential_generation),
    };
    self.try_enqueue_call(action, payload, context)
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

  /// Maps local state to a timestamped 1.6 report with an error code.
  fn status_notification_v1_6_payload(
    connector: u16,
    status: ConnectorStatus,
  ) -> Value {
    let timestamp = now_timestamp();
    to_value(&StatusNotificationV1_6Request {
      connector_id: connector,
      error_code: StatusNotificationErrorCode::NoError.as_str(),
      status: status
        .as_v1_6()
        .as_v1_6()
        .expect("simulator status maps to OCPP 1.6 status"),
      timestamp: &timestamp,
    })
  }

  /// Reports the connector as a single-connector EVSE in OCPP 2.0.1.
  fn status_notification_v2_0_1_payload(
    connector: u16,
    status: ConnectorStatus,
  ) -> Value {
    let timestamp = now_timestamp();
    to_value(&StatusNotification_V2_X_Request {
      timestamp: &timestamp,
      connector_status: status
        .as_v2_x()
        .as_v2_x()
        .expect("simulator status maps to OCPP 2.x status"),
      evse_id: connector,
      connector_id: 1,
    })
  }

  /// Reports the connector as a single-connector EVSE in OCPP 2.1.
  fn status_notification_v2_1_payload(
    connector: u16,
    status: ConnectorStatus,
  ) -> Value {
    let timestamp = now_timestamp();
    to_value(&StatusNotification_V2_X_Request {
      timestamp: &timestamp,
      connector_status: status
        .as_v2_x()
        .as_v2_x()
        .expect("simulator status maps to OCPP 2.x status"),
      evse_id: connector,
      connector_id: 1,
    })
  }

  /// Encodes string samples and includes the CSMS transaction ID when known.
  fn meter_values_v1_6_payload(
    connector: u16,
    state: &ConnectorState,
    readings: &[MeterReading],
    timestamp: &str,
    context: ReadingContext,
  ) -> Value {
    to_value(&MeterValuesV1_6Request {
      connector_id: connector,
      transaction_id: state
        .transaction
        .as_ref()
        .filter(|tx| tx.stop != StopState::Uncertain)
        .and_then(|transaction| transaction.v1_6_transaction_id),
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
    status: ConnectorStatus,
    readings: &[MeterReading],
    protocol: OcppVersion,
  ) -> Value {
    let timestamp = now_timestamp();
    let triggered = request.trigger_reason == TransactionTriggerReason::Trigger;
    let context = match request.event_type {
      TxEventType::Started => ReadingContext::TransactionBegin,
      TxEventType::Updated if triggered => ReadingContext::Trigger,
      TxEventType::Updated => ReadingContext::SamplePeriodic,
      TxEventType::Ended => ReadingContext::TransactionEnd,
    };
    let charging_state = triggered.then(|| status.charging_state());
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
      timestamp: &timestamp,
      trigger_reason: request.trigger_reason.as_str(),
      seq_no: transaction.seq_no,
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
        timestamp: &timestamp,
        sampled_value: Self::sampled_values_v2_x(readings, context),
      }],
      id_token: request.id_token.as_deref().map(|token| IdTokenPayload {
        id_token: token,
        token_type: &transaction.id_token_type,
      }),
    })
  }
}
