//! Applies CSMS responses to registration, authorization, and transactions.

use std::time::Duration;

use tokio::time::Instant;

use crate::ocpp::validate_heartbeat_interval;

use super::super::support::{boot_interval_seconds, payload_integer};
use super::super::types::{
  Authorization, DeferredStatus, StoredChargingProfile,
};
use super::super::{
  BootRegistrationStatus, ConfigurationKey, ConfigurationOrigin,
  DEFAULT_BOOT_RETRY_INTERVAL, Engine, LogLevel, MAX_BOOT_RETRY_INTERVAL,
  OcppVersion, PendingContext, REDACTED_SENSITIVE_VALUE, ResponseStatus,
  Result, StopReason, TransactionTriggerReason, TxEventType, Value,
  authorize_status,
};

impl Engine {
  /// Applies side effects for a CALLRESULT based on the originating context.
  pub(in crate::simulator) fn apply_call_result_context(
    &mut self,
    context: &PendingContext,
    payload: &Value,
  ) -> Result<()> {
    match context {
      PendingContext::Boot => self.apply_boot_call_result(payload)?,
      PendingContext::Heartbeat => self.log_heartbeat_call_result(payload),
      PendingContext::DataTransfer => {
        self.log_data_transfer_call_result(payload);
      }
      PendingContext::DiagnosticsStatusNotification => {
        self.log_acknowledged("DiagnosticsStatusNotification");
      }
      PendingContext::FirmwareStatusNotification => {
        self.log_acknowledged("FirmwareStatusNotification");
      }
      PendingContext::LogStatusNotification => {
        self.log_acknowledged("LogStatusNotification");
      }
      PendingContext::SecurityEventNotification { event_id } => {
        self.mark_security_event_notification_sent(*event_id);
        self.log_acknowledged("SecurityEventNotification");
      }
      PendingContext::SignCertificate { request } => {
        self.apply_sign_certificate_call_result(*request, payload);
      }
      PendingContext::SignedFirmwareStatusNotification => {
        self.log_acknowledged("SignedFirmwareStatusNotification");
      }
      PendingContext::Authorize { id_token } => {
        self.log_authorize_call_result(id_token, payload);
      }
      PendingContext::RemoteStartAuthorizeV1_6 {
        connector,
        id_token,
        charging_profile,
      } => {
        self.apply_remote_start_authorize_call_result(
          *connector,
          id_token,
          charging_profile.as_ref(),
          payload,
        );
      }
      PendingContext::StatusNotification {
        connector, report, ..
      } => {
        self.confirm_status(*connector, report);
        self.log_status_notification_call_result(*connector);
      }
      PendingContext::StartTxV1_6 {
        connector,
        local_tx_id,
      } => {
        self.apply_start_transaction_call_result(
          *connector,
          *local_tx_id,
          payload,
        )?;
      }
      PendingContext::StopTxV1_6 {
        connector,
        local_tx_id,
        ..
      } => {
        self.apply_stop_transaction_call_result(*connector, *local_tx_id)?;
      }
      PendingContext::TriggeredStatus { .. } => {
        unreachable!("the writer samples the status before transmission");
      }
      PendingContext::TriggeredMeterValues { connector }
      | PendingContext::MeterValues { connector, .. } => {
        self.log_meter_values_call_result(*connector);
      }
      PendingContext::CompletedTxEvent { .. } => {
        self.log_acknowledged("TransactionEvent");
      }
      PendingContext::TxEvent {
        connector,
        local_tx_id,
        event_type,
        credential_generation,
        ..
      } => {
        self.apply_transaction_event_call_result(
          *connector,
          *local_tx_id,
          *event_type,
          *credential_generation,
          payload,
        )?;
      }
    }
    Ok(())
  }

  /// Applies the boot decision and schedules post-boot traffic or a retry.
  fn apply_boot_call_result(&mut self, payload: &Value) -> Result<()> {
    let status = payload
      .get("status")
      .and_then(Value::as_str)
      .and_then(ResponseStatus::parse)
      .unwrap_or(ResponseStatus::Unknown);
    let interval =
      boot_interval_seconds(self.config.protocol, &payload["interval"]);
    self.log(
      LogLevel::Info,
      format!(
        "BootNotification response status={} interval={}",
        status.as_str(),
        interval.map_or_else(|| "-".to_string(), |value| value.to_string())
      ),
    );
    self.boot_registration_status = match status {
      ResponseStatus::Accepted => BootRegistrationStatus::Accepted,
      ResponseStatus::Pending => BootRegistrationStatus::Pending,
      ResponseStatus::Rejected => BootRegistrationStatus::Rejected,
      // A permissively parsed reply can omit the status or use a token
      // from another action.
      _ => {
        self.fail_boot_registration();
        return Ok(());
      }
    };
    if status == ResponseStatus::Accepted {
      self.service.established_identity =
        Some(self.config.boot_identity().map(str::to_owned));
      self.boot_retry_after = None;
      if let Some(seconds) = interval {
        self.apply_boot_heartbeat_interval(seconds);
      }
      self.enqueue_all_status_notifications()?;
      self.enqueue_pending_security_event_notifications();
    } else {
      self.apply_boot_retry_interval(interval);
    }
    Ok(())
  }

  /// Retries a boot that ended without a usable registration decision.
  pub(in crate::simulator) fn fail_boot_registration(&mut self) {
    self.boot_registration_status = BootRegistrationStatus::Failed;
    self.apply_boot_retry_interval(None);
  }

  /// Schedules registration retry using the response interval or a fallback.
  pub(in crate::simulator) fn apply_boot_retry_interval(
    &mut self,
    interval: Option<u64>,
  ) {
    let retry_interval = interval
      .filter(|seconds| *seconds > 0)
      .map_or(DEFAULT_BOOT_RETRY_INTERVAL, Duration::from_secs)
      .min(MAX_BOOT_RETRY_INTERVAL);
    self.boot_retry_after = Instant::now().checked_add(retry_interval);
  }

  /// Reports the CSMS clock returned by a heartbeat.
  fn log_heartbeat_call_result(&mut self, payload: &Value) {
    let time = payload
      .get("currentTime")
      .and_then(Value::as_str)
      .unwrap_or("<unknown>");
    self.log(LogLevel::Info, format!("Heartbeat response time={time}"));
  }

  /// Reports the vendor decision without logging private reply data.
  fn log_data_transfer_call_result(&mut self, payload: &Value) {
    let status = payload
      .get("status")
      .and_then(Value::as_str)
      .unwrap_or(ResponseStatus::Unknown.as_str());
    self.log(LogLevel::Info, format!("DataTransfer status={status}"));
  }

  /// Enables correlation only once the CSMS accepts the signing request.
  fn apply_sign_certificate_call_result(
    &mut self,
    request: Option<(i64, &'static str)>,
    payload: &Value,
  ) {
    let status = payload
      .get("status")
      .and_then(Value::as_str)
      .unwrap_or(ResponseStatus::Unknown.as_str());
    if status == ResponseStatus::Accepted.as_str()
      && let Some((id, purpose)) = request
    {
      self.security.signing_requests.insert(id, purpose);
    }
    self.log(LogLevel::Info, format!("SignCertificate status={status}"));
  }

  /// Logs a successful exchange with no additional response fields.
  fn log_acknowledged(&mut self, action: &str) {
    self.log(LogLevel::Info, format!("{action} acknowledged."));
  }

  /// Reports the protocol-specific authorization status with the token masked.
  fn log_authorize_call_result(&mut self, _id_token: &str, payload: &Value) {
    let status = authorize_status(self.config.protocol, payload);
    self.log(
      LogLevel::Info,
      format!("Authorize {REDACTED_SENSITIVE_VALUE} status={status}"),
    );
  }

  /// Starts an authorized remote session and applies its charging profile.
  fn apply_remote_start_authorize_call_result(
    &mut self,
    connector: u16,
    id_token: &str,
    charging_profile: Option<&StoredChargingProfile>,
    payload: &Value,
  ) {
    let status = parse_v1_6_id_tag_status(payload);
    self.log(
      LogLevel::Info,
      format!(
        "RemoteStartTransaction authorization {} status={}",
        REDACTED_SENSITIVE_VALUE,
        status.as_str()
      ),
    );
    if status == ResponseStatus::Accepted {
      // Cap changes were checked against the pending profile. A clear or
      // replacement may have removed it without canceling authorization.
      if let Err(error) = self.start_remote_transaction(
        connector,
        id_token.to_string(),
        None,
        None,
        charging_profile.cloned(),
      ) {
        self.log(
          LogLevel::Warn,
          format!(
            "RemoteStartTransaction authorization accepted but start failed \
             on connector {connector}: {error}"
          ),
        );
      }
    } else {
      self.log(
        LogLevel::Warn,
        format!(
          "RemoteStartTransaction not started on connector {}: \
          authorization status={}",
          connector,
          status.as_str()
        ),
      );
    }
  }

  /// Reports which connector's status the CSMS acknowledged.
  fn log_status_notification_call_result(&mut self, connector: u16) {
    self.log(
      LogLevel::Info,
      format!("StatusNotification acknowledged for connector {connector}"),
    );
  }

  /// Binds a 1.6 start to its CSMS ID and handles rejected authorization.
  fn apply_start_transaction_call_result(
    &mut self,
    connector: u16,
    local_tx_id: u64,
    payload: &Value,
  ) -> Result<()> {
    let status = parse_v1_6_id_tag_status(payload);
    let Some(transaction_id) =
      payload.get("transactionId").and_then(payload_integer)
    else {
      self.log(
        LogLevel::Warn,
        "StartTransaction response has no signed 64-bit transactionId.",
      );
      return self.cancel_start_and_report(connector, local_tx_id);
    };
    self.set_v1_6_transaction_id(connector, local_tx_id, transaction_id)?;
    self.log(
      LogLevel::Info,
      format!(
        "StartTransaction status={} on connector {connector} \
        transactionId={transaction_id}",
        status.as_str()
      ),
    );
    let denied = status != ResponseStatus::Accepted;
    if denied {
      let suspension = self.stop_denied_transaction(connector, local_tx_id)?;
      return self.report_legacy_denial(connector, local_tx_id, suspension);
    }
    self.mark_transaction_authorized(connector, local_tx_id, None);
    self.report_start_outcome(connector, local_tx_id, false)
  }

  /// Suspends a denied transaction and reuses any queued stop attempts.
  fn stop_denied_transaction(
    &mut self,
    connector: u16,
    local_tx_id: u64,
  ) -> Result<Option<DeferredStatus>> {
    let state = self.connector_mut(connector)?;
    let previous = state.status();
    let Some(tx) = state
      .transaction
      .as_mut()
      .filter(|tx| tx.local_id == local_tx_id)
    else {
      return Ok(None);
    };
    tx.authorization = Authorization::Denied;

    // Every queued 1.6 attempt can reach the wire. Preserve the samples,
    // timestamps and sequence numbers already assigned to these stops.
    let mut stop_queued = false;
    for stop in self.queue.iter_mut().filter(|call| {
      call.context.stop_target() == Some((connector, local_tx_id))
    }) {
      if matches!(stop.context, PendingContext::StopTxV1_6 { .. }) {
        stop.payload["reason"] = StopReason::DeAuthorized.as_str().into();
      } else {
        stop.payload["triggerReason"] =
          TransactionTriggerReason::Deauthorized.as_str().into();
        stop.payload["transactionInfo"]["stoppedReason"] =
          StopReason::DeAuthorized.as_str().into();
        // The end already owns the state at its original stop boundary.
        stop.committed_stop = true;
      }
      stop_queued = true;
    }
    if stop_queued {
      // The original end predates the denial. Its live triggers must
      // still see the earlier sample if the end later fails.
      self.report_charging_change(connector, previous)?;
      return Ok(None);
    }
    if let Err(error) = self.enqueue_stop(connector, local_tx_id, None, false) {
      // Only a 1.6 denial can lack an ordinary queue slot. A mandatory
      // 2.x end has dedicated capacity, so surface any internal failure.
      if self.config.protocol != OcppVersion::V1_6 {
        return Err(error);
      }
      self.log(
        LogLevel::Warn,
        format!(
          "Deauthorized transaction on connector {connector}: \
          retry stop after the queue drains: {error}"
        ),
      );
      self.emit_snapshot();
      // A denial exposes a new suspension only if the automatic stop
      // could not start. Otherwise the response observes the stop.
      let status = self.connector_ref(connector)?.status();
      return Ok(self.transaction_status(connector, previous, status));
    }
    Ok(None)
  }

  /// Finalizes a 1.6 stop and queues the resulting connector status.
  fn apply_stop_transaction_call_result(
    &mut self,
    connector: u16,
    local_tx_id: u64,
  ) -> Result<()> {
    self.confirm_stop_and_report(connector, local_tx_id)?;
    self.log(
      LogLevel::Info,
      format!(
        "StopTransaction acknowledged on connector {connector} \
        localTx={local_tx_id}"
      ),
    );
    Ok(())
  }

  /// Reports which connector's samples the CSMS acknowledged.
  fn log_meter_values_call_result(&mut self, connector: u16) {
    self.log(
      LogLevel::Info,
      format!("MeterValues acknowledged on connector {connector}"),
    );
  }

  /// Applies token decisions and finalizes OCPP 2.x transaction transitions.
  fn apply_transaction_event_call_result(
    &mut self,
    connector: u16,
    local_tx_id: u64,
    event_type: TxEventType,
    credential_generation: Option<u64>,
    payload: &Value,
  ) -> Result<()> {
    let denied = self.apply_transaction_event_authorization_status(
      connector,
      local_tx_id,
      event_type,
      credential_generation,
      payload,
    )?;
    match event_type {
      TxEventType::Started => {
        self.report_start_outcome(connector, local_tx_id, denied)?;
      }
      TxEventType::Ended => {
        self.confirm_stop_and_report(connector, local_tx_id)?;
      }
      TxEventType::Updated => {}
    }
    if denied {
      self.emit_runtime_state();
      return Ok(());
    }
    self.log(
      LogLevel::Info,
      format!(
        "TransactionEvent {event_type:?} acknowledged \
        connector={connector} localTx={local_tx_id}"
      ),
    );
    Ok(())
  }

  /// Returns whether a rejected token required a transaction end.
  fn apply_transaction_event_authorization_status(
    &mut self,
    connector: u16,
    local_tx_id: u64,
    event_type: TxEventType,
    credential_generation: Option<u64>,
    payload: &Value,
  ) -> Result<bool> {
    if event_type == TxEventType::Ended {
      return Ok(false);
    }
    let Some(status) = parse_v2_x_id_token_status(payload) else {
      return Ok(false);
    };
    if status == ResponseStatus::Accepted {
      self.mark_transaction_authorized(
        connector,
        local_tx_id,
        credential_generation,
      );
      return Ok(false);
    }

    self.log(
      LogLevel::Warn,
      format!(
        "TransactionEvent {event_type:?} authorization status={} \
        connector={connector} localTx={local_tx_id}; stopping transaction.",
        status.as_str()
      ),
    );
    self.stop_denied_transaction(connector, local_tx_id)?;
    Ok(true)
  }

  /// Records acceptance only for the current credential of a live session.
  fn mark_transaction_authorized(
    &mut self,
    connector: u16,
    local_tx_id: u64,
    credential_generation: Option<u64>,
  ) {
    // Only OCPP 2.x allows a remote start to replace a pending credential.
    if let Ok(tx) = self.transaction_mut(connector, local_tx_id)
      && tx.authorization != Authorization::Denied
      && (tx.start_protocol == OcppVersion::V1_6
        || credential_generation == Some(tx.credential_generation))
    {
      tx.authorization = Authorization::Accepted;
    }
  }

  /// Applies an accepted `BootNotification.conf.interval` to heartbeats.
  fn apply_boot_heartbeat_interval(&mut self, seconds: u64) {
    if let Err(error) = validate_heartbeat_interval(seconds) {
      self.log(
        LogLevel::Warn,
        format!(
          "Ignoring BootNotification heartbeat interval {seconds}: {error}"
        ),
      );
      return;
    }
    self.update_configuration_value(
      ConfigurationKey::HeartbeatInterval,
      &seconds.to_string(),
      ConfigurationOrigin::Csms,
    );
    self.start_heartbeat(seconds);
  }
}

/// Reads `idTagInfo.status`, treating missing or unfamiliar values as unknown.
fn parse_v1_6_id_tag_status(payload: &Value) -> ResponseStatus {
  payload
    .get("idTagInfo")
    .and_then(Value::as_object)
    .and_then(|info| info.get("status"))
    .and_then(Value::as_str)
    .and_then(ResponseStatus::parse)
    .unwrap_or(ResponseStatus::Unknown)
}

/// Reads the token status when an `idTokenInfo` object is present.
fn parse_v2_x_id_token_status(payload: &Value) -> Option<ResponseStatus> {
  let info = payload.get("idTokenInfo")?.as_object()?;
  Some(
    info
      .get("status")
      .and_then(Value::as_str)
      .and_then(ResponseStatus::parse)
      .unwrap_or(ResponseStatus::Unknown),
  )
}
