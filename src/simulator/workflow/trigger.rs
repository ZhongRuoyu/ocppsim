//! Schedules notifications and transaction events requested by the CSMS.

use super::super::{
  BootReason, CertificateType, Engine, ExtendedTriggerMessage_V1_6,
  OcppVersion, PendingContext, ResponseStatus, Result, TriggerMessage_V1_6,
  TriggerMessage_V2_X, TxEventType,
};

/// Selects the targets and payload for a batch of triggered reports.
#[derive(Clone, Copy)]
enum ConnectorReport {
  /// Includes readings for physical connectors only.
  MeterValues,
  /// Includes the main controller in OCPP 1.6.
  Status,
}

impl Engine {
  /// An accepted remote start holds its connector even before authorization
  /// creates a transaction. A repeat boot could block its follow-up call.
  fn has_service_commitments(&self) -> bool {
    self.active_reservations != 0
      || self.active_transactions != 0
      || self.outstanding_calls().any(|call| {
        matches!(
          call.context,
          PendingContext::RemoteStartAuthorizeV1_6 { .. }
        )
      })
  }

  /// Bypasses the retry delay while keeping registration tied to one boot.
  fn trigger_boot_notification(&mut self) -> Result<ResponseStatus> {
    if self.boot_request_pending_or_queued()
      || (self.post_boot_ocpp_requests_allowed()
        && (self.status_work_blocked(None) || self.has_service_commitments()))
      || !self.queue_boot_with_registration_state()?
    {
      return Ok(ResponseStatus::Rejected);
    }
    let boot = self.queue.back_mut().expect("boot was just queued");
    boot.triggered_by_csms = true;
    if self.config.protocol != OcppVersion::V1_6 {
      // Change only the wire payload. The reason is not part of the station
      // identity compared on reconnect.
      boot.payload["reason"] = BootReason::Triggered.as_str().into();
    }
    Ok(ResponseStatus::Accepted)
  }

  /// Handles OCPP 1.6 `TriggerMessage.req` by enqueueing requested messages.
  pub(in crate::simulator) fn trigger_message_v1_6_standard(
    &mut self,
    requested: TriggerMessage_V1_6,
    connector: Option<u16>,
  ) -> Result<ResponseStatus> {
    let first_triggered = self.queue.len();
    match requested {
      TriggerMessage_V1_6::BootNotification => {
        return self.trigger_boot_notification();
      }
      TriggerMessage_V1_6::DiagnosticsStatusNotification => {
        self.enqueue_diagnostics_status_notification(
          ResponseStatus::Idle.as_str(),
        );
      }
      TriggerMessage_V1_6::FirmwareStatusNotification => {
        self.enqueue_firmware_status_notification("Idle", None);
      }
      TriggerMessage_V1_6::Heartbeat => {
        self.enqueue_heartbeat();
      }
      TriggerMessage_V1_6::MeterValues => {
        self
          .enqueue_connector_reports(connector, ConnectorReport::MeterValues)?;
      }
      TriggerMessage_V1_6::StatusNotification => {
        self.enqueue_connector_reports(connector, ConnectorReport::Status)?;
      }
    }
    Ok(self.finish_trigger(first_triggered))
  }

  /// Handles OCPP 1.6 security `ExtendedTriggerMessage.req`.
  pub(in crate::simulator) fn extended_trigger_message_v1_6(
    &mut self,
    requested: ExtendedTriggerMessage_V1_6,
    connector: Option<u16>,
  ) -> Result<ResponseStatus> {
    let first_triggered = self.queue.len();
    match requested {
      ExtendedTriggerMessage_V1_6::BootNotification => {
        return self.trigger_boot_notification();
      }
      ExtendedTriggerMessage_V1_6::FirmwareStatusNotification => {
        self.enqueue_firmware_status_notification("Idle", None);
      }
      ExtendedTriggerMessage_V1_6::Heartbeat => {
        self.enqueue_heartbeat();
      }
      ExtendedTriggerMessage_V1_6::LogStatusNotification => {
        self.enqueue_log_status_notification("Idle", None);
      }
      ExtendedTriggerMessage_V1_6::MeterValues => {
        self
          .enqueue_connector_reports(connector, ConnectorReport::MeterValues)?;
      }
      ExtendedTriggerMessage_V1_6::StatusNotification => {
        self.enqueue_connector_reports(connector, ConnectorReport::Status)?;
      }
      ExtendedTriggerMessage_V1_6::SignChargePointCertificate => {
        self.enqueue_sign_certificate(None);
      }
    }
    Ok(self.finish_trigger(first_triggered))
  }

  /// Handles OCPP 2.x `TriggerMessage.req` by enqueueing requested messages.
  pub(in crate::simulator) fn trigger_message_v2_x(
    &mut self,
    requested: TriggerMessage_V2_X,
    connector: Option<u16>,
  ) -> Result<ResponseStatus> {
    let first_triggered = self.queue.len();
    match requested {
      TriggerMessage_V2_X::BootNotification => {
        // F06.FR.17 keeps an accepted registration open for ordinary traffic.
        if self.post_boot_ocpp_requests_allowed() {
          return Ok(ResponseStatus::Rejected);
        }
        return self.trigger_boot_notification();
      }
      TriggerMessage_V2_X::FirmwareStatusNotification => {
        self.enqueue_firmware_status_notification("Idle", None);
      }
      TriggerMessage_V2_X::Heartbeat => {
        self.enqueue_heartbeat();
      }
      TriggerMessage_V2_X::LogStatusNotification => {
        self.enqueue_log_status_notification("Idle", None);
      }
      TriggerMessage_V2_X::MeterValues => {
        self
          .enqueue_connector_reports(connector, ConnectorReport::MeterValues)?;
      }
      TriggerMessage_V2_X::StatusNotification => {
        self.enqueue_connector_reports(connector, ConnectorReport::Status)?;
      }
      TriggerMessage_V2_X::SignChargingStationCertificate => {
        self.enqueue_sign_certificate(Some(
          CertificateType::ChargingStationCertificate.as_str(),
        ));
      }
      TriggerMessage_V2_X::SignV2G20Certificate => {
        self.enqueue_sign_certificate(Some(
          CertificateType::V2G20Certificate.as_str(),
        ));
      }
      TriggerMessage_V2_X::SignV2GCertificate => {
        self.enqueue_sign_certificate(Some(
          CertificateType::V2GCertificate.as_str(),
        ));
      }
      TriggerMessage_V2_X::TransactionEvent => {
        self.enqueue_triggered_transaction_events(connector)?;
      }
      TriggerMessage_V2_X::PublishFirmwareStatusNotification
      | TriggerMessage_V2_X::SignCombinedCertificate
      | TriggerMessage_V2_X::CustomTrigger => {
        return Ok(ResponseStatus::NotImplemented);
      }
    }
    Ok(self.finish_trigger(first_triggered))
  }

  /// Accepts a trigger only when it added reports to the outbound queue.
  fn finish_trigger(&mut self, first_triggered: usize) -> ResponseStatus {
    if self.queue.len() == first_triggered {
      return ResponseStatus::Rejected;
    }
    for call in self.queue.iter_mut().skip(first_triggered) {
      call.triggered_by_csms = true;
    }
    ResponseStatus::Accepted
  }

  /// Queues meter or status reports only if the entire request fits.
  fn enqueue_connector_reports(
    &mut self,
    connector: Option<u16>,
    report: ConnectorReport,
  ) -> Result<()> {
    let targets = match (connector, report) {
      (Some(id), _) => vec![id],
      (None, ConnectorReport::Status) => self.status_targets(),
      (None, ConnectorReport::MeterValues) => {
        self.connectors.keys().copied().collect()
      }
    };
    // A blocked trigger still owns its admission, even after yielding
    // its queue slot to a report that must precede it.
    let mut required = targets.len();
    if matches!(report, ConnectorReport::Status) {
      if self.post_boot_ocpp_requests_allowed() && self.status_backlog_full() {
        return Ok(());
      }
      required += self.waiting_status_triggers.len();
    }
    if !self.has_outbound_queue_capacity(required) {
      return Ok(());
    }
    for id in targets {
      match report {
        ConnectorReport::Status => self.enqueue_triggered_status(id)?,
        ConnectorReport::MeterValues => {
          self.enqueue_triggered_meter_values(id)?;
        }
      }
    }
    Ok(())
  }

  /// Admits triggered updates only if the entire batch can be sent.
  fn enqueue_triggered_transaction_events(
    &mut self,
    connector: Option<u16>,
  ) -> Result<()> {
    let range = connector.map_or(u16::MIN..=u16::MAX, |id| id..=id);
    let mut targets = Vec::new();
    for (&id, state) in self.connectors.range(range) {
      if let Some(tx) = &state.transaction
        && tx.started_online
        && self
          .ensure_transaction_can_queue_event(
            id,
            tx.local_id,
            TxEventType::Updated,
          )
          .is_ok()
      {
        targets.push((id, tx.local_id));
      }
    }
    if targets.is_empty() || !self.has_outbound_queue_capacity(targets.len()) {
      return Ok(());
    }
    // A retained start always precedes its session's updates. Look up
    // only the first event for each target while registration blocks replay.
    let first_retained = targets.iter().filter_map(|&target| {
      let index = self.retained_calls.positions(target).next()?;
      Some(&self.retained_calls[index])
    });
    // A failed start cancels its updates. F06.FR.10 requires every
    // accepted report, so check the whole batch before admission.
    // The connector range yields targets in order.
    if self.outstanding_calls().chain(first_retained).any(|call| {
      matches!(
        call.context,
        PendingContext::TxEvent {
          connector,
          local_tx_id,
          event_type: TxEventType::Started,
          ..
        } if targets.binary_search(&(connector, local_tx_id)).is_ok()
      )
    }) {
      return Ok(());
    }
    for (connector_id, local_tx_id) in targets {
      self.enqueue_triggered_transaction_event(connector_id, local_tx_id)?;
    }
    Ok(())
  }
}
