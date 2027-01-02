//! Dispatches OCPP 2.x actions and writes their replies.

use super::super::payloads::{
  IdTokenPayload, ListVersion_V2_X_Response, RequestStartTransactionResponse,
  to_value,
};
use super::super::types::Authorization;
use super::super::{
  Engine, IncomingAction_V2_X, LogLevel, OcppErrorCode, PendingContext,
  ResponseStatus, Result, TransactionEventRequest, TransactionTriggerReason,
  TriggerMessage_V2_X, TxEventType, Value, WsMessageSink, anyhow, json,
  validate_outbound_id_token,
};
use super::request::{
  ConnectorTarget, RequestStartTransactionRequest_V2_X,
  RequestStopTransactionRequest_V2_X, TriggerMessageRequest_V2_X,
};

impl Engine {
  /// Dispatches an inbound OCPP 2.x CALL action and sends its response.
  pub(super) async fn handle_incoming_call_v2_x(
    &mut self,
    write: &mut impl WsMessageSink,
    message_id: &str,
    action: &str,
    payload: Result<&Value, &str>,
  ) -> Result<()> {
    let Some(parsed_action) = IncomingAction_V2_X::parse(action) else {
      return self
        .handle_unknown_incoming_action_v2_x(write, message_id, action)
        .await;
    };

    let payload = match payload {
      Ok(payload) => payload,
      Err(error) => {
        return self.reject_invalid_request(write, message_id, error).await;
      }
    };
    self
      .handle_parsed_incoming_call_v2_x_primary(
        write,
        message_id,
        parsed_action,
        payload,
      )
      .await
  }

  /// Handles station queries, certificates, and remote transactions.
  async fn handle_parsed_incoming_call_v2_x_primary(
    &mut self,
    write: &mut impl WsMessageSink,
    message_id: &str,
    action: IncomingAction_V2_X,
    payload: &Value,
  ) -> Result<()> {
    match action {
      IncomingAction_V2_X::ChangeAvailability => dispatch_status!(
        self,
        write,
        message_id,
        self.change_availability_v2_x(payload)
      ),
      IncomingAction_V2_X::ClearCache => {
        self
          .send_status_response(write, message_id, ResponseStatus::Accepted)
          .await?;
      }
      IncomingAction_V2_X::DataTransfer => dispatch_response!(
        self,
        write,
        message_id,
        Self::data_transfer_v2_x(payload)
      ),
      IncomingAction_V2_X::CertificateSigned => dispatch_status!(
        self,
        write,
        message_id,
        self.certificate_signed_v2_x(payload)
      ),
      IncomingAction_V2_X::DeleteCertificate => dispatch_status!(
        self,
        write,
        message_id,
        self.delete_certificate_from_payload(payload)
      ),
      IncomingAction_V2_X::GetInstalledCertificateIds => dispatch_response!(
        self,
        write,
        message_id,
        self.get_installed_certificate_ids_v2_x(payload)
      ),
      IncomingAction_V2_X::GetLocalListVersion => {
        self
          .send_call_result(
            write,
            message_id,
            to_value(&ListVersion_V2_X_Response {
              version_number: self.local_auth_list_version,
            }),
          )
          .await?;
      }
      IncomingAction_V2_X::GetLog => {
        dispatch_response!(self, write, message_id, self.get_log_v2_x(payload));
      }
      IncomingAction_V2_X::GetVariables => dispatch_response!(
        self,
        write,
        message_id,
        self.get_variables_v2_x(payload)
      ),
      IncomingAction_V2_X::InstallCertificate => dispatch_status!(
        self,
        write,
        message_id,
        self.install_certificate_from_payload(payload)
      ),
      IncomingAction_V2_X::RequestStartTransaction => {
        self
          .handle_request_start_transaction_call_v2_x(
            write, message_id, payload,
          )
          .await?;
      }
      IncomingAction_V2_X::RequestStopTransaction => {
        self
          .handle_request_stop_transaction_call_v2_x(write, message_id, payload)
          .await?;
      }
      other => {
        self
          .handle_parsed_incoming_call_v2_x_secondary(
            write, message_id, other, payload,
          )
          .await?;
      }
    }
    Ok(())
  }

  /// Dispatches remaining 2.x actions, including writes and scheduling.
  async fn handle_parsed_incoming_call_v2_x_secondary(
    &mut self,
    write: &mut impl WsMessageSink,
    message_id: &str,
    action: IncomingAction_V2_X,
    payload: &Value,
  ) -> Result<()> {
    match action {
      IncomingAction_V2_X::ReserveNow => dispatch_status!(
        self,
        write,
        message_id,
        self.reserve_now_v2_x(payload)
      ),
      IncomingAction_V2_X::CancelReservation => dispatch_status!(
        self,
        write,
        message_id,
        self.cancel_reservation_v2_x(payload)
      ),
      IncomingAction_V2_X::SendLocalList => dispatch_status!(
        self,
        write,
        message_id,
        self.send_local_list_v2_x(payload)
      ),
      IncomingAction_V2_X::SetChargingProfile => dispatch_response!(
        self,
        write,
        message_id,
        self.set_charging_profile_v2_x(payload)
      ),
      IncomingAction_V2_X::SetVariables => dispatch_response!(
        self,
        write,
        message_id,
        self.set_variables_v2_x(payload)
      ),
      IncomingAction_V2_X::ClearChargingProfile => dispatch_status!(
        self,
        write,
        message_id,
        self.clear_charging_profile_v2_x(payload)
      ),
      IncomingAction_V2_X::GetCompositeSchedule => dispatch_response!(
        self,
        write,
        message_id,
        self.get_composite_schedule_v2_x(payload)
      ),
      IncomingAction_V2_X::TriggerMessage => {
        self
          .handle_trigger_message_call_v2_x(write, message_id, payload)
          .await?;
      }
      IncomingAction_V2_X::UnlockConnector => dispatch_status!(
        self,
        write,
        message_id,
        self.unlock_connector_v2_x(payload)
      ),
      IncomingAction_V2_X::UpdateFirmware => dispatch_status!(
        self,
        write,
        message_id,
        self.update_firmware_v2_x(payload)
      ),
      IncomingAction_V2_X::Reset => {
        self.handle_reset_only_call(write, message_id).await?;
      }
      IncomingAction_V2_X::ChangeAvailability
      | IncomingAction_V2_X::ClearCache
      | IncomingAction_V2_X::DataTransfer
      | IncomingAction_V2_X::CertificateSigned
      | IncomingAction_V2_X::DeleteCertificate
      | IncomingAction_V2_X::GetInstalledCertificateIds
      | IncomingAction_V2_X::GetLocalListVersion
      | IncomingAction_V2_X::GetLog
      | IncomingAction_V2_X::GetVariables
      | IncomingAction_V2_X::InstallCertificate
      | IncomingAction_V2_X::RequestStartTransaction
      | IncomingAction_V2_X::RequestStopTransaction => unreachable!(),
    }
    Ok(())
  }

  /// Starts a session or binds the remote request to an existing transaction.
  async fn handle_request_start_transaction_call_v2_x(
    &mut self,
    write: &mut impl WsMessageSink,
    message_id: &str,
    payload: &Value,
  ) -> Result<()> {
    let request = match RequestStartTransactionRequest_V2_X::parse(
      payload,
      self.config.protocol,
    ) {
      Ok(value) => value,
      Err(error) => {
        return self
          .reject_invalid_request(write, message_id, &error.to_string())
          .await;
      }
    };
    if !self.post_boot_ocpp_requests_allowed() {
      return self
        .send_status_response(write, message_id, ResponseStatus::Rejected)
        .await;
    }
    let Some(connector) = self
      .resolve_start_connector_or_reject(write, message_id, request.connector)
      .await?
    else {
      return Ok(());
    };

    if let Some(existing) = self.active_transaction_uid(connector) {
      let status = if self.active_transaction_authorized(connector) {
        ResponseStatus::Rejected
      } else if let Err(error) =
        self.bind_remote_start_v2_x(connector, &request)
      {
        self.log(
          LogLevel::Warn,
          format!(
            "RequestStartTransaction rejected on EVSE {connector}: {error}"
          ),
        );
        ResponseStatus::Rejected
      } else {
        ResponseStatus::Accepted
      };
      let transaction_id =
        (status == ResponseStatus::Accepted).then_some(existing.as_str());
      return self
        .send_call_result(
          write,
          message_id,
          to_value(&RequestStartTransactionResponse {
            status: status.as_str(),
            transaction_id,
          }),
        )
        .await;
    }

    if self.status_work_blocked(Some(connector)) {
      return self
        .send_status_response(write, message_id, ResponseStatus::Rejected)
        .await;
    }
    let RequestStartTransactionRequest_V2_X {
      connector: _,
      remote_start_id,
      id_token,
      id_token_type,
      charging_profile,
    } = request;
    let result = self
      .remote_start_profile(connector, charging_profile.as_ref())
      .and_then(|profile| {
        self.start_remote_transaction(
          connector,
          id_token,
          Some(id_token_type),
          Some(remote_start_id),
          profile,
        )
      });
    let status = if let Err(error) = result {
      self.log(
        LogLevel::Warn,
        format!(
          "RequestStartTransaction rejected on EVSE {connector}: {error}"
        ),
      );
      ResponseStatus::Rejected
    } else {
      ResponseStatus::Accepted
    };
    self.send_status_response(write, message_id, status).await
  }

  /// Binds a remote start to an existing transaction and reports the change.
  fn bind_remote_start_v2_x(
    &mut self,
    connector: u16,
    request: &RequestStartTransactionRequest_V2_X,
  ) -> Result<()> {
    validate_outbound_id_token(self.config.protocol, &request.id_token)
      .map_err(anyhow::Error::msg)?;
    let profile = self
      .remote_start_profile(connector, request.charging_profile.as_ref())?;
    let state = self.connector_ref(connector)?;
    // F01.FR.23 also applies when a transaction awaits authorization.
    if state.status().out_of_service() {
      return Err(anyhow!("EVSE {connector} is {}.", state.status().as_str()));
    }
    let transaction = state
      .transaction
      .as_ref()
      .ok_or_else(|| anyhow!("No active transaction on EVSE {connector}."))?;
    if transaction.authorization == Authorization::Denied {
      return Err(anyhow!(
        "Transaction on EVSE {connector} is deauthorized; finish stopping \
        it before starting another transaction."
      ));
    }
    let local_tx_id = transaction.local_id;
    self.ensure_transaction_can_queue_event(
      connector,
      local_tx_id,
      TxEventType::Updated,
    )?;
    if transaction.remote_start_queued() {
      return Err(anyhow!(
        "EVSE {connector} already has a queued remote start."
      ));
    }
    let next_event = self.next_queued_transaction_event(connector, local_tx_id);
    let reuse = matches!(next_event, Some((_, TxEventType::Started)));
    // A replacement can repeatedly pass the reports generated by
    // earlier overrides. At capacity only a rewrite that adds no work
    // can proceed. Check before touching the credential or its sequence.
    if self.status_backlog_full()
      && (!reuse
        || profile
          .as_ref()
          .is_some_and(|p| self.replacement_changes_charging(state, p)))
    {
      return Err(anyhow!(
        "Earlier status reports must drain before replacing the credential."
      ));
    }
    if !reuse {
      self.ensure_outbound_queue_capacity("TransactionEvent")?;
    }

    let trigger = TransactionTriggerReason::RemoteStart;
    let transaction = self.transaction_mut(connector, local_tx_id)?;
    transaction.id_token.clone_from(&request.id_token);
    transaction.id_token_type.clone_from(&request.id_token_type);
    transaction.credential_generation += 1;
    transaction.remote_start_id = Some(request.remote_start_id);
    // F01.FR.19 and F01.FR.25 require correlation on the next event.
    // Keep an unsent start's original readings, timestamp, and receipt.
    if let Some((index, TxEventType::Started)) = next_event {
      let generation = transaction.credential_generation;
      let start = &mut self.queue[index];
      let PendingContext::TxEvent {
        credential_generation,
        ..
      } = &mut start.context
      else {
        unreachable!("expected a queued start event");
      };
      *credential_generation = Some(generation);
      let payload = &mut start.payload;
      payload["triggerReason"] = trigger.as_str().into();
      payload["transactionInfo"]["remoteStartId"] =
        request.remote_start_id.into();
      payload["idToken"] = to_value(&IdTokenPayload {
        id_token: &request.id_token,
        token_type: &request.id_token_type,
      });
    } else {
      self.enqueue_transaction_event(&TransactionEventRequest {
        connector,
        local_tx_id,
        event_type: TxEventType::Updated,
        trigger_reason: trigger,
        id_token: Some(request.id_token.clone()),
        stopped_reason: None,
      })?;
      if let Some((index, _)) = next_event {
        self.prioritize_remote_start_update(index);
      }
    }
    if let Some(profile) = profile {
      self.install_profile(profile);
    }
    Ok(())
  }

  /// Requests a stop using the station-generated transaction ID.
  async fn handle_request_stop_transaction_call_v2_x(
    &mut self,
    write: &mut impl WsMessageSink,
    message_id: &str,
    payload: &Value,
  ) -> Result<()> {
    let request = match RequestStopTransactionRequest_V2_X::parse(payload) {
      Ok(value) => value,
      Err(error) => {
        return self
          .reject_invalid_request(write, message_id, &error.to_string())
          .await;
      }
    };
    let connector = self.find_transaction_by_uid(&request.transaction_id);
    let status = self.request_remote_stop(connector);
    self.send_status_response(write, message_id, status).await
  }

  /// Processes a trigger in the active 2.x dialect and replies with its status.
  async fn handle_trigger_message_call_v2_x(
    &mut self,
    write: &mut impl WsMessageSink,
    message_id: &str,
    payload: &Value,
  ) -> Result<()> {
    let request = match TriggerMessageRequest_V2_X::parse(payload) {
      Ok(value) => value,
      Err(error) => {
        return self
          .reject_invalid_request(write, message_id, &error.to_string())
          .await;
      }
    };
    let Some(message) = TriggerMessage_V2_X::parse(
      &request.requested_message,
      self.config.protocol,
    ) else {
      return self
        .send_status_response(write, message_id, ResponseStatus::NotImplemented)
        .await;
    };
    // F06.FR.03 ignores the EVSE for station-level messages.
    let connector = if matches!(
      message,
      TriggerMessage_V2_X::StatusNotification
        | TriggerMessage_V2_X::MeterValues
        | TriggerMessage_V2_X::TransactionEvent
    ) {
      match request.target {
        ConnectorTarget::All => None,
        ConnectorTarget::One(id, _) if self.connectors.contains_key(&id) => {
          Some(id)
        }
        _ => {
          return self
            .send_status_response(write, message_id, ResponseStatus::Rejected)
            .await;
        }
      }
    } else {
      None
    };
    match self.trigger_message_v2_x(message, connector) {
      Ok(status) => self.send_status_response(write, message_id, status).await,
      Err(error) => {
        self
          .send_format_violation(write, message_id, &error.to_string())
          .await
      }
    }
  }

  /// Distinguishes unsupported actions in this dialect from unknown names.
  async fn handle_unknown_incoming_action_v2_x(
    &mut self,
    write: &mut impl WsMessageSink,
    message_id: &str,
    action: &str,
  ) -> Result<()> {
    let (code, description) = if IncomingAction_V2_X::is_known_unsupported(
      action,
      self.config.protocol,
    ) {
      self.log(
        LogLevel::Warn,
        format!(
          "Action `{action}` is known for {} but is not supported.",
          self.config.protocol.label()
        ),
      );
      (
        OcppErrorCode::NotSupported.as_str(),
        format!("Action `{action}` is outside the supported subset."),
      )
    } else {
      self.log(
        LogLevel::Warn,
        format!("Action `{action}` is not implemented."),
      );
      (
        OcppErrorCode::NotImplemented.as_str(),
        format!("Action `{action}` is not implemented."),
      )
    };
    self
      .send_call_error(write, message_id, code, &description, json!({}))
      .await
  }
}
