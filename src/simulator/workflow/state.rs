//! Maintains live configuration, charging limits, and connector state.

use super::super::connector::{ConnectorPhase, TransactionEnd};
use super::super::security::validate_configured_connection;
use super::super::types::{
  Authorization, DeferredStatus, SecurityProfileFallback,
  SecurityReconnectPlan, SimulatorConfig, StopState, TransactionIdV1_6,
  TriggerProgress,
};
use super::super::{
  ConfigurationKey, ConfigurationOrigin, ConnectorState, ConnectorStatus,
  Engine, OcppVersion, PendingContext, ResponseStatus, Result,
  TransactionState, TxEventType, anyhow,
};
use super::configuration::validate_configuration_value;
use crate::ocpp::{
  SecurityEventType, is_valid_basic_auth_password,
  parse_file_transfer_protocols,
};

/// Upper bound in bytes for the configurable signed chain size.
const MAX_CERTIFICATE_CHAIN_SIZE: usize = 10_000;

impl Engine {
  /// Applies a configuration write and records its origin only on success.
  pub(in crate::simulator) fn set_configuration_value(
    &mut self,
    key: ConfigurationKey,
    value: &str,
    origin: ConfigurationOrigin,
  ) -> ResponseStatus {
    let Some(entry) = self.configuration.get(&key) else {
      return ResponseStatus::NotSupported;
    };
    if entry.read_only {
      return ResponseStatus::Rejected;
    }
    if validate_configuration_value(self.config.protocol, key, value).is_err() {
      return ResponseStatus::Rejected;
    }

    if let Some(status) = self.set_heartbeat_configuration(key, value, origin) {
      return status;
    }
    if let Some(status) = self.set_security_configuration(key, value, origin) {
      return status;
    }

    self.update_configuration_value(key, value, origin);
    ResponseStatus::Accepted
  }

  /// Updates the interval and restarts the ticker only if already running.
  fn set_heartbeat_configuration(
    &mut self,
    key: ConfigurationKey,
    value: &str,
    origin: ConfigurationOrigin,
  ) -> Option<ResponseStatus> {
    if key != ConfigurationKey::HeartbeatInterval {
      return None;
    }
    let Some(seconds) = value.parse::<u64>().ok().filter(|item| *item > 0)
    else {
      return Some(ResponseStatus::Rejected);
    };
    self.update_configuration_value(key, value, origin);
    if self.heartbeat.is_some() {
      self.start_heartbeat(seconds);
    }
    Some(ResponseStatus::Accepted)
  }

  /// Routes security keys and their aliases to the corresponding state updates.
  fn set_security_configuration(
    &mut self,
    key: ConfigurationKey,
    value: &str,
    origin: ConfigurationOrigin,
  ) -> Option<ResponseStatus> {
    let status = match key {
      ConfigurationKey::AuthorizationKey
      | ConfigurationKey::BasicAuthPassword => {
        self.set_basic_auth_password(value, origin)
      }
      ConfigurationKey::SecurityProfile => {
        self.set_security_profile(value, origin)
      }
      ConfigurationKey::AdditionalRootCertificateCheck => {
        self.set_additional_root_certificate_check(value, origin)
      }
      ConfigurationKey::CertificateSignedMaxChainSize
      | ConfigurationKey::MaxCertificateChainSize => {
        self.set_certificate_chain_size(value, origin)
      }
      ConfigurationKey::CpoName | ConfigurationKey::OrganizationName => {
        self.set_security_organization_name(value, origin)
      }
      ConfigurationKey::SupportedFileTransferProtocols => {
        self.set_supported_file_transfer_protocols(value, origin)
      }
      ConfigurationKey::CertificateStoreMaxLength => ResponseStatus::Rejected,
      _ => return None,
    };
    Some(status)
  }

  /// Records every accepted write and reconnects when the password changes.
  fn set_basic_auth_password(
    &mut self,
    value: &str,
    origin: ConfigurationOrigin,
  ) -> ResponseStatus {
    if !is_valid_basic_auth_password(self.config.protocol, value) {
      return ResponseStatus::Rejected;
    }
    for key in [
      ConfigurationKey::AuthorizationKey,
      ConfigurationKey::BasicAuthPassword,
    ] {
      self.update_configuration_value(key, "", origin);
    }

    if self.matches_basic_auth_password(Some(value)) {
      return ResponseStatus::Accepted;
    }
    self.security.basic_auth_password = Some(value.to_string());
    self
      .config
      .basic_auth_password
      .clone_from(&self.security.basic_auth_password);
    self.reset_boot_registration_state();
    if origin == ConfigurationOrigin::Csms {
      self.record_security_event(
        SecurityEventType::ReconfigurationOfSecurityParameters,
        Some("Basic authentication password changed".to_string()),
      );
    }
    self.request_security_reconnect(SecurityProfileFallback::None);
    ResponseStatus::Accepted
  }

  /// Checks profile change rules and saves the old profile for recovery.
  fn set_security_profile(
    &mut self,
    value: &str,
    origin: ConfigurationOrigin,
  ) -> ResponseStatus {
    let Some(profile) = value.parse::<u8>().ok().filter(|item| *item <= 3)
    else {
      return ResponseStatus::Rejected;
    };
    let current = self.security.security_profile.unwrap_or(0);
    let allow_downgrade = self
      .configuration
      .get(&ConfigurationKey::AllowSecurityProfileDowngrade)
      .is_some_and(|entry| entry.value.eq_ignore_ascii_case("true"));
    if profile == current {
      return ResponseStatus::Rejected;
    }
    if profile < current
      && (self.config.protocol == OcppVersion::V1_6
        || !(allow_downgrade && current == 3 && profile == 2))
    {
      return ResponseStatus::Rejected;
    }
    let Some(target) = self.security_profile_target(profile) else {
      return ResponseStatus::Rejected;
    };
    let previous_profile = self.security.security_profile;
    let previous_entry =
      self.configuration[&ConfigurationKey::SecurityProfile].clone();
    let ws_url = std::mem::replace(&mut self.config.ws_url, target.ws_url);
    self.snapshot_changes.all |= ws_url != self.config.ws_url;
    self.security.security_profile = target.security_profile;
    self.config.security_profile = target.security_profile;
    self.reset_boot_registration_state();
    self.update_configuration_value(
      ConfigurationKey::SecurityProfile,
      value,
      origin,
    );
    if origin == ConfigurationOrigin::Csms {
      self.record_security_event(
        SecurityEventType::ReconfigurationOfSecurityParameters,
        Some(format!("SecurityProfile changed to {profile}")),
      );
    }
    self.request_security_reconnect(SecurityProfileFallback::Restore {
      profile: previous_profile,
      ws_url,
      entry: previous_entry,
    });
    // A connected station publishes the target on disconnect. Offline and
    // connecting stations must show it before acknowledging the change.
    if !self.connected {
      self.emit_snapshot();
    }
    ResponseStatus::Accepted
  }

  /// Validates the proposed transport before changing the live settings.
  fn security_profile_target(&self, profile: u8) -> Option<SimulatorConfig> {
    let mut target = self.config.clone();
    target.security_profile = Some(profile);
    if matches!(profile, 1 | 2) {
      let password = target.basic_auth_password.as_deref()?;
      if target.cp_id.is_none()
        || !is_valid_basic_auth_password(target.protocol, password)
      {
        return None;
      }
    }
    if matches!(profile, 2 | 3) {
      if target.ca_cert_path.is_none()
        && self.security.latest_csms_root().is_none()
      {
        return None;
      }
      if let Some(url) = &mut target.ws_url
        && url::Url::parse(url).ok()?.scheme() == "ws"
      {
        // Change the configured spelling. Parsing and reserializing first
        // would lose an explicit :80 and silently switch it to port 443.
        url.replace_range(..url.find(':')?, "wss");
      }
    }
    validate_configured_connection(&target).ok()?;
    Some(target)
  }

  /// Updates the policy for retaining a fallback CSMS root.
  fn set_additional_root_certificate_check(
    &mut self,
    value: &str,
    origin: ConfigurationOrigin,
  ) -> ResponseStatus {
    let Some(enabled) = parse_bool(value) else {
      return ResponseStatus::Rejected;
    };
    self.security.additional_root_certificate_check = enabled;
    self.update_configuration_value(
      ConfigurationKey::AdditionalRootCertificateCheck,
      value,
      origin,
    );
    ResponseStatus::Accepted
  }

  /// Validates the chain size and updates both configuration aliases.
  fn set_certificate_chain_size(
    &mut self,
    value: &str,
    origin: ConfigurationOrigin,
  ) -> ResponseStatus {
    let Some(size) = value
      .parse::<usize>()
      .ok()
      .filter(|item| (1..=MAX_CERTIFICATE_CHAIN_SIZE).contains(item))
    else {
      return ResponseStatus::Rejected;
    };
    self.security.certificate_signed_max_chain_size = size;
    self.update_configuration_value(
      ConfigurationKey::CertificateSignedMaxChainSize,
      value,
      origin,
    );
    self.update_configuration_value(
      ConfigurationKey::MaxCertificateChainSize,
      value,
      origin,
    );
    ResponseStatus::Accepted
  }

  /// Schedules a reconnect and fallback policy for an active session.
  fn request_security_reconnect(
    &mut self,
    fallback_security_profile: SecurityProfileFallback,
  ) {
    if self.connected {
      self.security.pending_reconnect = Some(SecurityReconnectPlan {
        fallback_security_profile,
      });
      self.emit_runtime_state();
    }
  }

  /// Replaces the vendor-derived organization and updates both name aliases.
  fn set_security_organization_name(
    &mut self,
    value: &str,
    origin: ConfigurationOrigin,
  ) -> ResponseStatus {
    if value.is_empty() {
      return ResponseStatus::Rejected;
    }
    self.security.cpo_name = value.to_string();
    self.security.cpo_name_is_derived = false;
    self.update_configuration_value(ConfigurationKey::CpoName, value, origin);
    self.update_configuration_value(
      ConfigurationKey::OrganizationName,
      value,
      origin,
    );
    ResponseStatus::Accepted
  }

  /// Replaces the transfer scheme list after checking that it is nonempty.
  fn set_supported_file_transfer_protocols(
    &mut self,
    value: &str,
    origin: ConfigurationOrigin,
  ) -> ResponseStatus {
    let protocols = parse_file_transfer_protocols(value);
    if protocols.is_empty() {
      return ResponseStatus::Rejected;
    }
    self.security.supported_file_transfer_protocols = protocols;
    self.update_configuration_value(
      ConfigurationKey::SupportedFileTransferProtocols,
      value,
      origin,
    );
    ResponseStatus::Accepted
  }

  /// Updates an existing entry after validation or a local state change.
  pub(in crate::simulator) fn update_configuration_value(
    &mut self,
    key: ConfigurationKey,
    value: &str,
    origin: ConfigurationOrigin,
  ) {
    if let Some(entry) = self.configuration.get_mut(&key) {
      entry.value = value.to_string();
      entry.origin = origin;
      self.snapshot_changes.configuration.insert(key);
    }
  }

  /// Applies a local or administrative service change. A service loss
  /// can end a reservation, and a temporary restriction can hide the
  /// change on the wire. Both still affect outstanding delivery work.
  pub(in crate::simulator) fn update_service<T>(
    &mut self,
    connector: u16,
    update: impl FnOnce(&mut ConnectorState) -> T,
  ) -> Result<T> {
    let effective = self.status_for_report(connector)?;
    let state = self.connector_mut(connector)?;
    let before = usize::from(state.reservation_id().is_some());
    let previous = state.status();
    let result = update(state);
    // A repair can also set a simulated reservation. Resolve any pending
    // recovery before deciding whether the final state cancels it.
    self.resume_idle_service(connector);
    let state = self.connector_mut(connector)?;
    state.release_if_out_of_service();
    let after = usize::from(state.reservation_id().is_some());
    self.active_reservations = self.active_reservations - before + after;
    // A release must succeed, but reopening immediately would allow a
    // new booking to displace the same live sample indefinitely.
    if before > after
      && let Some(triggers) = self.unsent_status_triggers.get_mut(&connector)
      && triggers.progress != TriggerProgress::Queued
    {
      triggers.progress = TriggerProgress::Releasing;
    }
    self.record_masked_service_change(connector, previous, effective);
    self.reconcile_status(connector);
    Ok(result)
  }

  /// Looks up the connector that owns a CSMS reservation.
  pub(in crate::simulator) fn reservation_connector(
    &self,
    id: i64,
  ) -> Option<u16> {
    self.connectors.iter().find_map(|(&connector, state)| {
      (state.reservation_id() == Some(id)).then_some(connector)
    })
  }

  /// Releases controller-wide reservations in their original ID order.
  pub(in crate::simulator) fn reconcile_reservations(&mut self, report: bool) {
    if self.config.protocol != OcppVersion::V1_6
      || !self.controller.status().out_of_service()
    {
      return;
    }
    let mut held: Vec<_> = self
      .connectors
      .iter()
      .filter_map(|(&id, state)| {
        state.reservation_id().map(|reservation| (reservation, id))
      })
      .collect();
    held.sort_unstable();
    for (_, id) in held {
      let released = self
        .update_service(id, ConnectorState::release_reservation)
        .expect("reserved connector exists");
      if !released {
        continue;
      }
      let status = self.service_status(id, &self.connectors[&id]);
      if report {
        // The initiating operation owns only its controller report.
        self.defer_status_notification(id, status);
      } else {
        self.remember_status(id, status);
      }
    }
  }

  /// Returns whether OCPP 1.6 remote starts must authorize before starting.
  pub(in crate::simulator) fn authorize_remote_tx_requests(&self) -> bool {
    self
      .configuration
      .get(&ConfigurationKey::AuthorizeRemoteTxRequests)
      .is_none_or(|entry| entry.value.eq_ignore_ascii_case("true"))
  }

  /// Finds the first connector currently eligible for a new transaction.
  pub(in crate::simulator) fn first_startable_connector(&self) -> Option<u16> {
    self.connectors.iter().find_map(|(connector, _)| {
      if !self.trigger_protected(*connector)
        && self.validate_start_connector(*connector).is_ok()
      {
        Some(*connector)
      } else {
        None
      }
    })
  }

  /// Validates connector state before starting a transaction.
  pub(in crate::simulator) fn validate_start_connector(
    &self,
    connector: u16,
  ) -> Result<()> {
    let state = self
      .connectors
      .get(&connector)
      .ok_or_else(|| anyhow!("Connector {connector} does not exist."))?;
    if self.config.protocol == OcppVersion::V1_6
      && self.controller.status().out_of_service()
    {
      return Err(
        crate::OperationError::new(
          crate::ErrorKind::Unavailable,
          format!(
            "Cannot start a transaction while the controller is {}.",
            self.controller.status().as_str()
          ),
        )
        .into(),
      );
    }
    if state.transaction.is_some() {
      return Err(anyhow!(
        "Connector {connector} already has an active transaction."
      ));
    }
    if self.remote_start_pending(connector) {
      return Err(anyhow!("Connector {connector} is awaiting authorization."));
    }
    if state.reservation_id().is_some() {
      return Err(anyhow!("Connector {connector} is reserved."));
    }
    if state.outage_scheduled() {
      return Err(anyhow!(
        "Connector {connector} is scheduled to go out of service."
      ));
    }
    match state.status() {
      ConnectorStatus::Available | ConnectorStatus::Preparing => Ok(()),
      other => Err(anyhow!(
        "Connector {} is not startable while {}.",
        connector,
        other.as_str()
      )),
    }
  }

  /// Finalizes the session and captures any change caused by its outcome.
  pub(super) fn clear_transaction(
    &mut self,
    connector: u16,
    local_tx_id: u64,
    outcome: TransactionEnd,
  ) -> Result<Option<DeferredStatus>> {
    let Some(tx) = self
      .connector_ref(connector)?
      .transaction
      .as_ref()
      .filter(|tx| tx.local_id == local_tx_id)
    else {
      return Ok(None);
    };
    let remaining = tx.pending_status_count();
    let local_only = self.has_local_only_transaction(connector);
    self.retained_calls.discard((connector, local_tx_id));
    let state = self.connector_mut(connector)?;
    let previous = state.status();
    let scheduled = state.end(outcome);
    self.active_transactions -= 1;
    self.provisional_status_count -= remaining;
    let status = self.status_for_report(connector)?;

    let controller = self.controller.status();
    if self.controller.admin.has_pending() && self.active_transactions == 0 {
      self.controller.admin.complete();
      let current = self.controller.status();
      if current != controller {
        if self.config.protocol == OcppVersion::V1_6 && self.connected {
          self.defer_status_notification(0, current);
        } else {
          self.remember_status(0, current);
        }
      }
    }
    // Local stops and scheduled availability changes need a report even
    // without a transaction reply. Return the same identity so a reply
    // releases that change instead of requesting a separate observation.
    let change = self.transaction_status(connector, previous, status);
    if self.connected
      && (local_only || scheduled)
      && let Some(report) = &change
    {
      self.retain_status(report.clone());
    }
    self.reconcile_reservations(self.connected);
    Ok(change)
  }

  /// Transaction events require an online start and cannot follow an end.
  pub(in crate::simulator) fn ensure_transaction_can_queue_event(
    &self,
    connector: u16,
    local_tx_id: u64,
    event_type: TxEventType,
  ) -> Result<()> {
    // Pending and uncertain stops both block updates. Only an end retry
    // needs to check the queue, since retries preserve an uncertain stop.
    let stopping = self
      .connector_ref(connector)?
      .transaction
      .as_ref()
      .is_some_and(|tx| {
        tx.local_id == local_tx_id && tx.stop != StopState::Idle
      });
    let reason = if self.has_local_only_transaction(connector) {
      "started offline"
    } else if stopping
      && (event_type != TxEventType::Ended
        || self.transaction_end_pending(connector, local_tx_id))
    {
      "is already ending"
    } else {
      return Ok(());
    };
    Err(
      crate::OperationError::new(
        crate::ErrorKind::Unavailable,
        format!("Transaction on connector {connector} {reason}."),
      )
      .into(),
    )
  }

  /// Finds the same transaction that was active when a call was prepared.
  pub(in crate::simulator) fn transaction_mut(
    &mut self,
    connector: u16,
    local_tx_id: u64,
  ) -> Result<&mut TransactionState> {
    let connector_state = self.connector_mut(connector)?;
    let tx = connector_state.transaction.as_mut().ok_or_else(|| {
      anyhow!("No active transaction on connector {connector}.")
    })?;
    if tx.local_id != local_tx_id {
      return Err(anyhow!(
        "Transaction mismatch on connector {} (expected {}, got {}).",
        connector,
        local_tx_id,
        tx.local_id,
      ));
    }
    Ok(tx)
  }

  /// Charges only changes in provisional ownership. Replacing, settling
  /// or rolling back a report follows the same accounting rule.
  pub(super) fn update_transaction_statuses<T>(
    &mut self,
    connector: u16,
    local_tx_id: u64,
    update: impl FnOnce(&mut TransactionState) -> T,
  ) -> Result<T> {
    let tx = self.transaction_mut(connector, local_tx_id)?;
    let before = tx.pending_status_count();
    let result = update(tx);
    let after = tx.pending_status_count();
    self.provisional_status_count =
      self.provisional_status_count - before + after;
    Ok(result)
  }

  /// Stores the transaction ID returned by OCPP 1.6 `StartTransaction`.
  pub(in crate::simulator) fn set_v1_6_transaction_id(
    &mut self,
    connector: u16,
    local_tx_id: u64,
    transaction_id: i64,
  ) -> Result<()> {
    let tx = self.transaction_mut(connector, local_tx_id)?;
    tx.v1_6_transaction_id = TransactionIdV1_6::Assigned(transaction_id);
    // Only samples taken before a local stop depend on this start.
    for call in &mut self.queue {
      if let PendingContext::MeterValues {
        connector: target,
        local_tx_id: Some(transaction),
      } = call.context
        && target == connector
        && transaction == local_tx_id
      {
        call.payload["transactionId"] = transaction_id.into();
      }
    }
    Ok(())
  }

  /// Resolves provisional reports even on disconnect, when only delivery
  /// evidence survives. A failed exchange also reports the changes online.
  pub(in crate::simulator) fn cancel_transaction_start(
    &mut self,
    connector: u16,
    local_tx_id: u64,
  ) -> Result<[Option<DeferredStatus>; 3]> {
    // Keep dependent receipts until callers can see the rollback.
    let mut canceled = Vec::new();
    self.queue.retain_mut(|call| {
      let dependent =
        call.context.transaction_target() == Some((connector, local_tx_id));
      if dependent && call.context.is_charging_change() {
        self.queued_charging_changes -= 1;
      }
      if dependent && call.context.stop_target().is_some() {
        self.waiting_status_triggers.remove_stop(connector);
      }
      if dependent && let Some(operation) = call.operation.take() {
        canceled.push(operation);
      }
      !dependent
    });
    let [start, stop] =
      self.withdraw_transaction_status(connector, local_tx_id);
    let rollback = self.clear_transaction(
      connector,
      local_tx_id,
      TransactionEnd::CanceledStart,
    )?;
    if !canceled.is_empty() {
      self.publish_state();
      for operation in canceled {
        operation.fail(
          crate::ErrorKind::Interrupted,
          "The preceding transaction start failed.",
        );
      }
    }
    Ok([start, stop, rollback])
  }

  /// Clears a stopped transaction while preserving newer connector changes.
  pub(in crate::simulator) fn complete_transaction_stop(
    &mut self,
    connector: u16,
    local_tx_id: u64,
  ) -> Result<Option<DeferredStatus>> {
    self.clear_transaction(connector, local_tx_id, TransactionEnd::Stopped)
  }

  /// Retains an attempted start across disconnects without waiting for an
  /// ID that can no longer arrive. A stop may already have taken effect.
  pub(in crate::simulator) fn interrupt_transaction_call(
    &mut self,
    context: &PendingContext,
  ) {
    if let PendingContext::StartTxV1_6 {
      connector,
      local_tx_id,
    }
    | PendingContext::TxEvent {
      connector,
      local_tx_id,
      event_type: TxEventType::Started,
      ..
    } = *context
    {
      let start =
        self.update_transaction_statuses(connector, local_tx_id, |tx| {
          if matches!(context, PendingContext::StartTxV1_6 { .. }) {
            tx.v1_6_transaction_id = TransactionIdV1_6::Unavailable;
          }
          tx.start_status.take()
        });
      if let Ok(Some(pending)) = start {
        self.resolve_start_status(pending, true);
      }
    } else {
      self.fail_stop(context, StopState::Uncertain);
    }
  }

  /// Resolves the stop indication separately from a rollback. Disconnect
  /// discards both reports and keeps only the latest replay state.
  pub(in crate::simulator) fn fail_stop(
    &mut self,
    context: &PendingContext,
    outcome: StopState,
  ) -> [Option<DeferredStatus>; 2] {
    let Some((connector, local_tx_id)) = context.stop_target() else {
      return [None, None];
    };
    let protocol = self.config.protocol;
    // A queued 1.6 retry keeps the first attempt's indication in effect.
    let retry = outcome == StopState::Idle
      && self.transaction_end_pending(connector, local_tx_id);
    let Ok(pending) =
      self.update_transaction_statuses(connector, local_tx_id, |tx| {
        // An uncertain end permits only another end. The held changes
        // cannot become updates even if a subsequent retry is rejected.
        if outcome == StopState::Uncertain {
          tx.provisional_changes.clear();
        }
        tx.stop_status.take()
      })
    else {
      return [None, None];
    };
    let state = self.connector_mut(connector).expect("validated connector");
    let previous = state.status();
    if !retry {
      state.fail_stop(outcome);
    }
    // A fault can hide Finishing. Uncertainty can instead reveal a
    // suspension, in which case the stop did not establish Finishing.
    let finishing = state.transaction_phase() == ConnectorPhase::Finishing;
    let stop = pending.and_then(|p| p.after_failure(protocol, finishing));
    let status = state.status();
    let rollback = self.transaction_status(connector, previous, status);
    [stop, rollback]
  }

  /// Finds a connector by the transaction ID assigned by the OCPP 1.6 CSMS.
  pub(in crate::simulator) fn find_v1_6_transaction(
    &self,
    transaction_id: i64,
  ) -> Option<u16> {
    self.connectors.iter().find_map(|(connector, state)| {
      state.transaction.as_ref().and_then(|tx| {
        if tx.v1_6_transaction_id.assigned() == Some(transaction_id) {
          Some(*connector)
        } else {
          None
        }
      })
    })
  }

  /// An offline OCPP 2.x start stays local across profile changes.
  /// A 2.x connection also lacks a `Started` event for an offline 1.6 start.
  pub(in crate::simulator) fn has_local_only_transaction(
    &self,
    connector: u16,
  ) -> bool {
    self
      .connectors
      .get(&connector)
      .and_then(|state| state.transaction.as_ref())
      .is_some_and(|tx| {
        !tx.started_online
          && (tx.start_protocol != OcppVersion::V1_6
            || self.config.protocol != OcppVersion::V1_6)
      })
  }

  /// Returns the active OCPP 2.x transaction ID for one connector.
  pub(in crate::simulator) fn active_transaction_uid(
    &self,
    connector: u16,
  ) -> Option<String> {
    self.connectors.get(&connector).and_then(|state| {
      state
        .transaction
        .as_ref()
        .map(|tx| tx.transaction_uid.clone())
    })
  }

  /// Returns whether the connector's active transaction is authorized.
  pub(in crate::simulator) fn active_transaction_authorized(
    &self,
    connector: u16,
  ) -> bool {
    self
      .connectors
      .get(&connector)
      .and_then(|state| state.transaction.as_ref())
      .is_some_and(|tx| tx.authorization == Authorization::Accepted)
  }

  /// Finds a connector by OCPP 2.x transaction ID.
  pub(in crate::simulator) fn find_transaction_by_uid(
    &self,
    transaction_uid: &str,
  ) -> Option<u16> {
    self.connectors.iter().find_map(|(connector, state)| {
      state.transaction.as_ref().and_then(|tx| {
        if tx.transaction_uid.eq_ignore_ascii_case(transaction_uid) {
          Some(*connector)
        } else {
          None
        }
      })
    })
  }

  /// Returns a shared connector state or an error if connector is unknown.
  pub(in crate::simulator) fn connector_ref(
    &self,
    connector: u16,
  ) -> Result<&ConnectorState> {
    self
      .connectors
      .get(&connector)
      .ok_or_else(|| anyhow!("Connector {connector} does not exist."))
  }

  /// Returns a mutable connector state or an error if connector is unknown.
  pub(in crate::simulator) fn connector_mut(
    &mut self,
    connector: u16,
  ) -> Result<&mut ConnectorState> {
    let state = self
      .connectors
      .get_mut(&connector)
      .ok_or_else(|| anyhow!("Connector {connector} does not exist."))?;
    self.snapshot_changes.connectors.insert(connector);
    Ok(state)
  }

  /// Resolves the charging phase requested by the current power limit.
  pub(in crate::simulator) fn charging_phase(
    &self,
    connector: u16,
  ) -> ConnectorPhase {
    self.phase_for_limit(self.composite_schedule_limit(connector, None))
  }

  /// Resolves the phase for both proposed and installed charging limits.
  pub(in crate::simulator) fn phase_for_limit(
    &self,
    limit: Option<(f64, crate::ocpp::ChargingRateUnit)>,
  ) -> ConnectorPhase {
    if limit.is_some_and(|(limit, _)| limit <= 0.0) {
      ConnectorPhase::SuspendedEvse
    } else if self.config.protocol == OcppVersion::V1_6 {
      ConnectorPhase::Charging
    } else {
      ConnectorPhase::Occupied
    }
  }

  /// Reports changes to charging and connector status after a profile edit.
  pub(in crate::simulator) fn apply_charging_profile_state(
    &mut self,
    connector: u16,
  ) -> Result<bool> {
    let phase = self.charging_phase(connector);
    let state = self.connector_mut(connector)?;
    let previous = state.status();
    if !state.apply_limit(phase) {
      return Ok(false);
    }
    let status = state.status();
    // Charging can change while the connector remains Occupied.
    self.report_charging_change(connector, previous)?;
    let protocol = self.config.protocol;
    if previous.wire_status(protocol) == status.wire_status(protocol) {
      return Ok(true);
    }
    if self.connected {
      self.enqueue_status_notification(connector)?;
    } else {
      self.remember_status(connector, status);
    }
    Ok(true)
  }
}

/// Recognizes the words `true` and `false` regardless of ASCII case.
fn parse_bool(value: &str) -> Option<bool> {
  if value.eq_ignore_ascii_case("true") {
    Some(true)
  } else if value.eq_ignore_ascii_case("false") {
    Some(false)
  } else {
    None
  }
}
