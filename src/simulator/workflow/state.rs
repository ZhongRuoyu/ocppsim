//! Maintains live configuration, charging limits, and connector state.

use super::super::security::validate_configured_connection;
use super::super::types::{
  SecurityProfileFallback, SecurityReconnectPlan, SimulatorConfig, StopState,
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

  /// Returns true when any active reservation targets this connector.
  pub(in crate::simulator) fn connector_has_reservation(
    &self,
    connector: u16,
  ) -> bool {
    self.reservations.values().any(|item| *item == connector)
  }

  /// Restores the idle status only while a reservation still owns it.
  pub(in crate::simulator) fn release_reserved_status(
    &mut self,
    connector: u16,
  ) -> bool {
    let state = self
      .connector_mut(connector)
      .expect("reserved connector exists");
    if state.transaction.is_none() && state.status == ConnectorStatus::Reserved
    {
      state.status = ConnectorStatus::Available;
      true
    } else {
      false
    }
  }

  /// Ends reservations when the affected connectors go out of service.
  pub(in crate::simulator) fn reconcile_reservations(&mut self, report: bool) {
    // Only OCPP 1.6 has a separate main controller. In 2.x a station-wide
    // availability change takes effect on each EVSE individually.
    let station_down = self.config.protocol == OcppVersion::V1_6
      && self.controller_status.out_of_service();
    let released: Vec<_> = self
      .reservations
      .extract_if(.., |_, id| {
        station_down || self.connectors[id].status.out_of_service()
      })
      .map(|(_, id)| id)
      .collect();
    for id in released {
      if !self.release_reserved_status(id) {
        continue;
      }
      if report {
        // The command's receipt belongs to its own status report. Additional
        // physical connector reports can wait for queue capacity.
        self.defer_status_notification(id, ConnectorStatus::Available);
      } else {
        self.remember_status_v1_6(id, ConnectorStatus::Available);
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
      if self.validate_start_connector(*connector).is_ok() {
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
      && self.controller_status.out_of_service()
    {
      return Err(
        crate::OperationError::new(
          crate::ErrorKind::Unavailable,
          format!(
            "Cannot start a transaction while the controller is {}.",
            self.controller_status.display()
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
    if self.connector_has_reservation(connector) {
      return Err(anyhow!("Connector {connector} is reserved."));
    }
    match state.status {
      ConnectorStatus::Available | ConnectorStatus::Preparing => Ok(()),
      other => Err(anyhow!(
        "Connector {} is not startable while {}.",
        connector,
        other.display()
      )),
    }
  }

  /// Applies an immediate availability state to one connector.
  pub(in crate::simulator) fn apply_availability_status(
    &mut self,
    connector: u16,
    target_status: ConnectorStatus,
  ) -> Result<()> {
    let has_reservation = self.connector_has_reservation(connector);
    let connector_state = self.connector_mut(connector)?;
    connector_state.scheduled_availability = None;
    if connector_state.status == ConnectorStatus::Faulted {
      return Ok(());
    }
    connector_state.status =
      if target_status == ConnectorStatus::Available && has_reservation {
        ConnectorStatus::Reserved
      } else {
        target_status
      };
    Ok(())
  }

  /// Stores an availability state to apply after the current transaction.
  pub(in crate::simulator) fn schedule_availability_status(
    &mut self,
    connector: u16,
    target_status: ConnectorStatus,
  ) -> Result<()> {
    self.connector_mut(connector)?.scheduled_availability = Some(target_status);
    Ok(())
  }

  /// Releases a stopped or canceled transaction and applies pending changes.
  fn clear_transaction(
    &mut self,
    connector: u16,
    default_status: ConnectorStatus,
  ) -> Result<()> {
    let registered = self.connected && self.post_boot_ocpp_requests_allowed();
    let local_only = self.has_local_only_transaction(connector);
    let has_reservation = self.connector_has_reservation(connector);
    let state = self.connector_mut(connector)?;
    let scheduled = state.scheduled_availability.take();
    let status = if default_status.out_of_service() {
      default_status
    } else if let Some(status) = scheduled {
      status
    } else if has_reservation {
      ConnectorStatus::Reserved
    } else {
      default_status
    };
    let previous = state.status;
    state.transaction = None;
    state.meter_values.clear_transaction_readings();
    state.status = status;

    if self.controller_inoperative_scheduled
      && self
        .connectors
        .values()
        .all(|state| state.transaction.is_none())
    {
      self.controller_inoperative_scheduled = false;
      if self.controller_status == ConnectorStatus::Available {
        self.controller_status = ConnectorStatus::Unavailable;
        if self.config.protocol == OcppVersion::V1_6 && registered {
          self.defer_status_notification(0, self.controller_status);
        } else {
          self.remember_status_v1_6(0, self.controller_status);
        }
      }
    }
    // A local stop has no CSMS reply to trigger a status report. Keep the
    // receipt independent and compare the states the CSMS actually sees.
    // In 2.x, both charging and finishing map to Occupied.
    let changed = match self.config.protocol {
      OcppVersion::V1_6 => previous.as_v1_6() != status.as_v1_6(),
      OcppVersion::V2_0_1 | OcppVersion::V2_1 => {
        previous.as_v2_x() != status.as_v2_x()
      }
    };
    if registered && changed && (local_only || scheduled.is_some()) {
      self.defer_status_notification(connector, status);
    } else {
      self.remember_status_v1_6(connector, status);
    }
    self.reconcile_reservations(registered);
    Ok(())
  }

  /// Transaction events require an online start and cannot follow an end.
  pub(in crate::simulator) fn ensure_transaction_can_queue_event(
    &self,
    connector: u16,
    local_tx_id: u64,
    event_type: TxEventType,
  ) -> Result<()> {
    let uncertain = self
      .connector_ref(connector)?
      .transaction
      .as_ref()
      .is_some_and(|tx| {
        tx.local_id == local_tx_id && tx.stop == StopState::Uncertain
      });
    let reason = if self.has_local_only_transaction(connector) {
      "started offline"
    } else if self.transaction_end_pending(connector, local_tx_id)
      || (uncertain && event_type != TxEventType::Ended)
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

  /// Stores the transaction ID returned by OCPP 1.6 `StartTransaction`.
  pub(in crate::simulator) fn set_v1_6_transaction_id(
    &mut self,
    connector: u16,
    local_tx_id: u64,
    transaction_id: i64,
  ) -> Result<()> {
    let tx = self.transaction_mut(connector, local_tx_id)?;
    tx.v1_6_transaction_id = Some(transaction_id);
    // Only samples taken before a local stop depend on this start.
    for call in &mut self.queue {
      if let PendingContext::MeterValues {
        connector: target,
        pending_start,
      } = &mut call.context
        && *target == connector
        && *pending_start == Some(local_tx_id)
      {
        call.payload["transactionId"] = transaction_id.into();
        *pending_start = None;
      }
    }
    Ok(())
  }

  /// Rolls back local start state when start is rejected or fails.
  pub(in crate::simulator) fn cancel_transaction_start(
    &mut self,
    connector: u16,
    local_tx_id: u64,
  ) -> Result<()> {
    // Keep dependent receipts until callers can see the rollback.
    let mut canceled = Vec::new();
    self.queue.retain_mut(|call| {
      let dependent = matches!(
        call.context,
        PendingContext::StopTxV1_6 {
          connector: target,
          local_tx_id: transaction,
          ..
        } | PendingContext::MeterValues {
          connector: target,
          pending_start: Some(transaction),
        } | PendingContext::TxEvent {
          connector: target,
          local_tx_id: transaction,
          ..
        } if target == connector && transaction == local_tx_id
      );
      if dependent && let Some(operation) = call.operation.take() {
        canceled.push(operation);
      }
      !dependent
    });
    if let Some(tx) = self
      .connector_ref(connector)?
      .transaction
      .as_ref()
      .filter(|tx| tx.local_id == local_tx_id)
    {
      self.clear_transaction(connector, tx.start_rollback_status)?;
    }
    if !canceled.is_empty() {
      self.publish_state();
      for operation in canceled {
        operation.fail(
          crate::ErrorKind::Interrupted,
          "The preceding transaction start failed.",
        );
      }
    }
    Ok(())
  }

  /// Clears a stopped transaction while preserving newer connector changes.
  pub(in crate::simulator) fn complete_transaction_stop(
    &mut self,
    connector: u16,
    local_tx_id: u64,
  ) -> Result<()> {
    let state = self.connector_ref(connector)?;
    if state
      .transaction
      .as_ref()
      .is_none_or(|tx| tx.local_id != local_tx_id)
    {
      return Ok(());
    }
    // An online stop already set Finishing when queued. Only active charging
    // phases (including an offline stop) still need that transition.
    let default_status = match state.status {
      ConnectorStatus::Charging
      | ConnectorStatus::SuspendedEvse
      | ConnectorStatus::SuspendedEv
      | ConnectorStatus::Occupied => ConnectorStatus::Finishing,
      status => status,
    };
    self.clear_transaction(connector, default_status)
  }

  /// Retires rollback state when the CSMS may already have ended the
  /// session. A later retry cannot establish that the first stop failed.
  pub(in crate::simulator) fn mark_stop_uncertain(
    &mut self,
    context: &PendingContext,
  ) {
    if let Some((connector, local_tx_id)) = context.stop_target()
      && let Ok(state) = self.connector_mut(connector)
      && let Some(tx) = &mut state.transaction
      && tx.local_id == local_tx_id
    {
      // Retain a suspension imposed by authorization or a charging limit.
      // An explicit status override has already released the transition.
      if let StopState::Pending(Some(previous)) = tx.stop
        && (tx.deauthorized || previous == ConnectorStatus::SuspendedEvse)
      {
        state.status = ConnectorStatus::SuspendedEvse;
      }
      tx.stop = StopState::Uncertain;
      let status = state.status;
      self.remember_status_v1_6(connector, status);
    }
  }

  /// Clears a failed or unsent stop and undoes any transition it still owns.
  pub(in crate::simulator) fn roll_back_stop(
    &mut self,
    context: &PendingContext,
  ) {
    // Multiple 1.6 stops can share the same transition.
    if let Some((connector, local_tx_id)) = context.stop_target()
      && !self.transaction_end_pending(connector, local_tx_id)
      && let Ok(state) = self.connector_mut(connector)
      && let Some(tx) = &mut state.transaction
      && tx.local_id == local_tx_id
      && let StopState::Pending(previous) = tx.stop
    {
      tx.stop = StopState::Idle;
      let Some(previous) = previous else {
        return;
      };
      let status = if tx.deauthorized {
        ConnectorStatus::SuspendedEvse
      } else {
        previous
      };
      state.status = status;
      self.remember_status_v1_6(connector, status);
    }
  }

  /// Finds a connector by the transaction ID assigned by the OCPP 1.6 CSMS.
  pub(in crate::simulator) fn find_v1_6_transaction(
    &self,
    transaction_id: i64,
  ) -> Option<u16> {
    self.connectors.iter().find_map(|(connector, state)| {
      state.transaction.as_ref().and_then(|tx| {
        if tx.v1_6_transaction_id == Some(transaction_id) {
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
      .is_some_and(|tx| tx.authorization_accepted)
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

  /// Returns the active status allowed by authorization and the stored limit.
  pub(in crate::simulator) fn active_charging_status(
    &self,
    connector: u16,
  ) -> ConnectorStatus {
    let state = self.connectors.get(&connector);
    let suspended = self
      .composite_schedule_limit(connector, None)
      .is_some_and(|(limit, _)| limit <= 0.0);
    let deauthorized = state
      .and_then(|state| state.transaction.as_ref())
      .is_some_and(|transaction| transaction.deauthorized);
    if deauthorized || suspended {
      ConnectorStatus::SuspendedEvse
    } else if self.config.protocol == OcppVersion::V1_6 {
      ConnectorStatus::Charging
    } else {
      ConnectorStatus::Occupied
    }
  }

  /// Applies the profile limit and reports whether the visible status changed.
  pub(in crate::simulator) fn apply_charging_profile_state(
    &mut self,
    connector: u16,
  ) -> Result<bool> {
    let target = self.active_charging_status(connector);
    let state = self.connector_mut(connector)?;
    let Some(tx) = &mut state.transaction else {
      return Ok(false);
    };
    // Limits only affect charging and station-imposed suspension. During a
    // stop, update the phase to restore without changing the visible state.
    let phase = match &mut tx.stop {
      StopState::Idle | StopState::Pending(None) => &mut state.status,
      StopState::Pending(Some(previous)) => previous,
      StopState::Uncertain => return Ok(false),
    };
    if !matches!(
      phase,
      ConnectorStatus::Charging
        | ConnectorStatus::Occupied
        | ConnectorStatus::SuspendedEvse
    ) || *phase == target
    {
      return Ok(false);
    }
    *phase = target;
    if matches!(tx.stop, StopState::Pending(Some(_))) {
      return Ok(false);
    }
    if self.connected {
      self.enqueue_status_notification(connector)?;
    } else {
      self.remember_status_v1_6(connector, target);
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
