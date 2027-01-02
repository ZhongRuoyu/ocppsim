//! Preserves status changes and resolves live requests at transmission.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Duration;

use super::super::payloads::{
  StatusNotification_V2_X_Request, StatusNotificationV1_6Request, to_value,
};
use super::super::types::{
  DeferredStatus, PendingStatus, RetryOrder, StatusCorrection, StatusDelivery,
  StatusReport, StatusSource, StopState, TriggerProgress,
};
use super::super::{
  ConfigurationKey, ConnectorState, ConnectorStatus, Engine, MIN_STATUS_BUDGET,
  OcppVersion, OutgoingAction, PendingContext, QueuedCall, Result,
  StatusNotificationErrorCode, TxEventType, Value, now_timestamp,
};

impl StatusReport {
  /// A cancellation already announces Available. An intervening service
  /// restriction can change the sample's order without changing its cause.
  fn covered_by_release(&self, release: Option<u64>) -> bool {
    self.status == ConnectorStatus::Available
      && release.is_some()
      && release == self.release_origin
  }

  /// Checks whether this occurrence can still supply a new baseline.
  fn outstanding(
    &self,
    queued: &BTreeSet<u64>,
    deferred: &BTreeMap<u64, DeferredStatus>,
  ) -> bool {
    queued.contains(&self.sequence) || deferred.contains_key(&self.sequence)
  }

  /// Keeps the value and its provenance together through the reply.
  fn context(self, connector: u16, source: StatusSource) -> PendingContext {
    PendingContext::StatusNotification {
      connector,
      report: self,
      source,
    }
  }
}

impl ConnectorState {
  /// Identifies the provisional occupancy supplying this OCPP 2.x value.
  /// A later physical occurrence can have the same wire value.
  fn provisional_start(
    &self,
    wire: ConnectorStatus,
    protocol: OcppVersion,
  ) -> Option<u64> {
    let start = self.transaction.as_ref()?.start_status.as_ref()?;
    (start.replaced_by.is_none()
      && start.change.report.status.wire_status(protocol) == wire)
      .then_some(start.change.report.sequence)
  }

  /// Finds the start whose delivery evidence depends on its outcome.
  fn pending_start_mut(&mut self) -> Option<&mut PendingStatus> {
    self.transaction.as_mut()?.start_status.as_mut()
  }
}

impl StatusDelivery {
  /// Checks whether the last possible exposure is confirmed.
  fn confirms(&self, wire: ConnectorStatus) -> bool {
    self.confirmed && self.last_written == Some(wire)
  }

  /// Remembers what a write may expose, independently of which queued
  /// report will eventually correct it.
  fn record_write(
    &mut self,
    state: &mut ConnectorState,
    effective: ConnectorStatus,
    temporary: bool,
    protocol: OcppVersion,
    report: &StatusReport,
    source: StatusSource,
  ) {
    let wire = report.status.wire_status(protocol);
    let current = effective.wire_status(protocol);
    let provisional = state.provisional_start(current, protocol);
    // A historical sample may still match the underlying connector. An
    // unwritten suspension alone cannot make that sample stale on reconnect.
    let exposed_outage = temporary && wire == current;
    let needs_repair = wire != state.status().wire_status(protocol)
      || (provisional.is_some() && report.sampled_start != provisional);
    // An earlier Available confirmation cannot acknowledge a later
    // cancellation. After handoff, recover only the actual status.
    let release = source == StatusSource::Release;
    self.confirmed =
      protocol == OcppVersion::V2_1 && !release && self.confirms(wire);
    self.last_written = Some(wire);
    // A release can outlive its queued follow-up and several attempts
    // to correct it. Only a confirmed match settles that obligation.
    if release {
      self.unsent_release.take_if(|seq| *seq == report.sequence);
      self.correction = Some(StatusCorrection::Release(report.sequence));
    } else if exposed_outage {
      self.correction = Some(StatusCorrection::TemporaryOutage);
    } else if needs_repair {
      self.correction = Some(StatusCorrection::Independent);
    }
    if let Some(start) = state.pending_start_mut() {
      // A provisional match belongs only to the earlier correction.
      // An ordinary current write leaves that match intact.
      if release || exposed_outage || needs_repair {
        start.matched_correction = false;
      }
      if report.sampled_start == Some(start.change.report.sequence) {
        start.exposed = true;
      }
    }
  }

  /// Acknowledging an earlier equal value cannot discharge a later
  /// obligation. Keep the evidence in case a provisional change unwinds.
  fn acknowledge(
    &mut self,
    protocol: OcppVersion,
    report: &StatusReport,
    latest: Option<&StatusReport>,
  ) {
    self.last_written = Some(report.status.wire_status(protocol));
    self.confirmed = true;
    let covered = latest
      .filter(|latest| latest.covered_by_release(Some(report.sequence)))
      .unwrap_or(report);
    self.acknowledged = self.acknowledged.max(Some(covered.sequence));
    // In 2.0.1 a reply must cover the latest change already awaiting
    // confirmation. Later online changes can still cancel each other
    // out if none reaches the transport.
    if protocol == OcppVersion::V2_0_1 {
      self.required_from = latest.map(|r| r.sequence);
    }
    self.offline_from.take_if(|from| report.sequence >= *from);
  }

  /// Captures the purpose of a boot or reconnect report before a write
  /// can change delivery evidence. An independent offline change takes
  /// precedence over a release that announced an earlier occurrence.
  fn refresh_source(
    &self,
    protocol: OcppVersion,
    report: &StatusReport,
    preceding: Option<ConnectorStatus>,
  ) -> StatusSource {
    // A surviving transition will reach the wire before this baseline.
    // OCPP 1.6 section 4.9 requires the intervening Available even if
    // the outage has not been written when registration succeeds.
    if protocol == OcppVersion::V1_6
      && preceding.or(self.last_written) == Some(ConnectorStatus::Unavailable)
      && report.status == ConnectorStatus::Available
    {
      return StatusSource::Transition;
    }
    let release = match (self.unsent_release, self.correction) {
      (Some(seq), _) | (_, Some(StatusCorrection::Release(seq))) => Some(seq),
      _ => None,
    };
    if let Some(from) = self.offline_from
      && from <= report.sequence
      && release.is_none_or(|seq| seq < from)
    {
      return StatusSource::OfflineRefresh;
    }
    // A retry of the release or its original occupancy correction may
    // yield to a newer status. A later plug-in is a separate occurrence.
    if release.is_some() && report.release_origin == release {
      return StatusSource::ReleaseCorrection;
    }
    StatusSource::Refresh
  }

  /// B04 uses `NotifyEvent` in 2.1. Without a fresh boot, only interrupted
  /// corrections require a status report there.
  fn replay_source(
    &self,
    protocol: OcppVersion,
    report: &StatusReport,
    state: Option<&ConnectorState>,
  ) -> Option<StatusSource> {
    // An unsent release supplies its own occurrence, but will invalidate
    // any earlier confirmation before a later repair reaches the wire.
    if report.covered_by_release(self.unsent_release) {
      return None;
    }
    if let Some(tx) = state.and_then(|state| state.transaction.as_ref()) {
      // The transaction still owns its provisional occurrence. Only its
      // outcome can establish or withdraw that report.
      if tx
        .start_status
        .iter()
        .chain(&tx.stop_status)
        .any(|pending| pending.change.report.sequence == report.sequence)
      {
        return None;
      }
      // A retained start or stop can still announce an earlier status.
      // Its last transition can invalidate a previous acknowledgement.
      if let Some(pending) =
        tx.stop_status.as_ref().or(tx.start_status.as_ref())
      {
        let earlier = &pending.change.report;
        if earlier.sequence < report.sequence
          && earlier.status.wire_status(protocol)
            != report.status.wire_status(protocol)
        {
          return Some(self.refresh_source(
            protocol,
            report,
            Some(earlier.status),
          ));
        }
      }
    }
    if protocol != OcppVersion::V2_1 {
      return (self.unsent_release.is_some()
        || self.acknowledged < self.required_from
        || self.offline_from.is_some()
        || !self.confirms(report.status.wire_status(protocol)))
      .then(|| self.refresh_source(protocol, report, None));
    }
    // With no independent replay, only a different status needs to
    // follow an unsent release. It supersedes any earlier correction.
    if self.unsent_release.is_some() {
      return (report.status != ConnectorStatus::Available)
        .then_some(StatusSource::ReleaseCorrection);
    }
    // A confirmed temporary outage can persist across reconnects.
    // Its eventual restoration still needs confirmation.
    if self.confirms(report.status.wire_status(protocol)) {
      return None;
    }
    match self.correction? {
      StatusCorrection::Release(_) => Some(StatusSource::ReleaseCorrection),
      StatusCorrection::Independent | StatusCorrection::TemporaryOutage => {
        Some(StatusSource::Refresh)
      }
    }
  }

  /// Acknowledging a temporary service outage confirms what was sent
  /// but cannot settle the obligation to report recovery. A provisional
  /// transaction match likewise has to survive the transaction outcome.
  fn reconcile(
    &mut self,
    state: &mut ConnectorState,
    effective: ConnectorStatus,
    protocol: OcppVersion,
    temporary: bool,
  ) {
    let wire = effective.wire_status(protocol);
    if effective != state.status()
      || state.idle_recovery_ready(protocol)
      || (temporary
        && self.correction == Some(StatusCorrection::TemporaryOutage))
      || !self.confirms(wire)
    {
      return;
    }
    let provisional = state.provisional_start(wire, protocol).is_some();
    if let Some(start) = state.pending_start_mut() {
      if provisional {
        start.matched_correction = self.correction.is_some();
        return;
      }
      start.exposed = false;
      start.matched_correction = false;
    }
    self.correction = None;
  }
}

impl Engine {
  /// Counts captured reports and live samples waiting outside the queue.
  pub(in crate::simulator) fn deferred_status_count(&self) -> usize {
    self.deferred_statuses.len() + self.waiting_status_triggers.len()
  }

  /// Keeps admission closed until service resumes between inputs.
  pub(in crate::simulator) fn status_backlog_full(&self) -> bool {
    self.service.suspended || self.statuses_exceed_budget()
  }

  /// A repeat boot gates the entire writer immediately. Targeted work
  /// can continue until it repeatedly displaces a live request.
  pub(in crate::simulator) fn status_work_blocked(
    &self,
    connector: Option<u16>,
  ) -> bool {
    self.status_backlog_full()
      || match connector {
        Some(id) => self.trigger_protected(id),
        None => !self.unsent_status_triggers.is_empty(),
      }
  }

  /// Checks pressure using the active station settings.
  fn statuses_exceed_budget(&self) -> bool {
    let targets = self.connectors.len()
      + usize::from(self.config.protocol == OcppVersion::V1_6);
    self.statuses_exceed_budget_for(self.config.outbound_queue_limit, targets)
  }

  /// Counts a report once, even when it moves between scheduler queues.
  pub(in crate::simulator) fn statuses_exceed_budget_for(
    &self,
    limit: usize,
    targets: usize,
  ) -> bool {
    if limit == 0 {
      return false;
    }
    let budget = limit.max(MIN_STATUS_BUDGET);
    // A retry can keep its preceding outcome and a provisional stop
    // outstanding indefinitely. Each has one slot per connector. Older
    // outcomes stay in order and count against the ordinary budget.
    let outstanding = self.deferred_status_count()
      + self.queued_status_count
      + self.queued_charging_changes
      + self.retained_calls.charging_changes
      + self.provisional_status_count
      - self.unsent_stop_outcomes.len();
    if self.service.suspended {
      // Reopening after a single release can cycle the entire station.
      // Leave half the ordinary budget free and avoid adding changes
      // ahead of accepted live requests.
      return self.unsent_release_count != 0 || outstanding > budget / 2;
    }
    outstanding > budget.saturating_add(targets)
  }

  /// A single waiting target can prevent recovery for many writes. Check
  /// that target first, always using its current eligibility.
  fn trigger_blocks_recovery(&mut self) -> bool {
    let blocks = |id: &u16| {
      self.connectors.get(id).is_some_and(|state| {
        self.service_status(*id, state)
          != self.status_with_pressure(*id, state, false)
          || state.idle_recovery_ready(self.config.protocol)
      })
    };
    if self.service.recovery_blocker.is_some_and(|id| {
      self.unsent_status_triggers.contains_key(&id) && blocks(&id)
    }) {
      return true;
    }
    self.service.recovery_blocker =
      self.unsent_status_triggers.keys().copied().find(blocks);
    self.service.recovery_blocker.is_some()
  }

  /// Invalidates every affected snapshot. Online outages have the same
  /// order and delivery obligations at the handshake and between requests.
  pub(in crate::simulator) fn set_service_suspended(
    &mut self,
    suspended: bool,
  ) -> bool {
    if self.service.suspended == suspended {
      return false;
    }
    self.service.suspended = suspended;
    self.service.recovery_blocker = None;
    self
      .snapshot_changes
      .connectors
      .extend(self.connectors.keys());
    for id in 1..=self.config.connectors {
      let previous =
        self.status_with_pressure(id, &self.connectors[&id], !suspended);
      if !suspended {
        self.resume_idle_service(id);
      }
      if self.connected {
        self.report_service_change(id, previous);
      }
    }
    true
  }

  /// A restriction can end underneath a confirmed administrative outage.
  /// Settle delivery evidence even when no new report is needed.
  fn report_service_change(&mut self, id: u16, previous: ConnectorStatus) {
    let current = self.service_status(id, &self.connectors[&id]);
    if current == previous {
      self.reconcile_status(id);
    } else {
      self.defer_status_notification(id, current);
    }
  }

  /// Changes service between inputs, never in response to a reservation
  /// for an EVSE we still advertise as available. Reopen only when the
  /// entire restoration fits without immediately causing another outage.
  pub(in crate::simulator) fn update_status_pressure(&mut self) {
    if self.apply_status_pressure() {
      self.emit_snapshot();
    }
  }

  /// Applies the same service restrictions during handshake and between
  /// inputs. The handshake publishes only after reconnect reconciliation.
  fn apply_status_pressure(&mut self) -> bool {
    let suspended = self.statuses_exceed_budget()
      || self.release_backlog_full()
      || (self.service.suspended
        && self.config.outbound_queue_limit != 0
        && self.trigger_blocks_recovery());
    self.set_service_suspended(suspended)
  }

  /// A live reservation can still be canceled during a mandatory boot.
  /// Count its place now, so cancellation only transfers that place.
  /// With no releases in flight, even a very large station can reserve
  /// every physical connector without waiting for a nonexistent write.
  pub(in crate::simulator) fn release_backlog_full(&self) -> bool {
    if self.config.outbound_queue_limit == 0
      || self.config.protocol == OcppVersion::V1_6
    {
      return false;
    }
    let releases = self.unsent_release_count;
    let limit = MIN_STATUS_BUDGET.max(self.connectors.len());
    releases != 0 && releases + self.active_reservations >= limit
  }

  /// Counts only reservations on connectors retained by a profile.
  pub(in crate::simulator) fn reservation_count(
    &self,
    connectors: u16,
  ) -> usize {
    self
      .connectors
      .range(..=connectors)
      .filter(|(_, state)| state.reservation_id().is_some())
      .count()
  }

  /// Identifies every release still waiting for its first write.
  pub(in crate::simulator) fn unsent_releases(
    &self,
  ) -> impl Iterator<Item = u16> {
    let queued = self.queue.iter().filter_map(|call| match call.context {
      PendingContext::StatusNotification {
        connector,
        source: StatusSource::Release,
        ..
      } => Some(connector),
      _ => None,
    });
    let deferred = self
      .deferred_statuses
      .values()
      .filter(|work| work.source == StatusSource::Release)
      .map(|work| work.connector);
    queued.chain(deferred)
  }

  /// Reports the effective service state without changing physical state.
  pub(in crate::simulator) fn service_status(
    &self,
    id: u16,
    state: &ConnectorState,
  ) -> ConnectorStatus {
    self.status_with_pressure(id, state, self.service.suspended)
  }

  /// Applies registration before deciding whether pressure changes service.
  fn status_before_pressure(&self, state: &ConnectorState) -> ConnectorStatus {
    let status = state.status();
    if self.connected
      && state.transaction.is_none()
      && status == ConnectorStatus::Available
      && !self.service_established()
    {
      ConnectorStatus::Unavailable
    } else {
      status
    }
  }

  /// OCPP 1.6 section 4.9 does not allow a round trip through Unavailable
  /// from Preparing or Finishing. Only suspend free connectors in 1.6.
  fn status_with_pressure(
    &self,
    id: u16,
    state: &ConnectorState,
    suspended: bool,
  ) -> ConnectorStatus {
    let status = self.status_before_pressure(state);
    if !self.connected
      || state.transaction.is_some()
      || status.out_of_service()
      || status == ConnectorStatus::Reserved
      || (self.config.protocol == OcppVersion::V1_6
        && status != ConnectorStatus::Available)
    {
      return status;
    }
    if suspended
      || (status == ConnectorStatus::Available && self.holding_bookings(id))
    {
      ConnectorStatus::Unavailable
    } else {
      status
    }
  }

  /// A matching administrative outage can mask a temporary restriction.
  /// Until the restriction ends, a match cannot settle its restoration.
  fn temporary_outage(
    &self,
    id: u16,
    state: &ConnectorState,
    effective: ConnectorStatus,
  ) -> bool {
    effective == ConnectorStatus::Unavailable
      && state.transaction.is_none()
      && (self.service.suspended
        || self.holding_bookings(id)
        || !self.service_established()
        || state.idle_recovery_ready(self.config.protocol))
  }

  /// Preserves a connector change hidden by a temporary restriction.
  /// The restriction itself only needs its queued report until a write
  /// can expose it. An administrative change can outlast that report.
  pub(super) fn record_masked_service_change(
    &mut self,
    id: u16,
    previous: ConnectorStatus,
    previous_effective: ConnectorStatus,
  ) {
    let protocol = self.config.protocol;
    if !self.connected || protocol == OcppVersion::V1_6 {
      return;
    }
    let state = &self.connectors[&id];
    // A visible transition (for example, clearing a fault during boot)
    // already has a report. Only a change hidden throughout the outage
    // needs an independent correction.
    if state.idle_recovery_ready(protocol)
      || (previous_effective == ConnectorStatus::Unavailable
        && previous.wire_status(protocol)
          != state.status().wire_status(protocol)
        && self.temporary_outage(id, state, self.service_status(id, state)))
    {
      self
        .status_delivery
        .entry(id)
        .or_default()
        .correction
        .get_or_insert(StatusCorrection::Independent);
    }
  }

  /// Checks for settlement before offline operation begins. Intermediate
  /// changes while offline can reverse before reporting resumes.
  pub(super) fn reconcile_status(&mut self, connector: u16) {
    if self.config.protocol == OcppVersion::V1_6
      || self.disconnected_at.is_some()
    {
      return;
    }
    // A new connector may acquire its baseline before insertion.
    if let Some(state) = self.connectors.get(&connector) {
      let effective = self.service_status(connector, state);
      let temporary = self.temporary_outage(connector, state, effective);
      let delivery = self.status_delivery.entry(connector).or_default();
      let state = self
        .connectors
        .get_mut(&connector)
        .expect("known connector");
      delivery.reconcile(state, effective, self.config.protocol, temporary);
    }
  }

  /// Reconstructs service before deciding what the CSMS still needs.
  pub(in crate::simulator) fn reconcile_reconnected_statuses(&mut self) {
    self.apply_status_pressure();
    for id in 1..=self.config.connectors {
      self.reconcile_status(id);
    }
  }

  /// Records a possible write, including one whose flush fails.
  pub(in crate::simulator) fn record_status_write(
    &mut self,
    connector: u16,
    report: &StatusReport,
    source: StatusSource,
  ) {
    if self.unsent_stop_outcomes.get(&connector) == Some(&report.sequence) {
      self.unsent_stop_outcomes.remove(&connector);
    }
    let protocol = self.config.protocol;
    if protocol == OcppVersion::V1_6 {
      let delivery = self.status_delivery.entry(connector).or_default();
      delivery.last_written = Some(report.status.wire_status(protocol));
      delivery.confirmed = false;
      return;
    }
    if source == StatusSource::Release {
      self.unsent_release_count -= 1;
    }
    let effective =
      self.service_status(connector, &self.connectors[&connector]);
    let temporary =
      self.temporary_outage(connector, &self.connectors[&connector], effective);
    let state = self
      .connectors
      .get_mut(&connector)
      .expect("validated target");
    let delivery = self.status_delivery.entry(connector).or_default();
    delivery
      .record_write(state, effective, temporary, protocol, report, source);
    delivery.reconcile(state, effective, protocol, temporary);
  }

  /// Confirms this particular sample. Only its own acknowledgment can
  /// supersede a possible exposure with an independent observation.
  pub(super) fn confirm_status(
    &mut self,
    connector: u16,
    report: &StatusReport,
  ) {
    let delivery = self.status_delivery.entry(connector).or_default();
    delivery.acknowledge(
      self.config.protocol,
      report,
      self.latest_statuses.get(&connector),
    );
    if self.config.protocol != OcppVersion::V1_6
      && let Some(state) = self.connectors.get_mut(&connector)
      && let Some(start) = state.pending_start_mut()
      && report.sampled_start != Some(start.change.report.sequence)
    {
      start.exposed = false;
    }
    self.reconcile_status(connector);
  }

  /// Settles a provisional match only if the start was established.
  /// Withdrawal can only create a correction for an actual exposure.
  pub(super) fn resolve_start_status(
    &mut self,
    pending: PendingStatus,
    retained: bool,
  ) -> Option<DeferredStatus> {
    let connector = pending.change.connector;
    let exposed = pending.exposed;
    let matched = pending.matched_correction;
    let established = if retained {
      Some(pending.change)
    } else {
      pending.after_failure(self.config.protocol, false)
    };
    if let Some(delivery) = self.status_delivery.get_mut(&connector) {
      if established.is_some() && matched {
        delivery.correction = None;
      } else if established.is_none() && exposed {
        delivery.correction = Some(StatusCorrection::Independent);
      }
    }
    established
  }

  /// Resolves outstanding corrections against a transaction outcome.
  pub(super) fn transaction_status(
    &mut self,
    connector: u16,
    previous: ConnectorStatus,
    status: ConnectorStatus,
  ) -> Option<DeferredStatus> {
    // Active transactions are exempt from temporary service restrictions.
    self.record_masked_service_change(connector, previous, previous);
    self.reconcile_status(connector);
    self.capture_transaction_status(connector, previous, status)
  }

  /// A new start must own its transition before it can provisionally
  /// settle a correction.
  pub(super) fn record_start_status(
    &mut self,
    connector: u16,
    local_tx_id: u64,
    previous: ConnectorStatus,
    status: ConnectorStatus,
  ) -> Result<()> {
    let start = self.pending_status(connector, previous, status);
    self.update_transaction_statuses(connector, local_tx_id, |tx| {
      tx.start_status = start;
    })?;
    self.reconcile_status(connector);
    Ok(())
  }

  /// Keeps the displaced occurrence with the provisional change. It can
  /// outlive its queue entry, including across a successful boot.
  pub(super) fn pending_status(
    &mut self,
    connector: u16,
    previous: ConnectorStatus,
    status: ConnectorStatus,
  ) -> Option<PendingStatus> {
    let displaced = self.latest_statuses.get(&connector).cloned();
    let change =
      self.capture_transaction_status(connector, previous, status)?;
    Some(PendingStatus::new(change, displaced))
  }

  /// Gives a transaction its own copy of the change before other inputs
  /// can replace the replay history. Equal wire states need no transition.
  fn capture_transaction_status(
    &mut self,
    connector: u16,
    previous: ConnectorStatus,
    status: ConnectorStatus,
  ) -> Option<DeferredStatus> {
    self.capture_transition(connector, status);
    let protocol = self.config.protocol;
    (previous.wire_status(protocol) != status.wire_status(protocol))
      .then(|| self.captured_status(connector, StatusSource::Transition))
  }

  /// An accepted start and a valid 2.x token denial both establish the
  /// original transition, including occupancy before a later unplug.
  pub(super) fn report_start_outcome(
    &mut self,
    connector: u16,
    local_tx_id: u64,
    denied: bool,
  ) -> Result<()> {
    let start = self
      .update_transaction_statuses(connector, local_tx_id, |tx| {
        tx.start_status.take()
      })?
      .and_then(|p| self.resolve_start_status(p, true));
    // An already connected EV needs no additional observation on denial.
    if denied && start.is_none() {
      return Ok(());
    }
    self.report_transaction_status(connector, [start]).map(drop)
  }

  /// A 1.6 denial confirms suspension and the deauthorization stop.
  /// Speculative charging needs independent physical confirmation.
  pub(super) fn report_legacy_denial(
    &mut self,
    connector: u16,
    local_tx_id: u64,
    suspension: Option<DeferredStatus>,
  ) -> Result<()> {
    let (start, stop) =
      self.update_transaction_statuses(connector, local_tx_id, |tx| {
        (tx.start_status.take(), tx.stop_status.take())
      })?;
    let start = start.and_then(|pending| {
      if pending.change.report.status == ConnectorStatus::SuspendedEvse {
        Some(pending.change)
      } else {
        pending.after_failure(OcppVersion::V1_6, false)
      }
    });
    let stop = stop.map(|pending| pending.change);
    self
      .report_transaction_status(connector, [start, stop, suspension])
      .map(drop)
  }

  /// Validates the active session before issuing its follow-up reports.
  pub(in crate::simulator) fn cancel_start_and_report(
    &mut self,
    connector: u16,
    local_tx_id: u64,
  ) -> Result<()> {
    self.transaction_mut(connector, local_tx_id)?;
    let changes = self.cancel_transaction_start(connector, local_tx_id)?;
    self.report_transaction_status(connector, changes).map(drop)
  }

  /// Unwinds only the transaction requests that never reached the wire.
  pub(in crate::simulator) fn rollback_unsent_start(
    &mut self,
    connector: u16,
    local_tx_id: u64,
  ) -> Result<()> {
    let latest = self.latest_statuses.get(&connector).map(|r| r.sequence);
    let start = &mut self.transaction_mut(connector, local_tx_id)?.start_status;
    let displaced = start.as_mut().and_then(|p| p.take_displaced(latest));
    let [_, _, rollback] =
      self.cancel_transaction_start(connector, local_tx_id)?;
    self.restore_status(connector, displaced, rollback);
    Ok(())
  }

  /// An unwritten stop can also have displaced a boot baseline in 1.6.
  pub(in crate::simulator) fn rollback_unsent_stop(
    &mut self,
    context: &PendingContext,
  ) {
    let Some((connector, local_tx_id)) = context.stop_target() else {
      return;
    };
    let latest = self.latest_statuses.get(&connector).map(|r| r.sequence);
    let displaced = self
      .transaction_mut(connector, local_tx_id)
      .ok()
      .and_then(|tx| tx.stop_status.as_mut())
      .and_then(|p| p.take_displaced(latest));
    let [_, rollback] = self.fail_stop(context, StopState::Idle);
    self.restore_status(connector, displaced, rollback);
  }

  /// Undoing an unwritten request can restore the original occurrence.
  /// A different outcome, such as a scheduled outage, is a new change.
  fn restore_status(
    &mut self,
    connector: u16,
    displaced: Option<(u64, StatusReport)>,
    rollback: Option<DeferredStatus>,
  ) {
    let (Some((withdrawn, previous)), Some(change)) = (displaced, rollback)
    else {
      return;
    };
    let protocol = self.config.protocol;
    if previous.status.wire_status(protocol)
      != change.report.status.wire_status(protocol)
    {
      return;
    }
    if let Some(delivery) = self.status_delivery.get_mut(&connector)
      && delivery.required_from == Some(withdrawn)
    {
      delivery.required_from = Some(previous.sequence);
    }
    self.latest_statuses.insert(connector, previous);
  }

  /// A canceled start also withdraws its queued stop. Only retract a
  /// reported value if it lacked independent physical backing. A later
  /// fault can hide the withdrawal without establishing occupancy.
  pub(super) fn withdraw_transaction_status(
    &mut self,
    connector: u16,
    local_tx_id: u64,
  ) -> [Option<DeferredStatus>; 2] {
    let protocol = self.config.protocol;
    let Ok((start, stop)) =
      self.update_transaction_statuses(connector, local_tx_id, |tx| {
        (tx.start_status.take(), tx.stop_status.take())
      })
    else {
      return [None, None];
    };
    let stop = stop.and_then(|p| p.after_failure(protocol, false));
    let start = start.and_then(|p| self.resolve_start_status(p, false));
    [start, stop]
  }

  /// Confirmation commits the original stop independently of any new
  /// change, such as an outage taking effect when the transaction ends.
  pub(super) fn confirm_stop_and_report(
    &mut self,
    connector: u16,
    local_tx_id: u64,
  ) -> Result<()> {
    let stop = self
      .update_transaction_statuses(connector, local_tx_id, |tx| {
        tx.stop_status.take()
      })?
      .map(|pending| pending.change);
    let outcome = self.complete_transaction_stop(connector, local_tx_id)?;
    self
      .report_transaction_status(connector, [stop, outcome])
      .map(drop)
  }

  /// Releases all established changes and returns the last occurrence.
  /// A reply without a change owns a fresh independent observation.
  pub(in crate::simulator) fn report_transaction_status<const N: usize>(
    &mut self,
    connector: u16,
    changes: [Option<DeferredStatus>; N],
  ) -> Result<u64> {
    let mut changes = changes.into_iter().flatten();
    let outcome = match changes.next_back() {
      Some(change) => change,
      None => {
        self.status_snapshot(connector, self.status_for_report(connector)?)
      }
    };
    for change in changes {
      self.retain_status(change);
    }
    let sequence = outcome.report.sequence;
    self.retain_status(outcome);
    self.enqueue_deferred_status_notifications();
    Ok(sequence)
  }

  /// Reports one physical connector or the OCPP 1.6 main controller.
  pub(in crate::simulator) fn enqueue_status_notification(
    &mut self,
    connector: u16,
  ) -> Result<()> {
    let status = self.status_for_report(connector)?;
    self.defer_status_notification(connector, status);
    self.enqueue_deferred_status_notifications();
    Ok(())
  }

  /// Announces the release of an assigned EVSE (H02.FR.04). When a
  /// vehicle is still plugged in, Available describes the cancellation
  /// alone. Give the actual status its own place after the notice.
  pub(in crate::simulator) fn enqueue_reservation_release(
    &mut self,
    connector: u16,
  ) -> Result<()> {
    if self.config.protocol == OcppVersion::V1_6 {
      return self.enqueue_status_notification(connector);
    }
    let status = self.status_for_report(connector)?;
    let notice =
      (status != ConnectorStatus::Available).then(|| self.next_status_order());
    self.record_transition(connector, status);
    let latest = self
      .latest_statuses
      .get_mut(&connector)
      .expect("captured status");
    let sequence = notice.unwrap_or(latest.sequence);
    latest.release_origin = Some(sequence);
    let mut release = self.captured_status(connector, StatusSource::Release);
    if notice.is_some() {
      release.report.sequence = sequence;
      release.report.status = ConnectorStatus::Available;
      self.retain_status(
        self.captured_status(connector, StatusSource::ReleaseCorrection),
      );
    }
    self
      .status_delivery
      .entry(connector)
      .or_default()
      .unsent_release = Some(release.report.sequence);
    // Moving a release between queues, including across reconnects,
    // keeps its place until the transport takes the first write.
    self.unsent_release_count += 1;
    self.retain_status(release);
    self.enqueue_deferred_status_notifications();
    Ok(())
  }

  /// Returns only unsent cancellation notices to the deferred reports.
  /// A selected call stays in the queue until the transport takes it.
  pub(in crate::simulator) fn retain_unsent_releases(&mut self) {
    self
      .deferred_statuses
      .retain(|_, work| work.source == StatusSource::Release);
    for call in &self.queue {
      if let PendingContext::StatusNotification {
        connector,
        ref report,
        source: StatusSource::Release,
      } = call.context
      {
        self.deferred_statuses.insert(
          report.sequence,
          DeferredStatus {
            connector,
            report: report.clone(),
            source: StatusSource::Release,
            origin: call.operation_id,
          },
        );
      }
    }
    self.rebuild_unwritten_statuses();
  }

  /// Indexes each target's last deferred report before merging queued work.
  fn rebuild_unwritten_statuses(&mut self) {
    self.retry_order = RetryOrder::Unknown;
    self.unwritten_statuses.clear();
    for (&sequence, work) in &self.deferred_statuses {
      self.unwritten_statuses.insert(work.connector, sequence);
    }
  }

  /// A submitted operation owns its reserved slot and receipt. Terminal
  /// commands follow the same admission rules as automatic reports.
  pub(super) fn report_operator_status(
    &mut self,
    connector: u16,
    status: ConnectorStatus,
  ) {
    if self.dispatch.is_none() {
      self.defer_status_notification(connector, status);
      self.enqueue_deferred_status_notifications();
      return;
    }
    let (report, source) = if self.record_transition(connector, status) {
      (
        self.latest_statuses[&connector].clone(),
        StatusSource::Transition,
      )
    } else {
      (
        self.new_status_report(connector, status),
        StatusSource::Snapshot,
      )
    };
    self.track_status(connector, report.sequence);
    self.enqueue_call(
      OutgoingAction::StatusNotification.as_str(),
      self.status_payload(connector, &report),
      report.context(connector, source),
    );
  }

  /// Reserves one target's slot without sampling its status yet.
  pub(super) fn enqueue_triggered_status(
    &mut self,
    connector: u16,
  ) -> Result<()> {
    self.status_for_report(connector)?;
    let order = self.next_status_order();
    self.try_enqueue_call(
      OutgoingAction::StatusNotification.as_str(),
      Value::Null,
      PendingContext::TriggeredStatus { connector, order },
    )?;
    self
      .unsent_status_triggers
      .entry(connector)
      .or_default()
      .count += 1;
    Ok(())
  }

  /// Binds the payload and acknowledgment to the same live sample.
  pub(super) fn sample_triggered_status(
    &self,
    call: &mut QueuedCall,
    connector: u16,
    order: u64,
  ) -> Result<()> {
    let status = self.status_for_report(connector)?;
    let report = self.sample_status(connector, status, order);
    call.payload = self.status_payload(connector, &report);
    call.context = report.context(connector, StatusSource::Snapshot);
    Ok(())
  }

  /// Resolves a report target to its current local status.
  pub(in crate::simulator) fn status_for_report(
    &self,
    connector: u16,
  ) -> Result<ConnectorStatus> {
    if connector == 0 && self.config.protocol == OcppVersion::V1_6 {
      Ok(self.controller.status())
    } else {
      Ok(self.service_status(connector, self.connector_ref(connector)?))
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

  /// Reuses an outstanding change or takes a fresh baseline sample. A
  /// new timestamp alone does not end the occupancy exposed by a release.
  fn prepare_baseline(
    &mut self,
    connector: u16,
    outstanding: &BTreeSet<u64>,
    admitted: &BTreeSet<u64>,
  ) -> Result<bool> {
    let status = self.status_for_report(connector)?;
    let changed = self.record_transition(connector, status);
    let previous = &self.latest_statuses[&connector];
    let delivery = self.status_delivery.get(&connector);
    if previous.covered_by_release(delivery.and_then(|d| d.unsent_release))
      || previous.outstanding(outstanding, &self.deferred_statuses)
    {
      return Ok(false);
    }
    // Only a still-due occurrence can reclaim a reserved position.
    // An independent baseline sample follows the retained calls.
    if !changed && !admitted.contains(&previous.sequence) {
      self.replace_status_sample(connector, status);
    }
    Ok(true)
  }

  /// Replaces the latest sample and returns the occurrence it displaced.
  /// Neither resampling nor a temporary outage creates a new plug-in
  /// or undoes a cancellation. An underlying change ends that identity.
  fn replace_status_sample(
    &mut self,
    connector: u16,
    status: ConnectorStatus,
  ) -> Option<StatusReport> {
    let mut report = self.new_status_report(connector, status);
    if let Some(previous) = self.latest_statuses.get(&connector)
      && previous.underlying == report.underlying
    {
      report.release_origin = previous.release_origin;
    }
    self.latest_statuses.insert(connector, report)
  }

  /// Replaces only the previous baseline after boot or a long outage.
  pub(in crate::simulator) fn enqueue_all_status_notifications(
    &mut self,
  ) -> Result<()> {
    self
      .deferred_statuses
      .retain(|_, work| !work.source.is_refresh());
    self.rebuild_unwritten_statuses();
    // Each queued report must follow all earlier deferred reports, even
    // with a full queue. A trigger behind it only needs to yield if its
    // target has another report between that point and the request.
    let mut queued_through = 0;
    let mut triggers = Vec::new();
    let mut outstanding = BTreeSet::new();
    let admitted = self.retained_status_positions();
    let before = self.queue.len();
    self.queue.retain(|call| {
      if let PendingContext::TriggeredStatus { connector, order } = call.context
        && let Some(&last) = self.unwritten_statuses.get(&connector)
        && queued_through < last
        && last < order
      {
        triggers.push((order, connector));
        return false;
      }
      if let PendingContext::StatusNotification {
        connector,
        ref report,
        source,
      } = call.context
      {
        let sequence = report.sequence;
        if source.is_refresh() && !admitted.contains(&sequence) {
          return false;
        }
        queued_through = sequence;
        let last = self.unwritten_statuses.entry(connector).or_default();
        *last = (*last).max(sequence);
        if source != StatusSource::Snapshot {
          outstanding.insert(sequence);
        }
      }
      true
    });
    // Only refreshes and live status requests can leave the queue here.
    self.queued_status_count -= before - self.queue.len();
    for (order, id) in triggers {
      self.waiting_status_triggers.insert(order, id);
    }
    // The same registration boundary applies to replay history and to
    // occurrences a queued transaction might restore. Visit the start
    // first because a queued stop can displace that very occurrence.
    for state in self.connectors.values_mut() {
      if let Some(tx) = &mut state.transaction {
        for pending in tx.start_status.iter_mut().chain(&mut tx.stop_status) {
          pending
            .previous
            .take_if(|r| !r.outstanding(&outstanding, &self.deferred_statuses));
          outstanding.insert(pending.change.report.sequence);
        }
      }
    }
    for connector in self.status_targets() {
      // Capture the preceding occurrence before the baseline replaces it.
      let preceding = self
        .latest_statuses
        .get(&connector)
        .filter(|r| r.outstanding(&outstanding, &self.deferred_statuses))
        .map(|r| r.status);
      let fresh = self.prepare_baseline(connector, &outstanding, &admitted)?;
      // An outstanding transition can cover the baseline. A report
      // preceding that transition cannot, even when its value matches.
      let report = &self.latest_statuses[&connector];
      let delivery = self.status_delivery.entry(connector).or_default();
      if self.config.protocol != OcppVersion::V2_1 {
        delivery.acknowledged = None;
        delivery.required_from = Some(report.sequence);
      }
      if fresh {
        let source =
          delivery.refresh_source(self.config.protocol, report, preceding);
        self.retain_status(self.captured_status(connector, source));
      }
    }
    self.admit_recovered_calls();
    Ok(())
  }

  /// A still-due occurrence ahead of an accepted stop keeps its position
  /// until its first write, including after returning to the active queue.
  fn retained_status_positions(&self) -> BTreeSet<u64> {
    let protocol = self.config.protocol;
    self
      .retained_calls
      .iter()
      .chain(&self.queue)
      .rev()
      .skip_while(|call| !call.committed_stop)
      .filter_map(|call| {
        let PendingContext::StatusNotification {
          connector, report, ..
        } = &call.context
        else {
          return None;
        };
        let latest = self.latest_statuses.get(connector)?;
        if latest.sequence != report.sequence {
          return None;
        }
        self.status_delivery.get(connector)?.replay_source(
          protocol,
          latest,
          self.connectors.get(connector),
        )?;
        Some(latest.sequence)
      })
      .collect()
  }

  /// Resumes status reporting when registration survives a disconnect.
  pub(in crate::simulator) fn enqueue_unreported_statuses(
    &mut self,
    offline: Duration,
  ) -> Result<()> {
    let protocol = self.config.protocol;
    if protocol == OcppVersion::V2_0_1 {
      let seconds = self.configuration[&ConfigurationKey::OfflineThreshold]
        .value
        .parse::<i32>()?;
      if offline > Duration::from_secs(seconds.try_into()?) {
        return self.enqueue_all_status_notifications();
      }
    }
    let admitted = self.retained_status_positions();
    let last_release = self
      .deferred_statuses
      .iter()
      .rev()
      .find(|(_, work)| work.source == StatusSource::Release)
      .map(|(&seq, _)| seq);
    for id in self.status_targets() {
      let status = self.status_for_report(id)?;
      // Preserve occurrence time and order (OCPP 1.6 section 4.9).
      self.remember_status(id, status);
      let latest = &self.latest_statuses[&id];
      let delivery = self.status_delivery.entry(id).or_default();
      if let Some(source) =
        delivery.replay_source(protocol, latest, self.connectors.get(&id))
      {
        if last_release.is_some_and(|seq| latest.sequence < seq)
          && !admitted.contains(&latest.sequence)
        {
          self.replace_status_sample(id, status);
        }
        self.retain_status(self.captured_status(id, source));
      }
    }
    self.admit_recovered_calls();
    Ok(())
  }

  /// Records a transition that may precede its report or happen offline.
  pub(in crate::simulator) fn remember_status(
    &mut self,
    connector: u16,
    status: ConnectorStatus,
  ) {
    if self.config.protocol == OcppVersion::V1_6 || connector != 0 {
      self.record_transition(connector, status);
    }
  }

  /// Allocates independent order even when two samples have the same time.
  fn next_status_order(&mut self) -> u64 {
    let sequence = self.next_status_sequence;
    self.next_status_sequence += 1;
    sequence
  }

  /// Delivery is ordered, so writing the last report clears the target.
  /// A delayed transaction reply can insert an earlier report.
  fn track_status(&mut self, connector: u16, sequence: u64) {
    self.retry_order.reconsider(sequence);
    let last = self.unwritten_statuses.entry(connector).or_default();
    *last = (*last).max(sequence);
  }

  /// Captures the state and time of one report.
  fn new_status_report(
    &mut self,
    connector: u16,
    status: ConnectorStatus,
  ) -> StatusReport {
    let sequence = self.next_status_order();
    self.sample_status(connector, status, sequence)
  }

  /// Captures the source at the same instant as the value. A trigger's
  /// queue position can predate the start that it samples.
  fn sample_status(
    &self,
    connector: u16,
    status: ConnectorStatus,
    sequence: u64,
  ) -> StatusReport {
    let protocol = self.config.protocol;
    // A new connector can acquire its baseline before insertion.
    let state = self.connectors.get(&connector);
    let underlying = state
      .map_or(status, ConnectorState::status)
      .wire_status(protocol);
    let sampled_start = state
      .filter(|_| protocol != OcppVersion::V1_6)
      .and_then(|state| {
        state.provisional_start(status.wire_status(protocol), protocol)
      });
    StatusReport {
      sequence,
      sampled_start,
      underlying,
      release_origin: None,
      timestamp: now_timestamp(),
      status,
    }
  }

  /// Checks delivery even when the new phase has the same wire status.
  fn record_transition(
    &mut self,
    connector: u16,
    status: ConnectorStatus,
  ) -> bool {
    self.reconcile_status(connector);
    self.capture_transition(connector, status)
  }

  /// Updates replay history only on a change visible to the CSMS.
  fn capture_transition(
    &mut self,
    connector: u16,
    status: ConnectorStatus,
  ) -> bool {
    let protocol = self.config.protocol;
    let wire = status.wire_status(protocol);
    if let Some(previous) = self.latest_statuses.get(&connector)
      && previous.status.wire_status(protocol) == wire
    {
      return false;
    }
    let previous = self.replace_status_sample(connector, status);
    if protocol == OcppVersion::V2_0_1 && self.disconnected_at.is_some() {
      // B04.FR.02 includes a connector that changes while offline and
      // later returns to its previously acknowledged wire status.
      let delivery = self.status_delivery.entry(connector).or_default();
      delivery.offline_from = Some(self.latest_statuses[&connector].sequence);
    }
    // Supersede the old refresh even if a later reversal restores its value.
    if let Some(previous) = previous
      && self
        .deferred_statuses
        .get(&previous.sequence)
        .is_some_and(|work| work.source.is_refresh())
    {
      self.deferred_statuses.remove(&previous.sequence);
      if self.unwritten_statuses.get(&connector) == Some(&previous.sequence) {
        self.unwritten_statuses.remove(&connector);
      }
    }
    true
  }

  /// Two paths can request the same deferred transition. Already admitted
  /// reports keep their own receipts and cannot absorb a new observation.
  pub(in crate::simulator) fn defer_status_notification(
    &mut self,
    connector: u16,
    status: ConnectorStatus,
  ) {
    let changed = self.record_transition(connector, status);
    let change = &self.latest_statuses[&connector];
    if self
      .deferred_statuses
      .get(&change.sequence)
      .is_some_and(|work| work.source == StatusSource::Transition)
    {
      return;
    }
    let work = if changed {
      self.captured_status(connector, StatusSource::Transition)
    } else {
      self.status_snapshot(connector, status)
    };
    self.retain_status(work);
  }

  /// Gives an independent observation its own order and cause, even when
  /// a transition to the same state is still awaiting admission.
  fn status_snapshot(
    &mut self,
    connector: u16,
    status: ConnectorStatus,
  ) -> DeferredStatus {
    DeferredStatus {
      connector,
      report: self.new_status_report(connector, status),
      source: StatusSource::Snapshot,
      origin: self.operation_origin(),
    }
  }

  /// Gives the report its own identity before replay history can change.
  fn captured_status(
    &self,
    connector: u16,
    source: StatusSource,
  ) -> DeferredStatus {
    DeferredStatus {
      connector,
      report: self.latest_statuses[&connector].clone(),
      source,
      origin: self.operation_origin(),
    }
  }

  /// Retains the original cause without extending its operation receipt.
  pub(super) fn retain_status(&mut self, work: DeferredStatus) {
    let sequence = work.report.sequence;
    self.track_status(work.connector, sequence);
    self.deferred_statuses.entry(sequence).or_insert(work);
  }

  /// Fills newly available slots in occurrence order.
  pub(in crate::simulator) fn enqueue_deferred_status_notifications(&mut self) {
    while self.post_boot_ocpp_requests_allowed()
      && self.has_outbound_queue_capacity(1)
    {
      let next = self.deferred_statuses.keys().next().copied();
      if let Some(trigger) = self.take_waiting_trigger_before(next, false) {
        self.admit_call(trigger);
      } else if next.is_some() {
        self.admit_oldest_status();
      } else {
        break;
      }
    }
  }

  /// Orders accepted triggers against captured reports for both ordinary
  /// and reserved slots. Only yield at write time. At admission, an
  /// earlier change for the same target can already be ahead in the queue.
  fn take_waiting_trigger_before(
    &mut self,
    next: Option<u64>,
    at_write: bool,
  ) -> Option<QueuedCall> {
    let before = next.unwrap_or(self.next_status_sequence);
    while let Some(&(order, connector)) = self.waiting_status_triggers.front()
      && order < before
    {
      // Only the next delayed sample gets a turn before its stop. After
      // it is written, later requests rejoin the ordinary queue even if
      // retries keep a stop outstanding indefinitely.
      if !at_write
        && self.status_trigger_waiting(connector)
        && self
          .waiting_status_triggers
          .reserve_for_stop(connector, order)
      {
        continue;
      }
      self.waiting_status_triggers.take_for(connector);
      if at_write && self.defer_blocked_trigger(connector) {
        self.yield_status_trigger(connector);
        continue;
      }
      return Some(Self::live_status_call(connector, order));
    }
    None
  }

  /// Reclaims the original request without sampling it before submission.
  fn live_status_call(connector: u16, order: u64) -> QueuedCall {
    QueuedCall {
      action: OutgoingAction::StatusNotification.as_str().into(),
      operation: None,
      operation_id: None,
      triggered_by_csms: true,
      committed_stop: false,
      payload: Value::Null,
      context: PendingContext::TriggeredStatus { connector, order },
    }
  }

  /// Gives a waiting sample a turn between attempts. A retry can otherwise
  /// pass its own rollback indefinitely as unrelated changes arrive.
  fn take_status_before_stop(&mut self, id: u16) -> Option<QueuedCall> {
    if !self.status_trigger_waiting(id) {
      return None;
    }
    // Count displacement even if an earlier transaction prevents us
    // from sending the outcome that would let the sample proceed.
    let blocked = self.defer_blocked_trigger(id);
    if self.unsent_stop_outcomes.contains_key(&id) {
      // Consecutive retries can all be held behind the same occurrence.
      // Recheck its owner instead of searching the entire prefix again.
      if let RetryOrder::Blocked {
        connector,
        sequence,
      } = self.retry_order
        && let Some(tx) = self
          .connectors
          .get(&connector)
          .and_then(|state| state.transaction.as_ref())
        && tx
          .start_status
          .iter()
          .chain(&tx.stop_status)
          .any(|p| p.change.report.sequence == sequence)
      {
        return None;
      }
      return self.take_oldest_status();
    }
    if blocked {
      return None;
    }
    let order = self.waiting_status_triggers.take_for(id)?;
    Some(Self::live_status_call(id, order))
  }

  /// Keeps a blocked trigger after the work it yielded to.
  fn yield_status_trigger(&mut self, connector: u16) {
    let order = self.next_status_order();
    self.waiting_status_triggers.insert(order, connector);
    let triggers = self
      .unsent_status_triggers
      .get_mut(&connector)
      .expect("accepted status trigger");
    if triggers.progress == TriggerProgress::Queued {
      triggers.progress = TriggerProgress::Yielded(order);
    }
  }

  /// Gives a live sample a turn before new changes can displace it again.
  pub(in crate::simulator) fn status_trigger_waiting(
    &self,
    connector: u16,
  ) -> bool {
    self
      .unsent_status_triggers
      .get(&connector)
      .is_some_and(|t| t.progress != TriggerProgress::Queued)
  }

  /// A protected target must settle before accepting new status work.
  pub(in crate::simulator) fn trigger_protected(&self, id: u16) -> bool {
    self.unsent_status_triggers.get(&id).is_some_and(|t| {
      matches!(
        t.progress,
        TriggerProgress::Protected | TriggerProgress::Releasing
      )
    })
  }

  /// Only a reservation release delays reopening an available connector.
  fn holding_bookings(&self, id: u16) -> bool {
    self
      .unsent_status_triggers
      .get(&id)
      .is_some_and(|t| t.progress == TriggerProgress::Releasing)
  }

  /// A repair, a write or a pressure change can remove one obstacle to
  /// reopening an idle connector. All of them must have cleared.
  pub(in crate::simulator) fn resume_idle_service(&mut self, id: u16) {
    if !self.service.suspended && !self.status_trigger_waiting(id) {
      let protocol = self.config.protocol;
      self
        .connector_mut(id)
        .expect("known connector")
        .resume_idle_service(protocol);
    }
  }

  /// Releases a temporary restriction and any scheduled recovery together.
  pub(in crate::simulator) fn resume_after_trigger(
    &mut self,
    id: u16,
    previous: Option<ConnectorStatus>,
  ) {
    if self.service.suspended || id == 0 {
      return;
    }
    self.resume_idle_service(id);
    if let Some(previous) = previous {
      self.report_service_change(id, previous);
    }
  }

  /// Lists captured reports by queue position and occurrence order.
  fn queued_statuses(&self) -> impl DoubleEndedIterator<Item = (usize, u64)> {
    self.queue.iter().enumerate().filter_map(|(index, call)| {
      match &call.context {
        PendingContext::StatusNotification { report, .. } => {
          Some((index, report.sequence))
        }
        _ => None,
      }
    })
  }

  /// Moves the oldest captured report to a slot in the outbound queue.
  pub(super) fn admit_oldest_status(&mut self) {
    if let Some(&sequence) = self.deferred_statuses.keys().next() {
      // A transaction response can release an older change after
      // another report has already reserved a slot. Insert before the
      // first later status without moving any unrelated calls past it.
      let mut index = self.queue.len();
      // During a retry drain all queued reports came from the same
      // ordered prefix. An admission can simply append the next one.
      let draining = matches!(self.retry_order, RetryOrder::Draining { .. });
      if !draining && self.queued_status_count != 0 {
        #[cfg(test)]
        let mut visited = self.queue.len();
        for (position, queued) in self.queued_statuses().rev() {
          if queued <= sequence {
            #[cfg(test)]
            {
              visited -= position;
            }
            break;
          }
          index = position;
        }
        #[cfg(test)]
        {
          self.status_selection_work +=
            visited + index.min(self.queue.len() - index);
        }
      }
      if !draining {
        self.retry_order.reconsider(sequence);
      }
      let (_, work) =
        self.deferred_statuses.pop_first().expect("waiting status");
      let call = self.status_call(work);
      self.admit_call_at(index, call);
    }
  }

  /// Moving a deferred occurrence into a queue slot makes it a possible
  /// predecessor of the remaining deferred reports, also on recovery.
  pub(super) fn admit_deferred_status(
    &mut self,
    sequence: u64,
  ) -> Option<QueuedCall> {
    let work = self.deferred_statuses.remove(&sequence)?;
    self.retry_order.reconsider(sequence);
    Some(self.status_call(work))
  }

  /// Builds the request from the occurrence selected for delivery.
  fn status_call(&self, work: DeferredStatus) -> QueuedCall {
    QueuedCall {
      action: OutgoingAction::StatusNotification.as_str().into(),
      operation: None,
      operation_id: work.origin,
      triggered_by_csms: false,
      committed_stop: false,
      payload: self.status_payload(work.connector, &work.report),
      context: work.report.context(work.connector, work.source.admitted()),
    }
  }

  /// Protects a delayed sample when a newer change displaces it at the
  /// writer. A sample reserved for a stop can lose its turn without ever
  /// leaving the waiting index. Multiple waits on the same change count once.
  fn defer_blocked_trigger(&mut self, connector: u16) -> bool {
    if let Some(&last) = self.unwritten_statuses.get(&connector) {
      if let Some(triggers) = self.unsent_status_triggers.get_mut(&connector)
        && let TriggerProgress::Yielded(first) = triggers.progress
        && last > first
      {
        triggers.progress = TriggerProgress::Protected;
      }
      return true;
    }
    self
      .connectors
      .get(&connector)
      .and_then(|state| state.transaction.as_ref())
      .is_some_and(|tx| tx.start_status.is_some() || tx.stop_status.is_some())
  }

  /// Finds the next sendable call, yielding only requests encountered
  /// before it. Later requests may already follow their own changes.
  fn next_call_index(&mut self) -> Option<usize> {
    // During Pending, explicit requests can pass gated ordinary traffic.
    if !self.post_boot_ocpp_requests_allowed() {
      return self
        .queue
        .iter()
        .position(|call| self.queued_call_allowed(call));
    }
    let mut blocked = Vec::new();
    let mut index = 0;
    loop {
      let mut end = index;
      while let Some(call) = self.queue.get(end) {
        if !self.queued_call_allowed(call) {
          // Keep gated calls in order at the front. Removing each
          // interleaved trigger separately would shift them repeatedly.
          if index != end {
            self.queue.swap(index, end);
          }
          index += 1;
        } else if let PendingContext::TriggeredStatus { connector, .. } =
          call.context
          && self.defer_blocked_trigger(connector)
        {
          blocked.push(connector);
        } else {
          break;
        }
        end += 1;
      }
      if end == index {
        break;
      }
      self.queued_status_count -= end - index;
      self.queue.drain(index..end);
      if index < self.queue.len() {
        break;
      }
      // A full queue can consist entirely of blocked requests. Admit
      // earlier work before returning the yielded requests to the queue.
      self.enqueue_deferred_status_notifications();
    }
    for connector in blocked {
      self.yield_status_trigger(connector);
    }
    (index < self.queue.len()).then_some(index)
  }

  /// A newer transition can correct a release even after its follow-up
  /// reserved a slot. Independent snapshots still need their own writes.
  pub(in crate::simulator) fn superseded_release_correction(
    &self,
    call: &QueuedCall,
  ) -> bool {
    let PendingContext::StatusNotification {
      connector,
      ref report,
      source: StatusSource::ReleaseCorrection,
    } = call.context
    else {
      return false;
    };
    self.latest_statuses[&connector].sequence != report.sequence
      && self
        .unwritten_statuses
        .get(&connector)
        .is_some_and(|&next| next > report.sequence)
  }

  /// Returns the next call and its place until the transport accepts it.
  /// Status scheduling promotes earlier occurrences to the front. A call
  /// passing gated traffic keeps its original position for recovery.
  pub(in crate::simulator) fn take_next_call(
    &mut self,
  ) -> Option<(usize, QueuedCall)> {
    let index = self.next_call_index()?;
    if let Some((id, _)) = self.queue[index].context.stop_target()
      && let Some(status) = self.take_status_before_stop(id)
    {
      return Some((0, status));
    }
    if matches!(
      self.queue[index].context,
      PendingContext::StatusNotification { .. }
    ) {
      return self.take_oldest_status().map(|status| (0, status));
    }
    if matches!(self.retry_order, RetryOrder::Draining { .. }) {
      self.retry_order = RetryOrder::Unknown;
    }
    self.remove_queued_call(index).map(|call| (index, call))
  }

  /// A queued transaction can still establish an earlier occurrence.
  fn provisional_status(&self, call: &QueuedCall) -> Option<&PendingStatus> {
    let transaction = |id| self.connectors.get(&id)?.transaction.as_ref();
    match call.context {
      PendingContext::StartTxV1_6 { connector, .. }
      | PendingContext::TxEvent {
        connector,
        event_type: TxEventType::Started,
        ..
      } => transaction(connector)?.start_status.as_ref(),
      _ => transaction(call.context.stop_target()?.0)?
        .stop_status
        .as_ref(),
    }
  }

  /// Identifies the occurrence a retry must let through before its sample.
  fn retry_dependency(&self, call: &QueuedCall) -> Option<u64> {
    let (id, _) = call.context.stop_target()?;
    if !self.status_trigger_waiting(id) {
      return None;
    }
    self.unsent_stop_outcomes.get(&id).copied()
  }

  /// Merges a blocked prefix with the reports it needs in one pass.
  /// Preserve both orders and stop at the earliest unresolved occurrence.
  /// Moving one report out of the middle per retry would repeatedly scan
  /// and shift the same calls.
  fn order_retry_outcomes(
    &mut self,
    before: usize,
    mut barrier: u64,
    deferred: Option<u64>,
  ) {
    let mut blocked: VecDeque<_> = self.queue.drain(..before).collect();
    let mut ready = Vec::new();
    while let Some(call) = self.queue.front() {
      if let PendingContext::StatusNotification { ref report, .. } =
        call.context
      {
        let through = report.sequence;
        if through > barrier || deferred.is_some_and(|first| through > first) {
          break;
        }
        ready.push(self.queue.pop_front().unwrap());
        while let Some(call) = blocked.front() {
          if self
            .retry_dependency(call)
            .is_some_and(|next| next > through)
          {
            break;
          }
          ready.push(blocked.pop_front().unwrap());
        }
        if blocked.is_empty() {
          break;
        }
      } else {
        if let Some(pending) = self.provisional_status(call) {
          barrier = barrier.min(pending.change.report.sequence);
        }
        blocked.push_back(self.queue.pop_front().unwrap());
      }
    }
    #[cfg(test)]
    {
      self.status_selection_work += 3 * (blocked.len() + ready.len());
    }
    // The first reserved batch can arrive before the writer ever sees
    // the deferred queue. The same ordering check applies in either case.
    if self.queue.is_empty()
      && ready.iter().all(|call| {
        matches!(call.context, PendingContext::StatusNotification { .. })
      })
      && let Some(outcome) =
        blocked.front().and_then(|c| self.retry_dependency(c))
    {
      self.retry_order = RetryOrder::draining(blocked.len(), barrier, outcome);
    }
    for call in ready.into_iter().chain(blocked).rev() {
      self.queue.push_front(call);
    }
  }

  /// Checks live requests at write time even when several deferred
  /// reports can pass the same retry without another queue search.
  fn take_deferred_status(&mut self, sequence: u64) -> QueuedCall {
    if let Some(trigger) =
      self.take_waiting_trigger_before(Some(sequence), true)
    {
      return trigger;
    }
    let (_, work) = self.deferred_statuses.pop_first().expect("waiting status");
    self.status_call(work)
  }

  /// A stop can reserve slots for reports that were already free to
  /// pass a retry. Move only the newly admitted batch ahead of it.
  fn advance_retry_reports(&mut self, checked: usize, limit: u64) {
    let mut later = Vec::new();
    #[cfg(test)]
    {
      self.status_selection_work += 3 * (self.queue.len() - checked);
    }
    // Walking backwards preserves occurrence order at the front and
    // avoids shifting the same unrelated calls for each admission.
    for _ in checked..self.queue.len() {
      let call = self.queue.pop_back().unwrap();
      if let PendingContext::StatusNotification { ref report, .. } =
        call.context
      {
        debug_assert!(report.sequence < limit);
        self.queue.push_front(call);
      } else {
        later.push(call);
      }
    }
    self.retry_order = RetryOrder::Draining {
      limit,
      checked: checked + later.len(),
    };
    self.queue.extend(later.into_iter().rev());
  }

  /// Merges captured reports in occurrence order even when the next
  /// report must pass a retry that already owns a queue slot.
  fn take_oldest_status(&mut self) -> Option<QueuedCall> {
    let deferred = self.deferred_statuses.keys().next().copied();
    if let RetryOrder::Draining { limit, checked } = self.retry_order
      && self.queue.len() > checked
      && self.retry_dependency(self.queue.front()?).is_some()
    {
      self.advance_retry_reports(checked, limit);
    }
    // Until the promoted batch drains, its front still owns the next
    // occurrence. Then deferred work can pass the same checked calls.
    if let Some(first) = deferred
      && match self.retry_order {
        RetryOrder::Draining { limit, checked } => {
          first < limit && self.queue.len() == checked
        }
        RetryOrder::DeferredBefore(limit) => first < limit,
        _ => false,
      }
    {
      return Some(self.take_deferred_status(first));
    }
    let queued = self.queued_statuses().next();
    let first = queued
      .map(|(_, seq)| seq)
      .into_iter()
      .chain(deferred)
      .min()?;
    // A retry may give its turn to a report behind it. Do not pull that
    // report past a transaction that could establish an earlier change.
    // Let the ordinary queue advance until that transaction settles.
    let before = queued.map_or(self.queue.len(), |(index, _)| index);
    #[cfg(test)]
    {
      self.status_selection_work += 2 * before + 1;
    }
    let provisional = self
      .queue
      .range(..before)
      .filter_map(|call| self.provisional_status(call))
      .map(|p| (p.change.connector, p.change.report.sequence))
      .min_by_key(|&(_, sequence)| sequence);
    if let Some((connector, sequence)) = provisional
      && sequence < first
    {
      self.retry_order = RetryOrder::Blocked {
        connector,
        sequence,
      };
      return None;
    }
    let barrier = provisional.map_or(self.next_status_sequence, |(_, seq)| seq);
    if deferred == Some(first) {
      // The writer can leave every slot occupied. Reuse this scan only
      // for existing reports before any queued or provisional change.
      self.retry_order = match queued {
        Some((_, seq)) => RetryOrder::DeferredBefore(seq.min(barrier)),
        None => match self.retry_dependency(self.queue.front()?) {
          Some(outcome) => RetryOrder::draining(before, barrier, outcome),
          None => RetryOrder::DeferredBefore(barrier),
        },
      };
      return Some(self.take_deferred_status(first));
    }
    if before != 0 {
      self.retry_order = RetryOrder::Unknown;
    }
    // A captured report can use reserved capacity ahead of a remote
    // stop. Check for earlier work at write time so that a trigger
    // yielding again cannot consume the slot needed for rollback.
    if let Some(trigger) = self.take_waiting_trigger_before(Some(first), true) {
      return Some(trigger);
    }
    if before != 0 {
      self.order_retry_outcomes(before, barrier, deferred);
    }
    self.remove_queued_call(0)
  }

  /// Serializes one captured status in the active protocol's format.
  fn status_payload(&self, connector: u16, report: &StatusReport) -> Value {
    let status = report.status;
    let timestamp = &report.timestamp;
    let wire = status.wire_status(self.config.protocol).as_str();
    match self.config.protocol {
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
    }
  }
}
