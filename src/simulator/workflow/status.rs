//! Preserves status changes and resolves live requests at transmission.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use super::super::payloads::{
  StatusNotification_V2_X_Request, StatusNotificationV1_6Request, to_value,
};
use super::super::types::{
  DeferredStatus, PendingStatus, StatusCorrection, StatusDelivery,
  StatusReport, StatusSource, StopState,
};
use super::super::{
  ConfigurationKey, ConnectorState, ConnectorStatus, Engine, OcppVersion,
  OutgoingAction, PendingContext, QueuedCall, Result,
  StatusNotificationErrorCode, Value, now_timestamp,
};

impl StatusReport {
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
  /// Acknowledging an earlier equal value cannot discharge a later
  /// obligation. Keep the evidence in case a provisional change unwinds.
  fn acknowledge(
    &mut self,
    protocol: OcppVersion,
    report: &StatusReport,
    latest: Option<&StatusReport>,
  ) {
    self.confirmed = Some(report.status.wire_status(protocol));
    self.acknowledged = self.acknowledged.max(Some(report.sequence));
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
  fn refresh_source(&self, report: &StatusReport) -> StatusSource {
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
    if let Some(seq) = release
      && (report.sequence == seq || report.exposed_by_release == Some(seq))
    {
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
  ) -> Option<StatusSource> {
    // An unsent release supplies its own occurrence, but will invalidate
    // any earlier confirmation before a later repair reaches the wire.
    if self.unsent_release == Some(report.sequence) {
      return None;
    }
    if protocol != OcppVersion::V2_1 {
      return (self.unsent_release.is_some()
        || self.acknowledged < self.required_from
        || self.offline_from.is_some()
        || self.confirmed != Some(report.status.wire_status(protocol)))
      .then(|| self.refresh_source(report));
    }
    // With no independent replay, only a different status needs to
    // follow an unsent release. It supersedes any earlier correction.
    if self.unsent_release.is_some() {
      return (report.status != ConnectorStatus::Available)
        .then_some(StatusSource::ReleaseCorrection);
    }
    match self.correction? {
      StatusCorrection::Release(_) => Some(StatusSource::ReleaseCorrection),
      StatusCorrection::Historical => Some(StatusSource::Refresh),
    }
  }

  /// A confirmation and a physical change can arrive in either order.
  /// A provisional match cannot settle an older correction on its own.
  fn reconcile(&mut self, state: &mut ConnectorState, protocol: OcppVersion) {
    let Some(confirmed) = self.confirmed else {
      return;
    };
    if confirmed != state.status().wire_status(protocol) {
      return;
    }
    let provisional = state.provisional_start(confirmed, protocol).is_some();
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
  /// Checks for settlement before offline operation begins. Intermediate
  /// changes while offline can reverse before reporting resumes.
  pub(super) fn reconcile_status(&mut self, connector: u16) {
    if self.config.protocol != OcppVersion::V1_6
      && self.disconnected_at.is_none()
      && let Some(delivery) = self.status_delivery.get_mut(&connector)
      && let Some(state) = self.connectors.get_mut(&connector)
    {
      delivery.reconcile(state, self.config.protocol);
    }
  }

  /// Compares the final offline state with the CSMS's last confirmation
  /// before registration or its retry delay can postpone transmission.
  pub(in crate::simulator) fn reconcile_reconnected_statuses(&mut self) {
    for (id, delivery) in &mut self.status_delivery {
      if delivery.correction.is_some()
        && let Some(state) = self.connectors.get_mut(id)
      {
        delivery.reconcile(state, self.config.protocol);
      }
    }
  }

  /// Records a possible write, including one whose flush fails.
  pub(in crate::simulator) fn record_status_write(
    &mut self,
    connector: u16,
    report: &StatusReport,
    source: StatusSource,
  ) {
    let delivery = self.status_delivery.entry(connector).or_default();
    let protocol = self.config.protocol;
    if protocol == OcppVersion::V1_6 {
      delivery.confirmed = None;
      return;
    }
    let wire = report.status.wire_status(protocol);
    let state = self
      .connectors
      .get_mut(&connector)
      .expect("validated status target");
    let current = state.status().wire_status(protocol);
    let provisional = state.provisional_start(current, protocol);
    // A captured report can predate a retry that happens to match it.
    // Only a sample of this start can expose its provisional occupancy.
    let historical = wire != current
      || (provisional.is_some() && report.sampled_start != provisional);
    // An earlier Available confirmation cannot acknowledge a later
    // cancellation. After handoff, recover only the actual status.
    let release = source == StatusSource::Release;
    if protocol == OcppVersion::V2_0_1
      || release
      || delivery.confirmed != Some(wire)
    {
      delivery.confirmed = None;
    }
    // A release can outlive its queued follow-up and several attempts
    // to correct it. Only a confirmed match settles that obligation.
    if release {
      delivery
        .unsent_release
        .take_if(|seq| *seq == report.sequence);
      delivery.correction = Some(StatusCorrection::Release(report.sequence));
    } else if historical {
      delivery.correction = Some(StatusCorrection::Historical);
    }
    if let Some(start) = state.pending_start_mut() {
      // A provisional match belongs only to the earlier correction.
      // An ordinary current write leaves that match intact.
      if release || historical {
        start.matched_correction = false;
      }
      if report.sampled_start == Some(start.change.report.sequence) {
        start.exposed = true;
      }
    }
    delivery.reconcile(state, protocol);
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
    {
      if let Some(start) = state.pending_start_mut()
        && report.sampled_start != Some(start.change.report.sequence)
      {
        start.exposed = false;
      }
      delivery.reconcile(state, self.config.protocol);
    }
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
        delivery.correction = Some(StatusCorrection::Historical);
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
    self.transaction_mut(connector, local_tx_id)?.start_status = start;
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
    let tx = self.transaction_mut(connector, local_tx_id)?;
    let start = tx
      .start_status
      .take()
      .and_then(|p| self.resolve_start_status(p, true));
    // An already connected EV needs no additional observation on denial.
    if denied && start.is_none() {
      return Ok(());
    }
    self.report_transaction_status(connector, [start])
  }

  /// A 1.6 denial confirms suspension and the deauthorization stop.
  /// Speculative charging needs independent physical confirmation.
  pub(super) fn report_legacy_denial(
    &mut self,
    connector: u16,
    local_tx_id: u64,
    suspension: Option<DeferredStatus>,
  ) -> Result<()> {
    let tx = self.transaction_mut(connector, local_tx_id)?;
    let start = tx.start_status.take().and_then(|pending| {
      if pending.change.report.status == ConnectorStatus::SuspendedEvse {
        Some(pending.change)
      } else {
        pending.after_failure(OcppVersion::V1_6, false)
      }
    });
    let stop = tx.stop_status.take().map(|pending| pending.change);
    self.report_transaction_status(connector, [start, stop, suspension])
  }

  /// Validates the active session before issuing its follow-up reports.
  pub(in crate::simulator) fn cancel_start_and_report(
    &mut self,
    connector: u16,
    local_tx_id: u64,
  ) -> Result<()> {
    self.transaction_mut(connector, local_tx_id)?;
    let changes = self.cancel_transaction_start(connector, local_tx_id)?;
    self.report_transaction_status(connector, changes)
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
    let Ok(tx) = self.transaction_mut(connector, local_tx_id) else {
      return [None, None];
    };
    let stop = tx
      .stop_status
      .take()
      .and_then(|p| p.after_failure(protocol, false));
    let start = tx
      .start_status
      .take()
      .and_then(|p| self.resolve_start_status(p, false));
    [start, stop]
  }

  /// Confirmation commits the original stop independently of any new
  /// change, such as an outage taking effect when the transaction ends.
  pub(super) fn confirm_stop_and_report(
    &mut self,
    connector: u16,
    local_tx_id: u64,
  ) -> Result<()> {
    let tx = self.transaction_mut(connector, local_tx_id)?;
    let stop = tx.stop_status.take().map(|pending| pending.change);
    let outcome = self.complete_transaction_stop(connector, local_tx_id)?;
    self.report_transaction_status(connector, [stop, outcome])
  }

  /// Releases all established changes together in occurrence order.
  /// A reply without a change owns a fresh independent observation.
  pub(in crate::simulator) fn report_transaction_status<const N: usize>(
    &mut self,
    connector: u16,
    changes: [Option<DeferredStatus>; N],
  ) -> Result<()> {
    if changes.iter().all(Option::is_none) {
      let snapshot =
        self.status_snapshot(connector, self.status_for_report(connector)?);
      self.retain_status(snapshot);
    }
    for change in changes.into_iter().flatten() {
      self.retain_status(change);
    }
    self.enqueue_deferred_status_notifications();
    Ok(())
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
    let mut release = self.captured_status(connector, StatusSource::Release);
    if let Some(sequence) = notice {
      release.report.sequence = sequence;
      release.report.status = ConnectorStatus::Available;
      self
        .latest_statuses
        .get_mut(&connector)
        .expect("captured status")
        .exposed_by_release = Some(sequence);
      self.retain_status(
        self.captured_status(connector, StatusSource::ReleaseCorrection),
      );
    }
    self
      .status_delivery
      .entry(connector)
      .or_default()
      .unsent_release = Some(release.report.sequence);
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
    )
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
  pub(super) fn status_for_report(
    &self,
    connector: u16,
  ) -> Result<ConnectorStatus> {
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

  /// Reuses an outstanding change or takes a fresh baseline sample. A
  /// new timestamp alone does not end the occupancy exposed by a release.
  fn prepare_baseline(
    &mut self,
    connector: u16,
    outstanding: &BTreeSet<u64>,
  ) -> Result<bool> {
    let status = self.status_for_report(connector)?;
    if self.record_transition(connector, status) {
      return Ok(true);
    }
    let previous = &self.latest_statuses[&connector];
    if previous.outstanding(outstanding, &self.deferred_statuses) {
      return Ok(false);
    }
    let exposed_by_release = previous.exposed_by_release;
    let mut report = self.new_status_report(connector, status);
    report.exposed_by_release = exposed_by_release;
    self.latest_statuses.insert(connector, report);
    Ok(true)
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
        if source.is_refresh() {
          return false;
        }
        let sequence = report.sequence;
        queued_through = sequence;
        let last = self.unwritten_statuses.entry(connector).or_default();
        *last = (*last).max(sequence);
        if matches!(source, StatusSource::Transition | StatusSource::Release) {
          outstanding.insert(sequence);
        }
      }
      true
    });
    for trigger in triggers.into_iter().rev() {
      self.waiting_status_triggers.push_front(trigger);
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
      let fresh = self.prepare_baseline(connector, &outstanding)?;
      // An outstanding transition can cover the baseline. A report
      // preceding that transition cannot, even when its value matches.
      let report = &self.latest_statuses[&connector];
      let delivery = self.status_delivery.entry(connector).or_default();
      if self.config.protocol != OcppVersion::V2_1 {
        delivery.acknowledged = None;
        delivery.required_from = Some(report.sequence);
      }
      if fresh {
        let source = delivery.refresh_source(report);
        self.retain_status(self.captured_status(connector, source));
      }
    }
    self.enqueue_deferred_status_notifications();
    Ok(())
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
    for id in self.status_targets() {
      let status = self.status_for_report(id)?;
      // Preserve occurrence time and order (OCPP 1.6 section 4.9).
      self.remember_status(id, status);
      let delivery = self.status_delivery.entry(id).or_default();
      if let Some(source) =
        delivery.replay_source(protocol, &self.latest_statuses[&id])
      {
        self.retain_status(self.captured_status(id, source));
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
    let sampled_start = if protocol == OcppVersion::V1_6 {
      None
    } else {
      // A newly added connector can acquire its baseline before insertion.
      self.connectors.get(&connector).and_then(|state| {
        state.provisional_start(status.wire_status(protocol), protocol)
      })
    };
    StatusReport {
      sequence,
      sampled_start,
      exposed_by_release: None,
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
    let report = self.new_status_report(connector, status);
    if protocol == OcppVersion::V2_0_1 && self.disconnected_at.is_some() {
      // B04.FR.02 includes a connector that changes while offline and
      // later returns to its previously acknowledged wire status.
      let delivery = self.status_delivery.entry(connector).or_default();
      delivery.offline_from = Some(report.sequence);
    }
    // Supersede the old refresh even if a later reversal restores its value.
    if let Some(previous) = self.latest_statuses.insert(connector, report)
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
      if let Some(&(order, connector)) = self.waiting_status_triggers.front()
        && next.is_none_or(|seq| order < seq)
      {
        self.waiting_status_triggers.pop_front();
        self.admit_call(QueuedCall {
          action: OutgoingAction::StatusNotification.as_str().into(),
          operation: None,
          operation_id: None,
          triggered_by_csms: true,
          payload: Value::Null,
          context: PendingContext::TriggeredStatus { connector, order },
        });
      } else if let Some(sequence) = next {
        // A transaction response can release an older change after
        // another report has already reserved a slot. Insert before the
        // first later status without moving any unrelated calls past it.
        let before = self
          .queue
          .iter()
          .enumerate()
          .rev()
          .filter_map(|(index, call)| match call.context {
            PendingContext::StatusNotification { ref report, .. } => {
              Some((index, report.sequence))
            }
            _ => None,
          })
          .take_while(|&(_, queued)| queued > sequence)
          .last();
        let call = self.take_deferred_status();
        let index = before.map_or(self.queue.len(), |(index, _)| index);
        self.admit_call_at(index, call);
      } else {
        break;
      }
    }
  }

  /// Transfers one waiting report without inheriting the current dispatch.
  fn take_deferred_status(&mut self) -> QueuedCall {
    let (_, work) = self.deferred_statuses.pop_first().expect("waiting status");
    QueuedCall {
      action: OutgoingAction::StatusNotification.as_str().into(),
      operation: None,
      operation_id: work.origin,
      triggered_by_csms: false,
      payload: self.status_payload(work.connector, &work.report),
      context: work.report.context(work.connector, work.source.admitted()),
    }
  }

  /// A live sample must follow changes already captured for its target,
  /// including those that still depend on a transaction response.
  fn status_trigger_blocked(&self, connector: u16) -> bool {
    self.unwritten_statuses.contains_key(&connector)
      || self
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
          && self.status_trigger_blocked(connector)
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
      self.queue.drain(index..end);
      if index < self.queue.len() {
        break;
      }
      // A full queue can consist entirely of blocked requests. Admit
      // earlier work before returning the yielded requests to the queue.
      self.enqueue_deferred_status_notifications();
    }
    for connector in blocked {
      let order = self.next_status_order();
      self.waiting_status_triggers.push_back((order, connector));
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

  /// Preserves occurrence order across admitted and deferred reports.
  pub(in crate::simulator) fn take_next_call(&mut self) -> Option<QueuedCall> {
    let index = self.next_call_index()?;
    // With a full queue, send the earlier change directly. The later
    // call keeps its slot and receipt until its own write begins.
    if let PendingContext::StatusNotification { ref report, .. } =
      self.queue[index].context
      && self
        .deferred_statuses
        .keys()
        .next()
        .is_some_and(|&first| first < report.sequence)
    {
      return Some(self.take_deferred_status());
    }
    self.queue.remove(index)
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
