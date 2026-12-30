//! Preserves status changes and resolves live requests at transmission.

use std::collections::BTreeSet;
use std::time::Duration;

use super::super::payloads::{
  StatusNotification_V2_X_Request, StatusNotificationV1_6Request, to_value,
};
use super::super::types::{DeferredStatus, StatusReport, StatusSource};
use super::super::{
  ConfigurationKey, ConnectorStatus, Engine, OcppVersion, OutgoingAction,
  PendingContext, QueuedCall, Result, StatusNotificationErrorCode, Value,
  now_timestamp,
};

impl Engine {
  /// Gives a transaction its own copy of the change before other inputs
  /// can replace the replay history. Equal wire states need no transition.
  pub(super) fn transaction_status(
    &mut self,
    connector: u16,
    previous: ConnectorStatus,
    status: ConnectorStatus,
  ) -> Option<DeferredStatus> {
    self.record_transition(connector, status);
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
    let start = tx.start_status.take().map(|pending| pending.change);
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

  /// Canceling a start also withdraws its queued stop. Either indication
  /// can have acquired independent physical backing before the failure.
  pub(in crate::simulator) fn cancel_start_and_report(
    &mut self,
    connector: u16,
    local_tx_id: u64,
  ) -> Result<()> {
    let protocol = self.config.protocol;
    let tx = self.transaction_mut(connector, local_tx_id)?;
    let [start, stop] = [tx.start_status.take(), tx.stop_status.take()]
      .map(|pending| pending.and_then(|p| p.after_failure(protocol, false)));
    let rollback = self.cancel_transaction_start(connector, local_tx_id)?;
    self.report_transaction_status(connector, [start, stop, rollback])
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
      (self.new_status_report(status), StatusSource::Snapshot)
    };
    self.track_status(connector, report.sequence);
    self.enqueue_call(
      OutgoingAction::StatusNotification.as_str(),
      self.status_payload(connector, &report),
      PendingContext::StatusNotification {
        connector,
        status,
        sequence: report.sequence,
        source,
      },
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
    let report = StatusReport {
      sequence: order,
      timestamp: now_timestamp(),
      status,
    };
    call.payload = self.status_payload(connector, &report);
    call.context = PendingContext::StatusNotification {
      connector,
      status,
      sequence: order,
      source: StatusSource::Snapshot,
    };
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

  /// Replaces only the previous baseline after boot or a long outage.
  pub(in crate::simulator) fn enqueue_all_status_notifications(
    &mut self,
  ) -> Result<()> {
    self.reported_statuses.clear();
    self
      .deferred_statuses
      .retain(|_, work| work.source != StatusSource::Refresh);
    // Rebuild the last unwritten report per target without obsolete
    // refreshes.
    self.unwritten_statuses.clear();
    for (&sequence, work) in &self.deferred_statuses {
      self.unwritten_statuses.insert(work.connector, sequence);
    }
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
        sequence,
        source,
        ..
      } = call.context
      {
        if source == StatusSource::Refresh {
          return false;
        }
        queued_through = sequence;
        let last = self.unwritten_statuses.entry(connector).or_default();
        *last = (*last).max(sequence);
        if source == StatusSource::Transition {
          outstanding.insert(sequence);
        }
      }
      true
    });
    for trigger in triggers.into_iter().rev() {
      self.waiting_status_triggers.push_front(trigger);
    }
    // Only an outstanding transition can also serve as the new baseline.
    // Other targets start fresh, including for subsequent short outages.
    for state in self.connectors.values() {
      if let Some(tx) = &state.transaction {
        for pending in tx.start_status.iter().chain(&tx.stop_status) {
          outstanding.insert(pending.change.report.sequence);
        }
      }
    }
    self.latest_statuses.retain(|_, report| {
      self.deferred_statuses.contains_key(&report.sequence)
        || outstanding.contains(&report.sequence)
    });
    for connector in self.status_targets() {
      let status = self.status_for_report(connector)?;
      if self.record_transition(connector, status) {
        self.defer_refresh(connector);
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
        // Preserve occurrence time and order (OCPP 1.6 section 4.9).
        self.remember_status(id, status);
        self.defer_refresh(id);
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
  fn new_status_report(&mut self, status: ConnectorStatus) -> StatusReport {
    StatusReport {
      sequence: self.next_status_order(),
      timestamp: now_timestamp(),
      status,
    }
  }

  /// Updates replay history only on a change visible to the CSMS.
  fn record_transition(
    &mut self,
    connector: u16,
    status: ConnectorStatus,
  ) -> bool {
    let protocol = self.config.protocol;
    if let Some(previous) = self.latest_statuses.get(&connector)
      && previous.status.wire_status(protocol) == status.wire_status(protocol)
    {
      return false;
    }
    if protocol == OcppVersion::V2_0_1 && self.disconnected_at.is_some() {
      // B04.FR.02 includes a connector that changes while offline and
      // later returns to its previously acknowledged wire status.
      self.reported_statuses.remove(&connector);
    }
    let report = self.new_status_report(status);
    // Supersede the old refresh even if a later reversal restores its value.
    if let Some(previous) = self.latest_statuses.insert(connector, report)
      && self
        .deferred_statuses
        .get(&previous.sequence)
        .is_some_and(|work| work.source == StatusSource::Refresh)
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
      report: self.new_status_report(status),
      source: StatusSource::Snapshot,
      origin: self.operation_origin(),
    }
  }

  /// Uses the current transition for a boot or offline refresh.
  fn defer_refresh(&mut self, connector: u16) {
    self.retain_status(self.captured_status(connector, StatusSource::Refresh));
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
            PendingContext::StatusNotification { sequence, .. } => {
              Some((index, sequence))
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
    let (sequence, work) =
      self.deferred_statuses.pop_first().expect("waiting status");
    QueuedCall {
      action: OutgoingAction::StatusNotification.as_str().into(),
      operation: None,
      operation_id: work.origin,
      triggered_by_csms: false,
      payload: self.status_payload(work.connector, &work.report),
      context: PendingContext::StatusNotification {
        connector: work.connector,
        status: work.report.status,
        sequence,
        source: work.source,
      },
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

  /// Preserves occurrence order across admitted and deferred reports.
  pub(in crate::simulator) fn take_next_call(&mut self) -> Option<QueuedCall> {
    let index = self.next_call_index()?;
    // With a full queue, send the earlier change directly. The later
    // call keeps its slot and receipt until its own write begins.
    if let PendingContext::StatusNotification { sequence, .. } =
      self.queue[index].context
      && self
        .deferred_statuses
        .keys()
        .next()
        .is_some_and(|&first| first < sequence)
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
