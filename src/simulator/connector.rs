//! Separates a connector's physical phase from the conditions reported over it.

use super::TransactionTriggerReason;
use super::types::{
  Authorization, StopState, StoredChargingProfile, TransactionSample,
  TransactionState,
};
use crate::metering::MeterReadings;
use crate::{ConnectorStatus, ErrorKind, OcppVersion, OperationError};

/// Describes the phase before applying fault, authorization and stop
/// indications.
///
/// See [`crate::Connector::status`] for the effective state.
/// Ending a transaction moves an in-use connector to `Finishing`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectorPhase {
  /// The connector is free of a vehicle.
  #[default]
  Available,
  /// A vehicle or driver is preparing for a session.
  Preparing,
  /// The connector is in use without a more specific charging phase.
  Occupied,
  /// The underlying session is in the charging phase.
  Charging,
  /// The station has suspended energy delivery.
  SuspendedEvse,
  /// The vehicle has paused energy intake.
  SuspendedEv,
  /// The session has ended but the connector is still in use.
  Finishing,
}

impl ConnectorPhase {
  /// Reports whether ending a session leaves the connector occupied.
  fn in_use(self) -> bool {
    matches!(
      self,
      Self::Charging | Self::Occupied | Self::SuspendedEvse | Self::SuspendedEv
    )
  }

  /// Returns the local status when no other condition takes precedence.
  fn status(self) -> ConnectorStatus {
    match self {
      Self::Available => ConnectorStatus::Available,
      Self::Preparing => ConnectorStatus::Preparing,
      Self::Occupied => ConnectorStatus::Occupied,
      Self::Charging => ConnectorStatus::Charging,
      Self::SuspendedEvse => ConnectorStatus::SuspendedEvse,
      Self::SuspendedEv => ConnectorStatus::SuspendedEv,
      Self::Finishing => ConnectorStatus::Finishing,
    }
  }
}

/// Describes a local service condition independent of CSMS availability.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectorCondition {
  /// No local service condition prevents use.
  #[default]
  Normal,
  /// An operator has taken the connector out of service until local repair.
  Unavailable,
  /// A fault prevents energy delivery until the operator clears it.
  Faulted,
}

/// Identifies what the operator intends to change.
#[derive(Debug, Clone, Copy)]
pub(crate) enum ConnectorChange {
  /// Sets the local phase, condition or simulated reservation.
  Status(ConnectorStatus),
  /// Changes only the underlying phase.
  Phase(ConnectorPhase),
  /// Changes only the local service condition.
  Condition(ConnectorCondition),
}

/// Describes administrative availability without implying occupancy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum OperationalStatus {
  /// Charging is permitted subject to other conditions.
  #[default]
  Operative,
  /// The CSMS has taken this target out of service.
  Inoperative,
}

/// Identifies which restrictions a request can change on one connector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AvailabilityScope {
  /// OCPP 1.6 addresses the physical connector as a whole.
  All,
  /// OCPP 2.x station-wide availability.
  Station,
  /// OCPP 2.x availability of the EVSE containing the connector.
  Evse,
  /// OCPP 2.x availability of the connector itself.
  Connector,
}

/// Tracks the present and deferred decision at one administrative scope.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct Availability {
  /// Administrative state currently in effect.
  current: OperationalStatus,
  /// Administrative state to apply when the connector is released.
  pending: Option<OperationalStatus>,
}

impl Availability {
  /// Reports whether this scope currently prevents service.
  fn inoperative(self) -> bool {
    self.current == OperationalStatus::Inoperative
  }

  /// Records the CSMS decision for this target.
  pub(super) fn request(&mut self, target: OperationalStatus, defer: bool) {
    // A fault can make a retry match the visible state. Keep the
    // original schedule until the transaction ends or the CSMS cancels it.
    if self.pending == Some(target) {
      return;
    }
    if defer {
      self.pending = (target != self.current).then_some(target);
      return;
    }
    self.pending = None;
    self.current = target;
  }

  /// Reports whether a transaction is holding up an administrative change.
  pub(super) fn has_pending(self) -> bool {
    self.pending.is_some()
  }

  /// Applies a pending change once and reports whether one was present.
  pub(super) fn complete(&mut self) -> bool {
    let Some(target) = self.pending.take() else {
      return false;
    };
    self.current = target;
    true
  }
}

/// Keeps local conditions independent of administrative availability.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct Service {
  /// Local condition that takes precedence over administrative availability.
  pub(super) condition: ConnectorCondition,
  /// The CSMS decision for this controller or physical connector.
  pub(super) admin: Availability,
}

impl Service {
  /// Returns a service restriction, if any.
  fn restriction(self) -> Option<ConnectorStatus> {
    match self.condition {
      ConnectorCondition::Faulted => Some(ConnectorStatus::Faulted),
      ConnectorCondition::Unavailable => Some(ConnectorStatus::Unavailable),
      ConnectorCondition::Normal if self.admin.inoperative() => {
        Some(ConnectorStatus::Unavailable)
      }
      ConnectorCondition::Normal => None,
    }
  }

  /// Returns the controller status, which has no charging phase.
  pub(super) fn status(self) -> ConnectorStatus {
    self.restriction().unwrap_or(ConnectorStatus::Available)
  }

  /// Applies the local condition implied by a status command.
  pub(super) fn set_local_status(&mut self, status: ConnectorStatus) {
    self.condition = match status {
      ConnectorStatus::Faulted => ConnectorCondition::Faulted,
      ConnectorStatus::Unavailable => ConnectorCondition::Unavailable,
      _ => ConnectorCondition::Normal,
    };
  }
}

/// Distinguishes a simulated reserved status from an actual CSMS booking.
#[derive(Debug, Clone, Copy)]
enum Reservation {
  /// An operator requested a reserved status without a reservation ID.
  Local,
  /// The CSMS owns this reservation until cancellation or service loss.
  Remote(i64),
}

/// Owns the independent facts from which connector status is derived.
#[derive(Debug, Default)]
pub(super) struct ConnectorState {
  /// Physical phase to reveal when a temporary restriction ends.
  phase: ConnectorPhase,
  /// Physical phase hidden by a start or a subsequent charging limit.
  rollback_phase: Option<ConnectorPhase>,
  /// Local and administrative service restrictions.
  service: Service,
  /// Station request as applied here, possibly waiting for this session.
  station: Availability,
  /// Independent decision for the EVSE containing this connector.
  evse: Availability,
  /// Reservation held on this connector, if any.
  reservation: Option<Reservation>,
  /// Latest readings, including the persistent energy register.
  pub(super) meter_values: MeterReadings,
  /// Current session, including starts and stops awaiting a reply.
  pub(super) transaction: Option<TransactionState>,
}

impl ConnectorState {
  /// Inherits the station request when a new EVSE is added.
  pub(super) fn new(station: OperationalStatus) -> Self {
    Self {
      station: Availability {
        current: station,
        pending: None,
      },
      ..Self::default()
    }
  }

  /// Returns the underlying phase before applying reporting rules.
  pub(super) fn phase(&self) -> ConnectorPhase {
    self.phase
  }

  /// Returns the local service condition before applying CSMS restrictions.
  pub(super) fn condition(&self) -> ConnectorCondition {
    self.service.condition
  }

  /// An occupied connector can owe an outage before its next session.
  pub(super) fn outage_scheduled(&self) -> bool {
    [self.station, self.evse, self.service.admin]
      .iter()
      .any(|scope| scope.pending == Some(OperationalStatus::Inoperative))
  }

  /// A station request may have deferred recovery of an idle sibling.
  /// In 1.6 a local outage or the forbidden Unavailable -> Finishing
  /// transition can still prevent that recovery.
  pub(super) fn idle_recovery_ready(&self, protocol: OcppVersion) -> bool {
    self.transaction.is_none()
      && (protocol != OcppVersion::V1_6
        || (self.condition() == ConnectorCondition::Normal
          && self.phase != ConnectorPhase::Finishing))
      && [self.station, self.evse, self.service.admin]
        .iter()
        .any(|scope| scope.pending == Some(OperationalStatus::Operative))
  }

  /// Releases only the recovery decision. A scheduled outage can still
  /// require the vehicle to leave before another session may begin.
  pub(super) fn resume_idle_service(&mut self, protocol: OcppVersion) {
    if self.idle_recovery_ready(protocol) {
      for scope in self.scopes() {
        if scope.pending == Some(OperationalStatus::Operative) {
          scope.complete();
        }
      }
    }
  }

  /// Reports the state of the addressed target before a request.
  /// Independent parent and child restrictions affect the final report,
  /// but cannot turn a differing G03 request into a matching one.
  pub(super) fn inoperative_at(&self, scope: AvailabilityScope) -> bool {
    match scope {
      AvailabilityScope::All | AvailabilityScope::Station => {
        self.status().out_of_service()
      }
      AvailabilityScope::Evse => {
        self.condition() != ConnectorCondition::Normal
          || self.evse.inoperative()
      }
      AvailabilityScope::Connector => self.service.restriction().is_some(),
    }
  }

  /// Computes the single local status used by snapshots and OCPP reports.
  pub(super) fn status(&self) -> ConnectorStatus {
    if let Some(status) = self.effective_restriction(self.service) {
      return status;
    }
    // A plug-in alone cannot consume a reservation (2.x G01.FR.09).
    if self.reservation.is_some() {
      return ConnectorStatus::Reserved;
    }
    self.transaction_phase().status()
  }

  /// Returns the OCPP 2.x charging state of the active transaction.
  pub(super) fn charging_state(&self) -> &'static str {
    self.charging_state_for(self.phase, self.service)
  }

  /// Evaluates the current or proposed local inputs against the same session.
  fn charging_state_for(
    &self,
    phase: ConnectorPhase,
    service: Service,
  ) -> &'static str {
    use ConnectorPhase as Phase;

    // Idle depends on the physical connection, even when an outage
    // hides the unplug in the connector status.
    // A pending stop overlays Finishing on the connector display. Events
    // that would survive a rollback still sample the underlying phase.
    let denied = phase.in_use()
      && self
        .transaction
        .as_ref()
        .is_some_and(|tx| tx.authorization == Authorization::Denied);
    match phase {
      Phase::Available => "Idle",
      _ if denied || self.effective_restriction(service).is_some() => {
        "SuspendedEVSE"
      }
      Phase::Charging | Phase::Occupied => "Charging",
      Phase::Preparing | Phase::Finishing => "EVConnected",
      Phase::SuspendedEv => "SuspendedEV",
      Phase::SuspendedEvse => "SuspendedEVSE",
    }
  }

  /// Captures the state and meter readings at a single transaction event.
  pub(super) fn transaction_sample(
    &self,
    protocol: OcppVersion,
  ) -> TransactionSample {
    TransactionSample {
      timestamp: super::now_timestamp(),
      charging_state: self.charging_state(),
      readings: self.meter_values.for_protocol(protocol),
    }
  }

  /// Identifies the transaction and cause of a change after applying it.
  pub(super) fn charging_change_target(
    &self,
    previous_status: ConnectorStatus,
  ) -> Option<(&TransactionState, TransactionTriggerReason)> {
    self.charging_change_for(previous_status, self.phase, self.service)
  }

  /// Checks admission without copying the transaction or its samples.
  pub(super) fn operator_changes_charging(
    &self,
    previous_status: ConnectorStatus,
    change: ConnectorChange,
  ) -> bool {
    let (phase, service) = self.local_state_after(change);
    self
      .charging_change_for(previous_status, phase, service)
      .is_some()
  }

  /// Uses the same occurrence test for admission and capture. A fault
  /// has its own trigger even if the EVSE was already suspended (E02.FR.17).
  fn charging_change_for(
    &self,
    previous_status: ConnectorStatus,
    phase: ConnectorPhase,
    service: Service,
  ) -> Option<(&TransactionState, TransactionTriggerReason)> {
    let tx = self.transaction.as_ref()?;
    if !tx.started_online {
      return None;
    }
    let previous = match tx.stop {
      StopState::Idle => tx.latest_charging_state?,
      StopState::Pending => tx
        .provisional_changes
        .last()
        .map(|change| change.sample.charging_state)
        .or(tx.latest_charging_state)?,
      StopState::Queued | StopState::Uncertain => return None,
    };
    let current = self.charging_state_for(phase, service);
    let fault = service.condition == ConnectorCondition::Faulted
      && previous_status != ConnectorStatus::Faulted;
    let reason = match (previous, current) {
      _ if fault => TransactionTriggerReason::AbnormalCondition,
      _ if previous == current => return None,
      (_, "Idle") => TransactionTriggerReason::EvCommunicationLost,
      ("Idle", _) => TransactionTriggerReason::CablePluggedIn,
      _ => TransactionTriggerReason::ChargingStateChanged,
    };
    Some((tx, reason))
  }

  /// Returns the service restriction in effect across all three scopes.
  fn effective_restriction(&self, service: Service) -> Option<ConnectorStatus> {
    service.restriction().or(
      (self.station.inoperative() || self.evse.inoperative())
        .then_some(ConnectorStatus::Unavailable),
    )
  }

  /// Applies transaction progress to the underlying physical phase.
  pub(super) fn transaction_phase(&self) -> ConnectorPhase {
    // Authorization and stop delivery only affect a vehicle still in use.
    // A release does not settle the transaction, but it does end occupancy.
    if self.phase.in_use()
      && let Some(tx) = &self.transaction
    {
      // While the stop is pending, retain Finishing. A failed attempt
      // must reveal any suspension instead of resuming charging.
      if tx.stop == StopState::Pending {
        return ConnectorPhase::Finishing;
      }
      if tx.authorization == Authorization::Denied
        || self.phase == ConnectorPhase::SuspendedEvse
      {
        return ConnectorPhase::SuspendedEvse;
      }
      if tx.stop == StopState::Uncertain {
        return ConnectorPhase::Finishing;
      }
    }
    self.phase
  }

  /// Returns the reservation ID used by the CSMS.
  pub(super) fn reservation_id(&self) -> Option<i64> {
    match self.reservation {
      Some(Reservation::Remote(id)) => Some(id),
      _ => None,
    }
  }

  /// Assigns a reservation to a connector already checked for admission.
  pub(super) fn reserve(&mut self, id: i64) {
    debug_assert_eq!(self.status(), ConnectorStatus::Available);
    self.reservation = Some(Reservation::Remote(id));
  }

  /// Removes the reservation and reports whether the visible status changed.
  pub(super) fn release_reservation(&mut self) -> bool {
    let previous = self.status();
    self.reservation = None;
    self.status() != previous
  }

  /// Applies a CSMS request without clearing other OCPP 2.x scopes.
  pub(super) fn request_availability(
    &mut self,
    scope: AvailabilityScope,
    target: OperationalStatus,
    defer: bool,
  ) {
    match scope {
      AvailabilityScope::Station => self.station.request(target, defer),
      AvailabilityScope::Evse => self.evse.request(target, defer),
      AvailabilityScope::Connector => self.service.admin.request(target, defer),
      AvailabilityScope::All => {
        // A 1.6 restoration addresses the whole physical connector.
        // Reaffirm an inherited outage at its original scope so a retry
        // across protocol switches cannot erase or duplicate a schedule.
        let mut inherited = false;
        for state in self.scopes() {
          if state.inoperative() || state.has_pending() {
            state.request(target, defer);
            inherited = true;
          }
        }
        if !inherited {
          self.service.admin.request(target, defer);
        }
      }
    }
  }

  /// Visits every administrative scope that can restrict this connector.
  fn scopes(&mut self) -> [&mut Availability; 3] {
    [&mut self.station, &mut self.evse, &mut self.service.admin]
  }

  /// Ends a reservation when this physical connector loses service.
  pub(super) fn release_if_out_of_service(&mut self) {
    if self.status().out_of_service() {
      self.reservation = None;
    }
  }

  /// Checks the requested phase before reserving report capacity.
  pub(super) fn validate_change(
    &self,
    change: ConnectorChange,
  ) -> Result<(), OperationError> {
    let status = match change {
      ConnectorChange::Status(status) => status,
      ConnectorChange::Phase(phase) => phase.status(),
      ConnectorChange::Condition(_) => return Ok(()),
    };
    if matches!(
      status,
      ConnectorStatus::Charging | ConnectorStatus::Occupied
    ) && self
      .transaction
      .as_ref()
      .is_some_and(|tx| tx.authorization == Authorization::Denied)
    {
      return Err(OperationError::new(
        ErrorKind::Unavailable,
        "Cannot resume charging on a deauthorized transaction.",
      ));
    }
    Ok(())
  }

  /// Resolves the phase and service condition before committing an input.
  fn local_state_after(
    &self,
    change: ConnectorChange,
  ) -> (ConnectorPhase, Service) {
    use ConnectorStatus as S;

    let mut service = self.service;
    match change {
      ConnectorChange::Condition(condition) => {
        service.condition = condition;
        (self.phase, service)
      }
      ConnectorChange::Phase(phase) => (phase, service),
      ConnectorChange::Status(status) => {
        let phase = match status {
          S::Faulted | S::Unavailable | S::Reserved => self.phase,
          S::Available => ConnectorPhase::Available,
          S::Preparing => ConnectorPhase::Preparing,
          S::Occupied => ConnectorPhase::Occupied,
          S::Charging => ConnectorPhase::Charging,
          S::SuspendedEvse => ConnectorPhase::SuspendedEvse,
          S::SuspendedEv => ConnectorPhase::SuspendedEv,
          S::Finishing => ConnectorPhase::Finishing,
        };
        service.set_local_status(status);
        (phase, service)
      }
    }
  }

  /// Applies a validated operator change without changing unrelated state.
  pub(super) fn operate(
    &mut self,
    change: ConnectorChange,
    protocol: OcppVersion,
  ) {
    let previous = self.phase;
    (self.phase, self.service) = self.local_state_after(change);
    if let ConnectorChange::Status(status) = change
      && self.reservation_id().is_none()
    {
      self.reservation =
        (status == ConnectorStatus::Reserved).then_some(Reservation::Local);
    }
    // Only a genuine physical input replaces the start's rollback point.
    // A stop still overlays an in-use phase until a physical release or
    // explicit Finishing. Later faults and reversals cannot change which
    // indication that first independent input established.
    if previous != self.phase {
      self.rollback_phase = None;
      if let Some(tx) = &mut self.transaction {
        let wire = self.phase.status().wire_status(protocol);
        if let Some(start) = &mut tx.start_status {
          start.replaced_by.get_or_insert(wire);
        }
        if !self.phase.in_use()
          && let Some(stop) = &mut tx.stop_status
        {
          stop.replaced_by.get_or_insert(wire);
        }
      }
    }
    // Unplugging can settle an outage, even before Ended is confirmed
    // in 2.x (G01.FR.05). Reopening also depends on the scheduler.
    if previous != ConnectorPhase::Available
      && self.phase == ConnectorPhase::Available
      && (self.transaction.is_none() || protocol != OcppVersion::V1_6)
    {
      for scope in self.scopes() {
        if scope.pending == Some(OperationalStatus::Inoperative) {
          scope.complete();
        }
      }
    }
  }

  /// Preserves the last physical input across transaction-driven changes.
  fn set_charging_phase(&mut self, phase: ConnectorPhase) {
    self.rollback_phase.get_or_insert(self.phase);
    self.phase = phase;
  }

  /// Begins a session without discarding the phase to restore on failure.
  pub(super) fn start(&mut self, tx: TransactionState, phase: ConnectorPhase) {
    debug_assert!(self.transaction.is_none() && phase.in_use());
    self.meter_values.begin_transaction();
    self.set_charging_phase(phase);
    self.transaction = Some(tx);
  }

  /// Marks delivery pending without changing the physical phase.
  pub(super) fn begin_stop(&mut self) {
    if let Some(tx) = &mut self.transaction
      && matches!(tx.stop, StopState::Idle | StopState::Queued)
    {
      tx.stop = StopState::Pending;
    }
  }

  /// Keeps an earlier uncertain outcome across unsuccessful retries.
  pub(super) fn fail_stop(&mut self, outcome: StopState) {
    if let Some(tx) = &mut self.transaction
      && matches!(tx.stop, StopState::Pending | StopState::Queued)
    {
      tx.stop = outcome;
      tx.end_sample = None;
    }
  }

  /// Finalizes a stop or rolls back a failed start underneath any outage.
  pub(super) fn end(&mut self, outcome: TransactionEnd) -> bool {
    self.transaction = None;
    let previous = self.rollback_phase.take();
    match outcome {
      TransactionEnd::CanceledStart => {
        self.phase = previous.unwrap_or(self.phase);
      }
      TransactionEnd::Stopped if self.phase.in_use() => {
        self.phase = ConnectorPhase::Finishing;
      }
      TransactionEnd::Stopped => {}
      TransactionEnd::Disconnected => self.phase = ConnectorPhase::Available,
    }
    self.meter_values.clear_transaction_readings();
    let mut scheduled = false;
    for scope in self.scopes() {
      scheduled |= scope.complete();
    }
    self.release_if_out_of_service();
    scheduled
  }

  /// Restricts profiles to transfers controlled by the station.
  fn limit_changes_phase(&self, phase: ConnectorPhase) -> bool {
    self.phase != phase
      && matches!(
        self.phase,
        ConnectorPhase::Charging
          | ConnectorPhase::Occupied
          | ConnectorPhase::SuspendedEvse
      )
      && self.transaction.as_ref().is_some_and(|tx| {
        tx.stop != StopState::Uncertain
          && tx.authorization != Authorization::Denied
      })
  }

  /// Predicts a charging report before installing a limit or resizing.
  pub(super) fn limit_changes_charging(&self, phase: ConnectorPhase) -> bool {
    self.limit_changes_phase(phase)
      && self
        .charging_change_for(self.status(), phase, self.service)
        .is_some()
  }

  /// Applies a profile only to transfers controlled by the station.
  pub(super) fn apply_limit(&mut self, phase: ConnectorPhase) -> bool {
    if !self.limit_changes_phase(phase) {
      return false;
    }
    // A profile cannot establish the start. A change on the wire does
    // end that occurrence, unlike a 2.x change within Occupied.
    if let Some(tx) = &mut self.transaction
      && let Some(start) = &mut tx.start_status
    {
      let wire = phase.status().wire_status(tx.start_protocol);
      if self.phase.status().wire_status(tx.start_protocol) != wire {
        start.replaced_by.get_or_insert(wire);
      }
    }
    self.set_charging_phase(phase);
    true
  }

  /// Returns the current session's override, if any.
  pub(super) fn transaction_profile(&self) -> Option<&StoredChargingProfile> {
    self
      .transaction
      .as_ref()
      .and_then(|tx| tx.charging_profile.as_ref())
  }
}

/// Identifies why a session is leaving the connector.
#[derive(Debug, Clone, Copy)]
pub(super) enum TransactionEnd {
  /// The start was rejected or discarded before transmission.
  CanceledStart,
  /// The session has ended locally or received a stop acknowledgement.
  Stopped,
  /// A local stop also established that the vehicle is absent.
  Disconnected,
}
