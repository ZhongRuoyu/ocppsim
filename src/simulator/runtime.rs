//! Owns the simulator task and admits commands from shared handles.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::JoinHandle;

use super::connector::{ConnectorChange, ConnectorCondition, ConnectorPhase};
use super::events::Publisher;
use super::operation::Submission;
use super::{Command, Diagnostic, EngineMessage, PasswordPolicy};
use crate::{
  ConfigurationKey, ConnectorStatus, DataTransferOperation, ErrorKind, Events,
  Measurand, MeterUpdate, Observations, Operation, OperationError, OperationId,
  SimulatorSettings, StartTransactionOperation, StopReason,
};

/// Owns one simulated charge point on the caller's Tokio runtime.
///
/// Each instance has its own settings, connectors, transactions, and events.
/// Keep the owner alive while issuing commands through a [`SimulatorHandle`].
/// Dropping the owner requests task cancellation.
/// Await [`shutdown`](Self::shutdown) to join the task.
pub struct Simulator {
  /// Engine task joined on shutdown and aborted if the owner is dropped.
  task: JoinHandle<()>,
  /// Source of command handles for this instance.
  handle: SimulatorHandle,
}

impl Simulator {
  /// Starts a disconnected simulator on the current Tokio runtime.
  ///
  /// The initial snapshot contains every configured connector.
  /// The returned receiver observes changes starting with the first command
  /// or connection attempt.
  /// Use [`SimulatorHandle::connect`] for the configured target, or
  /// [`SimulatorHandle::connect_with`] to supply one.
  /// Enable Tokio's I/O and time drivers.
  ///
  /// For `wss://`, the simulator uses the host's installed rustls 0.23
  /// provider or falls back to AWS-LC with the default `tls-aws-lc-rs`
  /// feature.
  /// Without either, connecting fails with [`ErrorKind::InvalidInput`].
  ///
  /// # Errors
  ///
  /// Returns [`ErrorKind::Unavailable`] outside a Tokio runtime.
  pub fn start(
    settings: SimulatorSettings,
  ) -> Result<(Self, Events), OperationError> {
    // A closed diagnostic receiver skips interactive output for this caller.
    let (diagnostics, _) = mpsc::unbounded_channel();
    Self::start_with_diagnostics(settings, diagnostics)
  }

  /// Starts with the ordered diagnostics used by the interactive terminal.
  pub(crate) fn start_with_diagnostics(
    settings: SimulatorSettings,
    diagnostics: mpsc::UnboundedSender<Diagnostic>,
  ) -> Result<(Self, Events), OperationError> {
    tokio::runtime::Handle::try_current().map_err(|_| {
      OperationError::new(
        ErrorKind::Unavailable,
        "A Tokio runtime is required.",
      )
    })?;
    let config = settings.into_config();
    let (publisher, observations, events) = Publisher::new(config.protocol);
    let (interrupt_write, interrupted) = watch::channel(None);
    let (commands, task) =
      super::spawn(config, diagnostics, Some(publisher), interrupted);
    let handle = SimulatorHandle::new(commands, interrupt_write, observations);
    Ok((Self { task, handle }, events))
  }

  /// Returns a handle that can be cloned to share control of this instance.
  #[must_use]
  pub fn handle(&self) -> &SimulatorHandle {
    &self.handle
  }

  /// Stops the simulator, joins its task, and closes the event stream.
  ///
  /// The task gets one second to shut down before cancellation.
  /// Outstanding receipts resolve even if no event receiver is being polled.
  /// Shutdown discards unsent calls.
  /// Even with an empty queue, [`crate::Snapshot::deferred_statuses`] and
  /// [`crate::Snapshot::retained_calls`] can indicate work awaiting delivery.
  /// Cloned handles can still read the final snapshot.
  ///
  /// # Errors
  ///
  /// Returns [`ErrorKind::Unavailable`] if the task panicked.
  pub async fn shutdown(mut self) -> Result<(), OperationError> {
    let _ = self.handle.commands.send(EngineMessage::Shutdown);
    // Keep the join handle in the owner so dropping this future also aborts.
    join_shutdown(&mut self.task).await
  }
}

/// Submission IDs and outstanding command limits shared by all handles.
struct Submissions {
  /// Next per-instance operation sequence.
  next: AtomicU64,
  /// Permits held by outstanding ordinary commands.
  slots: Arc<Semaphore>,
  /// Orders connect and disconnect submissions across cloned handles.
  connection_commands: Mutex<DisconnectAdmission>,
}

/// Tracks the reserved disconnect capacity across connection attempts.
struct DisconnectAdmission {
  /// Permit reserved for a disconnect even when ordinary slots are full.
  slot: Arc<Semaphore>,
  /// Whether a new connect was queued after the last admitted disconnect.
  connect_since_disconnect: bool,
}

impl DisconnectAdmission {
  /// Reserves a fresh terminal disconnect after an intervening connect.
  fn reserve(
    &mut self,
    interactive: bool,
  ) -> Result<OwnedSemaphorePermit, OperationError> {
    if interactive
      && self.connect_since_disconnect
      && self.slot.available_permits() == 0
    {
      // The previous receipt keeps its own permit. Its completion must not
      // release the slot for the disconnect following the intervening connect.
      self.slot = Arc::new(Semaphore::new(1));
    }
    let permit = self
      .slot
      .clone()
      .try_acquire_owned()
      .map_err(|_| queue_full())?;
    self.connect_since_disconnect = false;
    Ok(permit)
  }
}

/// A cloneable handle for observations and commands on one simulator.
///
/// Commands submit synchronously.
/// An immediate [`ErrorKind::Unavailable`] means the runtime closed.
/// [`ErrorKind::QueueFull`] means the submission limit was reached.
/// All clones share capacity for 256 outstanding commands plus one reserved
/// disconnect.
/// Slots become available at completion.
///
/// Most commands return an [`Operation`] on successful submission.
/// Await [`Operation::wait`] for validation and, for OCPP commands, the
/// central system's response.
/// Transaction starts return a [`StartTransactionOperation`] with the
/// transaction's identity.
/// Vendor transfers return a [`DataTransferOperation`] with private reply data.
/// An operation that requires an outbound queue slot reports
/// [`ErrorKind::QueueFull`] on the receipt if no slot is available.
/// Connected status changes, transaction commands and repeat boots can
/// also report this error when the status backlog prevents admission.
/// This includes work that would repeatedly delay a live status request
/// for the same connector, or a repeat boot that would block its delivery.
///
/// Physical connectors use one-based IDs from the [snapshot][crate::Snapshot].
/// [`set_connector_status`](Self::set_connector_status) also accepts zero for
/// the OCPP 1.6 main controller.
/// Read configuration and meter values through [`Observations::snapshot`].
#[derive(Clone)]
pub struct SimulatorHandle {
  /// Sends commands and lifecycle requests to the engine task.
  commands: mpsc::UnboundedSender<EngineMessage>,
  /// Signals a disconnect by ID so a blocked write can wake promptly.
  interrupt_write: watch::Sender<Option<OperationId>>,
  /// Shared access to snapshots and event subscriptions.
  observations: Observations,
  /// Shared allocator and capacity limits for this instance.
  submissions: Arc<Submissions>,
}

impl SimulatorHandle {
  /// Attaches the command and interrupt channels to one instance.
  pub(super) fn new(
    commands: mpsc::UnboundedSender<EngineMessage>,
    interrupt_write: watch::Sender<Option<OperationId>>,
    observations: Observations,
  ) -> Self {
    Self {
      commands,
      interrupt_write,
      observations,
      submissions: Arc::new(Submissions {
        next: AtomicU64::new(1),
        slots: Arc::new(Semaphore::new(256)),
        connection_commands: Mutex::new(DisconnectAdmission {
          slot: Arc::new(Semaphore::new(1)),
          connect_since_disconnect: false,
        }),
      }),
    }
  }

  /// Returns access to the latest snapshot and new event subscriptions.
  #[must_use]
  pub fn observations(&self) -> &Observations {
    &self.observations
  }

  /// Opens the configured connection and negotiates the OCPP subprotocol.
  ///
  /// A successful handshake yields [`Local`](crate::OperationOutcome::Local).
  /// Check [`Snapshot::registration`](crate::Snapshot::registration) or watch
  /// [`EventKind::RegistrationChanged`](crate::EventKind::RegistrationChanged)
  /// when a workflow requires accepted boot registration.
  ///
  /// # Errors
  ///
  /// The receipt reports a missing target, an existing connection or attempt,
  /// handshake failure, cancellation, or a connection timeout.
  /// Invalid local TLS files produce [`ErrorKind::InvalidInput`]. Network
  /// failures and HTTP refusals produce [`ErrorKind::Unavailable`].
  pub fn connect(&self) -> Result<Operation, OperationError> {
    self.submit(Command::Connect(None))
  }

  /// Applies new settings while disconnected, then connects to their target.
  ///
  /// The settings take effect before the handshake and persist if it fails.
  /// On failure, [`OperationError::was_applied`] reports whether the new
  /// settings took effect.
  /// Reducing the connector count requires every removed connector to be idle.
  /// An active transaction on a removed connector rejects the operation before
  /// any settings change, including when reconnecting to the same target.
  /// The same protection applies until queued OCPP 2.x events from
  /// a locally completed transaction have been submitted.
  /// Reconnecting to the same target must preserve unsent releases
  /// and leave room for cancellations on the remaining connectors.
  /// An incompatible change fails with [`ErrorKind::Unavailable`].
  /// When the status backlog is full, resizing an OCPP 2.x station
  /// fails with [`ErrorKind::QueueFull`] before settings change if the
  /// new charging limits would generate a charging state report.
  /// A transaction reported to the CSMS must keep its charge point ID,
  /// protocol and effective URL. During an OCPP 1.6 security upgrade, both
  /// the configured URL and the last successfully negotiated URL are valid
  /// until the next successful handshake.
  /// A target change fails with [`ErrorKind::Unavailable`] before applying
  /// settings, including when a transaction request's delivery is uncertain.
  /// Switching protocols discards keys outside the new protocol's scope.
  /// If a retained local or CSMS override is invalid for the new protocol,
  /// the operation fails with [`ErrorKind::InvalidInput`] before any change.
  /// The new settings can explicitly replace the incompatible value.
  /// Switching from OCPP 1.6 to 2.x also requires retained reservation IDs,
  /// the local list version, charging profile IDs and stack levels to fit in
  /// signed 32-bit integers.
  /// Strict OCPP 2.1 requires nonnegative retained reservation IDs, even
  /// when only the strictness setting changes.
  /// An incompatible value produces the same error.
  /// Completion has the same meaning as [`connect`](Self::connect).
  ///
  /// # Errors
  ///
  /// Returns [`ErrorKind::InvalidInput`] immediately if the settings omit
  /// the target.
  /// A connected or connecting instance rejects the operation.
  pub fn connect_with(
    &self,
    settings: SimulatorSettings,
  ) -> Result<Operation, OperationError> {
    self.submit(Command::Connect(Some(settings.try_into()?)))
  }

  /// Closes the current connection or cancels its handshake.
  /// If a WebSocket write is stalled, the runtime interrupts it and drops
  /// the transport because the write may have partially reached the peer.
  /// An already disconnected instance completes locally.
  /// On disconnect, the runtime interrupts outstanding OCPP requests and
  /// publishes the disconnected state before completing the receipt.
  ///
  /// # Errors
  ///
  /// Returns [`ErrorKind::QueueFull`] if a disconnect is outstanding.
  /// Other commands can occupy all their slots without blocking disconnect.
  pub fn disconnect(&self) -> Result<Operation, OperationError> {
    self.submit_disconnect(false)
  }

  /// Sends a `BootNotification` on the current connection.
  ///
  /// Acknowledgement means the central system accepted registration for this
  /// attempt.
  /// Observe subsequent status notifications and automatic retries through
  /// [`Events`].
  ///
  /// # Errors
  ///
  /// The receipt reports [`ErrorKind::Unavailable`] when disconnected or
  /// while a boot is outstanding or its retry interval is active.
  /// A pending or rejected registration produces [`ErrorKind::Rejected`].
  pub fn boot(&self) -> Result<Operation, OperationError> {
    self.submit(Command::Boot)
  }

  /// Requests one `Heartbeat`.
  /// The receipt covers its response.
  /// Periodic heartbeats have independent outcomes.
  ///
  /// # Errors
  ///
  /// The receipt reports [`ErrorKind::Unavailable`] until connected and
  /// registered.
  pub fn heartbeat(&self) -> Result<Operation, OperationError> {
    self.submit(Command::Heartbeat)
  }

  /// Starts or changes the local heartbeat timer, including while offline.
  /// Ticks send heartbeats when connected, registered, and idle.
  ///
  /// # Errors
  ///
  /// The receipt reports [`ErrorKind::InvalidInput`] unless `seconds` is
  /// between 1 and 2,147,483,647 inclusive.
  pub fn start_heartbeat(
    &self,
    seconds: u64,
  ) -> Result<Operation, OperationError> {
    self.submit(Command::StartHeartbeat { seconds })
  }

  /// Pauses the local heartbeat timer, including when it is already stopped.
  /// Queued and in-flight heartbeats may still complete.
  ///
  /// # Errors
  ///
  /// Returns [`ErrorKind::Unavailable`] or [`ErrorKind::QueueFull`] if the
  /// command cannot be submitted.
  pub fn stop_heartbeat(&self) -> Result<Operation, OperationError> {
    self.submit(Command::StopHeartbeat)
  }

  /// Writes a supported configuration value locally, including while offline.
  /// The receipt covers the local change.
  /// Observe any subsequent security reconnect through the event stream.
  /// Changing the security profile or password clears cached registration.
  /// During a handshake, it also restarts the connection attempt with the
  /// new settings and the original deadline, canceling any pending fallback
  /// to the previous profile.
  ///
  /// [`ConfigurationKey::AuthorizationKey`] and
  /// [`ConfigurationKey::BasicAuthPassword`] both use
  /// [`PasswordPolicy::RequireTls`].
  /// Use [`Self::set_basic_auth_password`] to specify another policy.
  ///
  /// # Errors
  ///
  /// The receipt reports unsupported keys, read-only entries, invalid values,
  /// and unmet security prerequisites.
  /// A password change fails with [`ErrorKind::Unavailable`] outside
  /// security profiles 2 and 3.
  pub fn set_configuration(
    &self,
    key: ConfigurationKey,
    value: impl Into<String>,
  ) -> Result<Operation, OperationError> {
    self.submit(Command::SetConfiguration {
      key: key.as_str().to_owned(),
      value: value.into(),
      policy: PasswordPolicy::RequireTls,
    })
  }

  /// Changes the Basic Auth password under the supplied transport policy.
  ///
  /// OCPP 1.6 takes a hexadecimal authorization key. OCPP 2.x takes text.
  /// The receipt covers the local write. Observe any subsequent reconnect
  /// through the event stream, as for [`Self::set_configuration`].
  /// Reapplying an equivalent password only updates its origin, even
  /// under profile 1.
  ///
  /// # Errors
  ///
  /// The receipt reports [`ErrorKind::InvalidInput`] for an invalid password.
  /// With [`PasswordPolicy::RequireTls`], a change fails with
  /// [`ErrorKind::Unavailable`] unless profile 2 or 3 is configured when
  /// the engine processes it. A rejected write leaves credentials intact.
  ///
  /// ```
  /// use ocppsim::{OperationError, PasswordPolicy, SimulatorHandle};
  ///
  /// async fn rotate_password(
  ///   handle: &SimulatorHandle,
  ///   password: String,
  /// ) -> Result<(), OperationError> {
  ///   let mut change =
  ///     handle.set_basic_auth_password(password, PasswordPolicy::RequireTls)?;
  ///   change.wait().await?;
  ///   Ok(())
  /// }
  /// ```
  pub fn set_basic_auth_password(
    &self,
    password: impl Into<String>,
    policy: PasswordPolicy,
  ) -> Result<Operation, OperationError> {
    self.submit(Command::SetConfiguration {
      key: ConfigurationKey::BasicAuthPassword.as_str().to_owned(),
      value: password.into(),
      policy,
    })
  }

  /// Sets the local inputs corresponding to a simulated connector status.
  ///
  /// An operative status clears the local service condition and sets the
  /// phase or simulates a reservation. A fault or outage preserves the
  /// phase and ends reservations. CSMS restrictions, real reservations
  /// and an outstanding stop can still determine the reported status.
  /// Use [`Self::set_connector_phase`] or [`Self::set_connector_condition`]
  /// to change just one of these inputs.
  ///
  /// In OCPP 1.6, zero addresses the main controller and accepts only
  /// `Available`, `Unavailable` and `Faulted`. A controller outage ends
  /// reservations on all connectors.
  ///
  /// When connected and registered, the receipt covers the effective
  /// `StatusNotification`. Otherwise it completes locally.
  /// For ongoing OCPP 2.x transactions started online, the simulator
  /// separately reports changes in charging state, including changes
  /// made while disconnected.
  /// During registration, the simulator retains admitted changes for
  /// delivery on the same connection. Idle connectors remain unavailable
  /// for new bookings until initial registration succeeds.
  ///
  /// # Errors
  ///
  /// An unknown connector or invalid controller status prevents the change.
  /// A full outbound queue prevents the change when registered. The
  /// status backlog can also prevent admission during registration or
  /// when an offline change would add a charging state report.
  /// A deauthorized transaction rejects `Charging` and `Occupied` until
  /// it ends.
  pub fn set_connector_status(
    &self,
    connector: u16,
    status: ConnectorStatus,
  ) -> Result<Operation, OperationError> {
    self.submit(Command::ChangeConnector {
      connector,
      change: ConnectorChange::Status(status),
    })
  }

  /// Sets the physical phase without clearing a fault or outage.
  ///
  /// For example, `Available` releases the cable even when the visible
  /// status remains `Faulted`. This does not start or end a transaction,
  /// authorize a driver or consume a reservation. Repeating the phase
  /// leaves start rollback and stop delivery unchanged.
  /// The receipt follows [`Self::set_connector_status`].
  ///
  /// # Errors
  ///
  /// An unknown connector or controller zero prevents the change.
  /// Admission follows [`Self::set_connector_status`].
  /// A deauthorized transaction rejects `Charging` and `Occupied`.
  pub fn set_connector_phase(
    &self,
    connector: u16,
    phase: ConnectorPhase,
  ) -> Result<Operation, OperationError> {
    self.submit(Command::ChangeConnector {
      connector,
      change: ConnectorChange::Phase(phase),
    })
  }

  /// Sets the local service condition without changing the physical phase.
  ///
  /// CSMS requests cannot clear a local fault or outage. Restoring local
  /// service with `Normal` leaves CSMS restrictions in effect.
  /// Zero addresses the OCPP 1.6 main controller. Reservation release and
  /// receipt behavior follow [`Self::set_connector_status`].
  ///
  /// # Errors
  ///
  /// An unknown connector prevents the change.
  /// Admission follows [`Self::set_connector_status`].
  pub fn set_connector_condition(
    &self,
    connector: u16,
    condition: ConnectorCondition,
  ) -> Result<Operation, OperationError> {
    self.submit(Command::ChangeConnector {
      connector,
      change: ConnectorChange::Condition(condition),
    })
  }

  /// Sets a local meter reading or applies a delta in its stored unit.
  /// Works offline and completes locally.
  /// Use [`send_meter`](Self::send_meter) to transmit the stored reading.
  ///
  /// # Errors
  ///
  /// The receipt reports an unknown connector, an unsupported measurand, or
  /// an invalid value or adjustment.
  /// A delta requires an existing reading.
  pub fn update_meter(
    &self,
    connector: u16,
    update: MeterUpdate,
  ) -> Result<Operation, OperationError> {
    self.submit(Command::UpdateMeterValue { connector, update })
  }

  /// Sends a stored reading on a registered connection.
  ///
  /// During an OCPP 2.x transaction started online this sends a
  /// `TransactionEvent` update. Other reports use `MeterValues`, including
  /// readings from a transaction started offline.
  /// An OCPP 1.6 sample taken during an online start waits for its CSMS ID
  /// unless a stop has already been queued. Samples taken during a pending
  /// or uncertain stop omit the transaction ID.
  /// The receipt covers the response to that request.
  /// Disconnecting before submission interrupts the receipt with
  /// [`crate::Delivery::NotSent`]. The simulator retains the sample for
  /// an OCPP 2.x transaction started online or an accepted remote stop and
  /// reports it when registration permits delivery again.
  /// If the transaction start rolls back, the simulator discards its
  /// unsent samples along with the start.
  /// The replay retains the originating operation ID in observations.
  /// The interrupted receipt remains final.
  ///
  /// # Errors
  ///
  /// The receipt reports a missing reading, unsupported measurand, unknown
  /// connector, or unavailable connection or registration.
  /// An outstanding OCPP 2.x end or one with an uncertain outcome returns
  /// [`ErrorKind::Unavailable`].
  pub fn send_meter(
    &self,
    connector: u16,
    measurand: Measurand,
  ) -> Result<Operation, OperationError> {
    self.submit(Command::SendMeterValue {
      connector,
      measurand,
      update: None,
    })
  }

  /// Updates a reading and submits its report in a single operation.
  /// On failure, [`OperationError::was_applied`] tells whether the reading
  /// was updated. Check [`OperationError::delivery`] before retrying.
  /// If the update took effect, [`send_meter`](Self::send_meter) reports
  /// the stored reading without applying the update again.
  ///
  /// # Errors
  ///
  /// Update errors match [`update_meter`](Self::update_meter).
  /// Transmission errors match [`send_meter`](Self::send_meter).
  pub fn send_meter_with_update(
    &self,
    connector: u16,
    update: MeterUpdate,
  ) -> Result<Operation, OperationError> {
    let measurand = match &update {
      MeterUpdate::Set(reading) => reading.measurand(),
      MeterUpdate::Adjust(measurand, _) => *measurand,
    };
    self.submit(Command::SendMeterValue {
      connector,
      measurand,
      update: Some(update),
    })
  }

  /// Sends `Authorize` to the central system on a registered connection.
  /// The receipt covers its decision for this token.
  ///
  /// # Errors
  ///
  /// The receipt reports an invalid token length, missing registration or
  /// connection, or [`ErrorKind::Rejected`] for a negative response.
  pub fn authorize(
    &self,
    id_token: impl Into<String>,
  ) -> Result<Operation, OperationError> {
    self.submit(Command::Authorize {
      id_token: id_token.into(),
    })
  }

  /// Starts a transaction on an available or preparing connector.
  /// Offline starts complete locally. An OCPP 2.x transaction started
  /// offline stays local across connections.
  /// Use [`Self::start_transaction_online`] to require a registered connection.
  /// When connected, registration must be accepted and the receipt covers
  /// `StartTransaction` (1.6) or the `Started` transaction event (2.x).
  /// The [start receipt](StartTransactionOperation::wait) retains
  /// the transaction and its assigned IDs even after it ends.
  /// The local transaction can be visible before the response arrives.
  /// Disconnecting rolls back an unwritten start unless the simulator
  /// accepted an OCPP 2.x remote start or stop for that transaction.
  /// In that case the local receipt reports [`crate::Delivery::NotSent`]
  /// and the simulator retains the original `Started` event for replay
  /// before any updates or end.
  /// Once writing begins, a disconnect leaves the remote outcome uncertain.
  /// If the start rolls back, unsent requests that depend on it complete with
  /// [`ErrorKind::Interrupted`] and
  /// [`Delivery::NotSent`](crate::Delivery::NotSent).
  ///
  /// # Errors
  ///
  /// The receipt reports an unknown, reserved, busy or otherwise ineligible
  /// connector, invalid token length, or failure of the OCPP exchange.
  pub fn start_transaction(
    &self,
    connector: u16,
    id_token: impl Into<String>,
  ) -> Result<StartTransactionOperation, OperationError> {
    self.submit_start(connector, id_token, false)
  }

  /// Starts a transaction through a registered CSMS connection.
  ///
  /// The engine checks the connection and boot registration before creating
  /// the local transaction.
  /// A successful receipt includes the transaction and the OCPP message ID
  /// of the acknowledged start.
  ///
  /// # Errors
  ///
  /// If the simulator lacks a registered connection at dispatch, the receipt
  /// reports [`ErrorKind::Unavailable`] with
  /// [`Delivery::NotSent`](crate::Delivery::NotSent).
  /// Other errors and delivery guarantees match [`Self::start_transaction`].
  pub fn start_transaction_online(
    &self,
    connector: u16,
    id_token: impl Into<String>,
  ) -> Result<StartTransactionOperation, OperationError> {
    self.submit_start(connector, id_token, true)
  }

  /// Submits a start with the requested online policy and a typed receipt.
  fn submit_start(
    &self,
    connector: u16,
    id_token: impl Into<String>,
    require_online: bool,
  ) -> Result<StartTransactionOperation, OperationError> {
    self
      .submit(Command::StartTransaction {
        connector,
        id_token: id_token.into(),
        require_online,
      })
      .map(StartTransactionOperation::new)
  }

  /// Stops an active transaction.
  /// An offline stop completes locally. For an OCPP 2.x transaction
  /// started online, the simulator keeps the end and earlier unsent
  /// events for delivery to the same station and CSMS after reconnect.
  /// Reusing the connector does not change these events or the receipt.
  ///
  /// An accepted remote stop or OCPP 2.x deauthorization can reuse a
  /// queued local stop. If the connection closes before transmission,
  /// its local receipt reports [`crate::Delivery::NotSent`] and the end
  /// remains due.
  /// An OCPP 2.x transaction started offline also stops locally after
  /// reconnecting, including when the new connection uses OCPP 1.6.
  /// A registered station reports any resulting connector status change
  /// separately, without delaying the local receipt.
  /// Use [`Self::stop_transaction_online`] to require a CSMS acknowledgement.
  /// For an online stop, registration must be accepted and the receipt covers
  /// `StopTransaction` (1.6) or the `Ended` transaction event (2.x).
  /// A valid stop confirmation acknowledges the stop even if its optional
  /// token information reports expired or denied authorization.
  /// A matching malformed reply reports [`ErrorKind::Protocol`] with
  /// [`crate::Delivery::Responded`]. The transaction remains available for
  /// a stop retry because the CSMS may already have ended it.
  /// An OCPP 1.6 stop can wait for a pending start's transaction ID.
  ///
  /// # Errors
  ///
  /// The receipt reports a missing transaction, a reason unsupported by the
  /// selected protocol, or an unsuccessful OCPP exchange.
  /// The receipt reports [`ErrorKind::Unavailable`] for a second stop during
  /// an outstanding OCPP 2.x end or an offline stop while a remote or
  /// mandatory stop awaits reconnection.
  pub fn stop_transaction(
    &self,
    connector: u16,
    reason: Option<StopReason>,
  ) -> Result<Operation, OperationError> {
    self.submit_stop(connector, None, reason, false)
  }

  /// Stops the transaction if its [local ID](crate::Transaction::local_id)
  /// still matches the connector at dispatch.
  /// The ID must come from this simulator instance.
  ///
  /// # Errors
  ///
  /// The identity check returns [`ErrorKind::TransactionMismatch`] for an
  /// empty connector or a different transaction, before applying or sending
  /// a stop.
  /// Other errors match [`Self::stop_transaction`].
  pub fn stop_transaction_if_current(
    &self,
    connector: u16,
    local_id: u64,
    reason: Option<StopReason>,
  ) -> Result<Operation, OperationError> {
    self.submit_stop(connector, Some(local_id), reason, false)
  }

  /// Stops an active transaction through a registered CSMS connection.
  ///
  /// The engine checks the connection and boot registration when it processes
  /// the command. A successful receipt acknowledges the OCPP stop response.
  ///
  /// # Errors
  ///
  /// If a valid stop lacks a registered connection at dispatch, its receipt
  /// reports [`ErrorKind::Unavailable`] and the transaction remains available
  /// for a later stop. An OCPP 2.x transaction started offline also yields
  /// [`ErrorKind::Unavailable`]. End it locally with [`Self::stop_transaction`].
  /// After a write begins, check [`OperationError::delivery`] before retrying.
  pub fn stop_transaction_online(
    &self,
    connector: u16,
    reason: Option<StopReason>,
  ) -> Result<Operation, OperationError> {
    self.submit_stop(connector, None, reason, true)
  }

  /// Stops the given local transaction through a registered CSMS connection.
  /// The engine checks its identity and connection at dispatch.
  ///
  /// # Errors
  ///
  /// The identity check matches [`Self::stop_transaction_if_current`].
  /// Connection requirements and other errors match
  /// [`Self::stop_transaction_online`].
  pub fn stop_transaction_online_if_current(
    &self,
    connector: u16,
    local_id: u64,
    reason: Option<StopReason>,
  ) -> Result<Operation, OperationError> {
    self.submit_stop(connector, Some(local_id), reason, true)
  }

  /// Submits a stop with optional transaction identity and registration checks.
  fn submit_stop(
    &self,
    connector: u16,
    expected_local_id: Option<u64>,
    reason: Option<StopReason>,
    require_online: bool,
  ) -> Result<Operation, OperationError> {
    self.submit(Command::StopTransaction {
      connector,
      expected_local_id,
      reason,
      require_online,
    })
  }

  /// Sends a vendor's `DataTransfer` request on a registered connection.
  /// OCPP 1.6 accepts a JSON string for `data`. OCPP 2.x accepts any JSON
  /// value, including an explicit null. Pass `None` to omit the field.
  /// Vendor data follows the host's [`serde_json::Value`] semantics.
  /// Objects using the private `$serde_json::private::Number` or
  /// `$serde_json::private::RawValue` keys are unsupported when the host
  /// enables the corresponding `arbitrary_precision` or `raw_value` feature.
  ///
  /// `message_id` identifies the vendor message within its payload.
  /// The simulator assigns the OCPP exchange ID when sending the request.
  /// Await [`DataTransferOperation::wait`] for an accepted transfer's
  /// [`DataTransferResponse`](crate::DataTransferResponse). A declined
  /// transfer retains its rejection status and optional vendor reply data in
  /// [`DataTransferError`](crate::DataTransferError).
  ///
  /// # Errors
  ///
  /// The receipt reports invalid vendor or message ID lengths, unavailable
  /// connection or registration, invalid data for the selected protocol,
  /// and rejection by the central system.
  pub fn data_transfer(
    &self,
    vendor_id: impl Into<String>,
    message_id: Option<String>,
    data: Option<serde_json::Value>,
  ) -> Result<DataTransferOperation, OperationError> {
    self
      .submit(Command::DataTransfer {
        vendor_id: vendor_id.into(),
        message_id,
        data,
      })
      .map(DataTransferOperation::new)
  }

  /// Preserves the TLS requirement of either view across a fallback.
  #[cfg(feature = "terminal")]
  pub(crate) fn terminal_configuration(
    &self,
    key: String,
    value: String,
    displayed_requires_tls: bool,
  ) -> Command {
    // The engine can upgrade or fall back between drawing the prompt and
    // submitting the command. Neither transition should weaken the policy.
    let policy = if displayed_requires_tls || self.observations.requires_tls() {
      PasswordPolicy::RequireTls
    } else {
      PasswordPolicy::AllowPlaintext
    };
    Command::SetConfiguration { key, value, policy }
  }

  /// Queues an interactive command in order with the engine's other work.
  /// This path uses diagnostics for results and keeps the terminal's response
  /// handling.
  #[cfg(feature = "terminal")]
  pub(crate) fn submit_for_diagnostics(
    &self,
    command: Command,
  ) -> Result<(), OperationError> {
    self.enqueue(command, None)
  }

  /// Queue a new terminal disconnect after an intervening connect.
  /// Adjacent duplicate requests still share the outstanding disconnect.
  #[cfg(feature = "terminal")]
  pub(crate) fn disconnect_for_diagnostics(
    &self,
  ) -> Result<(), OperationError> {
    self.submit_disconnect(true).map(drop)
  }

  /// Reserves a slot and wakes blocked writes before queuing the disconnect.
  fn submit_disconnect(
    &self,
    interactive: bool,
  ) -> Result<Operation, OperationError> {
    let mut admission = self
      .submissions
      .connection_commands
      .lock()
      .expect("connection commands poisoned");
    if self.commands.is_closed() {
      return Err(runtime_closed());
    }
    let (operation, submission) =
      self.operation(admission.reserve(interactive)?);
    // Publish before enqueueing so a stalled write wakes. Use the receipt ID
    // so acknowledging an earlier disconnect cannot consume this wake-up.
    self.interrupt_write.send_replace(Some(operation.id()));
    self
      .commands
      .send(EngineMessage::Command(
        Command::Disconnect,
        Some(submission),
      ))
      .map_err(|_| runtime_closed())?;
    Ok(operation)
  }

  /// Reserves a command slot and returns the receipt after enqueueing.
  fn submit(&self, command: Command) -> Result<Operation, OperationError> {
    if self.commands.is_closed() {
      return Err(runtime_closed());
    }
    let permit = self
      .submissions
      .slots
      .clone()
      .try_acquire_owned()
      .map_err(|_| queue_full())?;
    let (operation, submission) = self.operation(permit);
    self.enqueue(command, Some(submission))?;
    Ok(operation)
  }

  /// Pairs a submission permit with the next per-instance operation ID.
  fn operation(&self, permit: OwnedSemaphorePermit) -> (Operation, Submission) {
    let id = self.submissions.next.fetch_add(1, Ordering::Relaxed);
    Operation::pair(id, self.observations.event_sink(), permit)
  }

  /// Records queued connects so later disconnects can reserve a fresh slot.
  fn enqueue(
    &self,
    command: Command,
    submission: Option<Submission>,
  ) -> Result<(), OperationError> {
    let admission = matches!(command, Command::Connect(_)).then(|| {
      self
        .submissions
        .connection_commands
        .lock()
        .expect("connection commands poisoned")
    });
    self
      .commands
      .send(EngineMessage::Command(command, submission))
      .map_err(|_| runtime_closed())?;
    if let Some(mut admission) = admission {
      admission.connect_since_disconnect = true;
    }
    Ok(())
  }
}

/// Reports that no submission permit is currently available.
fn queue_full() -> OperationError {
  OperationError::new(ErrorKind::QueueFull, "Too many outstanding commands.")
}

/// Reports that the engine can no longer receive commands.
fn runtime_closed() -> OperationError {
  OperationError::new(ErrorKind::Unavailable, "The simulator has stopped.")
}

/// Gives the peer a short grace period, then joins even a blocked engine.
async fn join_shutdown(
  task: &mut JoinHandle<()>,
) -> Result<(), OperationError> {
  if let Ok(result) =
    tokio::time::timeout(Duration::from_secs(1), &mut *task).await
  {
    return result.map_err(|_| runtime_closed());
  }
  task.abort();
  match task.await {
    Err(error) if error.is_cancelled() => Ok(()),
    result => result.map_err(|_| runtime_closed()),
  }
}

impl Drop for Simulator {
  fn drop(&mut self) {
    self.task.abort();
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn failed_channel_admission_emits_no_operation_events() {
    use futures_util::FutureExt;

    let (_publisher, observations, mut events) =
      Publisher::new(crate::OcppVersion::V1_6);
    let (commands, receiver) = mpsc::unbounded_channel();
    let (interrupt, _) = watch::channel(None);
    let handle = SimulatorHandle::new(commands, interrupt, observations);
    let permit = handle
      .submissions
      .slots
      .clone()
      .try_acquire_owned()
      .unwrap();
    let (_receipt, submission) = handle.operation(permit);
    // Close after the permit and receipt exist, just before the actual send.
    drop(receiver);
    let error = handle
      .enqueue(Command::Heartbeat, Some(submission))
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unavailable);
    assert!(events.recv().now_or_never().is_none());
  }

  #[tokio::test]
  async fn shutdown_cancels_and_joins_a_stalled_simulator() {
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel::<()>();
    let mut task = tokio::spawn(async move {
      let _dropped_on_cancel = dropped_tx;
      started_tx.send(()).unwrap();
      std::future::pending::<()>().await;
    });
    started_rx.await.unwrap();

    tokio::time::timeout(Duration::from_secs(2), join_shutdown(&mut task))
      .await
      .expect("shutdown must not wait for a stalled transport")
      .expect("aborted and joined");
    assert!(
      dropped_rx.await.is_err(),
      "task must be dropped before return"
    );
  }
}
