//! Ordered observations and the latest state of one simulator instance.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant, SystemTime};

use serde_json::Value;
use tokio::sync::broadcast;

use super::operation::{OperationEvent, OperationId};
use super::{BootRegistrationStatus, ConfigurationOrigin};
use crate::metering::MeterReading;
use crate::ocpp::{ConfigurationKey, ConnectorStatus, OcppVersion};

/// Number of events the broadcast channel retains for slow subscribers.
const EVENT_CAPACITY: usize = 256;
/// Allocates process-local simulator IDs independently of event sequences.
static NEXT_INSTANCE: AtomicU64 = AtomicU64::new(1);

/// Identifies one simulator instance within this process.
/// Use it to group observations from several charge points.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InstanceId(u64);

/// Lifecycle of the connection to the central system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectionState {
  /// The simulator can accept local commands while disconnected.
  Disconnected,
  /// A connection attempt is underway.
  Connecting,
  /// The WebSocket handshake and subprotocol negotiation succeeded.
  /// Check [`Snapshot::registration`] for the current boot registration state.
  Connected,
  /// The simulator task terminated.
  Shutdown,
}

/// Identity and authorization of the transaction currently on one connector.
///
/// A local start assigns [`local_id`](Self::local_id) immediately. In OCPP
/// 1.6, the start response supplies the [`csms_id`](Self::csms_id).
/// OCPP 2.x exchanges use [`transaction_uid`](Self::transaction_uid).
/// Authorization tokens are omitted.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Transaction {
  /// Monotonic transaction number scoped to this simulator instance.
  pub local_id: u64,
  /// UUID assigned at an OCPP 2.x start, including an offline start.
  /// OCPP 1.6 starts have no UUID. Switching profiles preserves this field.
  pub transaction_uid: Option<String>,
  /// Transaction ID assigned by the central system in OCPP 1.6.
  pub csms_id: Option<i64>,
  /// Most recent remote start request ID accepted for this transaction.
  pub remote_start_id: Option<i64>,
  /// Whether the engine has accepted authorization for this transaction.
  pub authorization_accepted: bool,
  /// Whether the central system subsequently denied authorization.
  pub deauthorized: bool,
}

/// State and locally stored measurements for one physical connector.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Connector {
  /// Effective local status before protocol-specific mapping.
  pub status: ConnectorStatus,
  /// Underlying phase, even during a fault, outage or pending stop.
  pub phase: super::ConnectorPhase,
  /// Local service condition, independent of administrative availability.
  pub condition: super::ConnectorCondition,
  /// Reservation assigned by the CSMS, excluding simulated reservations.
  pub reservation_id: Option<i64>,
  /// Stored readings with their units and measurement locations.
  pub readings: Vec<MeterReading>,
  /// The active transaction, including starts awaiting a central system ID.
  pub transaction: Option<Transaction>,
}

/// The OCPP exchange that is currently awaiting a reply.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PendingRequest {
  /// Name of the outgoing OCPP action.
  pub action: String,
  /// Identifier in the OCPP frame.
  pub message_id: String,
  /// Originating operation, when the engine can establish the relationship.
  pub operation_id: Option<OperationId>,
}

/// One effective configuration value and the origin of its last update.
///
/// Look up an entry by [`ConfigurationKey`] in [`Snapshot::configuration`].
/// Write-only credentials have `value == None` even after a successful write.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConfigurationValue {
  /// Stored value. Write-only keys have no visible value.
  pub value: Option<String>,
  /// Whether this item rejects writes.
  pub read_only: bool,
  /// Source of the current value.
  pub origin: ConfigurationOrigin,
}

/// Current state of one simulator at the time of publication.
///
/// [`Observations::snapshot`] returns a detached copy. A snapshot read while
/// processing an [`Event`] can already include subsequent changes.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Snapshot {
  /// Explicitly selected profile, when present.
  pub profile: Option<String>,
  /// Configured charge-point identifier, when present.
  pub cp_id: Option<String>,
  /// Effective connection URL with credentials and sensitive query fields masked.
  pub connection_url: Option<String>,
  /// Lifecycle as of this snapshot.
  pub connection: ConnectionState,
  /// Effective OCPP version.
  pub protocol: OcppVersion,
  /// Boot registration state for the configured target. Starts at `None`.
  /// An interrupted boot returns this to `None` until the next attempt.
  /// Registration can survive a disconnect and an unchanged reconnect.
  pub registration: Option<BootRegistrationStatus>,
  /// Interval of the active periodic heartbeat, when enabled.
  pub heartbeat_interval: Option<Duration>,
  /// Number of outbound calls queued for the current connection.
  /// Excludes [deferred statuses](Self::deferred_statuses),
  /// [retained calls](Self::retained_calls), and the
  /// [pending request](Self::pending).
  pub queue_depth: usize,
  /// Number of `StatusNotification` reports awaiting queue admission.
  /// Includes reports held during registration or while the queue is full,
  /// and live status requests that yielded their slots to earlier work.
  /// Multiple reports for the same connector count separately.
  /// Queued and pending calls are excluded.
  /// Unsent OCPP 2.x reservation releases can remain deferred while offline.
  /// Shutdown discards any remaining reports.
  pub deferred_statuses: usize,
  /// Number of transaction calls held for replay across a disconnect.
  /// Includes unsent events for transactions that ended offline.
  /// Excludes [deferred status reports](Self::deferred_statuses).
  /// Calls leave this count when they enter the outbound queue, before
  /// the CSMS acknowledges them.
  /// Shutdown discards any remaining calls.
  pub retained_calls: usize,
  /// Outbound call awaiting a response.
  pub pending: Option<PendingRequest>,
  /// Whether a security configuration change has scheduled a reconnect.
  pub pending_reconnect: bool,
  /// Transport requirement for password writes submitted against this state.
  pub(crate) requires_tls: bool,
  /// Status of the OCPP 1.6 main controller, or `None` for OCPP 2.x.
  pub controller_status: Option<ConnectorStatus>,
  /// Physical connectors keyed by their one-based ID.
  pub connectors: BTreeMap<u16, Connector>,
  /// Supported configuration keys, effective values, and their origins.
  pub configuration: BTreeMap<ConfigurationKey, ConfigurationValue>,
}

impl Snapshot {
  /// Creates the disconnected snapshot populated during engine initialization.
  pub(super) fn empty(protocol: OcppVersion) -> Self {
    Self {
      profile: None,
      cp_id: None,
      connection_url: None,
      connection: ConnectionState::Disconnected,
      protocol,
      registration: None,
      heartbeat_interval: None,
      queue_depth: 0,
      deferred_statuses: 0,
      retained_calls: 0,
      pending: None,
      pending_reconnect: false,
      requires_tls: false,
      controller_status: None,
      connectors: BTreeMap::new(),
      configuration: BTreeMap::new(),
    }
  }

  /// Records transitions before replacing the published connector.
  pub(super) fn set_connector(
    &mut self,
    id: u16,
    next: Option<Connector>,
    events: Option<&mut Vec<EventKind>>,
  ) {
    let old = self.connectors.get(&id);
    if old == next.as_ref() {
      return;
    }
    if let Some(events) = events {
      events.push(EventKind::ConnectorChanged {
        connector: id,
        state: next.clone(),
      });
      let transaction =
        next.as_ref().and_then(|state| state.transaction.as_ref());
      if transaction != old.and_then(|state| state.transaction.as_ref()) {
        events.push(EventKind::TransactionChanged {
          connector: id,
          transaction: transaction.cloned(),
        });
      }
    }
    if let Some(state) = next {
      self.connectors.insert(id, state);
    } else {
      self.connectors.remove(&id);
    }
  }
}

/// Direction of an exchange observed at the charge point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Direction {
  /// Received from the central system.
  Incoming,
  /// Flushed successfully to the WebSocket.
  Outgoing,
}

/// OCPP message type observed on the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MessageKind {
  /// A request that expects a response.
  Call,
  /// A normal response, which can itself carry a negative status.
  CallResult,
  /// A protocol error in response to a request.
  CallError,
  /// An OCPP 2.1 error referring to a response.
  CallResultError,
  /// An OCPP 2.1 one-way message.
  Send,
  /// A message type outside the active protocol.
  Unsupported(i64),
}

/// Metadata and selected fields from one OCPP message.
///
/// Payloads expose standard status, transaction, time, and metering fields.
/// For outgoing OCPP 2.x `TransactionEvent` calls, the projection includes
/// the `offline` boolean when present on the wire.
/// Credentials, tokens, certificates, vendor data, unrecognized text, error
/// details and free-form descriptions are withheld.
/// The event retains its metadata but omits the whole payload if projection
/// visits more than 256 fields and array entries combined or a selected
/// number exceeds 80 bytes in JSON notation after parsing.
/// This includes OCPP 1.6 string samples and does not affect wire processing.
/// If the simulator recovers a valid request or result envelope but cannot
/// decode its object payload, the observation also omits the payload.
///
/// The engine publishes these observations independently of terminal tracing.
/// A matching request and response share a [`message_id`](Self::message_id)
/// and travel in opposite directions. Each peer can originate a request with
/// the same ID. Use [`operation_id`](Self::operation_id) to associate a
/// known exchange with its caller's submission. Unsolicited requests and
/// periodic heartbeats can have no associated operation.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct ProtocolObservation {
  /// Incoming or outgoing from the simulator's perspective.
  pub direction: Direction,
  /// OCPP frame type.
  pub kind: MessageKind,
  /// Wire message ID, when present.
  pub message_id: Option<String>,
  /// Recognized OCPP action, including the matched request for a response.
  pub action: Option<String>,
  /// Locally submitted operation responsible for the exchange, when known.
  pub operation_id: Option<OperationId>,
  /// Recognized OCPP error code for error frames.
  pub error_code: Option<String>,
  /// Selected payload fields. Omitted fields may have been present on the
  /// wire. An empty object means the projection retained no fields.
  pub payload: Option<Value>,
}

/// A failure observed independently of any submission's completion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RuntimeFault {
  /// Connection setup or negotiation failed.
  ConnectionFailed,
  /// An outgoing write failed or timed out.
  WriteFailed,
  /// A connection read or incoming message handler failed.
  ReceiveFailed,
}

/// A transition, protocol observation, or operation event.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum EventKind {
  /// Lifecycle entered a new state.
  ConnectionChanged(ConnectionState),
  /// The engine updated its boot registration state.
  RegistrationChanged(Option<BootRegistrationStatus>),
  /// The OCPP 1.6 controller changed status or the protocol changed its
  /// visibility. The value matches [`Snapshot::controller_status`].
  ControllerStatusChanged(Option<ConnectorStatus>),
  /// A connector was added, removed, or changed state or readings.
  #[non_exhaustive]
  ConnectorChanged {
    /// Connector ID.
    connector: u16,
    /// Latest state, or `None` if the connector was removed.
    state: Option<Connector>,
  },
  /// A transaction started, changed, ended, or was rolled back.
  #[non_exhaustive]
  TransactionChanged {
    /// Connector ID.
    connector: u16,
    /// Current transaction, or `None` when it ended.
    transaction: Option<Transaction>,
  },
  /// Local receipt progress or completion.
  Operation(OperationEvent),
  /// One incoming or successfully written OCPP frame.
  Protocol(ProtocolObservation),
  /// A request exceeded the configured response deadline.
  RequestTimedOut(PendingRequest),
  /// Invalid OCPP text, with the original byte length and no raw contents.
  #[non_exhaustive]
  MalformedFrame {
    /// Size of the received message in bytes.
    bytes: usize,
  },
  /// A frame failed schema or field validation, or reused a message ID.
  #[non_exhaustive]
  ValidationFailed {
    /// OCPP message ID of the rejected frame.
    message_id: String,
  },
  /// A simulator I/O or connection error.
  RuntimeError(RuntimeFault),
}

/// One event in this simulator's ordered stream.
///
/// [`sequence`](Self::sequence) orders local publications within this
/// instance. [`elapsed`](Self::elapsed) measures their timing on a monotonic
/// clock. Use [`timestamp`](Self::timestamp) for wall-clock reporting.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Event {
  /// Identity of the simulator that produced this event.
  pub instance: InstanceId,
  /// Increasing per-instance sequence number, starting at one.
  pub sequence: u64,
  /// Wall clock time when the event was published.
  pub timestamp: SystemTime,
  /// Monotonic time elapsed since the instance started.
  pub elapsed: Duration,
  /// Transition or exchange observed by the simulator.
  pub kind: EventKind,
}

/// Errors reported by an event subscription.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ObservationError {
  /// The consumer missed this many events. Reading can resume at the oldest
  /// event still buffered. A snapshot supplies current state only.
  Lagged(u64),
  /// The runtime stopped and this subscription drained its remaining events.
  Closed,
}

impl fmt::Display for ObservationError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Lagged(count) => write!(f, "missed {count} simulator events"),
      Self::Closed => f.write_str("simulator event stream closed"),
    }
  }
}

impl std::error::Error for ObservationError {}

/// A subscription to new events, with bounded buffering and no replay.
///
/// [`Simulator::start`](crate::Simulator::start) returns a receiver subscribed
/// before the first operation. Read the initial connectors from the snapshot.
/// [`Observations::subscribe`] starts at the time of that call.
/// The current buffer holds 256 events. Each subscriber advances
/// independently, and slow readers do not block protocol I/O.
///
/// [`ObservationError::Lagged`] gives the number of events missed by this
/// receiver. Continue reading for the retained events, or rebuild a current
/// view with [`Observations::snapshot_with_sequence`]. Operation outcomes
/// remain available from
/// [`Operation::wait`](crate::Operation::wait) even if history was lost.
///
/// # Examples
///
/// Match a transaction change to the identity returned by the start receipt.
///
/// ```
/// use ocppsim::{EventKind, Simulator, SimulatorSettings};
///
/// # #[tokio::main]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let (simulator, _initial) = Simulator::start(SimulatorSettings::default())?;
/// let handle = simulator.handle();
/// let mut events = handle.observations().subscribe();
/// let start = handle.start_transaction(1, "driver")?.wait().await?;
///
/// loop {
///   let event = events.recv().await?;
///   if let EventKind::TransactionChanged {
///     connector: 1, transaction: Some(tx), ..
///   } = event.kind {
///     assert_eq!(tx.local_id, start.transaction.local_id);
///     break;
///   }
/// }
/// simulator.shutdown().await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct Events(broadcast::Receiver<Event>);

impl Events {
  /// Waits for the next event. Canceling this wait does not consume an event.
  ///
  /// # Errors
  ///
  /// Returns [`ObservationError::Lagged`] if events were lost and
  /// [`ObservationError::Closed`] after the runtime stops and the receiver
  /// drains its remaining events.
  pub async fn recv(&mut self) -> Result<Event, ObservationError> {
    self.0.recv().await.map_err(|error| match error {
      broadcast::error::RecvError::Closed => ObservationError::Closed,
      broadcast::error::RecvError::Lagged(count) => {
        ObservationError::Lagged(count)
      }
    })
  }
}

/// Read-only access to one instance's state and independent subscriptions.
///
/// Cloning this handle does not keep the simulator task running. After
/// shutdown, [`snapshot`](Self::snapshot) still returns the final state.
#[derive(Clone)]
pub struct Observations {
  /// Last published state, retained after the runtime shuts down.
  latest: Arc<Mutex<PublishedSnapshot>>,
  /// Weak link to the instance's event stream.
  sink: EventSink,
}

impl Observations {
  /// Reads the published transport requirement without copying the snapshot.
  #[cfg(feature = "terminal")]
  pub(crate) fn requires_tls(&self) -> bool {
    self
      .latest
      .lock()
      .unwrap_or_else(PoisonError::into_inner)
      .snapshot
      .requires_tls
  }

  /// Returns this simulator's process-local identity.
  #[must_use]
  pub fn id(&self) -> InstanceId {
    self.sink.id
  }

  /// Returns a publisher for operation progress that can outlive the runtime.
  pub(super) fn event_sink(&self) -> EventSink {
    self.sink.clone()
  }

  /// Copies the most recently published state. It contains no event history.
  #[must_use]
  pub fn snapshot(&self) -> Snapshot {
    self.snapshot_with_sequence().0
  }

  /// Copies the current state and its inclusive event sequence together.
  /// The sequence starts at zero before the first event.
  ///
  /// To initialize a view, [subscribe](Self::subscribe) first, then call
  /// this method. Apply events with a sequence greater than the returned
  /// value. Earlier transitions are already covered by the snapshot.
  /// After [`ObservationError::Lagged`], take a fresh snapshot and sequence
  /// before resuming the same subscription.
  ///
  /// ```
  /// use ocppsim::{ConnectionState, EventKind, ObservationError, Observations};
  ///
  /// async fn wait_for_connection(
  ///   observations: &Observations,
  /// ) -> Result<(), ObservationError> {
  ///   let mut events = observations.subscribe();
  ///   loop {
  ///     let (state, through) = observations.snapshot_with_sequence();
  ///     if state.connection == ConnectionState::Connected {
  ///       return Ok(());
  ///     }
  ///     loop {
  ///       match events.recv().await {
  ///         Ok(event) if event.sequence > through && matches!(event.kind,
  ///           EventKind::ConnectionChanged(ConnectionState::Connected)
  ///         ) => return Ok(()),
  ///         Ok(_) => {}
  ///         Err(ObservationError::Lagged(_)) => break,
  ///         Err(error) => return Err(error),
  ///       }
  ///     }
  ///   }
  /// }
  /// ```
  #[must_use]
  pub fn snapshot_with_sequence(&self) -> (Snapshot, u64) {
    // Copy the connector and configuration maps outside the publisher's lock.
    let current = self
      .latest
      .lock()
      .unwrap_or_else(PoisonError::into_inner)
      .clone();
    (current.snapshot.as_ref().clone(), current.sequence)
  }

  /// Subscribes at the current end of the stream. Earlier events are excluded.
  /// After shutdown, a new subscription immediately reports closure.
  #[must_use]
  pub fn subscribe(&self) -> Events {
    Events(
      self
        .sink
        .bus
        .upgrade()
        .map_or_else(|| broadcast::channel(1).1, |bus| bus.sender.subscribe()),
    )
  }
}

/// Coordinates snapshot updates and event delivery for one instance.
#[derive(Debug)]
struct Bus {
  /// Instance stamped on each event.
  id: InstanceId,
  /// Monotonic origin for elapsed event times.
  started: Instant,
  /// Broadcasts each ordered event to current subscribers.
  sender: broadcast::Sender<Event>,
  /// State and sequence observed together by snapshot readers.
  latest: Arc<Mutex<PublishedSnapshot>>,
  /// Keeps each event batch together even if a submission completes during
  /// task destruction.
  publish_order: Mutex<()>,
}

/// State paired with the last event sequence it includes.
#[derive(Debug, Clone)]
struct PublishedSnapshot {
  /// Shared state copied on the next write if readers still hold it.
  snapshot: Arc<Snapshot>,
  /// Inclusive sequence of this publication, initially zero.
  sequence: u64,
}

impl Bus {
  /// Publishes a single event without changing the snapshot contents.
  fn emit(&self, kind: EventKind) {
    self.publish(|_| std::iter::once(kind));
  }

  /// Commits the snapshot and reserves a sequence range before broadcasting.
  fn publish<I>(&self, update: impl FnOnce(&mut Arc<Snapshot>) -> I)
  where
    I: ExactSizeIterator<Item = EventKind>,
  {
    let _order = self
      .publish_order
      .lock()
      .unwrap_or_else(PoisonError::into_inner);
    let (sequences, events) = {
      let mut state =
        self.latest.lock().unwrap_or_else(PoisonError::into_inner);
      if state.snapshot.connection == ConnectionState::Shutdown {
        return;
      }
      let events = update(&mut state.snapshot);
      let previous = state.sequence;
      state.sequence = previous.saturating_add(events.len() as u64);
      (previous..state.sequence, events)
    };
    // The whole batch is reflected in the snapshot before waking any reader.
    for (previous, kind) in sequences.zip(events) {
      let _ = self.sender.send(Event {
        instance: self.id,
        sequence: previous + 1,
        elapsed: self.started.elapsed(),
        timestamp: SystemTime::now(),
        kind,
      });
    }
  }
}

/// Operation handles can publish without extending the runtime's lifetime.
#[derive(Debug, Clone)]
pub(crate) struct EventSink {
  /// Instance identity retained even after shutdown.
  id: InstanceId,
  /// Non-owning link that lets shutdown close the event stream.
  bus: Weak<Bus>,
}

impl EventSink {
  /// Returns the instance that owns this stream.
  pub(crate) fn id(&self) -> InstanceId {
    self.id
  }

  /// Publishes an event if the instance is still running.
  pub(crate) fn emit(&self, kind: EventKind) {
    if let Some(bus) = self.bus.upgrade() {
      bus.emit(kind);
    }
  }
}

/// Engine-owned publisher that records shutdown when dropped.
#[derive(Debug)]
pub(crate) struct Publisher {
  /// Shared publication state kept alive by the engine.
  bus: Arc<Bus>,
  /// Request used to correlate replies during inbound dispatch.
  pub(crate) reply_to: Option<PendingRequest>,
}

impl Publisher {
  /// Creates a publisher, snapshot handle, and initial event subscription.
  pub(crate) fn new(protocol: OcppVersion) -> (Self, Observations, Events) {
    let (sender, receiver) = broadcast::channel(EVENT_CAPACITY);
    let latest = Arc::new(Mutex::new(PublishedSnapshot {
      snapshot: Arc::new(Snapshot::empty(protocol)),
      sequence: 0,
    }));
    let id = InstanceId(NEXT_INSTANCE.fetch_add(1, Ordering::Relaxed));
    let bus = Arc::new(Bus {
      id,
      started: Instant::now(),
      sender,
      latest: Arc::clone(&latest),
      publish_order: Mutex::new(()),
    });
    let publisher = Self {
      bus,
      reply_to: None,
    };
    let observations = Observations {
      latest,
      sink: publisher.events(),
    };
    (publisher, observations, Events(receiver))
  }

  /// Returns a weak publisher for independent operation handles.
  pub(crate) fn events(&self) -> EventSink {
    EventSink {
      id: self.bus.id,
      bus: Arc::downgrade(&self.bus),
    }
  }

  /// Adds an event to the instance's ordered stream.
  pub(crate) fn emit(&self, kind: EventKind) {
    self.bus.emit(kind);
  }

  /// Publishes a connection transition only when the state changes.
  pub(crate) fn set_connection(&self, connection: ConnectionState) {
    if self.latest().connection == connection {
      return;
    }
    self.update(|state, events| {
      state.connection = connection;
      events.push(EventKind::ConnectionChanged(connection));
    });
  }

  /// Shares the latest snapshot without copying its contents.
  pub(super) fn latest(&self) -> Arc<Snapshot> {
    let state = self
      .bus
      .latest
      .lock()
      .unwrap_or_else(PoisonError::into_inner);
    Arc::clone(&state.snapshot)
  }

  /// Commit a milestone atomically, then release its events to observers.
  pub(super) fn update(
    &self,
    apply: impl FnOnce(&mut Snapshot, &mut Vec<EventKind>),
  ) {
    self.bus.publish(|state| {
      let mut events = Vec::new();
      apply(Arc::make_mut(state), &mut events);
      events.into_iter()
    });
  }
}

impl Drop for Publisher {
  fn drop(&mut self) {
    self.update(|state, events| {
      state.connection = ConnectionState::Shutdown;
      state.pending = None;
      state.queue_depth = 0;
      state.deferred_statuses = 0;
      state.retained_calls = 0;
      state.heartbeat_interval = None;
      state.pending_reconnect = false;
      events.push(EventKind::ConnectionChanged(ConnectionState::Shutdown));
    });
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn first_event_observes_the_whole_snapshot_publication() {
    use std::task::{Context, Wake, Waker};

    struct InspectSnapshot {
      observations: Observations,
      seen: Mutex<Option<(ConnectionState, u64)>>,
    }

    impl Wake for InspectSnapshot {
      fn wake(self: Arc<Self>) {
        let (snapshot, sequence) = self.observations.snapshot_with_sequence();
        *self.seen.lock().unwrap() = Some((snapshot.connection, sequence));
      }
    }

    let (publisher, observations, mut events) =
      Publisher::new(OcppVersion::V1_6);
    let check = Arc::new(InspectSnapshot {
      observations,
      seen: Mutex::new(None),
    });
    let waker = Waker::from(check.clone());
    let mut first = std::pin::pin!(events.recv());
    assert!(
      first
        .as_mut()
        .poll(&mut Context::from_waker(&waker))
        .is_pending()
    );
    publisher.update(|state, events| {
      state.connection = ConnectionState::Connected;
      state.registration = Some(BootRegistrationStatus::Accepted);
      events.push(EventKind::ConnectionChanged(state.connection));
      events.push(EventKind::RegistrationChanged(state.registration));
    });
    assert_eq!(
      *check.seen.lock().unwrap(),
      Some((ConnectionState::Connected, 2))
    );
    assert_eq!(first.await.unwrap().sequence, 1);
  }

  #[tokio::test]
  async fn lag_is_explicit_and_observers_do_not_keep_a_dead_runtime_open() {
    let (publisher, observations, mut initial) =
      Publisher::new(OcppVersion::V1_6);
    for bytes in 0..=EVENT_CAPACITY {
      publisher.emit(EventKind::MalformedFrame { bytes });
    }
    assert_eq!(
      initial.recv().await.unwrap_err(),
      ObservationError::Lagged(1)
    );
    let resumed = initial.recv().await.unwrap();
    assert_eq!(resumed.sequence, 2);
    assert_eq!(resumed.instance, observations.id());

    let mut late = observations.subscribe();
    let late_sink = observations.event_sink();
    drop(publisher);
    late_sink.emit(EventKind::RuntimeError(RuntimeFault::ReceiveFailed));
    assert_eq!(
      observations.snapshot().connection,
      ConnectionState::Shutdown
    );
    assert!(matches!(
      late.recv().await.unwrap().kind,
      EventKind::ConnectionChanged(ConnectionState::Shutdown)
    ));
    assert_eq!(late.recv().await.unwrap_err(), ObservationError::Closed);
    assert_eq!(
      observations.subscribe().recv().await.unwrap_err(),
      ObservationError::Closed
    );
  }
}
