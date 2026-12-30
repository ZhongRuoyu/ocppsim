//! Receipts and results for individual simulator commands.

use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tokio::sync::{OwnedSemaphorePermit, watch};

use super::events::{EventKind, EventSink, InstanceId, Transaction};
use crate::ocpp::RejectionStatus;

/// An opaque submission identifier unique within this process.
///
/// Match this ID to [`OperationEvent::id`] or to the operation ID on a
/// [`ProtocolObservation`](crate::ProtocolObservation).
/// OCPP message IDs identify single exchanges.
/// Follow-up exchanges can share an operation ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperationId {
  /// Simulator that accepted the submission.
  instance: InstanceId,
  /// Submission number allocated within that instance.
  sequence: u64,
}

impl OperationId {
  /// Returns the simulator instance that accepted this submission.
  #[must_use]
  pub fn instance_id(self) -> InstanceId {
    self.instance
  }
}

/// The result of a successfully completed operation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum OperationOutcome {
  /// The requested local work finished.
  /// For a connect or disconnect, the requested connection state was reached.
  Local,
  /// The peer returned a valid, successful response to the command's request
  /// and the simulator processed it.
  /// Later OCPP exchanges have their own observations.
  #[non_exhaustive]
  Acknowledged {
    /// The OCPP request action.
    action: String,
    /// The OCPP message identifier used for this exchange.
    message_id: String,
  },
  /// A local or acknowledged online start created a transaction.
  #[non_exhaustive]
  TransactionStarted {
    /// Transaction identity and authorization at the completion of the start.
    transaction: Transaction,
    /// OCPP message ID of the acknowledged `StartTransaction` (1.6) or
    /// `TransactionEvent` (2.x). An offline start has no message ID.
    message_id: Option<String>,
  },
}

/// Why an operation could not complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
  /// An argument or the current simulator state prevents this operation.
  InvalidInput,
  /// The selected protocol or simulator does not support this action.
  Unsupported,
  /// The operation requires an available runtime, connection or registration.
  Unavailable,
  /// A runtime or outbound request queue reached its capacity.
  QueueFull,
  /// A valid response declined or deferred the requested action.
  Rejected,
  /// The peer sent a protocol error or an invalid response.
  Protocol,
  /// A connection, write, or response deadline expired.
  Timeout,
  /// The running operation ended before completion.
  Interrupted,
  /// The connector no longer has the transaction a guarded stop requested.
  TransactionMismatch,
}

/// What the simulator knows about the command's own OCPP request on failure.
///
/// A local change can survive any delivery outcome.
/// A combined meter update can save a reading and then fail with
/// [`Self::NotSent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Delivery {
  /// The simulator did not submit the request or the WebSocket refused
  /// the frame before it could reach the peer.
  NotSent,
  /// Transmission may have begun and the request's remote effect is unknown.
  Uncertain,
  /// A matching response arrived from the peer.
  Responded,
}

/// Identifiers on the operation's own outgoing request once its write begins.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RequestIds {
  /// Wire ID assigned to the outgoing CALL.
  message_id: String,
  /// Station-generated transaction ID for a 2.x transaction event.
  transaction_uid: Option<String>,
}

/// A command failure and the available evidence about remote delivery.
///
/// Use [`kind`](Self::kind) to handle the failure programmatically.
/// [`delivery`](Self::delivery) distinguishes a request that never started
/// writing from one whose remote effect is uncertain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationError {
  /// Category used for programmatic error handling.
  kind: ErrorKind,
  /// Evidence of how far the request progressed on the wire.
  delivery: Delivery,
  /// Correlation data retained after a write begins.
  request_ids: Option<RequestIds>,
  /// Whether the engine applied the command locally before failure.
  applied: bool,
  /// Decision returned by the CSMS when it declined or deferred the request.
  rejection_status: Option<RejectionStatus>,
  /// Diagnostic shown by the error's display implementation.
  message: String,
}

impl OperationError {
  /// Builds a failure before attaching any recorded delivery evidence.
  pub(super) fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
    Self {
      kind,
      delivery: Delivery::NotSent,
      request_ids: None,
      applied: false,
      rejection_status: None,
      message: message.into(),
    }
  }

  /// Preserves the CSMS decision alongside the action that was rejected.
  pub(super) fn rejected(action: &str, status: RejectionStatus) -> Self {
    Self {
      rejection_status: Some(status),
      ..Self::new(
        ErrorKind::Rejected,
        format!("{action} response status: {}.", status.as_str()),
      )
    }
  }

  /// Returns the failure category.
  #[must_use]
  pub fn kind(&self) -> ErrorKind {
    self.kind
  }

  /// Returns the evidence about the failed operation's OCPP request.
  #[must_use]
  pub fn delivery(&self) -> Delivery {
    self.delivery
  }

  /// Returns the OCPP message ID once the operation begins writing its CALL.
  /// Use it to identify the exchange even if the write or response times out.
  /// Operations that fail before writing return `None`.
  #[must_use]
  pub fn message_id(&self) -> Option<&str> {
    self.request_ids.as_ref().map(|ids| ids.message_id.as_str())
  }

  /// Returns the transaction UUID carried by an attempted OCPP 2.x
  /// `TransactionEvent`. It remains available after local start rollback.
  /// Other requests and operations that never began writing return `None`.
  #[must_use]
  pub fn transaction_uid(&self) -> Option<&str> {
    self.request_ids.as_ref()?.transaction_uid.as_deref()
  }

  /// Returns whether the command reached [`OperationStage::Applied`].
  ///
  /// A request that only enters the outbound queue leaves this false.
  /// For a combined meter update and report, this tells whether the local
  /// update took effect before the report failed.
  /// For [`connect_with`](crate::SimulatorHandle::connect_with), it tells
  /// whether the simulator applied the replacement settings.
  #[must_use]
  pub fn was_applied(&self) -> bool {
    self.applied
  }

  /// Returns the CSMS decision for an [`ErrorKind::Rejected`] failure.
  /// Other failures return `None`.
  #[must_use]
  pub fn rejection_status(&self) -> Option<RejectionStatus> {
    self.rejection_status
  }

  /// Returns a diagnostic intended for a human reader.
  #[must_use]
  pub fn message(&self) -> &str {
    &self.message
  }
}

impl fmt::Display for OperationError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.message)
  }
}

impl std::error::Error for OperationError {}

/// Observable stages of a submitted command, in local observation order.
///
/// A local update can finish after [`Applied`](Self::Applied), and a queued
/// request can fail before [`Sent`](Self::Sent).
/// Applying replacement settings reaches [`Applied`](Self::Applied) before
/// the connection attempt.
/// Plain connect and disconnect report their result directly.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum OperationStage {
  /// The engine received this submission from its command queue.
  /// A command still queued at shutdown emits this before its interruption.
  Submitted,
  /// The engine performed the requested local action, such as storing a
  /// reading, changing settings, or starting or stopping a transaction.
  /// An assignment counts even when the supplied value equals the old one.
  /// A command that only requests an exchange proceeds directly to `Queued`.
  /// A later transaction rollback can undo an earlier local action.
  Applied,
  /// The OCPP request entered the outbound queue.
  #[non_exhaustive]
  Queued {
    /// The OCPP action awaiting transmission.
    action: String,
  },
  /// The simulator finished writing the request and published its pending ID.
  #[non_exhaustive]
  Sent {
    /// The OCPP action sent.
    action: String,
    /// The OCPP identifier assigned at transmission.
    message_id: String,
  },
  /// The result is also available from the receipt.
  Finished(Result<OperationOutcome, OperationError>),
}

/// A progress update for one submitted command.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OperationEvent {
  /// The submission that advanced.
  pub id: OperationId,
  /// The observed stage.
  pub stage: OperationStage,
}

/// Terminal result shared by the receipt and progress events.
type Completion = Result<OperationOutcome, OperationError>;

/// Private result retained for repeated waits on a receipt.
struct ReceiptResult {
  /// Completion also visible to operation observers.
  outcome: Completion,
  /// Vendor reply available only to the submitting caller.
  vendor_data: Option<Value>,
}

impl fmt::Debug for ReceiptResult {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    // Vendor data is private to the caller, including in debug output.
    self.outcome.fmt(f)
  }
}

/// An awaitable receipt for one submission.
///
/// A local command resolves when the simulator processes it.
/// A command that sends an OCPP request resolves when that exchange succeeds
/// or fails.
/// An accepted boot can queue several status reports.
/// The boot receipt can resolve before those reports receive responses.
/// Use [`id`](Self::id) to correlate these exchanges.
/// Periodic heartbeats and automatic registration retries run independently.
///
/// Dropping the receipt or canceling a wait leaves the submission running.
/// Waiting again on the same receipt returns the original operation's result.
/// Result delivery is independent of event subscriptions, including lagged
/// receivers.
#[derive(Debug)]
#[must_use]
pub struct Operation {
  /// Identifier shared with progress events for this submission.
  id: OperationId,
  /// Retains the completion so a canceled wait can be resumed.
  result: watch::Receiver<Option<ReceiptResult>>,
}

impl Operation {
  /// Creates a receipt and its engine-side submission with a shared ID.
  pub(super) fn pair(
    sequence: u64,
    events: EventSink,
    permit: OwnedSemaphorePermit,
  ) -> (Self, Submission) {
    let id = OperationId {
      instance: events.id(),
      sequence,
    };
    let (sender, result) = watch::channel(None);
    (
      Self { id, result },
      Submission {
        id,
        events,
        sender,
        permit,
      },
    )
  }

  /// Returns the identifier shared with this command's progress events.
  #[must_use]
  pub fn id(&self) -> OperationId {
    self.id
  }

  /// Awaits completion, returning the same result on subsequent waits.
  /// Canceling this future leaves the receipt available for another wait.
  ///
  /// # Errors
  ///
  /// Returns the recorded failure, including any known delivery outcome.
  pub async fn wait(&mut self) -> Result<OperationOutcome, OperationError> {
    // The last sender publishes an interruption result before it drops.
    self
      .result
      .wait_for(Option::is_some)
      .await
      .ok()
      .and_then(|ready| ready.as_ref().map(|result| result.outcome.clone()))
      .unwrap_or_else(|| {
        Err(OperationError::new(
          ErrorKind::Interrupted,
          "The simulator stopped.",
        ))
      })
  }

  /// Waits for up to the supplied duration.
  ///
  /// Returns `None` when the caller's wait expires.
  /// A subsequent wait can still retrieve the same operation's result,
  /// including a protocol timeout.
  ///
  /// ```
  /// use std::time::Duration;
  /// use ocppsim::{OperationOutcome, Simulator, SimulatorSettings};
  ///
  /// # #[tokio::main(flavor = "current_thread")]
  /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
  /// let (simulator, _) = Simulator::start(SimulatorSettings::default())?;
  /// let mut operation = simulator.handle().start_heartbeat(60)?;
  /// let result = match operation.wait_for(Duration::from_millis(10)).await {
  ///   Some(result) => result,
  ///   None => operation.wait().await,
  /// };
  /// assert_eq!(result?, OperationOutcome::Local);
  /// simulator.shutdown().await?;
  /// # Ok(())
  /// # }
  /// ```
  pub async fn wait_for(
    &mut self,
    duration: Duration,
  ) -> Option<Result<OperationOutcome, OperationError>> {
    tokio::time::timeout(duration, self.wait()).await.ok()
  }
}

/// The transaction created by a successful local or online start.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TransactionStart {
  /// Transaction identity and authorization at the completion of the start.
  pub transaction: Transaction,
  /// OCPP message ID of the acknowledged start. Offline starts have none.
  pub message_id: Option<String>,
}

/// The submitting caller's receipt for a transaction start.
///
/// Canceling a wait leaves the receipt available.
/// Dropping the receipt lets the start continue.
/// Shared events carry [`OperationOutcome::TransactionStarted`].
#[derive(Debug)]
#[must_use]
pub struct StartTransactionOperation {
  /// Underlying receipt carrying the transaction captured at start.
  operation: Operation,
}

impl StartTransactionOperation {
  /// Wraps a submitted start with a transaction-specific wait result.
  pub(super) fn new(operation: Operation) -> Self {
    Self { operation }
  }

  /// Returns the identifier shared with this start's progress events.
  #[must_use]
  pub fn id(&self) -> OperationId {
    self.operation.id()
  }

  /// Waits for the start. Repeated waits return the original transaction
  /// even after the connector starts another session.
  ///
  /// # Errors
  ///
  /// Returns the recorded start failure, including any delivery evidence.
  pub async fn wait(&mut self) -> Result<TransactionStart, OperationError> {
    let OperationOutcome::TransactionStarted {
      transaction,
      message_id,
    } = self.operation.wait().await?
    else {
      unreachable!("a successful start creates a transaction")
    };
    Ok(TransactionStart {
      transaction,
      message_id,
    })
  }

  /// Waits up to the supplied duration. On expiry, a subsequent wait can
  /// retrieve the same start's result.
  pub async fn wait_for(
    &mut self,
    duration: Duration,
  ) -> Option<Result<TransactionStart, OperationError>> {
    tokio::time::timeout(duration, self.wait()).await.ok()
  }
}

/// A valid, accepted response to a vendor's `DataTransfer` request.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DataTransferResponse {
  /// OCPP message ID of the acknowledged request.
  pub message_id: String,
  /// Vendor reply data. An omitted field is `None`, and JSON null is
  /// `Some(Value::Null)`.
  pub data: Option<Value>,
}

impl fmt::Debug for DataTransferResponse {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("DataTransferResponse")
      .field("message_id", &self.message_id)
      .field("has_data", &self.data.is_some())
      .finish_non_exhaustive()
  }
}

/// A failed vendor transfer, including any data returned with a rejection.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DataTransferError {
  /// Failure category, delivery evidence, and optional CSMS rejection status.
  pub error: OperationError,
  /// Vendor data from a valid rejection. Other failures have no reply data.
  pub data: Option<Value>,
}

impl fmt::Debug for DataTransferError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("DataTransferError")
      .field("error", &self.error)
      .field("has_data", &self.data.is_some())
      .finish_non_exhaustive()
  }
}

impl fmt::Display for DataTransferError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    self.error.fmt(f)
  }
}

impl std::error::Error for DataTransferError {
  fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
    Some(&self.error)
  }
}

/// The submitting caller's receipt for one vendor transfer.
///
/// The event stream carries the usual redacted operation outcome. Vendor
/// data is available only through this receipt, including on CSMS rejection.
/// Canceling a wait leaves the receipt and its original result available.
///
/// # Examples
///
/// ```
/// use ocppsim::SimulatorHandle;
/// use serde_json::Value;
///
/// async fn inventory(
///   station: &SimulatorHandle,
/// ) -> Result<Option<Value>, Box<dyn std::error::Error>> {
///   let reply = station
///     .data_transfer("vendor", Some("inventory".into()), None)?
///     .wait()
///     .await?;
///   Ok(reply.data)
/// }
/// ```
#[derive(Debug)]
#[must_use]
pub struct DataTransferOperation {
  /// Underlying receipt retaining the private vendor response.
  operation: Operation,
}

impl DataTransferOperation {
  /// Wraps a submitted transfer so its caller can recover vendor data.
  pub(super) fn new(operation: Operation) -> Self {
    Self { operation }
  }

  /// Returns the identifier shared with this transfer's progress events.
  #[must_use]
  pub fn id(&self) -> OperationId {
    self.operation.id()
  }

  /// Waits for the transfer's response, preserving omitted and null data.
  /// Repeated waits return the same response or failure.
  ///
  /// # Errors
  ///
  /// A CSMS rejection includes its status in [`DataTransferError::error`]
  /// and its optional vendor data in [`DataTransferError::data`].
  pub async fn wait(
    &mut self,
  ) -> Result<DataTransferResponse, DataTransferError> {
    let outcome = self.operation.wait().await;
    let data = self
      .operation
      .result
      .borrow()
      .as_ref()
      .and_then(|reply| reply.vendor_data.clone());
    match outcome {
      Ok(OperationOutcome::Acknowledged { message_id, .. }) => {
        Ok(DataTransferResponse { message_id, data })
      }
      Err(error) => Err(DataTransferError { error, data }),
      Ok(_) => {
        unreachable!("a successful DataTransfer acknowledges its wire request")
      }
    }
  }

  /// Waits up to the supplied duration. On expiry, the transfer continues
  /// and a subsequent wait can retrieve its result.
  pub async fn wait_for(
    &mut self,
    duration: Duration,
  ) -> Option<Result<DataTransferResponse, DataTransferError>> {
    tokio::time::timeout(duration, self.wait()).await.ok()
  }
}

/// A command envelope has no observable effect until the engine receives it.
#[derive(Debug)]
pub(super) struct Submission {
  /// Correlation ID allocated before the command enters the queue.
  id: OperationId,
  /// Destination for progress events after the engine accepts the command.
  events: EventSink,
  /// Delivers the result to the caller independently of event subscribers.
  sender: watch::Sender<Option<ReceiptResult>>,
  /// Reserves submission capacity until completion or abandonment.
  permit: OwnedSemaphorePermit,
}

impl Submission {
  /// Transfers the receipt to the engine and announces submission.
  pub(super) fn accept(self) -> PendingOperation {
    let pending = PendingOperation(Arc::new(Pending {
      id: self.id,
      events: self.events,
      state: Mutex::new(State {
        delivery: Delivery::NotSent,
        request_ids: None,
        applied: false,
        completion: Some((self.sender, self.permit)),
      }),
    }));
    pending.0.emit(OperationStage::Submitted);
    pending
  }
}

/// Shared handle to an accepted command awaiting completion.
#[derive(Clone, Debug)]
pub(crate) struct PendingOperation(Arc<Pending>);

/// Completes an unfinished receipt as interrupted when its last owner drops.
#[derive(Debug)]
struct Pending {
  /// Identifier shared by the receipt and all progress events.
  id: OperationId,
  /// Weak publisher for this operation's progress.
  events: EventSink,
  /// Serializes delivery updates and final completion.
  state: Mutex<State>,
}

/// Evidence accumulated while an accepted operation is outstanding.
#[derive(Debug)]
struct State {
  /// Latest known stage of the request's transmission.
  delivery: Delivery,
  /// Identifiers captured when the write began.
  request_ids: Option<RequestIds>,
  /// Whether the local command took effect.
  applied: bool,
  /// Result channel and capacity permit taken together on first completion.
  completion:
    Option<(watch::Sender<Option<ReceiptResult>>, OwnedSemaphorePermit)>,
}

impl Pending {
  /// Publishes a progress event tagged with this operation's ID.
  fn emit(&self, stage: OperationStage) {
    self
      .events
      .emit(EventKind::Operation(OperationEvent { id: self.id, stage }));
  }

  /// Resolves the receipt once, releasing capacity before waking observers.
  fn finish(&self, mut result: Completion, vendor_data: Option<&Value>) {
    let mut state = self.state.lock().expect("operation state poisoned");
    let Some((result_tx, permit)) = state.completion.take() else {
      return;
    };
    if let Err(error) = &mut result {
      error.delivery = state.delivery;
      error.request_ids = state.request_ids.take();
      error.applied = state.applied;
    }
    drop(state);
    drop(permit);
    result_tx.send_replace(Some(ReceiptResult {
      outcome: result.clone(),
      vendor_data: vendor_data.cloned(),
    }));
    self.emit(OperationStage::Finished(result));
  }
}

impl Drop for Pending {
  fn drop(&mut self) {
    self.finish(
      Err(OperationError::new(
        ErrorKind::Interrupted,
        "The simulator stopped processing this operation.",
      )),
      None,
    );
  }
}

impl PendingOperation {
  /// Returns the submission ID for correlating follow-up calls.
  pub(crate) fn id(&self) -> OperationId {
    self.0.id
  }

  /// Records local application before announcing the change.
  pub(crate) fn applied(&self) {
    self
      .0
      .state
      .lock()
      .expect("operation state poisoned")
      .applied = true;
    self.0.emit(OperationStage::Applied);
  }

  /// Reports that the operation's OCPP call entered the outbound queue.
  pub(crate) fn queued(&self, action: &str) {
    self.0.emit(OperationStage::Queued {
      action: action.to_owned(),
    });
  }

  /// Saves correlation IDs once the request could have reached the peer.
  pub(super) fn begin_write(
    &self,
    message_id: &str,
    transaction_uid: Option<String>,
  ) {
    let mut state = self.0.state.lock().expect("operation state poisoned");
    state.delivery = Delivery::Uncertain;
    state.request_ids = Some(RequestIds {
      message_id: message_id.to_owned(),
      transaction_uid,
    });
  }

  /// Records receipt of a matching response, including an error response.
  pub(super) fn mark_responded(&self) {
    self
      .0
      .state
      .lock()
      .expect("operation state poisoned")
      .delivery = Delivery::Responded;
  }

  /// Reports the wire ID and action after a successful write.
  pub(crate) fn sent(&self, action: &str, message_id: &str) {
    self.0.emit(OperationStage::Sent {
      action: action.to_owned(),
      message_id: message_id.to_owned(),
    });
  }

  /// Resolves a command without waiting for an OCPP response.
  /// For `connect`, this happens after the WebSocket handshake.
  pub(crate) fn complete_local(&self) {
    self.complete(OperationOutcome::Local);
  }

  /// Resolves a successful operation without private reply data.
  pub(super) fn complete(&self, outcome: OperationOutcome) {
    self.0.finish(Ok(outcome), None);
  }

  /// Completes a remote exchange, retaining vendor data even on rejection.
  pub(super) fn finish_response(
    &self,
    result: Completion,
    vendor_data: Option<&Value>,
  ) {
    self.0.finish(result, vendor_data);
  }

  /// Resolves a failure with the delivery evidence collected so far.
  pub(crate) fn fail(&self, kind: ErrorKind, message: impl Into<String>) {
    self.0.finish(Err(OperationError::new(kind, message)), None);
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::OcppVersion;
  use crate::simulator::events::Publisher;
  use futures_util::FutureExt;
  use std::sync::atomic::{AtomicBool, Ordering};
  use std::task::{Context, Wake, Waker};
  use tokio::sync::Semaphore;

  struct CheckCompletion {
    receipt: Mutex<Operation>,
    capacity: Arc<Semaphore>,
    ready: AtomicBool,
  }

  impl Wake for CheckCompletion {
    fn wake(self: Arc<Self>) {
      let mut receipt = self.receipt.lock().unwrap();
      let ready =
        receipt.wait().now_or_never() == Some(Ok(OperationOutcome::Local));
      self.ready.store(
        ready && self.capacity.available_permits() == 1,
        Ordering::Relaxed,
      );
    }
  }

  #[tokio::test]
  async fn finished_wakes_observers_after_receipt_and_capacity_are_ready() {
    let (publisher, _, mut events) = Publisher::new(OcppVersion::V1_6);
    let capacity = Arc::new(Semaphore::new(1));
    let permit = capacity.clone().try_acquire_owned().unwrap();
    let (receipt, submission) = Operation::pair(1, publisher.events(), permit);
    let pending = submission.accept();
    events.recv().await.unwrap();
    let check = Arc::new(CheckCompletion {
      receipt: Mutex::new(receipt),
      capacity,
      ready: AtomicBool::new(false),
    });
    // Inspect both guarantees synchronously when the broadcast wakes a reader.
    let waker = Waker::from(check.clone());
    let mut event = std::pin::pin!(events.recv());
    assert!(
      event
        .as_mut()
        .poll(&mut Context::from_waker(&waker))
        .is_pending()
    );
    pending.complete_local();
    let EventKind::Operation(op) = event.await.unwrap().kind else {
      panic!("expected an operation event");
    };
    assert_eq!(
      op.stage,
      OperationStage::Finished(Ok(OperationOutcome::Local))
    );
    assert!(check.ready.load(Ordering::Relaxed));
  }
}
