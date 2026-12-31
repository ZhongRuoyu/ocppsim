//! Simulate an OCPP charge point in a Rust application.
//!
//! Each [`Simulator`] owns one charge point on the caller's Tokio runtime.
//! Instances have independent connectors, meter readings, transactions, and
//! connections to a charging station management system (CSMS).
//! The simulator supports OCPP 1.6, 2.0.1, and 2.1.
//! [`OcppVersion`] selects the protocol dialect.
//! The [protocol support reference] lists the actions modeled for each version.
//!
//! The default `terminal` feature provides the interactive `ocppsim` binary
//! and its `terminal::run` entry point.
//! Refer to the [GitHub repository README] for installation and usage
//! instructions.
//!
//! # Drive a local charge point
//!
//! This example uses Tokio's `macros` and `rt-multi-thread` features.
//! The simulator starts disconnected.
//! Physical connector IDs start at one.
//! Use a [`SimulatorHandle`] to submit a command, then await its
//! [`Operation`] before inspecting the resulting [`Snapshot`].
//!
//! ```
//! use ocppsim::{ConnectorStatus, Simulator, SimulatorSettings};
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!   let settings = SimulatorSettings::builder().connectors(2).build()?;
//!   let (simulator, _events) = Simulator::start(settings)?;
//!   let handle = simulator.handle();
//!   let mut change =
//!     handle.set_connector_status(2, ConnectorStatus::Preparing)?;
//!   change.wait().await?;
//!   let snapshot = handle.observations().snapshot();
//!   assert_eq!(snapshot.connectors[&2].status, ConnectorStatus::Preparing);
//!   simulator.shutdown().await?;
//!   Ok(())
//! }
//! ```
//!
//! # Connect to a CSMS
//!
//! Set the [connection target](SimulatorSettingsBuilder::connection) or load
//! a [named TOML profile](SimulatorSettings::from_profile).
//! Then submit [`SimulatorHandle::connect`] and await its receipt for the
//! WebSocket handshake.
//! Boot registration is a separate protocol exchange.
//! Observe [`EventKind::RegistrationChanged`] or inspect
//! [`Snapshot::registration`] before sending commands that require
//! registration.
//! [`BootRegistrationStatus::Rejected`] records a CSMS refusal.
//! [`BootRegistrationStatus::Failed`] means the exchange failed and the
//! simulator will retry.
//! Use [`SimulatorHandle::start_transaction_online`] and
//! [`SimulatorHandle::stop_transaction_online`] to require a registered
//! connection when the engine processes a start or stop.
//! When several controllers share a connector, pass the transaction's
//! local ID to [`SimulatorHandle::stop_transaction_if_current`] or
//! [`SimulatorHandle::stop_transaction_online_if_current`].
//!
//! Use [`SimulatorHandle::set_basic_auth_password`] to change credentials
//! at runtime. Both password aliases in [`SimulatorHandle::set_configuration`]
//! use [`PasswordPolicy::RequireTls`]. For a profile 1 lab connection, pass
//! [`PasswordPolicy::AllowPlaintext`] explicitly to the password setter.
//!
//! # Choose what to observe
//!
//! - **One command:** [`Operation::wait`] returns its [`OperationOutcome`] or
//!   an [`OperationError`]. If a connection drops after a write begins,
//!   [`OperationError::delivery`] tells you what is known about delivery.
//!   On failure, [`OperationError::was_applied`] records local application
//!   and [`OperationError::rejection_status`] identifies a CSMS rejection.
//!   Use [`OperationError::message_id`] and [`OperationError::transaction_uid`]
//!   to reconcile an attempted OCPP 2.x transaction event with the CSMS.
//!   A [transaction start](StartTransactionOperation::wait) returns the
//!   transaction and its optional OCPP message ID directly.
//!   A vendor transfer returns its private reply data through
//!   [`DataTransferOperation::wait`], including on a CSMS rejection.
//! - **Current state:** [`Observations::snapshot`] gives you an owned copy
//!   of the connector readings, transactions, configuration, and pending work.
//! - **Transitions and protocol traffic:** [`Simulator::start`] returns an
//!   initial [`Events`] subscription.
//!   Later subscriptions see new events.
//!   Subscribe before calling [`Observations::snapshot_with_sequence`] to
//!   build a view from the snapshot and subsequent events.
//!   [`ObservationError::Lagged`] reports missed events.
//!   Command receipts remain available independently.
//!
//! # Numeric precision
//!
//! [`MeterReading`] stores signed and unsigned 64-bit integers exactly.
//! Fractional measurements and charging limits use finite `f64` values.
//! For protocol integer fields, send integer literals. Decimal and exponent
//! forms can round to whole numbers or underflow to zero, even in control
//! fields. Strict validation operates on decoded JSON. Use `0` for integer
//! zero because the host's JSON features affect how `-0` is decoded.
//! The [protocol support reference] details the supported ranges.
//!
//! [protocol support reference]: https://github.com/ZhongRuoyu/ocppsim/blob/main/docs/ocpp-support.md
//! [GitHub repository README]: https://github.com/ZhongRuoyu/ocppsim

mod config;
mod embedded_schemas;
mod metering;
mod ocpp;
mod sensitive;
mod simulator;
#[cfg(feature = "terminal")]
pub mod terminal;

pub use metering::{
  MeterDelta, MeterError, MeterReading, MeterReadingLifetime, MeterUpdate,
  MeterValue,
};
pub use ocpp::{
  ConfigurationKey, ConnectorStatus, Measurand, MeterValueLocation,
  OcppVersion, RejectionStatus, StopReason,
};
pub use simulator::{
  BootRegistrationStatus, ConfigurationOrigin, ConfigurationValue,
  ConnectionState, Connector, ConnectorCondition, ConnectorPhase,
  DataTransferError, DataTransferOperation, DataTransferResponse, Delivery,
  Direction, ErrorKind, Event, EventKind, Events, InstanceId, MessageKind,
  ObservationError, Observations, Operation, OperationError, OperationEvent,
  OperationId, OperationOutcome, OperationStage, PasswordPolicy,
  PendingRequest, ProtocolObservation, RuntimeFault, SettingsError, Simulator,
  SimulatorHandle, SimulatorSettings, SimulatorSettingsBuilder, Snapshot,
  StartTransactionOperation, Transaction, TransactionStart,
};
#[cfg(feature = "terminal")]
pub use terminal::run;
