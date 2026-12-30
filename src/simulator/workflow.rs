//! Coordinates local state changes with outbound calls and their outcomes.

mod call_result;
mod configuration;
mod enqueue;
mod io;
mod metering;
mod operation;
mod state;
mod status;
mod transactions;
mod trigger;

pub(super) use configuration::validate_configuration_value;

pub(super) use operation::Dispatch;
