//! Runs the interactive OCPP charge point simulator.

use anyhow::Result;

#[tokio::main]
/// Starts the Tokio runtime and delegates to the terminal interface.
async fn main() -> Result<()> {
  ocppsim::terminal::run().await
}
