//! Run a local charge point, optionally reporting its meter to a CSMS.

use std::error::Error;
use std::time::Duration;

use ocppsim::{
  BootRegistrationStatus, EventKind, Measurand, MeterReading, MeterUpdate,
  Simulator, SimulatorSettings,
};

#[tokio::main]
/// Sets a local energy reading and reports it if a CSMS URL was supplied.
async fn main() -> Result<(), Box<dyn Error>> {
  let target = std::env::args().nth(1);
  let mut settings = SimulatorSettings::builder().connectors(1);
  if let Some(url) = &target {
    settings = settings.connection(url, "CP-001");
  }

  let (simulator, mut events) = Simulator::start(settings.build()?)?;
  let handle = simulator.handle();
  handle
    .update_meter(1, MeterUpdate::Set(MeterReading::energy(12_000)))?
    .wait()
    .await?;

  if target.is_some() {
    handle.connect()?.wait().await?;
    // The handshake and boot registration have distinct outcomes.
    tokio::time::timeout(Duration::from_secs(30), async {
      loop {
        match events.recv().await?.kind {
          EventKind::RegistrationChanged(Some(
            BootRegistrationStatus::Accepted,
          )) => {
            return Ok::<_, Box<dyn Error>>(());
          }
          EventKind::RegistrationChanged(Some(
            BootRegistrationStatus::Rejected,
          )) => {
            return Err("Boot registration rejected".into());
          }
          // Pending registration and failed exchanges retry within our wait.
          _ => {}
        }
      }
    })
    .await??;
    handle
      .send_meter(1, Measurand::EnergyActiveImportRegister)?
      .wait()
      .await?;
    handle.disconnect()?.wait().await?;
  }

  let snapshot = handle.observations().snapshot();
  let energy = &snapshot.connectors[&1].readings[0];
  println!("Connector 1: {} {}", energy.value(), energy.unit());
  simulator.shutdown().await?;
  Ok(())
}
