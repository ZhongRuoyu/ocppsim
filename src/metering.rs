//! Validates meter readings and applies per-connector updates.

use std::collections::BTreeMap;
use std::fmt;

use serde::Serialize;

use crate::ocpp::{Measurand, MeterUnit, MeterValueLocation, OcppVersion};

/// Reports an invalid meter reading or adjustment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MeterError {
  /// The imported energy register requires signed 64-bit whole watt-hours.
  InvalidEnergyRegister,
  /// State of charge must be between 0 and 100 percent inclusive.
  InvalidStateOfCharge,
  /// A display flag must be exactly zero or one.
  InvalidDisplayFlag,
  /// Power factor must be between -1 and 1 inclusive.
  InvalidPowerFactor,
  /// The supplied floating-point value was infinite or NaN.
  NonFinite,
  /// The numeric delta or its negation cannot be represented.
  DeltaOutOfRange,
}

impl fmt::Display for MeterError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(match self {
      Self::InvalidEnergyRegister => {
        "The energy register must be an integer in Wh."
      }
      Self::InvalidStateOfCharge => "SoC must be a percentage from 0 to 100.",
      Self::InvalidDisplayFlag => "Display flags must be 0 or 1.",
      Self::InvalidPowerFactor => "Power.Factor must be a ratio from -1 to 1.",
      Self::NonFinite => "Meter values and adjustments must be finite.",
      Self::DeltaOutOfRange => "Numeric adjustment is out of range.",
    })
  }
}

impl std::error::Error for MeterError {}

/// A numeric sample in a measurand's canonical unit.
///
/// Integer readings retain all 64 bits. Fractional readings use binary
/// floating point. [`MeterReading::new`] rejects non-finite samples.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(untagged)]
#[non_exhaustive]
pub enum MeterValue {
  /// A signed whole number of units.
  Integer(i64),
  /// An unsigned whole number of units.
  Unsigned(u64),
  /// A floating-point measurement.
  Float(f64),
}

impl MeterValue {
  /// Keeps the wire representation of zero consistent with snapshot equality.
  fn canonical(self) -> Self {
    match self {
      Self::Float(0.0) => Self::Float(0.0),
      other => other,
    }
  }

  /// Returns the integer reading if it fits in a signed 64-bit integer.
  #[must_use]
  pub fn as_i64(self) -> Option<i64> {
    i64::try_from(self.as_i128()?).ok()
  }

  /// Returns the integer reading if it is nonnegative.
  #[must_use]
  pub fn as_u64(self) -> Option<u64> {
    u64::try_from(self.as_i128()?).ok()
  }

  /// Returns the exact reading for either integer representation.
  #[must_use]
  pub fn as_i128(self) -> Option<i128> {
    match self {
      Self::Integer(value) => Some(value.into()),
      Self::Unsigned(value) => Some(value.into()),
      Self::Float(_) => None,
    }
  }

  /// Returns a finite float if the conversion preserves the value exactly.
  #[must_use]
  pub fn as_f64(self) -> Option<f64> {
    match self {
      Self::Float(value) => value.is_finite().then_some(value),
      _ => exact_integer_float(self.as_i128()?),
    }
  }
}

impl fmt::Display for MeterValue {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Integer(value) => value.fmt(f),
      Self::Unsigned(value) => value.fmt(f),
      // Keep the decimal point or exponent for floating-point readings.
      Self::Float(value) => write!(f, "{value:?}"),
    }
  }
}

/// How long the simulator retains a reading on its connector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MeterReadingLifetime {
  /// Persists across transactions, as with the imported energy register.
  Connector,
  /// Cleared when a transaction ends or its start is rolled back.
  /// A value set while idle can seed the next transaction.
  /// The OCPP 2.1 cable-loss counter resets to zero at the start if set.
  Transaction,
}

/// A measured value in the simulator's canonical unit for its [`Measurand`].
///
/// Pass a reading to [`MeterUpdate::Set`] or inspect readings in
/// [`Connector::readings`](crate::Connector::readings). The simulator chooses
/// the unit and measurement location.
/// For example, state of charge uses percent at the EV and imported energy
/// uses watt-hours.
///
/// ```
/// use ocppsim::{
///   Measurand, MeterReading, MeterReadingLifetime, MeterValue,
///   MeterValueLocation,
/// };
///
/// let voltage = MeterReading::new(Measurand::Voltage, 230.5)?;
/// assert_eq!(voltage.value(), MeterValue::Float(230.5));
/// let current = MeterReading::new(Measurand::CurrentImport, 16)?;
/// assert_eq!(current.value().as_i64(), Some(16));
///
/// let energy = MeterReading::energy(12_000);
/// assert_eq!(energy.unit(), "Wh");
/// assert_eq!(energy.lifetime(), MeterReadingLifetime::Connector);
///
/// let soc = MeterReading::soc(72.5)?;
/// assert_eq!(soc.location(), Some(MeterValueLocation::Ev));
/// assert_eq!(soc.lifetime(), MeterReadingLifetime::Transaction);
/// # Ok::<(), ocppsim::MeterError>(())
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct MeterReading {
  /// Quantity measured by the connector.
  pub(crate) measurand: Measurand,
  /// Numeric sample stored without rounding integer readings.
  pub(crate) value: MeterValue,
  /// Canonical unit symbol, empty for ratios and flags.
  pub(crate) unit: String,
  /// Point in the power path where the sample was taken.
  pub(crate) location: Option<MeterValueLocation>,
}

impl MeterReading {
  /// Returns the OCPP measurand represented by this reading.
  #[must_use]
  pub fn measurand(&self) -> Measurand {
    self.measurand
  }

  /// Returns the measured value, retaining integer precision.
  #[must_use]
  pub fn value(&self) -> MeterValue {
    self.value
  }

  /// Returns the canonical unit, such as `Wh`, `W`, `A`, or `Percent`.
  /// A dimensionless ratio or display flag has the empty unit string.
  #[must_use]
  pub fn unit(&self) -> &str {
    &self.unit
  }

  /// Returns the measurement location, or `None` when the location is omitted.
  #[must_use]
  pub fn location(&self) -> Option<MeterValueLocation> {
    self.location
  }

  /// Returns the retention policy for this measurand.
  #[must_use]
  pub fn lifetime(&self) -> MeterReadingLifetime {
    match self.measurand {
      Measurand::EnergyActiveExportRegister
      | Measurand::EnergyActiveImportRegister
      | Measurand::EnergyActiveImportLocalGenerationRegister
      | Measurand::EnergyActiveNet
      | Measurand::EnergyApparentExport
      | Measurand::EnergyApparentImport
      | Measurand::EnergyApparentNet
      | Measurand::EnergyReactiveExportRegister
      | Measurand::EnergyReactiveImportRegister
      | Measurand::EnergyReactiveNet
      | Measurand::Frequency
      | Measurand::Temperature
      | Measurand::Rpm => MeterReadingLifetime::Connector,
      Measurand::CurrentExport
      | Measurand::CurrentExportOffered
      | Measurand::CurrentExportMinimum
      | Measurand::CurrentImport
      | Measurand::CurrentImportOffered
      | Measurand::CurrentImportMinimum
      | Measurand::CurrentOffered
      | Measurand::DisplayPresentSoc
      | Measurand::DisplayMinimumSoc
      | Measurand::DisplayTargetSoc
      | Measurand::DisplayMaximumSoc
      | Measurand::DisplayRemainingTimeToMinimumSoc
      | Measurand::DisplayRemainingTimeToTargetSoc
      | Measurand::DisplayRemainingTimeToMaximumSoc
      | Measurand::DisplayChargingComplete
      | Measurand::DisplayBatteryEnergyCapacity
      | Measurand::DisplayInletHot
      | Measurand::EnergyActiveExportInterval
      | Measurand::EnergyActiveImportInterval
      | Measurand::EnergyActiveImportCableLoss
      | Measurand::EnergyActiveSetpointInterval
      | Measurand::EnergyReactiveExportInterval
      | Measurand::EnergyReactiveImportInterval
      | Measurand::EnergyRequestTarget
      | Measurand::EnergyRequestMinimum
      | Measurand::EnergyRequestMaximum
      | Measurand::EnergyRequestMinimumV2X
      | Measurand::EnergyRequestMaximumV2X
      | Measurand::EnergyRequestBulk
      | Measurand::PowerActiveExport
      | Measurand::PowerActiveImport
      | Measurand::PowerActiveSetpoint
      | Measurand::PowerActiveResidual
      | Measurand::PowerExportMinimum
      | Measurand::PowerExportOffered
      | Measurand::PowerFactor
      | Measurand::PowerImportOffered
      | Measurand::PowerImportMinimum
      | Measurand::PowerOffered
      | Measurand::PowerReactiveExport
      | Measurand::PowerReactiveImport
      | Measurand::Soc
      | Measurand::Voltage
      | Measurand::VoltageMinimum
      | Measurand::VoltageMaximum => MeterReadingLifetime::Transaction,
    }
  }

  /// Builds a reading in the measurand's canonical OCPP unit and location.
  /// Accepts signed and unsigned integers up to 64 bits and finite floats.
  /// Stores floating-point zero as positive zero.
  /// Pass an integer for whole-Wh register readings.
  /// Check [`Measurand::is_supported`] for the version of the simulator
  /// that will receive the reading.
  ///
  /// # Errors
  ///
  /// Returns [`MeterError::NonFinite`] for NaN or infinity.
  /// Returns an error for a non-integer imported energy register or a value
  /// outside its signed 64-bit range, a state of charge outside 0 through 100,
  /// a display flag other than 0 or 1, or a power factor outside -1 through 1.
  pub fn new(
    measurand: Measurand,
    value: impl Into<MeterValue>,
  ) -> Result<Self, MeterError> {
    let reading = Self {
      measurand,
      value: value.into().canonical(),
      unit: default_unit(measurand).to_string(),
      location: default_location(measurand),
    };
    reading.validate()?;
    Ok(reading)
  }

  /// Builds a reading for [`Measurand::EnergyActiveImportRegister`] in whole
  /// watt-hours.
  /// Each connector starts with this register at zero.
  #[must_use]
  pub fn energy(value_wh: i64) -> Self {
    Self {
      measurand: Measurand::EnergyActiveImportRegister,
      value: value_wh.into(),
      unit: MeterUnit::Wh.as_str().to_string(),
      location: None,
    }
  }

  /// Builds an EV state-of-charge reading in percent, from 0 through 100.
  ///
  /// # Errors
  ///
  /// Returns [`MeterError::NonFinite`] for NaN or infinity and
  /// [`MeterError::InvalidStateOfCharge`] outside the percentage range.
  pub fn soc(percent: f64) -> Result<Self, MeterError> {
    Self::new(Measurand::Soc, percent)
  }

  /// Checks the invariants needed by the built-in measurement commands.
  fn validate(&self) -> Result<(), MeterError> {
    if matches!(self.value, MeterValue::Float(value) if !value.is_finite()) {
      return Err(MeterError::NonFinite);
    }
    match self.measurand {
      Measurand::Soc
      | Measurand::DisplayPresentSoc
      | Measurand::DisplayMinimumSoc
      | Measurand::DisplayTargetSoc
      | Measurand::DisplayMaximumSoc => {
        if self.unit != MeterUnit::Percent.as_str()
          || self
            .value
            .as_f64()
            .is_none_or(|v| !(0.0..=100.0).contains(&v))
        {
          return Err(MeterError::InvalidStateOfCharge);
        }
      }
      // OCPP 1.6 transaction boundaries require an integer Wh register.
      Measurand::EnergyActiveImportRegister
        if self.unit != MeterUnit::Wh.as_str()
          || self.value.as_i64().is_none() =>
      {
        return Err(MeterError::InvalidEnergyRegister);
      }
      Measurand::DisplayChargingComplete | Measurand::DisplayInletHot
        if !matches!(self.value.as_f64(), Some(0.0 | 1.0)) =>
      {
        return Err(MeterError::InvalidDisplayFlag);
      }
      Measurand::PowerFactor
        if self
          .value
          .as_f64()
          .is_none_or(|v| !(-1.0..=1.0).contains(&v)) =>
      {
        return Err(MeterError::InvalidPowerFactor);
      }
      _ => {}
    }
    Ok(())
  }
}

/// A signed amount to add to a reading in its stored unit.
///
/// Use an integer delta for a whole-Wh energy register.
/// Use a floating-point delta for a fractional change such as half a
/// percentage point of charge. Mixed adjustments require both operands
/// to be exactly representable as finite `f64` values. The sum uses
/// floating-point arithmetic. A nonzero adjustment that would leave the
/// reading unchanged fails.
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub enum MeterDelta {
  /// Adds or subtracts a whole number of units using exact integer arithmetic
  /// when the stored value is also an integer.
  Integer(i128),
  /// Adds or subtracts a floating-point amount.
  /// Applying the delta requires a finite value and a result representable
  /// for the measurand.
  Float(f64),
}

impl MeterDelta {
  /// Reverses a delta's sign.
  ///
  /// # Errors
  ///
  /// Returns [`MeterError::DeltaOutOfRange`] on integer overflow and
  /// [`MeterError::NonFinite`] for NaN or infinity.
  pub fn negated(self) -> Result<Self, MeterError> {
    match self {
      Self::Integer(value) => value
        .checked_neg()
        .map(Self::Integer)
        .ok_or(MeterError::DeltaOutOfRange),
      Self::Float(value) if value.is_finite() => Ok(Self::Float(-value)),
      Self::Float(_) => Err(MeterError::NonFinite),
    }
  }

  /// Tests for a no-op adjustment in either numeric representation.
  fn is_zero(self) -> bool {
    match self {
      Self::Integer(value) => value == 0,
      Self::Float(value) => value == 0.0,
    }
  }

  /// Returns a finite delta, rejecting integers that would lose precision.
  fn float_value(self) -> Result<f64, String> {
    match self {
      Self::Integer(value) => exact_integer_float(value)
        .ok_or_else(|| "Adjustment would lose integer precision.".to_string()),
      Self::Float(value) if value.is_finite() => Ok(value),
      Self::Float(_) => Err(MeterError::NonFinite.to_string()),
    }
  }
}

impl From<MeterValue> for MeterDelta {
  fn from(value: MeterValue) -> Self {
    match value {
      MeterValue::Integer(value) => Self::Integer(value.into()),
      MeterValue::Unsigned(value) => Self::Integer(value.into()),
      MeterValue::Float(value) => Self::Float(value),
    }
  }
}

/// Accepts the same primitive inputs for readings and adjustments.
macro_rules! meter_conversions {
  ($variant:ident, $($ty:ty),+) => {$(
    impl From<$ty> for MeterValue {
      fn from(value: $ty) -> Self {
        Self::$variant(value.into())
      }
    }

    impl From<$ty> for MeterDelta {
      fn from(value: $ty) -> Self {
        MeterValue::from(value).into()
      }
    }
  )+};
}

meter_conversions!(Integer, i8, i16, i32, i64);
meter_conversions!(Unsigned, u8, u16, u32, u64);
meter_conversions!(Float, f32, f64);

impl From<i128> for MeterDelta {
  fn from(value: i128) -> Self {
    Self::Integer(value)
  }
}

/// An absolute reading or a signed adjustment in the stored reading's unit.
///
/// Use [`crate::SimulatorHandle::update_meter`] to apply the change locally.
/// Use [`crate::SimulatorHandle::send_meter_with_update`] to also report the
/// new value to the CSMS.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum MeterUpdate {
  /// Insert or replace the reading for its measurand.
  Set(MeterReading),
  /// Add the delta to the current reading for the given measurand.
  /// An unset reading, a display flag, or an invalid result fails the update
  /// and leaves the stored value alone.
  Adjust(Measurand, MeterDelta),
}

/// Connector readings keyed by measurand, with an initialized energy register.
#[derive(Debug, Clone)]
pub struct MeterReadings {
  /// Latest sample for each configured quantity.
  readings: BTreeMap<Measurand, MeterReading>,
}

impl Default for MeterReadings {
  fn default() -> Self {
    let energy = MeterReading::energy(0);
    Self {
      readings: BTreeMap::from([(energy.measurand, energy)]),
    }
  }
}

impl MeterReadings {
  /// Validates and replaces one reading without changing other measurands.
  pub fn set(&mut self, reading: MeterReading) -> Result<(), MeterError> {
    reading.validate()?;
    self.readings.insert(reading.measurand, reading);
    Ok(())
  }

  /// Resets configured cable-loss energy at the start of a transaction.
  ///
  /// OCPP 2.1 defines cable loss as a per-transaction counter. Other prepared
  /// readings, including `SoC`, retain their supplied starting values.
  pub fn begin_transaction(&mut self) {
    if let Some(reading) = self
      .readings
      .get_mut(&Measurand::EnergyActiveImportCableLoss)
    {
      reading.value = 0.into();
    }
  }

  /// Clears readings scoped to a transaction after it ends or is cancelled.
  ///
  /// Call when finalizing the matching transaction, not when queuing a stop.
  pub fn clear_transaction_readings(&mut self) {
    self.readings.retain(|_, reading| {
      reading.lifetime() != MeterReadingLifetime::Transaction
    });
  }

  /// Returns a previously set reading, or none when it is unknown.
  pub fn get(&self, measurand: Measurand) -> Option<&MeterReading> {
    self.readings.get(&measurand)
  }

  /// Returns a validated reading after adding a signed delta without mutation.
  ///
  /// Unset readings, boolean flags, invalid results, and overflow are rejected.
  pub fn adjusted(
    &self,
    measurand: Measurand,
    delta: &MeterDelta,
  ) -> Result<MeterReading, String> {
    if matches!(
      measurand,
      Measurand::DisplayChargingComplete | Measurand::DisplayInletHot
    ) {
      return Err(format!(
        "{} supports absolute assignments only.",
        measurand.as_str(),
      ));
    }
    let mut reading = self.get(measurand).cloned().ok_or_else(|| {
      format!(
        "No {} reading is set. Set it before adjusting.",
        measurand.as_str(),
      )
    })?;
    reading.value = checked_adjustment(reading.value, *delta)?.canonical();
    reading.validate().map_err(|error| {
      format!("{} adjustment is out of range: {error}", measurand.as_str())
    })?;
    Ok(reading)
  }

  /// Snapshots all known readings in a stable order for outbound messages.
  pub fn snapshot(&self) -> Vec<MeterReading> {
    self.readings.values().cloned().collect()
  }

  /// Snapshots only readings defined by the selected OCPP version.
  pub fn for_protocol(&self, protocol: OcppVersion) -> Vec<MeterReading> {
    self
      .readings
      .values()
      .filter(|reading| reading.measurand.is_supported(protocol))
      .cloned()
      .collect()
  }

  /// Returns the integer Wh register used by OCPP 1.6 transaction boundaries.
  pub fn energy_wh(&self) -> i64 {
    self.readings[&Measurand::EnergyActiveImportRegister]
      .value
      .as_i64()
      .expect("the energy register is initialized and validated on update")
  }
}

/// Canonical input units; OCPP also permits scaled alternatives on the wire.
pub(crate) fn default_unit(measurand: Measurand) -> &'static str {
  match measurand {
    Measurand::CurrentExport
    | Measurand::CurrentExportOffered
    | Measurand::CurrentExportMinimum
    | Measurand::CurrentImport
    | Measurand::CurrentImportOffered
    | Measurand::CurrentImportMinimum
    | Measurand::CurrentOffered => "A",
    Measurand::DisplayPresentSoc
    | Measurand::DisplayMinimumSoc
    | Measurand::DisplayTargetSoc
    | Measurand::DisplayMaximumSoc
    | Measurand::Soc => "Percent",
    Measurand::DisplayRemainingTimeToMinimumSoc
    | Measurand::DisplayRemainingTimeToTargetSoc
    | Measurand::DisplayRemainingTimeToMaximumSoc => "s",
    Measurand::DisplayChargingComplete
    | Measurand::DisplayInletHot
    | Measurand::PowerFactor => "",
    Measurand::DisplayBatteryEnergyCapacity
    | Measurand::EnergyActiveExportInterval
    | Measurand::EnergyActiveExportRegister
    | Measurand::EnergyActiveImportInterval
    | Measurand::EnergyActiveImportRegister
    | Measurand::EnergyActiveImportCableLoss
    | Measurand::EnergyActiveImportLocalGenerationRegister
    | Measurand::EnergyActiveNet
    | Measurand::EnergyActiveSetpointInterval
    | Measurand::EnergyRequestTarget
    | Measurand::EnergyRequestMinimum
    | Measurand::EnergyRequestMaximum
    | Measurand::EnergyRequestMinimumV2X
    | Measurand::EnergyRequestMaximumV2X
    | Measurand::EnergyRequestBulk => "Wh",
    Measurand::EnergyApparentExport
    | Measurand::EnergyApparentImport
    | Measurand::EnergyApparentNet => "VAh",
    Measurand::EnergyReactiveExportInterval
    | Measurand::EnergyReactiveExportRegister
    | Measurand::EnergyReactiveImportInterval
    | Measurand::EnergyReactiveImportRegister
    | Measurand::EnergyReactiveNet => "varh",
    Measurand::Frequency => "Hz",
    Measurand::PowerActiveExport
    | Measurand::PowerActiveImport
    | Measurand::PowerActiveSetpoint
    | Measurand::PowerActiveResidual
    | Measurand::PowerExportMinimum
    | Measurand::PowerExportOffered
    | Measurand::PowerImportOffered
    | Measurand::PowerImportMinimum
    | Measurand::PowerOffered => "W",
    Measurand::PowerReactiveExport | Measurand::PowerReactiveImport => "var",
    Measurand::Voltage
    | Measurand::VoltageMinimum
    | Measurand::VoltageMaximum => "V",
    Measurand::Temperature => "Celsius",
    Measurand::Rpm => "RPM",
  }
}

/// Vehicle parameters are distinguished from station diagnostics and outlets.
fn default_location(measurand: Measurand) -> Option<MeterValueLocation> {
  match measurand {
    Measurand::DisplayPresentSoc
    | Measurand::DisplayMinimumSoc
    | Measurand::DisplayTargetSoc
    | Measurand::DisplayMaximumSoc
    | Measurand::DisplayRemainingTimeToMinimumSoc
    | Measurand::DisplayRemainingTimeToTargetSoc
    | Measurand::DisplayRemainingTimeToMaximumSoc
    | Measurand::DisplayChargingComplete
    | Measurand::DisplayBatteryEnergyCapacity
    | Measurand::DisplayInletHot
    | Measurand::EnergyRequestTarget
    | Measurand::EnergyRequestMinimum
    | Measurand::EnergyRequestMaximum
    | Measurand::EnergyRequestMinimumV2X
    | Measurand::EnergyRequestMaximumV2X
    | Measurand::EnergyRequestBulk
    | Measurand::Soc => Some(MeterValueLocation::Ev),
    Measurand::Frequency => Some(MeterValueLocation::Inlet),
    Measurand::Temperature | Measurand::Rpm => Some(MeterValueLocation::Body),
    _ => None,
  }
}

/// Adds whole units exactly and checks both operands before mixing types.
fn checked_adjustment(
  value: MeterValue,
  delta: MeterDelta,
) -> Result<MeterValue, String> {
  let out_of_range = || MeterError::DeltaOutOfRange.to_string();
  if delta.is_zero() {
    return Ok(value);
  }
  if let (Some(integer), MeterDelta::Integer(delta)) = (value.as_i128(), delta)
  {
    let result = integer.checked_add(delta).ok_or_else(out_of_range)?;
    return i64::try_from(result)
      .map(MeterValue::Integer)
      .or_else(|_| u64::try_from(result).map(MeterValue::Unsigned))
      .map_err(|_| out_of_range());
  }

  let value = MeterDelta::from(value).float_value()?;
  let result = value + delta.float_value()?;
  if !result.is_finite() {
    return Err(out_of_range());
  }
  if result.total_cmp(&value).is_eq() {
    return Err(
      "Adjustment is too small to represent without losing precision."
        .to_string(),
    );
  }
  Ok(MeterValue::Float(result))
}

/// Converts an integer only when all significant bits fit in a float.
fn exact_integer_float(integer: i128) -> Option<f64> {
  let magnitude = integer.unsigned_abs();
  let significant_bits = magnitude.bit_width();
  if magnitude.trailing_zeros() < significant_bits.saturating_sub(53) {
    return None;
  }
  // The representability check above proves this numeric cast is exact.
  #[allow(clippy::cast_precision_loss)]
  let value = integer as f64;
  Some(value)
}
