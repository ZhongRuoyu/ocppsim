//! Validates meter readings and applies per-connector updates.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

use serde_json::Number;

use crate::ocpp::{Measurand, MeterUnit, MeterValueLocation, OcppVersion};

/// Maximum size of a stored reading or projected number in JSON notation.
/// Includes the sign, decimal point and exponent.
pub(crate) const MAX_NUMBER_BYTES: usize = 80;

/// Why a meter reading or delta could not be constructed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MeterError {
  /// The JSON representation of the reading exceeds 80 bytes.
  ValueTooLong,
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
      Self::ValueTooLong => {
        return write!(f, "Meter values must fit in {MAX_NUMBER_BYTES} bytes.");
      }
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
/// use ocppsim::{MeterReading, MeterReadingLifetime, MeterValueLocation};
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
  pub(crate) value: Number,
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
  pub fn value(&self) -> &Number {
    &self.value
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
  /// Retains the supplied JSON number without rounding or truncating it.
  /// Check [`Measurand::is_supported`] for the version of the simulator
  /// that will receive the reading.
  ///
  /// # Errors
  ///
  /// Returns [`MeterError::ValueTooLong`] if the JSON number exceeds 80 bytes.
  /// Returns an error for a non-integer imported energy register or a value
  /// outside its signed 64-bit range, a state of charge outside 0 through 100,
  /// a display flag other than 0 or 1, or a power factor outside -1 through 1.
  pub fn new(measurand: Measurand, value: Number) -> Result<Self, MeterError> {
    let reading = Self {
      measurand,
      value,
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
    let value = Number::from_f64(percent).ok_or(MeterError::NonFinite)?;
    Self::new(Measurand::Soc, value)
  }

  /// Checks the invariants needed by the built-in measurement commands.
  fn validate(&self) -> Result<(), MeterError> {
    // Snapshots and connector events copy readings outside payload projection.
    if self.value.as_str().len() > MAX_NUMBER_BYTES {
      return Err(MeterError::ValueTooLong);
    }
    match self.measurand {
      Measurand::Soc
      | Measurand::DisplayPresentSoc
      | Measurand::DisplayMinimumSoc
      | Measurand::DisplayTargetSoc
      | Measurand::DisplayMaximumSoc => {
        if self.unit != MeterUnit::Percent.as_str()
          || compare_meter_bound(&self.value, 0).is_lt()
          || compare_meter_bound(&self.value, 100).is_gt()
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
        if !compare_meter_bound(&self.value, 0).is_eq()
          && !compare_meter_bound(&self.value, 1).is_eq() =>
      {
        return Err(MeterError::InvalidDisplayFlag);
      }
      Measurand::PowerFactor
        if compare_meter_bound(&self.value, -1).is_lt()
          || compare_meter_bound(&self.value, 1).is_gt() =>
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
/// percentage point of charge.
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
      Self::Integer(value) => exact_integer_float(value),
      Self::Float(value) if value.is_finite() => Ok(value),
      Self::Float(_) => Err(MeterError::NonFinite.to_string()),
    }
  }
}

impl TryFrom<Number> for MeterDelta {
  type Error = MeterError;

  /// Converts a JSON integer exactly, or a JSON fraction to a finite float.
  /// Returns an error for overflow or a nonzero fraction that rounds to zero.
  fn try_from(value: Number) -> Result<Self, Self::Error> {
    if let Some(integer) = value.as_i128() {
      return Ok(Self::Integer(integer));
    }
    if let Some(float) = fraction_for_adjustment(&value) {
      return Ok(Self::Float(float));
    }
    Err(MeterError::DeltaOutOfRange)
  }
}

impl From<i32> for MeterDelta {
  fn from(value: i32) -> Self {
    Self::Integer(value.into())
  }
}

impl From<i64> for MeterDelta {
  fn from(value: i64) -> Self {
    Self::Integer(value.into())
  }
}

impl From<u64> for MeterDelta {
  fn from(value: u64) -> Self {
    Self::Integer(value.into())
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
    reading.value = checked_adjustment(&reading.value, delta)?;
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

/// Adds a signed delta within the JSON number range using exact integer math.
fn checked_adjustment(
  value: &Number,
  delta: &MeterDelta,
) -> Result<Number, String> {
  let out_of_range = || MeterError::DeltaOutOfRange.to_string();
  if delta.is_zero() {
    return Ok(value.clone());
  }
  if let (Some(value), MeterDelta::Integer(delta)) = (value.as_i128(), delta) {
    let result = value.checked_add(*delta).ok_or_else(out_of_range)?;
    return Number::from_i128(result).ok_or_else(out_of_range);
  }

  let value = float_value_for_adjustment(value)?;
  let result = value + delta.float_value()?;
  if result.total_cmp(&value).is_eq() {
    return Err(
      "Adjustment is too small to represent without losing precision."
        .to_string(),
    );
  }
  Number::from_f64(result).ok_or_else(out_of_range)
}

/// Rejects float conversions that would round an integer reading.
fn float_value_for_adjustment(value: &Number) -> Result<f64, String> {
  if let Some(integer) = value.as_i128() {
    return exact_integer_float(integer);
  }
  fraction_for_adjustment(value)
    .ok_or_else(|| MeterError::DeltaOutOfRange.to_string())
}

/// Preserves the distinction between an exact zero and a fraction that
/// underflows during conversion to floating point.
fn fraction_for_adjustment(number: &Number) -> Option<f64> {
  if !number.is_f64() {
    return None;
  }
  let value = number.as_f64()?;
  (value != 0.0 || compare_meter_bound(number, 0).is_eq()).then_some(value)
}

/// Compares the stored JSON decimal to a meter bound (0, -1, 1, or 100).
fn compare_meter_bound(number: &Number, bound: i8) -> Ordering {
  debug_assert!(matches!(bound, -1 | 0 | 1 | 100));
  if let Some(integer) = number.as_i64() {
    return integer.cmp(&i64::from(bound));
  }
  let Some(float) = number.as_f64() else {
    // A JSON number outside the finite float range exceeds every meter bound
    // in magnitude.
    return if number.to_string().starts_with('-') {
      Ordering::Less
    } else {
      Ordering::Greater
    };
  };
  let bound_float = f64::from(bound);
  if float < bound_float {
    return Ordering::Less;
  }
  if float > bound_float {
    return Ordering::Greater;
  }

  // Rounding landed on the bound. Immediately below a power of ten the
  // significant digits start with 9 (e.g. 99.999...). At the bound the
  // only nonzero digit is 1. Immediately above it another digit is nonzero.
  // The exponent changes the scale, but preserves those digits.
  let text = number.to_string();
  let coefficient = text.split(['e', 'E']).next().expect("JSON number");
  let mut nonzero = coefficient.bytes().filter(|d| matches!(d, b'1'..=b'9'));
  let magnitude = match nonzero.next() {
    Some(_) if bound == 0 => Ordering::Greater,
    Some(b'9') => Ordering::Less,
    Some(_) if nonzero.next().is_some() => Ordering::Greater,
    _ => Ordering::Equal,
  };
  if text.starts_with('-') {
    magnitude.reverse()
  } else {
    magnitude
  }
}

/// Converts an integer only when all significant bits fit in a float.
fn exact_integer_float(integer: i128) -> Result<f64, String> {
  let magnitude = integer.unsigned_abs();
  let significant_bits = magnitude.bit_width();
  if magnitude.trailing_zeros() < significant_bits.saturating_sub(53) {
    return Err("Adjustment would lose integer precision.".to_string());
  }
  // The representability check above proves this numeric cast is exact.
  #[allow(clippy::cast_precision_loss)]
  let value = integer as f64;
  Ok(value)
}
