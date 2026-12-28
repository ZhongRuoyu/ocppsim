//! Validates a charging profile before any installation or remote start.

use std::cmp::Ordering;

use anyhow::anyhow;
use chrono::{DateTime, FixedOffset};
use serde_json::Value;

use super::super::types::{ProfileScope, StoredChargingProfile};
use super::super::{ChargingRateUnit, OcppVersion};
use super::request::{optional_i64_field, optional_string_field};
use ProfileError::Rejected;

/// Distinguishes malformed input from a negative charging profile decision.
#[derive(Debug)]
pub(super) enum ProfileError {
  /// The handler cannot read a required field.
  Malformed(anyhow::Error),
  /// The profile is inconsistent or requires an unsupported capability.
  Rejected(&'static str),
}

impl From<anyhow::Error> for ProfileError {
  fn from(error: anyhow::Error) -> Self {
    Self::Malformed(error)
  }
}

/// Carries the distinction through all levels of a schedule.
type ProfileResult<T> = Result<T, ProfileError>;

/// Resolves the identity and checks every schedule before selecting a limit.
pub(super) fn parse_profile(
  protocol: OcppVersion,
  target: u16,
  profile: &Value,
  scope: ProfileScope,
) -> ProfileResult<StoredChargingProfile> {
  let id_v1 = optional_i64_field(profile, "chargingProfileId")?;
  let id_v2 = optional_i64_field(profile, "id")?;
  let id = if protocol == OcppVersion::V1_6 {
    id_v1
  } else {
    id_v2
  };
  let stack_level = optional_i64_field(profile, "stackLevel")?.unwrap_or(0);
  if stack_level < 0 {
    return Err(Rejected("InvalidStackLevel"));
  }
  let kind = optional_string_field(profile, "chargingProfileKind")?;
  validate_kind(protocol, profile, scope, kind.as_deref())?;

  // Permissive mode also accepts a single object or a flat schedule.
  // Never fall back to a flat limit if the supplied schedule is invalid.
  let schedules = match profile.get("chargingSchedule") {
    Some(Value::Array(items)) => items.as_slice(),
    Some(item) => std::slice::from_ref(item),
    None => std::slice::from_ref(profile),
  };
  if profile.get("chargingSchedule").is_some()
    && profile.get("chargingSchedulePeriod").is_some()
  {
    return Err(Rejected("InvalidSchedule"));
  }
  let (first, others) = schedules
    .split_first()
    .ok_or_else(|| anyhow!("Missing charging schedule."))?;
  let validate =
    |schedule| validate_schedule(protocol, schedule, kind.as_deref(), scope);
  let (unit, limit) = validate(first)?;
  // Prefer a specific rejection for an unsupported option in a later
  // schedule. K01.FR.34 otherwise precludes multiple schedules without
  // ISO 15118 negotiation.
  for schedule in others {
    validate(schedule)?;
  }
  if !others.is_empty() {
    return Err(Rejected("InvalidSchedule"));
  }
  Ok(StoredChargingProfile {
    target,
    id,
    unit,
    scope,
    stack_level,
    limit: limit.value,
    tenths: limit.whole_tenths(),
  })
}

/// Checks kind, validity and capability constraints shared by all schedules.
fn validate_kind(
  protocol: OcppVersion,
  profile: &Value,
  scope: ProfileScope,
  kind: Option<&str>,
) -> ProfileResult<()> {
  if !matches!(kind, None | Some("Absolute" | "Relative" | "Recurring")) {
    return Err(Rejected("UnsupportedKind"));
  }
  if scope == ProfileScope::StationMaximum && kind == Some("Relative") {
    return Err(Rejected("InvalidProfile"));
  }
  let recurrence = optional_string_field(profile, "recurrencyKind")?;
  if let Some(recurrence) = recurrence.as_deref()
    && (!matches!(recurrence, "Daily" | "Weekly")
      || kind.is_some_and(|kind| kind != "Recurring"))
  {
    return Err(Rejected("InvalidProfile"));
  }
  if let (Some(from), Some(to)) = (
    timestamp(profile, "validFrom")?,
    timestamp(profile, "validTo")?,
  ) && from >= to
  {
    return Err(Rejected("InvalidProfile"));
  }
  if protocol == OcppVersion::V2_1 {
    // K01.FR.121-122. Static schedules cannot carry dynamic updates.
    if profile.get("dynUpdateInterval").is_some()
      || profile.get("dynUpdateTime").is_some()
      || optional_i64_field(profile, "maxOfflineDuration")?
        .is_some_and(|v| v < 0)
    {
      return Err(Rejected("InvalidProfile"));
    }
    if profile.get("chargingSchedule").is_some() {
      // A permissive request may also place options at profile level.
      check_schedule_options(profile)?;
    }
  }
  Ok(())
}

/// Parses explicit times even when schema format checking is disabled.
fn timestamp(
  value: &Value,
  key: &str,
) -> anyhow::Result<Option<DateTime<FixedOffset>>> {
  value
    .get(key)
    .map(|time| {
      time
        .as_str()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .ok_or_else(|| anyhow!("{key} must be a date-time."))
    })
    .transpose()
}

/// Checks capabilities that cannot be represented by a fixed limit.
fn check_schedule_options(schedule: &Value) -> ProfileResult<()> {
  if schedule
    .get("useLocalTime")
    .is_some_and(|flag| flag != false)
    || optional_i64_field(schedule, "randomizedDelay")?.is_some_and(|v| v != 0)
    || schedule.get("limitAtSoC").is_some()
  {
    return Err(Rejected("InvalidSchedule"));
  }
  Ok(())
}

/// Checks the time basis and all periods, retaining only the first limit.
fn validate_schedule(
  protocol: OcppVersion,
  schedule: &Value,
  kind: Option<&str>,
  scope: ProfileScope,
) -> ProfileResult<(ChargingRateUnit, Decimal)> {
  if protocol == OcppVersion::V2_1 {
    check_schedule_options(schedule)?;
  }
  if protocol != OcppVersion::V1_6 {
    optional_i64_field(schedule, "id")?;
  }
  let has_start = timestamp(schedule, "startSchedule")?.is_some();
  // K01.FR.40-41. An omitted kind remains valid in a shorthand profile.
  let wrong_start = match kind {
    Some("Absolute" | "Recurring") => !has_start,
    Some("Relative") => has_start,
    _ => false,
  };
  if (protocol != OcppVersion::V1_6 && wrong_start)
    || optional_i64_field(schedule, "duration")?.is_some_and(|v| v < 0)
  {
    return Err(Rejected("InvalidSchedule"));
  }
  let unit = match schedule.get("chargingRateUnit") {
    None => ChargingRateUnit::W,
    Some(value) => value
      .as_str()
      .and_then(ChargingRateUnit::parse)
      .ok_or_else(|| anyhow!("chargingRateUnit must be A or W."))?,
  };
  for field in ["minChargingRate", "powerTolerance"] {
    if let Some(value) = schedule.get(field)
      && Decimal::parse(value)?.negative()
    {
      return Err(Rejected("InvalidSchedule"));
    }
  }
  let periods = schedule
    .get("chargingSchedulePeriod")
    .and_then(Value::as_array)
    .filter(|items| !items.is_empty())
    .ok_or_else(|| anyhow!("Expected at least one charging period."))?;
  let mut first = None;
  let mut previous = None;
  for period in periods {
    // K01.FR.31 and .35. Only the initial zero may be implicit.
    let offset = match optional_i64_field(period, "startPeriod")? {
      Some(offset) => offset,
      None if previous.is_none() => 0,
      None => return Err(anyhow!("Missing period offset.").into()),
    };
    if previous.map_or(offset != 0, |last| offset <= last) {
      return Err(Rejected("InvalidSchedule"));
    }
    previous = Some(offset);
    let limit = validate_period(protocol, period, kind.is_none())?;
    if limit.negative()
      && (protocol == OcppVersion::V2_1
        || scope == ProfileScope::StationMaximum)
    {
      return Err(Rejected("InvalidSchedule"));
    }
    first.get_or_insert(limit);
  }
  Ok((unit, first.expect("nonempty charging periods")))
}

/// Checks phase selection, operation mode and setpoints before installation.
fn validate_period(
  protocol: OcppVersion,
  period: &Value,
  shorthand: bool,
) -> ProfileResult<Decimal> {
  if protocol == OcppVersion::V2_1 {
    if period
      .get("operationMode")
      .is_some_and(|mode| mode != "ChargingOnly")
    {
      return Err(Rejected("InvalidOperationMode"));
    }
    // K01.FR.144 and V2X.10 cover all phase-specific fields.
    if [
      "limit_L2",
      "limit_L3",
      "dischargeLimit_L2",
      "dischargeLimit_L3",
      "setpoint_L2",
      "setpoint_L3",
      "setpointReactive_L2",
      "setpointReactive_L3",
    ]
    .iter()
    .any(|key| period.get(*key).is_some())
    {
      return Err(Rejected("PhaseConflict"));
    }
    if period.get("evseSleep").is_some_and(|flag| flag != false) {
      return Err(Rejected("InvalidSchedule"));
    }
  }
  let phases = optional_i64_field(period, "numberPhases")?;
  if phases.is_some_and(|n| !(0..=3).contains(&n))
    || optional_i64_field(period, "phaseToUse")?
      .is_some_and(|phase| phases != Some(1) || !(1..=3).contains(&phase))
  {
    return Err(Rejected("InvalidSchedule"));
  }
  // OCPP 2.1 makes limit optional in the schema, but ChargingOnly
  // requires it. A shorthand period without a limit is still malformed.
  let limit = match period.get("limit") {
    Some(value) => Decimal::parse(value)?,
    None if protocol == OcppVersion::V2_1 && !shorthand => {
      return Err(Rejected("InvalidSchedule"));
    }
    None => return Err(anyhow!("Missing charging limit.").into()),
  };
  if protocol == OcppVersion::V2_1 {
    let discharge = period
      .get("dischargeLimit")
      .map(Decimal::parse)
      .transpose()?;
    let setpoint = period.get("setpoint").map(Decimal::parse).transpose()?;
    if let Some(reactive) = period.get("setpointReactive") {
      Decimal::parse(reactive)?;
    }
    // V2X.05 compares the supplied decimals, including at the boundaries.
    if discharge
      .as_ref()
      .is_some_and(|d| !d.negative() && !d.digits.is_empty())
      || setpoint.is_some_and(|s| {
        s.compare(&limit).is_gt()
          || discharge.as_ref().is_some_and(|d| s.compare(d).is_lt())
      })
    {
      return Err(Rejected("InvalidSchedule"));
    }
  }
  Ok(limit)
}

/// Keeps decimal digits for comparisons and flooring before wire rounding.
struct Decimal {
  /// Finite approximation used by the simulator.
  value: f64,
  /// Unsigned significant digits without leading or trailing zeroes.
  digits: String,
  /// Decimal point position relative to the first significant digit.
  point: i64,
}

impl Decimal {
  /// Parses a JSON number or a permissive numeric string without expanding
  /// exponent notation. Only an exact zero loses its sign.
  fn parse(value: &Value) -> anyhow::Result<Self> {
    let text = value
      .as_number()
      .map(serde_json::Number::as_str)
      .or_else(|| value.as_str())
      .ok_or_else(|| anyhow!("Expected a decimal."))?;
    let value = text
      .parse::<f64>()
      .ok()
      .filter(|v| v.is_finite())
      .ok_or_else(|| anyhow!("Expected a finite decimal."))?;
    let (coefficient, exponent) =
      text.split_once(['e', 'E']).unwrap_or((text, "0"));
    let coefficient = coefficient.trim_start_matches(['-', '+']);
    let (integer, fraction) =
      coefficient.split_once('.').unwrap_or((coefficient, ""));
    let raw = format!("{integer}{fraction}");
    let significant = raw.trim_start_matches('0');
    if significant.is_empty() {
      return Ok(Self {
        value: 0.0,
        digits: String::new(),
        point: 0,
      });
    }
    let leading = raw.len() - significant.len();
    let point = exponent
      .parse::<i64>()?
      .checked_add(i64::try_from(integer.len())? - i64::try_from(leading)?)
      .ok_or_else(|| anyhow!("Decimal exponent out of range."))?;
    Ok(Self {
      value,
      digits: significant.trim_end_matches('0').to_owned(),
      point,
    })
  }

  /// Includes negative values too small to distinguish from zero as floats.
  fn negative(&self) -> bool {
    self.value.is_sign_negative()
  }

  /// Compares signed magnitudes, including equal values in different scales.
  fn compare(&self, other: &Self) -> Ordering {
    let magnitude = |v: &Self| (!v.digits.is_empty(), v.point);
    let order = magnitude(self)
      .cmp(&magnitude(other))
      .then_with(|| self.digits.cmp(&other.digits));
    match (self.negative(), other.negative()) {
      (true, false) => Ordering::Less,
      (false, true) => Ordering::Greater,
      (true, true) => order.reverse(),
      (false, false) => order,
    }
  }

  /// Floors to tenths before a share can round up across a cutoff.
  fn whole_tenths(&self) -> f64 {
    let keep = usize::try_from(self.point.saturating_add(1)).unwrap_or(0);
    if keep >= self.digits.len() {
      return (self.value * 10.0).round();
    }
    let whole = if keep == 0 {
      0.0
    } else {
      self.digits[..keep].parse::<f64>().expect("decimal digits")
    };
    // The normalized digits always end with a nonzero digit.
    if self.negative() { -whole - 1.0 } else { whole }
  }
}
