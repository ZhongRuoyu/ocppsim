//! Validates a charging profile before any installation or remote start.

use anyhow::anyhow;
use chrono::{DateTime, FixedOffset};
use serde_json::Value;

use super::super::types::{ProfileScope, StoredChargingProfile};
use super::super::{ChargingRateUnit, OcppVersion};
use super::request::{optional_integer_field, optional_string_field};
use ProfileError::Rejected;

/// Keeps the sum of whole tenths exact even with 65,535 connectors.
const MAX_CHARGING_LIMIT: f64 = 1_000_000_000.0;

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
  let id_v1 = profile_integer(protocol, profile, "chargingProfileId")?;
  let id_v2 = profile_integer(protocol, profile, "id")?;
  let id = if protocol == OcppVersion::V1_6 {
    id_v1
  } else {
    id_v2
  };
  let stack_level =
    profile_integer(protocol, profile, "stackLevel")?.unwrap_or(0);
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
    limit,
    unit,
    scope,
    stack_level,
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
      || profile_integer(protocol, profile, "maxOfflineDuration")?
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
    || optional_integer_field::<i32>(schedule, "randomizedDelay")?
      .is_some_and(|v| v != 0)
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
) -> ProfileResult<(ChargingRateUnit, f64)> {
  if protocol == OcppVersion::V2_1 {
    check_schedule_options(schedule)?;
  }
  if protocol != OcppVersion::V1_6 {
    profile_integer(protocol, schedule, "id")?;
  }
  let has_start = timestamp(schedule, "startSchedule")?.is_some();
  // K01.FR.40-41. An omitted kind remains valid in a shorthand profile.
  let wrong_start = match kind {
    Some("Absolute" | "Recurring") => !has_start,
    Some("Relative") => has_start,
    _ => false,
  };
  if (protocol != OcppVersion::V1_6 && wrong_start)
    || profile_integer(protocol, schedule, "duration")?.is_some_and(|v| v < 0)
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
      && decimal(value)? < 0.0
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
    let offset = match profile_integer(protocol, period, "startPeriod")? {
      Some(offset) => offset,
      None if previous.is_none() => 0,
      None => return Err(anyhow!("Missing period offset.").into()),
    };
    if previous.map_or(offset != 0, |last| offset <= last) {
      return Err(Rejected("InvalidSchedule"));
    }
    previous = Some(offset);
    let limit = validate_period(protocol, period, kind.is_none())?;
    if limit.abs() > MAX_CHARGING_LIMIT
      || (limit < 0.0
        && (protocol == OcppVersion::V2_1
          || scope == ProfileScope::StationMaximum))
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
) -> ProfileResult<f64> {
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
  let phases = profile_integer(protocol, period, "numberPhases")?;
  if phases.is_some_and(|n| !(0..=3).contains(&n))
    || profile_integer(protocol, period, "phaseToUse")?
      .is_some_and(|phase| phases != Some(1) || !(1..=3).contains(&phase))
  {
    return Err(Rejected("InvalidSchedule"));
  }
  // OCPP 2.1 makes limit optional in the schema, but ChargingOnly
  // requires it. A shorthand period without a limit is still malformed.
  let limit = match period.get("limit") {
    Some(value) => decimal(value)?,
    None if protocol == OcppVersion::V2_1 && !shorthand => {
      return Err(Rejected("InvalidSchedule"));
    }
    None => return Err(anyhow!("Missing charging limit.").into()),
  };
  if protocol == OcppVersion::V2_1 {
    let discharge = period.get("dischargeLimit").map(decimal).transpose()?;
    let setpoint = period.get("setpoint").map(decimal).transpose()?;
    if let Some(reactive) = period.get("setpointReactive") {
      decimal(reactive)?;
    }
    // V2X.05 bounds active power by the charge and discharge limits.
    if discharge.is_some_and(|d| d > 0.0)
      || setpoint.is_some_and(|s| s > limit || discharge.is_some_and(|d| s < d))
    {
      return Err(Rejected("InvalidSchedule"));
    }
  }
  Ok(limit)
}

/// Reads a profile integer in the range for the selected protocol.
fn profile_integer(
  protocol: OcppVersion,
  object: &Value,
  field: &str,
) -> anyhow::Result<Option<i64>> {
  match protocol {
    OcppVersion::V1_6 => optional_integer_field(object, field),
    _ => Ok(optional_integer_field::<i32>(object, field)?.map(i64::from)),
  }
}

/// Accepts finite JSON numbers and, in permissive mode, numeric strings.
fn decimal(value: &Value) -> anyhow::Result<f64> {
  value
    .as_f64()
    .or_else(|| value.as_str()?.parse().ok())
    .filter(|v| v.is_finite())
    .ok_or_else(|| anyhow!("Expected a finite decimal."))
}
