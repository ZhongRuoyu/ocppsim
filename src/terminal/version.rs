//! Version information for the crate.

/// Returns the package version with the Git hash and UTC build date when
/// available.
#[must_use]
pub fn version_string() -> String {
  let version = env!("CARGO_PKG_VERSION");
  let hash = option_env!("OCPPSIM_GIT_HASH").filter(|s| !s.is_empty());
  let date = option_env!("OCPPSIM_BUILD_DATE").filter(|s| !s.is_empty());
  match (hash, date) {
    (Some(hash), Some(date)) => format!("{version} ({hash} {date})"),
    (Some(value), None) | (None, Some(value)) => format!("{version} ({value})"),
    (None, None) => version.to_owned(),
  }
}
