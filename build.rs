//! Records the build information for the optional terminal binary.

/// Passes the build metadata to the compiler.
fn main() {
  #[cfg(feature = "terminal")]
  terminal::emit_version();
}

/// Collects the revision and build date for `--version`.
#[cfg(feature = "terminal")]
mod terminal {
  use std::env;
  use std::path::Path;
  use std::process::Command;

  use chrono::{DateTime, Utc};

  /// Sets compile-time environment variables for the Git hash and UTC build
  /// date shown by `--version`.
  /// Asks Cargo to rerun the script when either environment override changes.
  pub fn emit_version() {
    println!("cargo:rerun-if-env-changed=OCPPSIM_GIT_HASH");
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");

    if let Some(hash) = git_hash() {
      println!("cargo:rustc-env=OCPPSIM_GIT_HASH={hash}");
    }

    // An empty value masks any inherited date when the epoch is invalid.
    let date =
      build_date().map_or_default(|date| date.format("%Y-%m-%d").to_string());
    println!("cargo:rustc-env=OCPPSIM_BUILD_DATE={date}");
  }

  /// Returns the commit hash for this build, or `None` if unavailable.
  /// Prefers `OCPPSIM_GIT_HASH` so CI can supply the hash without Git.
  /// Falls back to resolving `HEAD` only if the crate root contains `.git`.
  fn git_hash() -> Option<String> {
    if let Ok(hash) = env::var("OCPPSIM_GIT_HASH") {
      return Some(hash.trim().to_owned());
    }
    // A packaged crate can be unpacked inside an unrelated Git checkout.
    if !Path::new(".git").exists() {
      // A checkout lacks this file, so Cargo refreshes the hash when it
      // reuses the target directory. Plain source archives also lack the
      // file, so Cargo reruns this script on every build there.
      println!("cargo:rerun-if-changed=.cargo_vcs_info.json");
      return None;
    }
    println!("cargo:rerun-if-changed=.git/HEAD");
    println!("cargo:rerun-if-changed=.git/refs/heads");
    Command::new("git")
      .args(["rev-parse", "--verify", "HEAD"])
      .output()
      .ok()
      .filter(|o| o.status.success())
      .and_then(|o| String::from_utf8(o.stdout).ok())
      .map(|s| s.trim().to_owned())
  }

  /// Returns the UTC build time from `SOURCE_DATE_EPOCH` (seconds since the
  /// Unix epoch), or the current time if the variable is unset.
  /// Returns `None` if the timestamp is malformed or out of range.
  fn build_date() -> Option<DateTime<Utc>> {
    if let Ok(epoch) = env::var("SOURCE_DATE_EPOCH") {
      DateTime::from_timestamp(epoch.trim().parse().ok()?, 0)
    } else {
      Some(Utc::now())
    }
  }
}
