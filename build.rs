//! Records the build information for the optional terminal binary.

/// Tracks changes to this script and emits version data for terminal builds.
fn main() {
  println!("cargo:rerun-if-changed=build.rs");
  #[cfg(feature = "terminal")]
  terminal::emit_version();
}

/// Collects the revision, build date, and target for `--version`.
#[cfg(feature = "terminal")]
mod terminal {
  use std::process::Command;
  use std::time::{SystemTime, UNIX_EPOCH};

  use chrono::{TimeZone, Utc};

  /// Exports version fields and tells Cargo when to refresh them.
  pub(super) fn emit_version() {
    println!("cargo:rerun-if-changed=.git/HEAD");
    println!("cargo:rerun-if-changed=.git/refs/heads");
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");

    let git_hash = git_hash();
    let build_date = build_date();
    let target = target();
    println!("cargo:rustc-env=OCPPSIM_GIT_HASH={git_hash}");
    println!("cargo:rustc-env=OCPPSIM_BUILD_DATE={build_date}");
    println!("cargo:rustc-env=OCPPSIM_TARGET={target}");
  }

  /// Returns the current Git revision or `unknown` outside a checkout.
  fn git_hash() -> String {
    Command::new("git")
      .args(["rev-parse", "HEAD"])
      .output()
      .ok()
      .filter(|o| o.status.success())
      .and_then(|o| String::from_utf8(o.stdout).ok())
      .map_or_else(|| "unknown".to_owned(), |s| s.trim().to_owned())
  }

  /// Formats the UTC build date, honoring `SOURCE_DATE_EPOCH`.
  fn build_date() -> String {
    let secs = if let Ok(epoch) = std::env::var("SOURCE_DATE_EPOCH") {
      epoch.trim().parse().unwrap_or(0)
    } else {
      SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
    };
    Utc
      .timestamp_opt(secs.cast_signed(), 0)
      .single()
      .map_or_else(
        || "unknown".to_owned(),
        |dt| dt.format("%Y-%m-%d").to_string(),
      )
  }

  /// Reads the target triple provided by Cargo.
  fn target() -> String {
    std::env::var("TARGET").unwrap_or_else(|_| "unknown".to_owned())
  }
}
