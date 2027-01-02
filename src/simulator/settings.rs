//! Builds validated engine settings for embedded and terminal callers.

use std::error::Error;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::time::Instant;

use crate::config::{
  ConfigDefaults, ConfigOverrides, ResolvedConfig, resolve_config,
  resolve_defaults, validate_charge_point_identity,
};
use crate::ocpp::{ConfigurationKey, OcppVersion};
use crate::sensitive::redact_text_secrets;
use crate::simulator::{SimulatorConfig, SimulatorConnectionConfig};

/// Validated, owned settings for one simulated charge point.
///
/// [`Default`] configures one OCPP 1.6 connector with no connection target.
/// The vendor and model are `ocppsim`, and the firmware is the crate version.
/// Periodic heartbeats start disabled. The default request timeout is 30
/// seconds, and the outbound queue and security history each hold 1,000 items.
///
/// Use [`Self::builder`] for programmatic values, [`Self::from_config`] for
/// global TOML settings, or [`Self::from_profile`] for a named charge point.
/// The library reads a configuration file only when explicitly selected.
/// [`Simulator::start`](crate::Simulator::start) starts disconnected even
/// when a target is configured. Open it with
/// [`SimulatorHandle::connect`](crate::SimulatorHandle::connect).
///
/// # Examples
///
/// This charge point will connect to `ws://localhost:9000/ocpp/CP-1`.
///
/// ```
/// use ocppsim::{OcppVersion, SimulatorSettings};
/// use std::time::Duration;
///
/// let settings = SimulatorSettings::builder()
///   .protocol(OcppVersion::V2_0_1)
///   .connection("ws://localhost:9000/ocpp", "CP-1")
///   .connectors(2)
///   .request_timeout(Duration::from_secs(10))
///   .build()?;
/// assert_eq!(settings.connectors(), 2);
/// # Ok::<(), ocppsim::SettingsError>(())
/// ```
#[derive(Clone)]
#[must_use]
pub struct SimulatorSettings {
  /// Resolved engine settings, including any private credentials.
  config: SimulatorConfig,
}

impl SimulatorSettings {
  /// Starts a builder with the same built-in defaults as the terminal app.
  pub fn builder() -> SimulatorSettingsBuilder {
    SimulatorSettingsBuilder::default()
  }

  /// Reads global settings from the supplied TOML file.
  ///
  /// This loads the global table without selecting a charge point.
  /// Relative paths resolve from the process working directory, including
  /// certificate paths inside the file. Paths do not undergo shell expansion.
  ///
  /// # Errors
  ///
  /// Returns an error if the file cannot be read or its settings are invalid.
  pub fn from_config(path: impl AsRef<Path>) -> Result<Self, SettingsError> {
    Self::builder().config_file(path).build()
  }

  /// Reads a named TOML profile, inheriting global settings and defaults.
  ///
  /// The `[charge-points.<name>]` table must supply both `ws-url` and `id`.
  /// The profile name is case-sensitive. Relative paths resolve from the
  /// process working directory and do not undergo shell expansion.
  ///
  /// # Errors
  ///
  /// Returns an error if the file or profile is unavailable or invalid.
  pub fn from_profile(
    path: impl AsRef<Path>,
    name: impl Into<String>,
  ) -> Result<Self, SettingsError> {
    Self::builder().profile(path, name).build()
  }

  /// Returns the configured OCPP version, subject to the supported subset.
  #[must_use]
  pub fn protocol(&self) -> OcppVersion {
    self.config.protocol
  }

  /// Returns the number of physical connectors, excluding connector zero.
  #[must_use]
  pub fn connectors(&self) -> u16 {
    self.config.connectors
  }

  /// Returns the connection, write, and protocol-response timeout.
  #[must_use]
  pub fn request_timeout(&self) -> Duration {
    self.config.request_timeout
  }

  /// Returns the loaded profile's name, if a named profile was selected.
  #[must_use]
  pub fn profile(&self) -> Option<&str> {
    self.config.profile.as_deref()
  }

  /// Wraps resolved terminal settings, which validate the target on connect.
  pub(crate) fn from_resolved(
    config: ResolvedConfig,
    profile: Option<String>,
  ) -> Result<Self, SettingsError> {
    let config = SimulatorConfig::from_configuration(config, profile)
      .map_err(SettingsError::new)?;
    Ok(Self { config })
  }

  /// Transfers the resolved configuration to the engine.
  pub(super) fn into_config(self) -> SimulatorConfig {
    self.config
  }

  /// Extracts connection settings only when both target fields are present.
  pub(super) fn connection_config(self) -> Option<SimulatorConnectionConfig> {
    SimulatorConnectionConfig::from_config(self.config)
  }
}

impl Default for SimulatorSettings {
  fn default() -> Self {
    Self::builder()
      .build()
      .expect("built-in simulator settings must be valid")
  }
}

impl fmt::Debug for SimulatorSettings {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("SimulatorSettings")
      .field("protocol", &self.config.protocol)
      .field("connectors", &self.config.connectors)
      .field("has_connection_target", &self.config.ws_url.is_some())
      .finish_non_exhaustive()
  }
}

/// Builds validated settings without implicit file or environment access.
///
/// The builder applies global TOML values over built-in defaults, then the
/// selected profile, then explicit overrides. Within each source,
/// a dedicated setting such as [`connectors`](Self::connectors) takes
/// precedence over its equivalent OCPP key (`NumberOfConnectors`). Calling
/// a setter again replaces its previous value. [`build`](Self::build) reads
/// the selected file at that point and validates the resolved settings.
#[derive(Clone, Default)]
#[must_use]
pub struct SimulatorSettingsBuilder {
  /// TOML file and optional profile loaded by `build`.
  source: Option<(PathBuf, Option<String>)>,
  /// Explicit settings merged with their OCPP aliases during resolution.
  overrides: ConfigOverrides,
  /// WebSocket URL and charge point ID supplied as a pair.
  connection: Option<(String, String)>,
  /// Whether to append the charge point ID to the URL.
  append_cp_id: Option<bool>,
  /// Override for incoming schema validation.
  strict: Option<bool>,
  /// Explicit timeout retaining subsecond precision.
  request_timeout: Option<Duration>,
  /// Override for the queue limit on ordinary OCPP calls.
  outbound_queue_limit: Option<usize>,
  /// Override for the maximum number of retained security events.
  security_event_limit: Option<usize>,
  /// Explicit trust roots for verifying the CSMS.
  ca_cert_path: Option<PathBuf>,
  /// Client certificate chain for mutual TLS.
  client_cert_path: Option<PathBuf>,
  /// Private key paired with the client certificate.
  client_key_path: Option<PathBuf>,
}

impl SimulatorSettingsBuilder {
  /// Selects an explicit TOML file containing global defaults.
  ///
  /// Loading occurs during [`Self::build`]. This replaces a previous file or
  /// profile selection and does not expand `~` or environment variables.
  pub fn config_file(mut self, path: impl AsRef<Path>) -> Self {
    self.source = Some((path.as_ref().to_path_buf(), None));
    self
  }

  /// Selects a named TOML profile and its global defaults.
  ///
  /// Loading occurs during [`Self::build`]. Explicit builder settings take
  /// precedence, regardless of whether they are supplied before this call.
  pub fn profile(
    mut self,
    path: impl AsRef<Path>,
    name: impl Into<String>,
  ) -> Self {
    self.source = Some((path.as_ref().to_path_buf(), Some(name.into())));
    self
  }

  /// Sets the `ws://` or `wss://` target and charge point ID. By default the
  /// ID is appended as the last path segment. Use
  /// [`append_cp_id(false)`](Self::append_cp_id) for a complete target URL.
  pub fn connection(
    mut self,
    ws_url: impl Into<String>,
    cp_id: impl Into<String>,
  ) -> Self {
    self.connection = Some((ws_url.into(), cp_id.into()));
    self
  }

  /// Selects the protocol used for WebSocket negotiation and OCPP messages.
  pub fn protocol(mut self, protocol: OcppVersion) -> Self {
    self.overrides.protocol = Some(protocol);
    self
  }

  /// Sets a positive connector count, excluding connector zero.
  pub fn connectors(mut self, connectors: u16) -> Self {
    self.overrides.connectors = Some(connectors);
    self
  }

  /// Controls appending the charge point ID to the URL path. Defaults to true.
  pub fn append_cp_id(mut self, append: bool) -> Self {
    self.append_cp_id = Some(append);
    self
  }

  /// Sets the vendor, model, and firmware reported by `BootNotification`.
  pub fn identity(
    mut self,
    vendor: impl Into<String>,
    model: impl Into<String>,
    firmware: impl Into<String>,
  ) -> Self {
    self.overrides.vendor = Some(vendor.into());
    self.overrides.model = Some(model.into());
    self.overrides.firmware = Some(firmware.into());
    self
  }

  /// Enables schema checks for incoming requests and matching responses when
  /// a schema is available. Defaults to false. Boot responses and replies to
  /// tracked operations are validated in both modes.
  pub fn strict(mut self, strict: bool) -> Self {
    self.strict = Some(strict);
    self
  }

  /// Sets the connection, write, and OCPP-response timeout.
  ///
  /// Each phase gets the full duration independently. The default is 30
  /// seconds. Values below five seconds are raised to five seconds.
  pub fn request_timeout(mut self, timeout: Duration) -> Self {
    self.request_timeout = Some(timeout);
    self
  }

  /// Sets the startup heartbeat interval in whole seconds. Zero disables
  /// the startup timer. Positive values must fit a signed 32-bit integer.
  /// An accepted boot response can start or update the timer later.
  pub fn heartbeat_seconds(mut self, seconds: u64) -> Self {
    self.overrides.heartbeat_seconds = Some(seconds);
    self
  }

  /// Limits ordinary queued OCPP requests. The single request awaiting a
  /// reply is counted separately. Zero disables this queue limit.
  /// A registration awaiting a retry has one extra slot for that boot request.
  /// OCPP 1.6 remote authorization holds a slot for the following start.
  /// Each transaction can also admit its remote stop or mandatory OCPP
  /// 2.x end, any retained start and up to two earlier status reports
  /// even when the queue is full.
  /// Lowering the limit preserves admitted transaction events and
  /// the reports that must precede a remote stop. New ordinary calls
  /// still require capacity.
  ///
  /// On the same connection, the simulator retains reportable status
  /// changes in occurrence order while registration or queue capacity
  /// blocks delivery. This includes multiple changes per connector.
  /// Unsent OCPP 2.x reservation releases also survive reconnects to
  /// the same station and CSMS using the same protocol.
  /// A later change can supersede a deferred boot or reconnect refresh.
  /// Automatic OCPP 2.x charging state updates share the status budget
  /// and preserve ordinary slots for requests such as a transaction stop.
  /// These and deferred reports use a threshold of the larger of this
  /// limit and 1,000, plus one baseline per status target. Above it, the
  /// simulator refuses new local status work and temporarily suspends
  /// new service while existing transactions and reservations can end.
  /// A single update can generate multiple reports. OCPP 2.x also limits
  /// active reservations and unsent releases together to the larger of
  /// 1,000 and the EVSE count. Zero disables both limits.
  pub fn outbound_queue_limit(mut self, limit: usize) -> Self {
    self.outbound_queue_limit = Some(limit);
    self
  }

  /// Limits the engine's retained OCPP security events. Zero disables this
  /// limit. The public [`Events`](crate::Events) stream has its own buffer.
  pub fn security_event_limit(mut self, limit: usize) -> Self {
    self.security_event_limit = Some(limit);
    self
  }

  /// Selects the OCPP security profile. Profiles 1 and 2 require a
  /// [`basic_auth_password`](Self::basic_auth_password) and use the charge
  /// point ID as the Basic Auth username and final URL path segment. Profile
  /// 1 uses `ws://`. Profiles 2 and 3 use `wss://`. Profile 3 requires a
  /// [`client_certificate`](Self::client_certificate) and matching key.
  /// The TLS handshake must use that certificate before the simulator
  /// sends a WebSocket request.
  pub fn security_profile(mut self, profile: u8) -> Self {
    self.overrides.security_profile = Some(profile);
    self
  }

  /// Sets the Basic authentication secret in the selected protocol's format.
  ///
  /// OCPP 1.6 expects a hexadecimal authorization key. Debug output excludes
  /// the secret, and validation errors do not include its value.
  pub fn basic_auth_password(mut self, password: impl Into<String>) -> Self {
    self.overrides.basic_auth_password = Some(password.into());
    self
  }

  /// Adds the roots in a PEM certificate file to the built-in TLS trust store.
  /// The file is read when connecting.
  pub fn ca_certificate(mut self, path: impl AsRef<Path>) -> Self {
    self.ca_cert_path = Some(path.as_ref().to_path_buf());
    self
  }

  /// Supplies PEM client certificate and private-key paths to read on connect.
  pub fn client_certificate(
    mut self,
    certificate: impl AsRef<Path>,
    private_key: impl AsRef<Path>,
  ) -> Self {
    self.client_cert_path = Some(certificate.as_ref().to_path_buf());
    self.client_key_path = Some(private_key.as_ref().to_path_buf());
    self
  }

  /// Sets a supported startup OCPP configuration value.
  ///
  /// Supply OCPP values as text, for example `"true"` or `"30"`. An
  /// effective value supplied here has
  /// [`ConfigurationOrigin::Profile`](crate::ConfigurationOrigin::Profile),
  /// just like an entry in a TOML `configs` table. Dedicated setters take
  /// precedence over equivalent OCPP keys regardless of call order.
  pub fn configuration(
    mut self,
    key: ConfigurationKey,
    value: impl Into<String>,
  ) -> Self {
    self.overrides.configs.insert(key, value.into());
    self
  }

  /// Resolves defaults and explicit inputs, then validates the whole instance.
  ///
  /// Only a file explicitly selected on this builder is read. Certificate
  /// contents and server availability are checked when connecting.
  ///
  /// # Errors
  ///
  /// Returns an error for invalid identities, values, protocol combinations,
  /// target URLs, security prerequisites, or unreadable configuration files.
  pub fn build(self) -> Result<SimulatorSettings, SettingsError> {
    let (resolved, profile) = match &self.source {
      Some((path, profile)) => (
        resolve_config(
          path,
          profile.as_deref(),
          &ConfigDefaults::default(),
          false,
          &self.overrides,
        ),
        profile.clone(),
      ),
      None => (resolve_defaults(&self.overrides), None),
    };
    let mut resolved = resolved.map_err(SettingsError::new)?;
    self.apply_overrides(&mut resolved);
    validate_charge_point_identity(&resolved).map_err(SettingsError::new)?;
    let mut settings = SimulatorSettings::from_resolved(resolved, profile)?;
    let config = &mut settings.config;
    if let Some(timeout) = self.request_timeout {
      config.request_timeout = timeout.max(Duration::from_secs(5));
    }
    if Instant::now().checked_add(config.request_timeout).is_none() {
      return Err(SettingsError::new("Request timeout exceeds timer limits."));
    }
    config.validate_connection().map_err(SettingsError::new)?;
    Ok(settings)
  }

  /// Applies target, validation, capacity, and TLS overrides after resolution.
  fn apply_overrides(&self, config: &mut ResolvedConfig) {
    if let Some((ws_url, cp_id)) = &self.connection {
      config.ws_url = Some(ws_url.clone());
      config.cp_id = Some(cp_id.clone());
    }
    if let Some(append) = self.append_cp_id {
      config.append_cp_id = append;
    }
    if let Some(strict) = self.strict {
      config.strict = strict;
    }
    if let Some(limit) = self.outbound_queue_limit {
      config.outbound_queue_limit = limit;
    }
    if let Some(limit) = self.security_event_limit {
      config.security_event_limit = limit;
    }
    if let Some(path) = &self.ca_cert_path {
      config.ca_cert_path = Some(path.clone());
    }
    if let Some(path) = &self.client_cert_path {
      config.client_cert_path = Some(path.clone());
    }
    if let Some(path) = &self.client_key_path {
      config.client_key_path = Some(path.clone());
    }
  }
}

impl fmt::Debug for SimulatorSettingsBuilder {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("SimulatorSettingsBuilder")
      .field("protocol", &self.overrides.protocol)
      .field("connectors", &self.overrides.connectors)
      .field("has_connection_target", &self.connection.is_some())
      .field("has_config_file", &self.source.is_some())
      .finish_non_exhaustive()
  }
}

/// A safe diagnostic for invalid settings or an unavailable config source.
///
/// The message excludes credential values. The underlying parser error is
/// intentionally not exposed because it can contain raw configuration text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsError {
  /// Diagnostic retained after masking URL secrets.
  message: String,
}

impl SettingsError {
  /// Redacts URL credentials before storing a settings diagnostic.
  fn new(message: impl fmt::Display) -> Self {
    Self {
      message: redact_text_secrets(&message.to_string()),
    }
  }
}

impl fmt::Display for SettingsError {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str(&self.message)
  }
}

impl Error for SettingsError {}

#[cfg(test)]
mod tests {
  use std::fs;
  use std::sync::atomic::{AtomicU64, Ordering};

  use super::*;
  #[cfg(feature = "terminal")]
  use {crate::terminal::args::Cli, clap::Parser};

  static NEXT_FILE: AtomicU64 = AtomicU64::new(0);

  struct ConfigFile(PathBuf);

  impl ConfigFile {
    fn new(content: &str) -> Self {
      let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
      fs::create_dir_all(&directory).expect("test directory");
      let path = directory.join(format!(
        "simulator-settings-{}-{}.toml",
        std::process::id(),
        NEXT_FILE.fetch_add(1, Ordering::Relaxed),
      ));
      fs::write(&path, content).expect("test config");
      Self(path)
    }
  }

  impl Drop for ConfigFile {
    fn drop(&mut self) {
      fs::remove_file(&self.0).expect("remove test config");
    }
  }

  #[cfg(feature = "terminal")]
  #[test]
  fn programmatic_and_cli_defaults_match() {
    let source = ConfigFile::new("");
    let cli = Cli::try_parse_from([
      "ocppsim",
      "--config-path",
      source.0.to_str().unwrap(),
    ])
    .unwrap()
    .args
    .resolve()
    .unwrap();
    let cli = cli.simulator_settings().unwrap().into_config();
    let library = SimulatorSettings::default().into_config();
    assert_eq!(library.protocol, cli.protocol);
    assert_eq!(library.connectors, cli.connectors);
    assert_eq!(library.vendor, cli.vendor);
    assert_eq!(library.model, cli.model);
    assert_eq!(library.firmware, cli.firmware);
    assert_eq!(library.request_timeout, cli.request_timeout);
    assert_eq!(library.heartbeat_seconds, cli.heartbeat_seconds);
    assert_eq!(library.outbound_queue_limit, cli.outbound_queue_limit);
    assert_eq!(library.security_event_limit, cli.security_event_limit);
    assert_eq!(library.ocpp_configs, cli.ocpp_configs);
    assert!(library.ws_url.is_none());
  }

  #[test]
  fn profiles_keep_precedence_and_configuration_origin() {
    let source = ConfigFile::new(
      r#"
heartbeat-seconds = 10
[configs]
HeartbeatInterval = 5
[charge-points.example]
ws-url = "ws://localhost/ocpp"
id = "CP-1"
[charge-points.example.configs]
HeartbeatInterval = 20
NumberOfConnectors = 2
"#,
    );
    let profile = SimulatorSettings::from_profile(&source.0, "example")
      .unwrap()
      .into_config();
    assert_eq!(profile.heartbeat_seconds, Some(20));
    assert_eq!(profile.connectors, 2);
    assert_eq!(
      profile
        .ocpp_configs
        .get(&ConfigurationKey::HeartbeatInterval),
      Some(&"20".to_string())
    );
    assert_eq!(profile.config_warnings.len(), 1);

    let overridden = SimulatorSettings::builder()
      .heartbeat_seconds(40)
      .configuration(ConfigurationKey::HeartbeatInterval, "30")
      .connectors(3)
      .profile(&source.0, "example")
      .build()
      .unwrap()
      .into_config();
    assert_eq!(overridden.heartbeat_seconds, Some(40));
    assert_eq!(overridden.connectors, 3);
    assert!(overridden.ocpp_configs.is_empty());
    assert_eq!(overridden.config_warnings.len(), 1);
  }

  #[test]
  fn identity_overrides_are_validated_with_the_effective_protocol() {
    let source = ConfigFile::new(
      "protocol = '2.0.1'\nvendor = 'Vendor valid for OCPP 2.x'\n",
    );
    assert!(SimulatorSettings::from_config(&source.0).is_ok());
    let builder = SimulatorSettings::builder()
      .config_file(&source.0)
      .protocol(OcppVersion::V1_6);
    assert!(builder.clone().build().is_err());
    let settings = builder.identity("Vendor", "CP", "1").build().unwrap();
    assert_eq!(settings.into_config().vendor, "Vendor");
  }

  #[cfg(feature = "terminal")]
  #[test]
  fn programmatic_and_cli_values_share_validation() {
    let source = ConfigFile::new("");
    for (args, builder) in [
      (
        vec!["--connectors", "0"],
        SimulatorSettings::builder().connectors(0),
      ),
      (
        vec!["--heartbeat-seconds", "2147483648"],
        SimulatorSettings::builder().heartbeat_seconds(2_147_483_648),
      ),
      (
        vec!["--security-profile", "4"],
        SimulatorSettings::builder().security_profile(4),
      ),
      (
        vec!["--basic-auth-password", "secret"],
        SimulatorSettings::builder().basic_auth_password("secret"),
      ),
      (
        vec![
          "--protocol",
          "2.1",
          "--cp-id",
          "a:b",
          "--ws-url",
          "ws://host",
        ],
        SimulatorSettings::builder()
          .protocol(OcppVersion::V2_1)
          .connection("ws://host", "a:b"),
      ),
    ] {
      let mut cli =
        vec!["ocppsim", "--config-path", source.0.to_str().unwrap()];
      cli.extend(args);
      assert!(Cli::try_parse_from(cli).unwrap().args.resolve().is_err());
      assert!(builder.build().is_err());
    }
  }

  #[test]
  fn appended_identity_must_survive_url_encoding() {
    for id in [".", "..", "A\nB", "A\rB", "A\tB"] {
      let builder =
        SimulatorSettings::builder().connection("ws://localhost/ocpp", id);
      assert!(builder.clone().build().is_err());
      assert!(builder.append_cp_id(false).build().is_ok());
    }
    let settings = SimulatorSettings::builder()
      .connection("ws://localhost/ocpp/", "A/B%2F")
      .build()
      .unwrap();
    assert_eq!(
      settings.config.connection_url().unwrap().path(),
      "/ocpp/A%2FB%252F"
    );
  }

  #[test]
  fn target_and_tls_prerequisites_are_validated_without_file_reads() {
    let builder = SimulatorSettings::builder()
      .connection("wss://localhost/ocpp", "CP-1")
      .security_profile(3);
    assert!(builder.clone().build().is_err());
    assert!(
      builder
        .client_certificate("missing-certificate.pem", "missing-key.pem")
        .build()
        .is_ok()
    );
    assert!(
      SimulatorSettings::builder()
        .connection("https://localhost/ocpp", "CP-1")
        .build()
        .is_err()
    );
    assert!(
      SimulatorSettings::builder()
        .connection("ws://localhost/OTHER", "CP-1")
        .append_cp_id(false)
        .security_profile(1)
        .basic_auth_password("0123456789abcdef0123456789abcdef")
        .build()
        .is_err()
    );
  }

  #[test]
  fn diagnostics_exclude_secrets_even_before_validation() {
    let secret = "0123456789abcdef0123456789abcdef";
    let builder = SimulatorSettings::builder()
      .connection(format!("ws://user:{secret}@localhost?token={secret}"), "CP")
      .basic_auth_password(secret)
      .configuration(ConfigurationKey::AuthorizationKey, secret);
    assert!(!format!("{builder:?}").contains(secret));
    let settings = builder.build().unwrap();
    assert!(!format!("{settings:?}").contains(secret));

    let source = ConfigFile::new(&format!("basic-auth-password = '{secret}"));
    let error = SimulatorSettings::from_config(&source.0).unwrap_err();
    assert!(!format!("{error:?}").contains(secret));
    assert!(error.source().is_none());
  }

  #[test]
  fn password_aliases_compare_the_effective_credentials() {
    use OcppVersion::{V1_6, V2_0_1, V2_1};

    let key = "0123456789abcdef0123456789abcdef";
    let upper = key.to_ascii_uppercase();
    let aliases = |protocol, other: &str| {
      SimulatorSettings::builder()
        .protocol(protocol)
        .configuration(ConfigurationKey::AuthorizationKey, key)
        .configuration(ConfigurationKey::BasicAuthPassword, other)
        .build()
    };
    let config = aliases(V1_6, &upper).unwrap().into_config();
    assert_eq!(config.basic_auth_password.as_deref(), Some(key));
    assert_eq!(config.ocpp_configs.len(), 1);
    assert_eq!(
      config.ocpp_configs[&ConfigurationKey::AuthorizationKey],
      key
    );
    assert_eq!(config.config_warnings, Vec::<String>::new());

    for (protocol, other) in [
      (V1_6, "1123456789abcdef0123456789abcdef"),
      (V2_0_1, upper.as_str()),
      (V2_1, upper.as_str()),
    ] {
      assert!(aliases(protocol, key).is_ok());
      let error = aliases(protocol, other).unwrap_err().to_string();
      assert!(error.contains("Conflicting OCPP aliases"));
      assert!(!error.contains(key));
      assert!(!error.contains(other));
    }
  }

  #[test]
  fn file_password_aliases_ignore_case_only_for_valid_hex_keys() {
    let key = "0123456789abcdef0123456789abcdef";
    for (value, equivalent) in [
      (key, true),
      ("0123456789abcdef0123456789abcdef0", false),
      ("0123456789abcdef0123456789abcdeg", false),
    ] {
      let source = ConfigFile::new(&format!(
        "[configs]\nAuthorizationKey = '{value}'\nBasicAuthPassword = '{}'",
        value.to_ascii_uppercase()
      ));
      // A valid override isolates the alias check from final validation.
      let result = SimulatorSettings::builder()
        .config_file(&source.0)
        .basic_auth_password(key)
        .build();
      assert_eq!(result.is_ok(), equivalent);
    }
  }

  #[test]
  fn native_password_alias_warnings_use_the_selected_protocol() {
    let source = ConfigFile::new(
      r#"
protocol = "2.1"
basic-auth-password = "0123456789abcdef0123456789abcdef"
[configs]
AuthorizationKey = "0123456789ABCDEF0123456789ABCDEF"
[charge-points.example]
ws-url = "ws://localhost/ocpp"
id = "CP-1"
protocol = "1.6"
basic-auth-password = "0123456789ABCDEF0123456789ABCDEF01234567"
[charge-points.example.configs]
BasicAuthPassword = "0123456789abcdef0123456789abcdef01234567"
"#,
    );
    let profile = SimulatorSettings::builder().profile(&source.0, "example");
    let config = profile.clone().build().unwrap().into_config();
    assert_eq!(config.config_warnings, Vec::<String>::new());
    assert!(config.ocpp_configs.is_empty());
    assert_eq!(
      config.basic_auth_password.as_deref(),
      Some("0123456789ABCDEF0123456789ABCDEF01234567")
    );

    let config = profile
      .protocol(OcppVersion::V2_0_1)
      .build()
      .unwrap()
      .into_config();
    assert_eq!(config.config_warnings.len(), 2);
    assert!(config.config_warnings[0].contains("configs.AuthorizationKey"));
    assert!(config.config_warnings[1].contains("configs.BasicAuthPassword"));
    assert!(
      config
        .config_warnings
        .iter()
        .all(|w| !w.contains("01234567"))
    );
  }

  #[test]
  fn configuration_aliases_and_invalid_values_use_the_shared_resolver() {
    let settings = SimulatorSettings::builder()
      .configuration(ConfigurationKey::NumberOfConnectors, "2")
      .configuration(ConfigurationKey::HeartbeatInterval, "15")
      .configuration(ConfigurationKey::OrganizationName, "Example")
      .build()
      .unwrap()
      .into_config();
    assert_eq!(settings.connectors, 2);
    assert_eq!(settings.heartbeat_seconds, Some(15));
    assert_eq!(
      settings.ocpp_configs.get(&ConfigurationKey::CpoName),
      Some(&"Example".to_string())
    );
    assert!(
      SimulatorSettings::builder()
        .configuration(ConfigurationKey::HeartbeatInterval, "0")
        .build()
        .is_err()
    );
    assert!(
      SimulatorSettings::builder()
        .configuration(ConfigurationKey::SupportedFeatureProfiles, "Core")
        .build()
        .is_err()
    );
    assert!(
      SimulatorSettings::builder()
        .configuration(ConfigurationKey::CpoName, "First")
        .configuration(ConfigurationKey::OrganizationName, "Second")
        .build()
        .is_err()
    );
  }

  #[test]
  fn timeout_normalization_preserves_cli_behavior_and_timer_safety() {
    assert_eq!(
      SimulatorSettings::builder()
        .request_timeout(Duration::ZERO)
        .build()
        .unwrap()
        .request_timeout(),
      Duration::from_secs(5)
    );
    assert!(
      SimulatorSettings::builder()
        .request_timeout(Duration::MAX)
        .build()
        .is_err()
    );
  }
}
