//! Validates transport credentials and simulates OCPP security operations.

use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::Context;

use super::payloads::{
  CertificateHashDataChainPayload, CertificateHashDataPayload,
  GetInstalledCertificateIds_V2_X_Response,
  GetInstalledCertificateIdsV1_6Response, GetLog_V2_X_Response,
  SecurityEventNotificationRequest, SignCertificateRequest, StatusResponse,
  to_value,
};
use super::types::{
  CertificateHashData, InstalledRoot, SecurityEvent,
  SecurityEventNotificationState, SecurityState,
};
use super::{
  CertificateType, Engine, LogLevel, OcppVersion, OutgoingAction,
  PendingContext, ResponseStatus, Result, SimulatorConfig, Value, anyhow,
  normalize_identifier, now_timestamp, required_integer_field,
  required_string_field,
};
use base64::Engine as _;
use http::HeaderValue;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::sign::{CertifiedKey, Signer, SigningKey, SingleCertAndKey};
use rustls::{
  ClientConfig, PeerIncompatible, RootCertStore, SignatureAlgorithm,
  SignatureScheme,
};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::MaybeTlsStream;
use tokio_tungstenite::tungstenite::Error as WsError;
use tokio_tungstenite::tungstenite::client::uri_mode;
use tokio_tungstenite::tungstenite::error::TlsError;
use tokio_tungstenite::tungstenite::stream::Mode;
use url::Url;

use crate::ocpp::{
  SecurityEventType, basic_auth_password_requirement,
  basic_auth_passwords_equal, is_valid_basic_auth_password,
};
use crate::sensitive::{redact_text_secrets, redact_transfer_location};

/// Placeholder request used to simulate certificate signing.
const SIMULATED_CSR: &str = concat!(
  "-----BEGIN CERTIFICATE REQUEST-----\n",
  "T0NQUFNJTS1TSU1VTEFURUQtQ1NS\n",
  "-----END CERTIFICATE REQUEST-----"
);
/// Maximum certificate size in bytes accepted by `InstallCertificate`.
const MAX_INSTALL_CERTIFICATE_LENGTH: usize = 5_500;

/// Tracks client authentication for one TLS handshake.
///
/// A certificate request alone is insufficient. Rustls can send an empty
/// chain if the key cannot sign with any scheme offered by the server.
/// Once it selects a signer, the handshake must sign successfully to finish.
#[derive(Debug)]
struct ClientAuthKey {
  /// Key loaded and validated by the host's provider.
  key: Arc<dyn SigningKey>,
  /// Whether rustls selected a signer for this connection.
  selected: AtomicBool,
}

impl SigningKey for ClientAuthKey {
  fn choose_scheme(
    &self,
    offered: &[SignatureScheme],
  ) -> Option<Box<dyn Signer>> {
    let signer = self.key.choose_scheme(offered)?;
    self.selected.store(true, Ordering::Relaxed);
    Some(signer)
  }

  fn algorithm(&self) -> SignatureAlgorithm {
    self.key.algorithm()
  }
}

/// Pairs a fresh TLS configuration with its own client authentication state.
struct PreparedTls {
  /// Trust and identity material for this attempt.
  config: ClientConfig,
  /// Key selected only if the server requests a compatible certificate.
  key: Option<Arc<ClientAuthKey>>,
}

/// Extracts a direct TLS error or one wrapped by the async I/O transport.
pub(super) fn rustls_error(error: &WsError) -> Option<&rustls::Error> {
  match error {
    WsError::Tls(TlsError::Rustls(cause)) => Some(cause),
    WsError::Io(io) => io.get_ref()?.downcast_ref::<rustls::Error>(),
    _ => None,
  }
}

/// Validates an embedded instance's target without opening files or sockets.
pub(in crate::simulator) fn validate_configured_connection(
  config: &SimulatorConfig,
) -> Result<()> {
  if config.client_cert_path.is_some() != config.client_key_path.is_some() {
    return Err(anyhow!(
      "Client certificate authentication requires both a certificate and \
      private key."
    ));
  }
  let url = match (config.ws_url.as_deref(), config.cp_id.as_deref()) {
    (None, None) => None,
    (Some(_), Some(_)) => {
      let url = config
        .connection_url()
        .map_err(|error| anyhow!("Invalid WebSocket URL: {error}."))?;
      if !matches!(url.scheme(), "ws" | "wss") || url.host_str().is_none() {
        return Err(anyhow!("WebSocket URL must use ws:// or wss://."));
      }
      Some(url)
    }
    _ => {
      return Err(anyhow!(
        "A connection target requires both a WebSocket URL and charge point ID."
      ));
    }
  };
  validate_connection_security(
    config.security_profile,
    config.basic_auth_password.as_deref(),
    config.cp_id.as_deref(),
    config.client_cert_path.as_deref(),
    config.client_key_path.as_deref(),
    url.as_ref(),
  )
}

/// Checks the URL scheme and credential requirements of the selected profile.
fn validate_connection_security(
  profile: Option<u8>,
  password: Option<&str>,
  cp_id: Option<&str>,
  client_cert: Option<&Path>,
  client_key: Option<&Path>,
  url: Option<&Url>,
) -> Result<()> {
  let Some(profile) = profile else {
    return Ok(());
  };
  match profile {
    1 if url.is_some_and(|url| url.scheme() != "ws") => Err(anyhow!(
      "Security profile 1 requires a ws:// URL with HTTP Basic \
      authentication."
    )),
    2 | 3 if url.is_some_and(|url| url.scheme() != "wss") => {
      Err(anyhow!("Security profile {profile} requires a wss:// URL."))
    }
    1 | 2 => {
      if password.is_none() {
        return Err(anyhow!(
          "Security profile {profile} requires a basic auth password."
        ));
      }
      if let Some(url) = url {
        validate_basic_auth_url_identity(profile, url, cp_id)?;
      }
      Ok(())
    }
    3 => {
      if client_cert.is_none() || client_key.is_none() {
        return Err(anyhow!(
          "Security profile 3 requires --client-cert and --client-key."
        ));
      }
      Ok(())
    }
    _ => Err(anyhow!("Unsupported security profile {profile}.")),
  }
}

/// Requires a charge point ID compatible with a Basic authentication username.
fn validated_basic_auth_identity(
  profile: u8,
  cp_id: Option<&str>,
) -> Result<&str> {
  let Some(cp_id) = cp_id else {
    return Err(anyhow!(
      "Security profile {profile} requires a charge point ID."
    ));
  };
  if cp_id.contains(':') {
    return Err(anyhow!(
      "Security profile {profile} requires a charge point ID without `:` \
      for HTTP Basic authentication."
    ));
  }
  Ok(cp_id)
}

/// Matches the decoded final URL segment against the Basic authentication ID.
fn validate_basic_auth_url_identity(
  profile: u8,
  url: &Url,
  cp_id: Option<&str>,
) -> Result<()> {
  let cp_id = validated_basic_auth_identity(profile, cp_id)?;
  let url_identity = final_path_segment(url).ok_or_else(|| {
    anyhow!(
      "Security profile {profile} requires an OCPP-J URL path identity \
      matching the charge point ID."
    )
  })?;
  let Some(decoded_identity) = percent_decode_path_segment(url_identity) else {
    return Err(anyhow!(
      "Security profile {profile} requires a valid UTF-8 OCPP-J URL path \
      identity."
    ));
  };
  if decoded_identity == cp_id {
    return Ok(());
  }
  Err(anyhow!(
    "Security profile {profile} requires the Basic Auth username to match \
    the final OCPP-J URL path identity."
  ))
}

impl SecurityState {
  /// Finds the most recently installed CSMS root in either protocol.
  pub(super) fn latest_csms_root(&self) -> Option<&CertificateHashData> {
    self
      .roots
      .iter()
      .rev()
      .find(|root| {
        root.certificate_type == CertificateType::CSMSRootCertificate
      })
      .map(|root| &root.hash)
  }

  /// Checks capacity before rotating roots so a rejection leaves them intact.
  fn install_root(&mut self, root: InstalledRoot) -> ResponseStatus {
    if self.roots.iter().any(|item| item.hash == root.hash) {
      return ResponseStatus::Accepted;
    }

    if self.additional_root_certificate_check
      && root.certificate_type == CertificateType::CSMSRootCertificate
    {
      // Repeated replacements must not evict a live connection's root.
      let fallback = self
        .active_csms_root
        .as_ref()
        .or_else(|| self.latest_csms_root())
        .cloned();
      let keep = |item: &InstalledRoot| {
        item.certificate_type != CertificateType::CSMSRootCertificate
          || Some(&item.hash) == fallback.as_ref()
      };
      if self.roots.iter().filter(|item| keep(item)).count()
        >= self.certificate_store_max_length
      {
        return ResponseStatus::Rejected;
      }
      self.roots.retain(keep);
    } else if self.roots.len() >= self.certificate_store_max_length {
      return ResponseStatus::Rejected;
    }
    self.roots.push(root);
    ResponseStatus::Accepted
  }
}

impl Engine {
  /// Checks the connection URL against live credentials and TLS settings.
  pub(in crate::simulator) fn validate_connection_security(
    &self,
    url: &Url,
  ) -> Result<()> {
    validate_connection_security(
      self.security.security_profile,
      self.security.basic_auth_password.as_deref(),
      self.config.cp_id.as_deref(),
      self.config.client_cert_path.as_deref(),
      self.config.client_key_path.as_deref(),
      Some(url),
    )
  }

  /// Compares the password bytes used for HTTP Basic authentication.
  pub(in crate::simulator) fn matches_basic_auth_password(
    &self,
    password: Option<&str>,
  ) -> bool {
    let current = self.security.basic_auth_password.as_deref();
    match (current, password) {
      (Some(a), Some(b)) => {
        basic_auth_passwords_equal(self.config.protocol, a, b)
      }
      _ => current == password,
    }
  }

  /// Builds the authorization header, decoding OCPP 1.6 keys from hexadecimal.
  pub(in crate::simulator) fn basic_auth_header(
    &self,
  ) -> Result<Option<HeaderValue>> {
    let Some(profile) = self.security.security_profile else {
      return Ok(None);
    };
    if !matches!(profile, 1 | 2) {
      return Ok(None);
    }
    let Some(password) = self.security.basic_auth_password.as_deref() else {
      return Ok(None);
    };
    let cp_id = self.validated_basic_auth_identity(profile)?;
    let mut credentials = cp_id.as_bytes().to_vec();
    credentials.push(b':');
    if self.config.protocol == OcppVersion::V1_6 {
      if !is_valid_basic_auth_password(self.config.protocol, password) {
        return Err(anyhow!(
          "AuthorizationKey must be {}.",
          basic_auth_password_requirement(self.config.protocol)
        ));
      }
      // OCPP 1.6 stores the key as hex, but authenticates with its raw bytes.
      // Validation above guarantees complete pairs of ASCII hex digits.
      for &[high, low] in password.as_bytes().as_chunks::<2>().0 {
        let high = hex_value(high).expect("validated hex digit");
        let low = hex_value(low).expect("validated hex digit");
        credentials.push((high << 4) | low);
      }
    } else {
      credentials.extend_from_slice(password.as_bytes());
    }
    let encoded = base64::engine::general_purpose::STANDARD.encode(credentials);
    HeaderValue::from_str(&format!("Basic {encoded}"))
      .map(Some)
      .map_err(|error| anyhow!("Invalid Authorization header: {error}"))
  }

  /// Checks the configured charge point identity for the active profile.
  pub(in crate::simulator) fn validated_basic_auth_identity(
    &self,
    profile: u8,
  ) -> Result<&str> {
    validated_basic_auth_identity(profile, self.config.cp_id.as_deref())
  }

  /// Opens the transport and checks profile 3 before sending the HTTP request.
  pub(super) fn websocket_transport(
    &self,
    uri: &http::Uri,
  ) -> impl Future<Output = Result<MaybeTlsStream<TcpStream>>> + use<> {
    // Both the socket address tuple and rustls expect unbracketed IPv6.
    let host = uri
      .host()
      .map(|name| name.trim_matches(['[', ']']).to_owned());
    let port = uri.port_u16();
    let mode = uri_mode(uri);
    let require_client_auth = self.security.security_profile == Some(3);
    let prepare = self.prepare_tls();
    async move {
      let host = host.context("Missing WebSocket host.")?;
      let tls = match mode? {
        Mode::Plain => None,
        Mode::Tls => Some(prepare.await?),
      };
      let port = port.unwrap_or(if tls.is_some() { 443 } else { 80 });
      let socket = TcpStream::connect((host.as_str(), port))
        .await
        .map_err(WsError::Io)?;
      let Some(PreparedTls { config, key }) = tls else {
        return Ok(MaybeTlsStream::Plain(socket));
      };
      let name = ServerName::try_from(host.as_str())
        .map_err(|_| WsError::Tls(TlsError::InvalidDnsName))?
        .to_owned();
      let stream = TlsConnector::from(Arc::new(config))
        .connect(name, socket)
        .await
        .map_err(WsError::Io)?;
      if require_client_auth
        && !key.is_some_and(|key| key.selected.load(Ordering::Relaxed))
      {
        return Err(crate::OperationError::new(
          crate::ErrorKind::Protocol,
          "Security profile 3 requires TLS client certificate authentication.",
        )
        .into());
      }
      Ok(MaybeTlsStream::Rustls(stream))
    }
  }

  /// Owns the TLS inputs so the engine can service commands during file I/O.
  fn prepare_tls(&self) -> impl Future<Output = Result<PreparedTls>> + use<> {
    let ca = self.config.ca_cert_path.clone();
    let cert = self.config.client_cert_path.clone();
    let key = self.config.client_key_path.clone();
    let diagnostics = self.diagnostics.clone();
    async move {
      // Dropping the attempt also cancels preparation still waiting for a
      // blocking worker. An OS file read already in progress can finish there.
      let mut preparation = tokio::task::JoinSet::new();
      preparation.spawn_blocking(move || {
        let mut warning = None;
        let result = Self::tls_config(
          ca.as_deref(),
          cert.as_deref(),
          key.as_deref(),
          &mut warning,
        );
        (result, warning)
      });
      let (result, warning) = preparation
        .join_next()
        .await
        .expect("one TLS preparation task")?;
      if let Some(warning) = warning {
        let _ =
          diagnostics.send(super::Diagnostic::log(LogLevel::Warn, &warning));
      }
      result
    }
  }

  /// Loads trust roots and optional client credentials into a TLS connector.
  fn tls_config(
    ca: Option<&Path>,
    client_cert: Option<&Path>,
    client_key: Option<&Path>,
    warning: &mut Option<String>,
  ) -> Result<PreparedTls> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    if let Some(path) = ca {
      let certs = load_certificates(path)
        .context("Could not load the configured CA certificate file.")?;
      let (added, ignored) = root_store.add_parsable_certificates(certs);
      if added == 0 {
        return Err(anyhow!(
          "The configured CA certificate file contains no usable certificates."
        ));
      }
      if ignored > 0 {
        *warning = Some(format!(
          "Ignored {ignored} unparsable CA certificate(s) from {}.",
          path.display()
        ));
      }
    }

    // Keep the fallback local so the host can still set its process default.
    let provider = CryptoProvider::get_default().cloned();
    #[cfg(feature = "tls-aws-lc-rs")]
    let provider = provider.unwrap_or_else(|| {
      Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    });
    #[cfg(not(feature = "tls-aws-lc-rs"))]
    let provider = provider.context(
      "Install a rustls provider or enable the tls-aws-lc-rs feature for TLS.",
    )?;
    let builder = ClientConfig::builder_with_provider(provider)
      .with_safe_default_protocol_versions()?
      .with_root_certificates(root_store);
    match (client_cert, client_key) {
      (Some(cert_path), Some(key_path)) => {
        let mut identity = CertifiedKey::from_der(
          load_certificates(cert_path).context(
            "Could not load the configured client certificate file.",
          )?,
          load_private_key(key_path).context(
            "Could not load the configured client private key file.",
          )?,
          builder.crypto_provider(),
        )
        .context("Invalid client certificate or private key.")?;
        let key = Arc::new(ClientAuthKey {
          key: identity.key,
          selected: AtomicBool::new(false),
        });
        identity.key = key.clone();
        let resolver = Arc::new(SingleCertAndKey::from(identity));
        Ok(PreparedTls {
          config: builder.with_client_cert_resolver(resolver),
          key: Some(key),
        })
      }
      (None, None) => Ok(PreparedTls {
        config: builder.with_no_client_auth(),
        key: None,
      }),
      _ => Err(anyhow!(
        "Client certificate authentication requires both --client-cert and \
        --client-key."
      )),
    }
  }

  /// Records a security event for a recognized TLS handshake failure.
  pub(in crate::simulator) fn record_secure_connection_failure(
    &mut self,
    error: &WsError,
  ) {
    if self.security.requires_tls()
      && let Some(cause) = rustls_error(error)
      && let Some(event_type) = self.rustls_security_event_type(cause)
    {
      // Peer-supplied certificate names can exceed the techInfo limit
      // and would be disclosed to the next CSMS on replay.
      self.record_security_event(event_type, None);
    }
  }

  /// Maps certificate, protocol version, and cipher failures to OCPP events.
  fn rustls_security_event_type(
    &self,
    error: &rustls::Error,
  ) -> Option<SecurityEventType> {
    match error {
      rustls::Error::InvalidCertificate(_)
      | rustls::Error::NoCertificatesPresented
      | rustls::Error::UnsupportedNameType => {
        Some(self.invalid_csms_certificate_event_type())
      }
      rustls::Error::PeerIncompatible(reason) => match reason {
        PeerIncompatible::ServerDoesNotSupportTls12Or13
        | PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig
        | PeerIncompatible::Tls12NotOffered
        | PeerIncompatible::Tls12NotOfferedOrEnabled => {
          Some(SecurityEventType::InvalidTlsVersion)
        }
        PeerIncompatible::NoCipherSuitesInCommon => {
          Some(SecurityEventType::InvalidTlsCipherSuite)
        }
        _ => None,
      },
      _ => None,
    }
  }

  /// Selects the protocol-specific event for a rejected CSMS certificate.
  fn invalid_csms_certificate_event_type(&self) -> SecurityEventType {
    match self.config.protocol {
      OcppVersion::V1_6 => SecurityEventType::InvalidCentralSystemCertificate,
      OcppVersion::V2_0_1 | OcppVersion::V2_1 => {
        SecurityEventType::InvalidCsmsCertificate
      }
    }
  }

  /// Records a typed security event and queues its notification when connected.
  pub(in crate::simulator) fn record_security_event(
    &mut self,
    event_type: SecurityEventType,
    tech_info: Option<String>,
  ) {
    let event_id = self.security.next_event_id;
    self.security.next_event_id += 1;
    let timestamp = now_timestamp();
    self.security.events.push(SecurityEvent {
      id: event_id,
      event_type,
      timestamp,
      tech_info,
      notification_state: SecurityEventNotificationState::Pending,
    });
    self.enforce_security_event_limit();
    self.enqueue_pending_security_event_notifications();
  }

  /// Evicts sent events first, then queued events, then pending events.
  pub(in crate::simulator) fn enforce_security_event_limit(&mut self) {
    let limit = self.config.security_event_limit;
    if limit == 0 {
      return;
    }

    let mut dropped_unsent = 0;
    while self.security.events.len() > limit {
      let index = self
        .security
        .events
        .iter()
        .position(|event| {
          event.notification_state == SecurityEventNotificationState::Sent
        })
        .or_else(|| {
          self.security.events.iter().position(|event| {
            event.notification_state == SecurityEventNotificationState::Queued
          })
        })
        // Only unsent or failed events remain. Evict the oldest.
        .unwrap_or(0);

      let event = self.security.events.remove(index);
      if event.notification_state != SecurityEventNotificationState::Sent {
        dropped_unsent += 1;
      }
    }

    if dropped_unsent > 0 {
      self.log(
        LogLevel::Warn,
        format!(
          "Security event limit {limit} reached; dropped {dropped_unsent} \
          unsent event(s)."
        ),
      );
    }
  }

  /// Queues retained incidents once the station is connected and registered.
  pub(in crate::simulator) fn enqueue_pending_security_event_notifications(
    &mut self,
  ) {
    if !self.connected || !self.post_boot_ocpp_requests_allowed() {
      return;
    }
    self.security.notifications_deferred = false;
    // Two rejected incidents must not keep causing each other's replay.
    // A different outgoing request gives every failed incident one retry.
    let retry = self.pending.as_ref().is_some_and(|pending| {
      !matches!(
        pending.call.context,
        PendingContext::SecurityEventNotification { .. }
      )
    });
    let event_ids = self
      .security
      .events
      .iter_mut()
      .filter_map(|event| {
        if retry
          && event.notification_state
            == SecurityEventNotificationState::AwaitingRetry
        {
          event.notification_state = SecurityEventNotificationState::Pending;
        }
        (event.notification_state == SecurityEventNotificationState::Pending)
          .then_some(event.id)
      })
      .collect::<Vec<_>>();
    for event_id in event_ids {
      if !self.has_outbound_queue_capacity(1) {
        self.security.notifications_deferred = true;
        break;
      }
      self.enqueue_security_event_notification(event_id);
    }
  }

  /// Makes unacknowledged notifications eligible for delivery after reconnect.
  pub(in crate::simulator) fn reset_inflight_security_event_notifications(
    &mut self,
  ) {
    for event in &mut self.security.events {
      if event.notification_state != SecurityEventNotificationState::Sent {
        event.notification_state = SecurityEventNotificationState::Pending;
      }
    }
  }

  /// Marks the retained incident as acknowledged by the CSMS.
  pub(in crate::simulator) fn mark_security_event_notification_sent(
    &mut self,
    event_id: u64,
  ) {
    if let Some(event) = self
      .security
      .events
      .iter_mut()
      .find(|event| event.id == event_id)
    {
      event.notification_state = SecurityEventNotificationState::Sent;
    }
  }

  /// Defers a failed notification until independent traffic or reconnect.
  pub(in crate::simulator) fn retry_security_event_notification(
    &mut self,
    event_id: u64,
  ) {
    if let Some(event) = self
      .security
      .events
      .iter_mut()
      .find(|event| event.id == event_id)
      && event.notification_state != SecurityEventNotificationState::Sent
    {
      event.notification_state = SecurityEventNotificationState::AwaitingRetry;
    }
  }

  /// Queues one retained event and updates its state only on success.
  fn enqueue_security_event_notification(&mut self, event_id: u64) {
    let Some((event_type, timestamp, tech_info)) = self
      .security
      .events
      .iter()
      .find(|event| event.id == event_id)
      .map(|event| {
        (
          event.event_type,
          event.timestamp.clone(),
          event.tech_info.clone(),
        )
      })
    else {
      return;
    };
    // A protocol switch can change the wire name of a retained incident.
    let event_type = match event_type {
      SecurityEventType::InvalidCentralSystemCertificate
      | SecurityEventType::InvalidCsmsCertificate => {
        self.invalid_csms_certificate_event_type()
      }
      SecurityEventType::InvalidChargePointCertificate
      | SecurityEventType::InvalidChargingStationCertificate => {
        if self.config.protocol == OcppVersion::V1_6 {
          SecurityEventType::InvalidChargePointCertificate
        } else {
          SecurityEventType::InvalidChargingStationCertificate
        }
      }
      other => other,
    };
    let payload = to_value(&SecurityEventNotificationRequest {
      event_type,
      timestamp: &timestamp,
      tech_info: tech_info.as_deref(),
    });
    if self.enqueue_call(
      OutgoingAction::SecurityEventNotification.as_str(),
      payload,
      PendingContext::SecurityEventNotification { event_id },
    ) && let Some(event) = self
      .security
      .events
      .iter_mut()
      .find(|event| event.id == event_id)
    {
      event.notification_state = SecurityEventNotificationState::Queued;
    }
  }

  /// Queues a simulated signing request and tracks its ID in OCPP 2.1.
  pub(in crate::simulator) fn enqueue_sign_certificate(
    &mut self,
    certificate_type: Option<&'static str>,
  ) {
    let request_id = (self.config.protocol == OcppVersion::V2_1)
      .then_some(self.security.next_signing_request_id);
    let payload = to_value(&SignCertificateRequest {
      csr: SIMULATED_CSR,
      certificate_type,
      request_id,
    });
    if self.enqueue_call(
      OutgoingAction::SignCertificate.as_str(),
      payload,
      PendingContext::SignCertificate {
        request: request_id.map(|id| {
          (
            id,
            certificate_type
              .unwrap_or(CertificateType::ChargingStationCertificate.as_str()),
          )
        }),
      },
    ) && request_id.is_some()
    {
      self.security.next_signing_request_id += 1;
    }
  }

  /// Models the active root after a successful security profile handshake.
  ///
  /// Real TLS uses the configured file or bundled trust anchors. Only the
  /// simulated profile prerequisite depends on an installed CSMS root.
  pub(super) fn activate_csms_root(&mut self) {
    if self.config.ca_cert_path.is_some() || !self.security.requires_tls() {
      return;
    }
    self.security.active_csms_root = self.security.latest_csms_root().cloned();
    if self.security.additional_root_certificate_check {
      self.security.roots.retain(|root| {
        root.certificate_type != CertificateType::CSMSRootCertificate
          || Some(&root.hash) == self.security.active_csms_root.as_ref()
      });
    }
  }

  /// Installs only root roles supported by the active protocol.
  pub(in crate::simulator) fn install_certificate_from_payload(
    &mut self,
    payload: &Value,
  ) -> Result<ResponseStatus> {
    let certificate_type = required_string_field(payload, "certificateType")?;
    let certificate = required_string_field(payload, "certificate")?;
    let Some(certificate_type) =
      CertificateType::parse_root(certificate_type, self.config.protocol)
    else {
      return Ok(ResponseStatus::Rejected);
    };
    if certificate.len() > MAX_INSTALL_CERTIFICATE_LENGTH
      || is_simulated_invalid(certificate)
    {
      return Ok(ResponseStatus::Rejected);
    }
    Ok(self.security.install_root(InstalledRoot {
      certificate_type,
      hash: synthetic_certificate_hash(certificate_type, certificate),
    }))
  }

  /// Protects the station certificate and the root used by the connection.
  pub(in crate::simulator) fn delete_certificate_from_payload(
    &mut self,
    payload: &Value,
  ) -> Result<ResponseStatus> {
    let hash = parse_certificate_hash_data(
      payload
        .get("certificateHashData")
        .ok_or_else(|| anyhow!("certificateHashData is required."))?,
    )?;
    let signed = &mut self.security.signed_certificates;
    let client = signed.get(&CertificateType::ChargingStationCertificate);
    if client == Some(&hash)
      || self.security.active_csms_root.as_ref() == Some(&hash)
    {
      return Ok(ResponseStatus::Failed);
    }
    if let Some(index) = self
      .security
      .roots
      .iter()
      .position(|root| root.hash == hash)
    {
      self.security.roots.remove(index);
      return Ok(ResponseStatus::Accepted);
    }
    let before = signed.len();
    signed.retain(|_, value| *value != hash);
    Ok(if signed.len() == before {
      ResponseStatus::NotFound
    } else {
      ResponseStatus::Accepted
    })
  }

  /// Lists hashes for the single certificate type requested in OCPP 1.6.
  pub(in crate::simulator) fn get_installed_certificate_ids_v1_6(
    &self,
    payload: &Value,
  ) -> Result<Value> {
    let certificate_type = required_string_field(payload, "certificateType")?;
    let certificate_hash_data = self
      .certificate_inventory()
      .filter(|(kind, _)| *kind == certificate_type)
      .map(|(_, hash)| certificate_hash_payload(hash))
      .collect::<Vec<_>>();
    let status = if certificate_hash_data.is_empty() {
      ResponseStatus::NotFound
    } else {
      ResponseStatus::Accepted
    };
    Ok(to_value(&GetInstalledCertificateIdsV1_6Response {
      status: status.as_str(),
      certificate_hash_data,
    }))
  }

  /// Lists typed certificate identifiers using optional OCPP 2.x filters.
  pub(in crate::simulator) fn get_installed_certificate_ids_v2_x(
    &self,
    payload: &Value,
  ) -> Result<Value> {
    let certificate_types = certificate_types_v2_x(payload)?;
    let certificate_hash_data_chain = self
      .certificate_inventory()
      .filter(|(kind, _)| {
        certificate_types
          .as_ref()
          .is_none_or(|types| types.contains(kind))
      })
      .map(|(certificate_type, hash)| CertificateHashDataChainPayload {
        certificate_type,
        certificate_hash_data: certificate_hash_payload(hash),
      })
      .collect::<Vec<_>>();
    let status = if certificate_hash_data_chain.is_empty() {
      ResponseStatus::NotFound
    } else {
      ResponseStatus::Accepted
    };
    Ok(to_value(&GetInstalledCertificateIds_V2_X_Response {
      status: status.as_str(),
      certificate_hash_data_chain,
    }))
  }

  /// Processes a signed OCPP 1.6 charge point certificate.
  pub(in crate::simulator) fn certificate_signed_v1_6(
    &mut self,
    payload: &Value,
  ) -> Result<ResponseStatus> {
    // OCPP 1.6 has no purpose selector. Do not silently replace the client
    // certificate when a sender supplies a different protocol's role.
    if payload.get("certificateType").is_some() {
      return Ok(ResponseStatus::Rejected);
    }
    self.certificate_signed(
      payload,
      Some(CertificateType::ChargePointCertificate.as_str()),
      SecurityEventType::InvalidChargePointCertificate,
    )
  }

  /// Checks an optional 2.1 request ID before handling the signed chain.
  pub(in crate::simulator) fn certificate_signed_v2_x(
    &mut self,
    payload: &Value,
  ) -> Result<ResponseStatus> {
    let supplied_type = payload
      .get("certificateType")
      .map(|_| required_string_field(payload, "certificateType"))
      .transpose()?;
    let mut certificate_type = supplied_type;
    let mut matching_id = None;
    if self.config.protocol == OcppVersion::V2_1
      && payload.get("requestId").is_some()
    {
      let id = i64::from(required_integer_field::<i32>(payload, "requestId")?);
      let Some(&purpose) = self.security.signing_requests.get(&id) else {
        return Ok(ResponseStatus::Rejected);
      };
      if supplied_type.is_some_and(|value| value != purpose) {
        return Ok(ResponseStatus::Rejected);
      }
      certificate_type = Some(purpose);
      matching_id = Some(id);
    }
    let status = self.certificate_signed(
      payload,
      certificate_type,
      SecurityEventType::InvalidChargingStationCertificate,
    )?;
    // A malformed or rejected chain can be corrected and resubmitted.
    if status == ResponseStatus::Accepted
      && let Some(id) = matching_id
    {
      self.security.signing_requests.remove(&id);
    }
    Ok(status)
  }

  /// Simulates a log upload and reports progress for supported URL schemes.
  pub(in crate::simulator) fn get_log_v1_6(
    &mut self,
    payload: &Value,
  ) -> Result<Value> {
    let request_id = required_integer_field(payload, "requestId")?;
    let log_type = required_string_field(payload, "logType")?;
    let location = payload
      .get("log")
      .and_then(Value::as_object)
      .and_then(|log| log.get("remoteLocation"))
      .and_then(Value::as_str)
      .ok_or_else(|| anyhow!("log.remoteLocation is required."))?;
    self.log(
      LogLevel::Info,
      format!(
        "Received {log_type} GetLog request for {}",
        redact_transfer_location(location)
      ),
    );
    if !self.supports_file_transfer_location(location)
      || !self.enqueue_upload_progress(Some(request_id))
    {
      return Ok(to_value(&GetLog_V2_X_Response {
        status: ResponseStatus::Rejected.as_str(),
        filename: None,
      }));
    }
    if let Some(event) = self.security.events.last() {
      let detail = event
        .tech_info
        .as_deref()
        .map_or_default(|info| format!(" ({info})"));
      self.log(
        LogLevel::Info,
        format!(
          "Including {} recorded security event(s) in log export; \
            latest={} at {}{}.",
          self.security.events.len(),
          event.event_type.as_str(),
          event.timestamp,
          redact_text_secrets(&detail)
        ),
      );
    }
    let filename = if normalize_identifier(log_type) == "securitylog" {
      self.upload_filename("security-", ".log")
    } else {
      self.upload_filename("log-", ".txt")
    };
    Ok(to_value(&GetLog_V2_X_Response {
      status: ResponseStatus::Accepted.as_str(),
      filename: Some(&filename),
    }))
  }

  /// Simulates signed firmware installation and its OCPP 1.6 security events.
  pub(in crate::simulator) fn signed_update_firmware_v1_6(
    &mut self,
    payload: &Value,
  ) -> Result<ResponseStatus> {
    let request_id = required_integer_field(payload, "requestId")?;
    let firmware = payload
      .get("firmware")
      .and_then(Value::as_object)
      .ok_or_else(|| anyhow!("firmware is required."))?;
    let location = firmware
      .get("location")
      .and_then(Value::as_str)
      .ok_or_else(|| anyhow!("firmware.location is required."))?;
    let _ = firmware
      .get("retrieveDateTime")
      .and_then(Value::as_str)
      .ok_or_else(|| anyhow!("firmware.retrieveDateTime is required."))?;
    let signing_certificate = firmware
      .get("signingCertificate")
      .and_then(Value::as_str)
      .ok_or_else(|| anyhow!("firmware.signingCertificate is required."))?;
    let signature = firmware
      .get("signature")
      .and_then(Value::as_str)
      .ok_or_else(|| anyhow!("firmware.signature is required."))?;

    Ok(self.simulate_firmware_update(
      request_id,
      location,
      Some(signing_certificate),
      Some(signature),
    ))
  }

  /// Accepts a simulated update only if its entire progress sequence fits.
  pub(in crate::simulator) fn simulate_firmware_update(
    &mut self,
    request_id: i64,
    location: &str,
    signing_certificate: Option<&str>,
    signature: Option<&str>,
  ) -> ResponseStatus {
    if !self.supports_file_transfer_location(location) {
      return ResponseStatus::Rejected;
    }
    let action = if self.config.protocol == OcppVersion::V1_6 {
      "SignedUpdateFirmware"
    } else {
      "UpdateFirmware"
    };
    if signing_certificate.is_some_and(is_simulated_invalid) {
      self.record_security_event(
        SecurityEventType::InvalidFirmwareSigningCertificate,
        Some(format!("{action} signing certificate rejected")),
      );
      return ResponseStatus::InvalidCertificate;
    }
    self.log(
      LogLevel::Info,
      format!(
        "Received {action} request from {}",
        redact_transfer_location(location)
      ),
    );

    let invalid = signature.is_some_and(is_simulated_invalid);
    let statuses: &[ResponseStatus] = if invalid {
      &[ResponseStatus::InvalidSignature]
    } else if signing_certificate.is_some() || signature.is_some() {
      &[
        ResponseStatus::Downloading,
        ResponseStatus::Downloaded,
        ResponseStatus::SignatureVerified,
        ResponseStatus::Installing,
        ResponseStatus::Installed,
      ]
    } else {
      &[
        ResponseStatus::Downloading,
        ResponseStatus::Downloaded,
        ResponseStatus::Installing,
        ResponseStatus::Installed,
      ]
    };
    let accepted = self.has_outbound_queue_capacity(statuses.len());
    if accepted {
      for status in statuses {
        if self.config.protocol == OcppVersion::V1_6 {
          self.enqueue_signed_firmware_status_notification(
            status.as_str(),
            Some(request_id),
          );
        } else {
          self.enqueue_firmware_status_notification(
            status.as_str(),
            Some(request_id),
          );
        }
      }
    }

    // Incident replay must not consume a slot needed for progress. Retain
    // invalid signatures even when the progress report could not fit.
    if invalid {
      self.record_security_event(
        SecurityEventType::InvalidFirmwareSignature,
        Some(format!("{action} signature rejected")),
      );
    } else if accepted {
      self.record_security_event(SecurityEventType::FirmwareUpdated, None);
    }
    if accepted {
      ResponseStatus::Accepted
    } else {
      ResponseStatus::Rejected
    }
  }

  /// Encodes the status returned for a signed firmware update.
  pub(in crate::simulator) fn signed_update_firmware_response(
    status: ResponseStatus,
  ) -> Value {
    to_value(&StatusResponse {
      status: status.as_str(),
    })
  }

  /// Replaces the current chain for a signing purpose only after validation.
  fn certificate_signed(
    &mut self,
    payload: &Value,
    certificate_type: Option<&str>,
    invalid_event_type: SecurityEventType,
  ) -> Result<ResponseStatus> {
    let certificate_chain = required_string_field(payload, "certificateChain")?;
    let purpose = if let Some(role) = certificate_type {
      let Some(purpose) =
        CertificateType::parse_signing_purpose(role, self.config.protocol)
      else {
        return Ok(ResponseStatus::Rejected);
      };
      purpose
    } else {
      CertificateType::ChargingStationCertificate
    };
    if certificate_chain.len() > self.security.certificate_signed_max_chain_size
      || is_simulated_invalid(certificate_chain)
    {
      self.record_security_event(
        invalid_event_type,
        Some("CertificateSigned certificate chain rejected".to_string()),
      );
      return Ok(ResponseStatus::Rejected);
    }
    let hash = synthetic_certificate_hash(purpose, certificate_chain);
    if certificate_type.is_none() {
      // An untyped 2.x chain serves both connections under one identity.
      self
        .security
        .signed_certificates
        .insert(CertificateType::V2GCertificate, hash.clone());
    }
    self.security.signed_certificates.insert(purpose, hash);
    Ok(ResponseStatus::Accepted)
  }

  /// Lists reportable roles without changing the hashes used for deletion.
  fn certificate_inventory(
    &self,
  ) -> impl Iterator<Item = (&'static str, &CertificateHashData)> {
    self
      .security
      .roots
      .iter()
      .map(|root| (&root.certificate_type, &root.hash))
      .chain(&self.security.signed_certificates)
      .filter_map(|(role, hash)| {
        let kind = role.inventory_type(self.config.protocol)?;
        Some((kind.as_str(), hash))
      })
  }

  /// Fits the station ID between the fixed parts of an OCPP upload filename.
  pub(in crate::simulator) fn upload_filename(
    &self,
    prefix: &str,
    suffix: &str,
  ) -> String {
    let id = self.config.cp_id.as_deref().unwrap_or("unknown");
    // String precision counts Unicode scalar values, as does JSON Schema.
    let limit = 255 - prefix.chars().count() - suffix.chars().count();
    format!("{prefix}{id:.limit$}{suffix}")
  }

  /// Checks the location's scheme against the configured transfer protocols.
  pub(in crate::simulator) fn supports_file_transfer_location(
    &self,
    location: &str,
  ) -> bool {
    let Some((scheme, _)) = location.split_once("://") else {
      return false;
    };
    self
      .security
      .supported_file_transfer_protocols
      .iter()
      .any(|item| item.eq_ignore_ascii_case(scheme))
  }
}

/// Borrows stored certificate identifiers for serialization.
fn certificate_hash_payload(
  hash: &CertificateHashData,
) -> CertificateHashDataPayload<'_> {
  CertificateHashDataPayload {
    hash_algorithm: &hash.hash_algorithm,
    issuer_name_hash: &hash.issuer_name_hash,
    issuer_key_hash: &hash.issuer_key_hash,
    serial_number: &hash.serial_number,
  }
}

/// Normalizes the hexadecimal fields to the lowercase used in the inventory.
fn parse_certificate_hash_data(payload: &Value) -> Result<CertificateHashData> {
  Ok(CertificateHashData {
    hash_algorithm: required_string_field(payload, "hashAlgorithm")?
      .to_string(),
    issuer_name_hash: required_string_field(payload, "issuerNameHash")?
      .to_ascii_lowercase(),
    issuer_key_hash: required_string_field(payload, "issuerKeyHash")?
      .to_ascii_lowercase(),
    serial_number: required_string_field(payload, "serialNumber")?
      .to_ascii_lowercase(),
  })
}

/// Parses an optional nonempty array of certificate type names.
fn certificate_types_v2_x(payload: &Value) -> Result<Option<Vec<&str>>> {
  let Some(value) = payload.get("certificateType") else {
    return Ok(None);
  };
  let items = value
    .as_array()
    .ok_or_else(|| anyhow!("certificateType must be an array."))?;
  if items.is_empty() {
    return Err(anyhow!("certificateType must not be empty."));
  }

  let mut certificate_types = Vec::with_capacity(items.len());
  for item in items {
    let certificate_type = item
      .as_str()
      .filter(|value| !value.is_empty())
      .ok_or_else(|| {
        anyhow!("certificateType items must be non-empty strings.")
      })?;
    certificate_types.push(certificate_type);
  }
  Ok(Some(certificate_types))
}

/// Derives reproducible simulated IDs from certificate text and type.
fn synthetic_certificate_hash(
  certificate_type: CertificateType,
  certificate: &str,
) -> CertificateHashData {
  let seed = format!("{}:{certificate}", certificate_type.as_str());
  let issuer_name_hash = synthetic_hex(&seed, 0x9e37_79b9_7f4a_7c15);
  let issuer_key_hash = synthetic_hex(&seed, 0xc2b2_ae3d_27d4_eb4f);
  let serial_number = synthetic_hex(&seed, 0x1656_67b1_9e37_79f9)
    .chars()
    .take(40)
    .collect::<String>()
    .trim_start_matches('0')
    .to_string();
  CertificateHashData {
    hash_algorithm: "SHA256".to_string(),
    issuer_name_hash,
    issuer_key_hash,
    serial_number: if serial_number.is_empty() {
      "1".to_string()
    } else {
      serial_number
    },
  }
}

/// Generates deterministic, noncryptographic hex data for simulated IDs.
fn synthetic_hex(value: &str, seed: u64) -> String {
  let mut hash = seed;
  for byte in value.bytes() {
    hash ^= u64::from(byte);
    hash = hash.wrapping_mul(0x100_0000_01b3);
    hash = hash.rotate_left(5);
  }
  format!(
    "{hash:016x}{:016x}{:016x}{:016x}",
    hash.rotate_left(17),
    hash.rotate_left(31),
    hash.rotate_left(47)
  )
}

/// Reads a PEM certificate bundle and rejects an empty result.
fn load_certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
  let mut reader = BufReader::new(File::open(path)?);
  let certs = rustls_pemfile::certs(&mut reader)
    .collect::<std::result::Result<Vec<_>, _>>()?;
  if certs.is_empty() {
    return Err(anyhow!("No certificates found in {}.", path.display()));
  }
  Ok(certs)
}

/// Reads the first supported private key from a PEM file.
fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
  let mut reader = BufReader::new(File::open(path)?);
  rustls_pemfile::private_key(&mut reader)?
    .ok_or_else(|| anyhow!("No private key found in {}.", path.display()))
}

/// Returns the encoded final URL path segment, including a trailing empty one.
fn final_path_segment(url: &Url) -> Option<&str> {
  url.path_segments()?.next_back()
}

/// Decodes percent escapes and rejects malformed escapes or invalid UTF-8.
fn percent_decode_path_segment(segment: &str) -> Option<String> {
  let source = segment.as_bytes();
  let mut bytes = Vec::with_capacity(source.len());
  let mut index = 0;

  while index < source.len() {
    if source[index] == b'%' {
      let high = hex_value(*source.get(index + 1)?)?;
      let low = hex_value(*source.get(index + 2)?)?;
      bytes.push((high << 4) | low);
      index += 3;
    } else {
      bytes.push(source[index]);
      index += 1;
    }
  }

  String::from_utf8(bytes).ok()
}

/// Converts a single ASCII hexadecimal digit to its numeric value.
fn hex_value(value: u8) -> Option<u8> {
  match value {
    b'0'..=b'9' => Some(value - b'0'),
    b'a'..=b'f' => Some(value - b'a' + 10),
    b'A'..=b'F' => Some(value - b'A' + 10),
    _ => None,
  }
}

/// Simulates failure for blank input or a normalized `invalid` marker.
fn is_simulated_invalid(value: &str) -> bool {
  value.trim().is_empty() || normalize_identifier(value).contains("invalid")
}
