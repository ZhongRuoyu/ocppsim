//! Validates transport credentials and simulates OCPP security operations.

use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

use anyhow::Context;

use super::payloads::{
  CertificateHashDataChainPayload, CertificateHashDataPayload,
  GetInstalledCertificateIds_V2_X_Response,
  GetInstalledCertificateIdsV1_6Response, GetLog_V2_X_Response,
  SecurityEventNotificationRequest, SignCertificateRequest, StatusResponse,
  to_value,
};
use super::types::{
  CertificateHashData, InstalledCertificate, SecurityEvent,
  SecurityEventNotificationState,
};
use super::{
  CertificateType, Engine, LogLevel, OcppVersion, OutgoingAction,
  PendingContext, ResponseStatus, Result, SimulatorConfig, Value, anyhow,
  normalize_identifier, now_timestamp, required_i64_field,
  required_string_field,
};
use base64::Engine as _;
use http::HeaderValue;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, PeerIncompatible, RootCertStore};
use tokio_tungstenite::Connector;
use tokio_tungstenite::tungstenite::Error as WsError;
use tokio_tungstenite::tungstenite::error::TlsError;
use url::Url;

use crate::ocpp::{
  SecurityEventType, basic_auth_password_requirement,
  is_valid_basic_auth_password,
};
use crate::sensitive::{redact_text_secrets, redact_url_secrets};

/// Placeholder request used to simulate certificate signing.
const SIMULATED_CSR: &str = concat!(
  "-----BEGIN CERTIFICATE REQUEST-----\n",
  "T0NQUFNJTS1TSU1VTEFURUQtQ1NS\n",
  "-----END CERTIFICATE REQUEST-----"
);
/// Maximum certificate size in bytes accepted by `InstallCertificate`.
const MAX_INSTALL_CERTIFICATE_LENGTH: usize = 5_500;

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

  /// Own the TLS inputs so the engine can service commands during file I/O.
  pub(super) fn websocket_connector(
    &self,
    url: &Url,
  ) -> impl Future<Output = Result<Connector>> + use<> {
    let files = (url.scheme() == "wss").then(|| {
      (
        self.config.ca_cert_path.clone(),
        self.config.client_cert_path.clone(),
        self.config.client_key_path.clone(),
      )
    });
    let diagnostics = self.diagnostics.clone();
    async move {
      let Some((ca, cert, key)) = files else {
        return Ok(Connector::Plain);
      };
      // Dropping the attempt also cancels preparation still waiting for a
      // blocking worker. An OS file read already in progress can finish there.
      let mut preparation = tokio::task::JoinSet::new();
      preparation.spawn_blocking(move || {
        let mut warning = None;
        let result = Self::tls_connector(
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
  fn tls_connector(
    ca: Option<&Path>,
    client_cert: Option<&Path>,
    client_key: Option<&Path>,
    warning: &mut Option<String>,
  ) -> Result<Connector> {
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
    let config = match (client_cert, client_key) {
      (Some(cert_path), Some(key_path)) => builder
        .with_client_auth_cert(
          load_certificates(cert_path).context(
            "Could not load the configured client certificate file.",
          )?,
          load_private_key(key_path).context(
            "Could not load the configured client private key file.",
          )?,
        )
        .context("Invalid client certificate or private key.")?,
      (None, None) => builder.with_no_client_auth(),
      _ => {
        return Err(anyhow!(
          "Client certificate authentication requires both --client-cert and \
          --client-key."
        ));
      }
    };
    Ok(Connector::Rustls(Arc::new(config)))
  }

  /// Records a security event for a recognized TLS handshake failure.
  pub(in crate::simulator) fn record_secure_connection_failure(
    &mut self,
    error: &WsError,
  ) {
    if matches!(self.security.security_profile, Some(2 | 3))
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

  /// Checks the certificate field size before updating the simulated store.
  pub(in crate::simulator) fn install_certificate_from_payload(
    &mut self,
    payload: &Value,
  ) -> Result<ResponseStatus> {
    let certificate_type = required_string_field(payload, "certificateType")?;
    let certificate = required_string_field(payload, "certificate")?;
    if certificate.len() > MAX_INSTALL_CERTIFICATE_LENGTH {
      return Ok(ResponseStatus::Rejected);
    }
    Ok(self.install_certificate(certificate_type, certificate))
  }

  /// Removes matching certificate records or reports an unknown hash.
  pub(in crate::simulator) fn delete_certificate_from_payload(
    &mut self,
    payload: &Value,
  ) -> Result<ResponseStatus> {
    let hash = parse_certificate_hash_data(
      payload
        .get("certificateHashData")
        .ok_or_else(|| anyhow!("certificateHashData is required."))?,
    )?;
    let before = self.security.certificates.len();
    self.security.certificates.retain(|item| item.hash != hash);
    if self.security.certificates.len() == before {
      Ok(ResponseStatus::NotFound)
    } else {
      Ok(ResponseStatus::Accepted)
    }
  }

  /// Lists hashes for the single certificate type requested in OCPP 1.6.
  pub(in crate::simulator) fn get_installed_certificate_ids_v1_6(
    &self,
    payload: &Value,
  ) -> Result<Value> {
    let certificate_type = required_string_field(payload, "certificateType")?;
    let certificates = self.certificates_of_type(certificate_type);
    let status = if certificates.is_empty() {
      ResponseStatus::NotFound
    } else {
      ResponseStatus::Accepted
    };
    let certificate_hash_data = certificates
      .iter()
      .map(|item| certificate_hash_payload(&item.hash))
      .collect::<Vec<_>>();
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
    let certificates =
      self.certificates_matching_types(certificate_types.as_deref());
    let status = if certificates.is_empty() {
      ResponseStatus::NotFound
    } else {
      ResponseStatus::Accepted
    };
    let certificate_hash_data_chain = certificates
      .iter()
      .map(|item| CertificateHashDataChainPayload {
        certificate_type: &item.certificate_type,
        certificate_hash_data: certificate_hash_payload(&item.hash),
      })
      .collect::<Vec<_>>();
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
    self.certificate_signed(
      payload,
      CertificateType::ChargePointCertificate.as_str(),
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
    let mut certificate_type = supplied_type
      .unwrap_or(CertificateType::ChargingStationCertificate.as_str());
    let mut matching_id = None;
    if self.config.protocol == OcppVersion::V2_1
      && payload.get("requestId").is_some()
    {
      let id = required_i64_field(payload, "requestId")?;
      let Some(&purpose) = self.security.signing_requests.get(&id) else {
        return Ok(ResponseStatus::Rejected);
      };
      if supplied_type.is_some_and(|value| value != purpose) {
        return Ok(ResponseStatus::Rejected);
      }
      certificate_type = purpose;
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
    let request_id = required_i64_field(payload, "requestId")?;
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
        redact_url_secrets(location)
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
    let cp_id = self.config.cp_id.as_deref().unwrap_or("unknown");
    let filename = if normalize_identifier(log_type) == "securitylog" {
      format!("security-{cp_id}.log")
    } else {
      format!("log-{cp_id}.txt")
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
    let request_id = required_i64_field(payload, "requestId")?;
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
        redact_url_secrets(location)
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

  /// Records a security event for an oversized or simulated invalid chain.
  fn certificate_signed(
    &mut self,
    payload: &Value,
    certificate_type: &str,
    invalid_event_type: SecurityEventType,
  ) -> Result<ResponseStatus> {
    let certificate_chain = required_string_field(payload, "certificateChain")?;
    if certificate_chain.len() > self.security.certificate_signed_max_chain_size
      || is_simulated_invalid(certificate_chain)
    {
      self.record_security_event(
        invalid_event_type,
        Some("CertificateSigned certificate chain rejected".to_string()),
      );
      return Ok(ResponseStatus::Rejected);
    }
    Ok(self.install_certificate(certificate_type, certificate_chain))
  }

  /// Adds a simulated certificate subject to duplicate and capacity checks.
  fn install_certificate(
    &mut self,
    certificate_type: &str,
    certificate: &str,
  ) -> ResponseStatus {
    if certificate.trim().is_empty() || is_simulated_invalid(certificate) {
      return ResponseStatus::Rejected;
    }
    let hash = synthetic_certificate_hash(certificate_type, certificate);
    if self
      .security
      .certificates
      .iter()
      .any(|item| item.hash == hash)
    {
      return ResponseStatus::Accepted;
    }
    if self.security.additional_root_certificate_check
      && is_central_system_root_certificate_type(certificate_type)
    {
      return self.install_central_system_root_with_fallback(
        certificate_type,
        certificate,
        hash,
      );
    }
    if self.security.certificates.len()
      >= self.security.certificate_store_max_length
    {
      return ResponseStatus::Rejected;
    }
    self.security.certificates.push(InstalledCertificate {
      certificate_type: certificate_type.to_string(),
      hash,
    });
    ResponseStatus::Accepted
  }

  /// Retains the most recent CSMS root as a fallback during replacement.
  fn install_central_system_root_with_fallback(
    &mut self,
    certificate_type: &str,
    certificate: &str,
    hash: CertificateHashData,
  ) -> ResponseStatus {
    if is_simulated_invalid(certificate) {
      return ResponseStatus::Rejected;
    }
    let fallback = self
      .security
      .certificates
      .iter()
      .rev()
      .find(|item| {
        is_central_system_root_certificate_type(&item.certificate_type)
      })
      .cloned();
    self.security.certificates.retain(|item| {
      !is_central_system_root_certificate_type(&item.certificate_type)
    });
    if let Some(fallback) = fallback {
      self.security.certificates.push(fallback);
    }
    if self.security.certificates.len()
      >= self.security.certificate_store_max_length
    {
      return ResponseStatus::Rejected;
    }
    self.security.certificates.push(InstalledCertificate {
      certificate_type: certificate_type.to_string(),
      hash,
    });
    ResponseStatus::Accepted
  }

  /// Selects installed certificates of one exact type.
  fn certificates_of_type(
    &self,
    certificate_type: &str,
  ) -> Vec<&InstalledCertificate> {
    self
      .security
      .certificates
      .iter()
      .filter(|item| item.certificate_type == certificate_type)
      .collect()
  }

  /// Applies an optional list of certificate types to the simulated store.
  fn certificates_matching_types(
    &self,
    certificate_types: Option<&[&str]>,
  ) -> Vec<&InstalledCertificate> {
    self
      .security
      .certificates
      .iter()
      .filter(|item| {
        certificate_types.is_none_or(|types| {
          types.iter().any(|value| *value == item.certificate_type)
        })
      })
      .collect()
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

/// Reads the issuer hashes and serial number used for certificate lookup.
fn parse_certificate_hash_data(payload: &Value) -> Result<CertificateHashData> {
  Ok(CertificateHashData {
    hash_algorithm: required_string_field(payload, "hashAlgorithm")?
      .to_string(),
    issuer_name_hash: required_string_field(payload, "issuerNameHash")?
      .to_string(),
    issuer_key_hash: required_string_field(payload, "issuerKeyHash")?
      .to_string(),
    serial_number: required_string_field(payload, "serialNumber")?.to_string(),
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
  certificate_type: &str,
  certificate: &str,
) -> CertificateHashData {
  let seed = format!("{certificate_type}:{certificate}");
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

/// Recognizes CSMS root certificate names across protocol versions.
fn is_central_system_root_certificate_type(certificate_type: &str) -> bool {
  CertificateType::parse(certificate_type)
    .is_some_and(CertificateType::is_central_system_root)
}

/// Simulates failure for blank input or a normalized `invalid` marker.
fn is_simulated_invalid(value: &str) -> bool {
  value.trim().is_empty() || normalize_identifier(value).contains("invalid")
}
