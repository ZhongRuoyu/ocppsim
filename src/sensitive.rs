//! Masks sensitive URL components and escapes control characters in logs.

use std::fmt::Write as _;

use url::{Url, form_urlencoded};

/// Placeholder shown in place of a secret.
pub(crate) const REDACTED_VALUE: &str = "<redacted>";

/// Returns display text with URL-contained secrets masked where possible.
pub(crate) fn redact_text_secrets(value: &str) -> String {
  let mut remaining = value;
  let mut display = String::with_capacity(value.len());
  while let Some(start) = url_scheme_start(remaining) {
    let (prefix, candidate) = remaining.split_at(start);
    display.push_str(prefix);
    let end = candidate
      .find(char::is_whitespace)
      .unwrap_or(candidate.len());
    let (word, tail) = candidate.split_at(end);
    // A quote inside a URL can introduce a credential containing spaces.
    // Its end is ambiguous in prose. Withhold the rest of this text field.
    if word.contains(['"', '\'']) {
      display.push_str(REDACTED_VALUE);
      return display;
    }
    let (url, suffix) = split_url_suffix(word);
    display.push_str(&redact_url_secrets(url));
    display.push_str(suffix);
    remaining = tail;
  }
  display.push_str(remaining);
  display
}

/// Returns log-safe text with secrets redacted and control chars escaped.
pub(crate) fn sanitize_log_text(value: &str) -> String {
  escape_control_characters(redact_text_secrets(value))
}

/// Returns a display-safe URL with userinfo and sensitive query values masked.
pub(crate) fn redact_url_secrets(value: &str) -> String {
  // A rejected or nested URL can still carry credentials. Avoid logging
  // the original when the boundaries of its components are ambiguous.
  let mut authorities = value.match_indices("://");
  let has_authority = authorities.next().is_some();
  if authorities.next().is_some() {
    return REDACTED_VALUE.to_string();
  }
  let Ok(url) = Url::parse(value) else {
    return if has_authority { REDACTED_VALUE } else { value }.to_string();
  };

  let has_userinfo = !url.username().is_empty() || url.password().is_some();
  let redacted_query = redact_sensitive_query(url.query());
  if !has_userinfo && redacted_query.is_none() {
    return value.to_string();
  }

  let mut display = url.as_str().to_string();
  if let Some(query) = redacted_query {
    display = replace_url_query(&display, &query);
  }
  if has_userinfo {
    display = replace_url_userinfo(&display);
  }
  display
}

/// Formats a transfer location without userinfo, query values, or fragments.
/// Signed URLs can carry credentials under provider-specific query keys.
pub(crate) fn redact_transfer_location(value: &str) -> String {
  if value.matches("://").count() == 1
    && let Ok(url) = Url::parse(value)
    && url.has_host()
  {
    return replace_url_userinfo(&url[..url::Position::AfterPath]);
  }
  REDACTED_VALUE.to_owned()
}

/// Finds an authority URL even if its scheme is disabled or unsupported.
fn url_scheme_start(value: &str) -> Option<usize> {
  let (head, _) = value.split_once("://")?;
  let prefix = head.trim_end_matches(|ch: char| {
    ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.')
  });
  Some(prefix.len())
}

/// Separates trailing prose punctuation from a candidate URL.
fn split_url_suffix(value: &str) -> (&str, &str) {
  let mut end = value.len();
  while end > 0 {
    let ch = value[..end]
      .chars()
      .next_back()
      .expect("non-empty slice should have last character");
    if !matches!(ch, ',' | '.' | ';' | ')' | ']' | '}') {
      break;
    }
    end -= ch.len_utf8();
  }
  (&value[..end], &value[end..])
}

/// Renders control characters as visible Unicode escapes.
pub(crate) fn escape_control_characters(value: String) -> String {
  if !value.chars().any(char::is_control) {
    return value;
  }
  let mut escaped = String::with_capacity(value.len());
  for character in value.chars() {
    if character.is_control() {
      let _ = write!(escaped, "\\u{:04x}", u32::from(character));
    } else {
      escaped.push(character);
    }
  }
  escaped
}

/// Masks values with sensitive decoded keys, returning `None` if unchanged.
fn redact_sensitive_query(query: Option<&str>) -> Option<String> {
  let query = query?;
  let mut changed = false;
  let mut pairs = Vec::new();

  for segment in query.split('&') {
    let key = segment.split_once('=').map_or(segment, |(key, _)| key);
    let decoded_key = form_urlencoded::parse(key.as_bytes())
      .next()
      .map_or_else(|| key.to_string(), |(key, _)| key.into_owned());
    if is_sensitive_query_key(&decoded_key) {
      changed = true;
      pairs.push(format!("{key}={REDACTED_VALUE}"));
    } else {
      pairs.push(segment.to_string());
    }
  }

  changed.then(|| pairs.join("&"))
}

/// Recognizes query names used for credentials and identity tokens.
fn is_sensitive_query_key(key: &str) -> bool {
  matches!(
    normalize_identifier(key).as_str(),
    "accesstoken"
      | "apikey"
      | "authorization"
      | "authorizationkey"
      | "basicauthpassword"
      | "clientsecret"
      | "idtag"
      | "idtoken"
      | "password"
      | "passwd"
      | "refreshtoken"
      | "secret"
      | "sig"
      | "xamzcredential"
      | "xamzsecuritytoken"
      | "xamzsignature"
      | "xgoogcredential"
      | "xgoogsignature"
      | "token"
  )
}

/// Folds ASCII case and removes punctuation for key comparisons.
fn normalize_identifier(text: &str) -> String {
  text
    .chars()
    .filter(char::is_ascii_alphanumeric)
    .map(|ch| ch.to_ascii_lowercase())
    .collect()
}

/// Replaces only the query, preserving any fragment.
fn replace_url_query(url: &str, query: &str) -> String {
  let Some(query_start) = url.find('?') else {
    return url.to_string();
  };
  let query_end = url[query_start + 1..]
    .find('#')
    .map_or(url.len(), |index| query_start + 1 + index);
  format!("{}{}{}", &url[..=query_start], query, &url[query_end..])
}

/// Masks credentials in the authority while preserving the host.
fn replace_url_userinfo(url: &str) -> String {
  let authority_start = url.find("://").map_or(0, |index| index + 3);
  let authority_end = url[authority_start..]
    .find(['/', '?', '#'])
    .map_or(url.len(), |index| authority_start + index);
  let authority = &url[authority_start..authority_end];
  let Some(at_index) = authority.rfind('@') else {
    return url.to_string();
  };
  let host_start = authority_start + at_index + 1;
  format!(
    "{}{}@{}",
    &url[..authority_start],
    REDACTED_VALUE,
    &url[host_start..]
  )
}

#[cfg(test)]
mod tests {
  use super::{redact_text_secrets, redact_url_secrets, sanitize_log_text};

  #[test]
  fn redacts_url_userinfo() {
    let redacted =
      redact_url_secrets("wss://user:secret@example.test/ocpp?safe=1");

    assert_eq!(redacted, "wss://<redacted>@example.test/ocpp?safe=1");
  }

  #[test]
  fn redacts_sensitive_url_query_values() {
    let redacted =
      redact_url_secrets("https://example.test/log?token=SECRET&safe=1");

    assert_eq!(redacted, "https://example.test/log?token=<redacted>&safe=1");
  }

  #[test]
  fn leaves_non_url_text_unchanged() {
    assert_eq!(redact_url_secrets("not a url"), "not a url");
  }

  #[test]
  fn redacts_url_secrets_inside_text() {
    let redacted = redact_text_secrets(
      "Connecting to wss://user:secret@example.test/ocpp?token=SECRET.",
    );

    assert_eq!(
      redacted,
      "Connecting to wss://<redacted>@example.test/ocpp?token=<redacted>."
    );
  }

  #[test]
  fn masks_transfer_credentials_even_for_rejected_schemes() {
    let protocols =
      crate::ConfigurationKey::SupportedFileTransferProtocols.value_options();
    for &scheme in protocols.iter().chain(&["sftp", "FtPs", "other"]) {
      let value = format!(
        "Upload ({scheme}://user:pass@example.test/f?%74oken=key&ok=1)."
      );
      let masked = redact_text_secrets(&value);
      assert_eq!(
        masked,
        format!(
          "Upload ({}://<redacted>@example.test/f?%74oken=<redacted>&ok=1).",
          scheme.to_ascii_lowercase()
        )
      );
      assert_eq!(redact_text_secrets(&masked), masked);
    }
  }

  #[test]
  fn sanitize_log_text_escapes_control_characters() {
    let sanitized = sanitize_log_text("bad\u{1b}[31m\nline\rend");

    assert_eq!(sanitized, "bad\\u001b[31m\\u000aline\\u000dend");
  }

  #[test]
  fn sanitize_log_text_keeps_secret_redaction() {
    let sanitized =
      sanitize_log_text("wss://user:secret@example.test/ocpp?token=SECRET");

    assert_eq!(
      sanitized,
      "wss://<redacted>@example.test/ocpp?token=<redacted>"
    );
  }
}
