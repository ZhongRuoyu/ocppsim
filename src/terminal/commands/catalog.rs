//! Command identities, spellings, and presentation order.

/// Defines command variants, names, and aliases together in completion order.
/// Require documentation here because Clippy skips generated private items.
macro_rules! command_catalog {
  (
    $(
      $(#[doc = $doc:literal])+
      $variant:ident => $name:literal [$($alias:literal),*]
    ),+ $(,)?
  ) => {
    /// A command name before its arguments are parsed.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum CommandName {
      $(
        $(#[doc = $doc])+
        $variant,
      )+
    }

    impl CommandName {
      /// Canonical commands in their established completion order.
      pub(crate) const ALL: &'static [Self] = &[$(Self::$variant,)+];

      /// Returns the canonical spelling.
      pub(crate) const fn as_str(self) -> &'static str {
        match self { $(Self::$variant => $name,)+ }
      }

      /// Returns alternate spellings, hidden from empty-prefix completion.
      pub(crate) const fn aliases(self) -> &'static [&'static str] {
        match self { $(Self::$variant => &[$($alias),*],)+ }
      }
    }
  };
}

command_catalog! {
  /// Display the connection, pending work, and connector states.
  Status => "status" [],
  /// List configuration entries, read a key, or set a writable value.
  Config => "config" [],
  /// Connect using the current target, a profile, or a URL and identity.
  Connect => "connect" [],
  /// Close the active session or cancel a connection attempt.
  Disconnect => "disconnect" [],
  /// Request boot registration on the current connection.
  Boot => "boot" [],
  /// Ask the CSMS to authorize an ID token.
  Authorize => "authorize" [],
  /// Send a vendor request with an optional message ID and text payload.
  DataTransfer => "data-transfer" [],
  /// Start a transaction on a connector using the supplied credential.
  Start => "start" [],
  /// End a connector's transaction with an optional stop reason.
  Stop => "stop" [],
  /// Read, set, or adjust imported energy in watt-hours.
  Meter => "meter" [],
  /// Report imported energy after an optional local update.
  SendMeter => "send-meter" [],
  /// Read, set, or adjust the vehicle's state of charge as a percentage.
  Soc => "soc" [],
  /// Report the vehicle's state of charge after an optional local update.
  SendSoc => "send-soc" [],
  /// List stored readings or read, set, or adjust a named quantity.
  Measurand => "measurand" [],
  /// Report one named reading after an optional local update.
  SendMeasurand => "send-measurand" [],
  /// Send one heartbeat or start or stop the periodic timer.
  Heartbeat => "heartbeat" [],
  /// Change a connector's local status and report it when registered online.
  ConnectorStatus => "connector-status" [],
  /// Clear the visible terminal while retaining simulator state.
  Clear => "clear" [],
  /// Show the active OCPP version, frame types, and action count.
  Standards => "standards" [],
  /// Display the interactive command reference.
  Help => "help" ["h", "?"],
  /// Request exit with confirmation when work remains outstanding.
  Exit => "exit" ["quit"],
}

impl CommandName {
  /// Resolves a full canonical name or alias, ignoring ASCII case.
  pub(crate) fn parse(word: &str) -> Option<Self> {
    Self::ALL.iter().copied().find(|command| {
      command.as_str().eq_ignore_ascii_case(word)
        || command
          .aliases()
          .iter()
          .any(|alias| alias.eq_ignore_ascii_case(word))
    })
  }
}

#[cfg(test)]
mod tests {
  use super::CommandName;

  #[test]
  fn canonical_names_keep_the_existing_order() {
    let names = CommandName::ALL
      .iter()
      .map(|command| command.as_str())
      .collect::<Vec<_>>();
    assert_eq!(
      names,
      [
        "status",
        "config",
        "connect",
        "disconnect",
        "boot",
        "authorize",
        "data-transfer",
        "start",
        "stop",
        "meter",
        "send-meter",
        "soc",
        "send-soc",
        "measurand",
        "send-measurand",
        "heartbeat",
        "connector-status",
        "clear",
        "standards",
        "help",
        "exit",
      ]
    );
  }

  #[test]
  fn every_spelling_resolves_to_its_command() {
    for &command in CommandName::ALL {
      for name in std::iter::once(command.as_str())
        .chain(command.aliases().iter().copied())
      {
        assert_eq!(CommandName::parse(name), Some(command));
        assert_eq!(
          CommandName::parse(&name.to_ascii_uppercase()),
          Some(command)
        );
      }
    }
    assert_eq!(CommandName::parse("qu"), None);
    assert_eq!(CommandName::parse("unknown"), None);
  }
}
