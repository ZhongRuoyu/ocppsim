//! Manages inline rendering, input editing, and session state.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::fs::{File, OpenOptions, create_dir_all};
use std::io::{self, BufWriter, Stdout, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::Local;
use crossterm::cursor::{self, SetCursorStyle, Show};
use crossterm::event::{
  self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers,
};
use crossterm::execute;
use crossterm::style::ResetColor;
use crossterm::terminal::{
  self, EndSynchronizedUpdate, disable_raw_mode, enable_raw_mode,
};

use super::adapter::{
  ConfigurationSnapshot, ConnectorSnapshot, SimulatorRuntimeState,
  SimulatorSnapshot, UiEvent,
};
use crate::ocpp::OcppVersion;
use crate::sensitive::{redact_text_secrets, redact_url_secrets};
use crate::simulator::LogLevel;

mod completion;
mod history;
mod log_tail;
mod render;

use completion::{
  CompletionState, completion_seed, completion_suffix,
  configuration_completion_seed,
};
use history::CommandHistory;

/// Maximum number of log lines buffered between draws.
const MAX_LOG_LINES: usize = 10_000;
/// Prompt shown before abandoning outstanding simulator work.
const EXIT_CONFIRMATION_PROMPT: &str =
  "Active CSMS state may remain unfinished. Confirm exit? [y/N]";

/// Owns the inline renderer and restores console modes on drop.
pub struct TerminalSession {
  /// Buffered output and the last frame needed to erase the prompt.
  renderer: render::PromptRenderer<BufWriter<Stdout>>,
}

impl TerminalSession {
  /// Initializes raw input mode while keeping normal terminal scrollback.
  pub fn new() -> Result<Self> {
    enable_raw_mode()?;
    // Buffer frame output before it reaches line-buffered stdout.
    let mut renderer =
      render::PromptRenderer::new(BufWriter::new(io::stdout()));
    renderer.set_cursor_row(cursor::position().ok().map(|(_, row)| row));
    Ok(Self { renderer })
  }

  /// Flushes logs and redraws the prompt and any completion overlay.
  pub fn draw(&mut self, app: &mut TerminalApp) -> Result<()> {
    let size = terminal::size().unwrap_or((80, 24));
    if self.renderer.needs_cursor_position(size) {
      self
        .renderer
        .set_cursor_row(cursor::position().ok().map(|(_, row)| row));
    }
    self.renderer.draw(app, size)?;
    Ok(())
  }

  /// Polls keyboard and mouse input and maps it to an app action.
  ///
  /// Returns [`InputAction::None`] when no event is available.
  pub fn poll_input(app: &mut TerminalApp) -> Result<InputAction> {
    // Wait up to 50ms for the first available event.
    if !event::poll(Duration::from_millis(50))? {
      return Ok(InputAction::None);
    }

    // Drain all pending events. Return immediately on any non-trivial action
    // so the caller can handle it before the next redraw.
    loop {
      let action = match event::read()? {
        Event::Key(key) => {
          if key.kind == KeyEventKind::Press {
            app.handle_key_event(key)
          } else {
            InputAction::None
          }
        }
        _ => InputAction::None,
      };
      if !matches!(action, InputAction::None) {
        return Ok(action);
      }
      if !event::poll(Duration::ZERO)? {
        break;
      }
    }
    Ok(InputAction::None)
  }
}

impl Drop for TerminalSession {
  /// Restores terminal state when the session leaves scope.
  fn drop(&mut self) {
    let _ = self
      .renderer
      .clear_prompt(terminal::size().unwrap_or((80, 24)));
    let _ = self.renderer.stdout.flush();
    restore_console();
    let _ = execute!(
      self.renderer.stdout,
      ResetColor,
      SetCursorStyle::DefaultUserShape,
      Show
    );
  }
}

/// Restores console modes used by the inline terminal UI.
pub fn restore_console() {
  let _ = disable_raw_mode();
  let mut stdout = io::stdout();
  let _ = execute!(
    stdout,
    EndSynchronizedUpdate,
    ResetColor,
    SetCursorStyle::DefaultUserShape,
    Show
  );
}

/// One timestamped line awaiting display.
#[derive(Debug, Clone)]
struct LogEntry {
  /// Local wall-clock time when the entry was recorded.
  timestamp: String,
  /// Severity or traffic direction used for display.
  level: LogLevel,
  /// Text of the log line without the time and level prefix.
  message: String,
}

/// Optional append-only destination for terminal diagnostics.
#[derive(Debug)]
struct FileLogSink {
  /// Log file name used to report write failures.
  path: PathBuf,
  /// Buffered file handle flushed after each line.
  writer: BufWriter<File>,
}

impl FileLogSink {
  /// Opens a file sink in append mode, creating parent directories as needed.
  fn open(path: &Path) -> Result<Self> {
    if let Some(parent) = path.parent()
      && !parent.as_os_str().is_empty()
    {
      create_dir_all(parent).with_context(|| {
        format!("Failed to create log directory {}", parent.display())
      })?;
    }

    let file = OpenOptions::new()
      .create(true)
      .append(true)
      .open(path)
      .with_context(|| format!("Failed to open log file {}", path.display()))?;

    Ok(Self {
      path: path.to_path_buf(),
      writer: BufWriter::new(file),
    })
  }

  /// Appends one formatted log line and flushes the writer.
  fn append_line(
    &mut self,
    timestamp: &str,
    level: LogLevel,
    message: &str,
  ) -> io::Result<()> {
    writeln!(self.writer, "{} [{}] {}", timestamp, level.label(), message)?;
    self.writer.flush()
  }
}

/// Outcome of processing input for the terminal event loop.
pub enum InputAction {
  /// Continue polling without dispatching a command.
  None,
  /// Pass the entered line to the command parser.
  Submitted(String),
  /// Ask the application to check whether it can exit.
  ExitRequested,
}

/// Exit decision tied to the work outstanding when the prompt appeared.
#[derive(Debug, Clone)]
struct ExitConfirmation {
  /// Runtime state for which the user was asked to confirm.
  signature: SimulatorRuntimeState,
  /// Whether the user explicitly accepted the exit prompt.
  confirmed: bool,
}

/// Editable prompt, diagnostic backlog, and simulator state for one session.
pub struct TerminalApp {
  /// Active dialect used for suggestions and standards information.
  protocol: OcppVersion,
  /// Profile name displayed in the inline taskbar, when profile mode is used.
  profile_name: Option<String>,
  /// WebSocket URL displayed in the inline taskbar without a profile name.
  ws_url: String,
  /// Transport requirement of the last target shown to the operator.
  requires_tls: bool,
  /// Lines waiting to be drawn in arrival order.
  pending_logs: VecDeque<LogEntry>,
  /// Command line currently being edited.
  input: String,
  /// Byte offset at a UTF-8 boundary within the input.
  cursor: usize,
  /// Previously entered commands available for recall.
  history: CommandHistory,
  /// Connector IDs from the latest snapshot used for completion.
  known_connectors: Vec<u16>,
  /// Current key names and write permissions used for completion.
  configuration: Vec<ConfigurationSnapshot>,
  /// Profile names available to the interactive `connect` command.
  profile_completions: Vec<String>,
  /// Candidates and selection for the active completion cycle.
  completion: Option<CompletionState>,
  /// Optional file receiving each line as it is recorded.
  log_sink: Option<FileLogSink>,
  /// Whether the next draw should clear the visible terminal.
  screen_clear_requested: bool,
  /// Whether a change requires preparing a new frame.
  view_dirty: bool,
  /// Latest outstanding work used to guard exit.
  runtime_state: SimulatorRuntimeState,
  /// Pending decision to leave while work remains.
  exit_confirmation: Option<ExitConfirmation>,
}

impl TerminalApp {
  /// Creates a fresh terminal app state for the selected protocol.
  pub fn new(protocol: OcppVersion) -> Self {
    Self {
      protocol,
      profile_name: None,
      ws_url: String::new(),
      requires_tls: false,
      pending_logs: VecDeque::new(),
      input: String::new(),
      cursor: 0,
      history: CommandHistory::new(),
      known_connectors: Vec::new(),
      configuration: Vec::new(),
      profile_completions: Vec::new(),
      completion: None,
      log_sink: None,
      screen_clear_requested: false,
      view_dirty: true,
      runtime_state: SimulatorRuntimeState::default(),
      exit_confirmation: None,
    }
  }

  /// Sets the initial taskbar target and its password requirement together.
  pub fn set_connection_target(
    &mut self,
    profile_name: Option<String>,
    ws_url: Option<String>,
    requires_tls: bool,
  ) {
    self.invalidate_view();
    self.profile_name = profile_name;
    self.ws_url = ws_url.map_or_default(|url| redact_url_secrets(&url));
    self.requires_tls = requires_tls;
  }

  /// Returns the active protocol for command help and completions.
  pub fn protocol(&self) -> OcppVersion {
    self.protocol
  }

  /// Reports whether the profile shown at the prompt requires TLS.
  pub(super) fn requires_tls(&self) -> bool {
    self.requires_tls
  }

  /// Sets profile names offered for `connect <profile>` completion.
  pub fn set_profile_completions(&mut self, profiles: Vec<String>) {
    self.invalidate_view();
    self.profile_completions = profiles;
  }

  /// Enables persistent log appending to `path`.
  pub fn enable_log_path(&mut self, path: &Path) -> Result<()> {
    self.log_sink = Some(FileLogSink::open(path)?);
    Ok(())
  }

  /// Applies one simulator UI event to the terminal state.
  pub fn apply(&mut self, event: UiEvent) {
    match event {
      UiEvent::Log { level, message } => self.append_log(level, &message),
      UiEvent::RuntimeState(state) => self.apply_runtime_state(state),
      UiEvent::Snapshot(snapshot) => self.push_snapshot(snapshot),
    }
  }

  /// Adds an informational log entry.
  pub fn push_info<S: Into<String>>(&mut self, message: S) {
    self.push_log(LogLevel::Info, message);
  }

  /// Adds an error log entry.
  pub fn push_error<S: Into<String>>(&mut self, message: S) {
    self.push_log(LogLevel::Error, message);
  }

  /// Logs a submitted command and stores it in command history.
  pub fn push_user_input(&mut self, message: &str) {
    self.history.record(message);
    self.push_log(LogLevel::Info, format!("> {message}"));
  }

  /// Clears pending log redraws and asks the terminal to clear the visible
  /// screen while keeping normal terminal scrollback available.
  pub fn clear_logs(&mut self) {
    self.invalidate_view();
    self.pending_logs.clear();
    self.screen_clear_requested = true;
  }

  /// Requests process exit, requiring confirmation when runtime state is
  /// active enough that shutdown may leave the CSMS in an unfinished state.
  pub fn request_exit(&mut self) -> bool {
    self.invalidate_view();
    if !exit_requires_confirmation(&self.runtime_state) {
      self.exit_confirmation = None;
      return true;
    }

    if self.exit_confirmation_confirmed_for_current_state() {
      self.exit_confirmation = None;
      return true;
    }

    self.exit_confirmation = Some(ExitConfirmation {
      signature: self.runtime_state.clone(),
      confirmed: false,
    });
    false
  }

  /// Cancels any pending exit confirmation.
  pub fn cancel_exit_confirmation(&mut self) {
    if self.exit_confirmation.take().is_some() {
      self.invalidate_view();
    }
  }

  /// Handles keyboard input for editing, history, completion, and submit.
  pub fn handle_key_event(&mut self, key: KeyEvent) -> InputAction {
    self.invalidate_view();
    if let Some(action) = self.handle_exit_confirmation_key(key) {
      return action;
    }

    if key.modifiers.contains(KeyModifiers::CONTROL) {
      return self.handle_ctrl_key(key);
    }

    if key.modifiers.contains(KeyModifiers::ALT) {
      return self.handle_alt_key(key);
    }

    self.handle_plain_key_event(key)
  }

  /// Consumes keys while an exit prompt is active and accepts an explicit yes.
  fn handle_exit_confirmation_key(
    &mut self,
    key: KeyEvent,
  ) -> Option<InputAction> {
    self.exit_confirmation.as_ref()?;

    if is_exit_confirmation_yes(key) {
      if let Some(confirmation) = self.exit_confirmation.as_mut() {
        confirmation.confirmed = true;
      }
      Some(InputAction::ExitRequested)
    } else if key.modifiers.contains(KeyModifiers::CONTROL)
      && matches!(key.code, KeyCode::Char('c' | 'd'))
    {
      Some(InputAction::None)
    } else {
      self.exit_confirmation = None;
      Some(InputAction::None)
    }
  }

  /// Handles editing, history, completion, and submission for ordinary keys.
  fn handle_plain_key_event(&mut self, key: KeyEvent) -> InputAction {
    match key.code {
      KeyCode::BackTab => {
        self.leave_history_navigation();
        self.complete_input(true);
        InputAction::None
      }
      KeyCode::Tab => {
        self.leave_history_navigation();
        self.complete_input(key.modifiers.contains(KeyModifiers::SHIFT));
        InputAction::None
      }
      KeyCode::Up => {
        self.clear_completion();
        self.select_previous_history();
        InputAction::None
      }
      KeyCode::Down => {
        self.clear_completion();
        self.select_next_history();
        InputAction::None
      }
      KeyCode::PageUp | KeyCode::PageDown => {
        self.clear_completion();
        InputAction::None
      }
      KeyCode::Char(ch) => self.handle_char_key_event(ch, key.modifiers),
      KeyCode::Backspace => {
        self.clear_completion();
        self.leave_history_navigation();
        if self.cursor > 0 {
          let previous = previous_char_boundary(&self.input, self.cursor);
          self.input.remove(previous);
          self.cursor = previous;
        }
        InputAction::None
      }
      KeyCode::Delete => {
        self.clear_completion();
        self.leave_history_navigation();
        if self.cursor < self.input.len() {
          self.input.remove(self.cursor);
        }
        InputAction::None
      }
      KeyCode::Left => {
        self.clear_completion();
        if self.cursor > 0 {
          self.cursor = previous_char_boundary(&self.input, self.cursor);
        }
        InputAction::None
      }
      KeyCode::Right => {
        self.clear_completion();
        if self.cursor < self.input.len() {
          self.cursor = next_char_boundary(&self.input, self.cursor);
        }
        InputAction::None
      }
      KeyCode::Home => {
        self.clear_completion();
        self.cursor = 0;
        InputAction::None
      }
      KeyCode::End => {
        self.clear_completion();
        self.cursor = self.input.len();
        InputAction::None
      }
      KeyCode::Esc => {
        if self.completion.take().is_some() {
          return InputAction::None;
        }
        self.leave_history_navigation();
        self.input.clear();
        self.cursor = 0;
        InputAction::None
      }
      KeyCode::Enter => {
        self.clear_completion();
        self.leave_history_navigation();
        let line = self.input.trim().to_string();
        self.input.clear();
        self.cursor = 0;
        InputAction::Submitted(line)
      }
      _ => InputAction::None,
    }
  }

  /// Inserts a plain or shifted character and advances the UTF-8 byte offset.
  fn handle_char_key_event(
    &mut self,
    ch: char,
    modifiers: KeyModifiers,
  ) -> InputAction {
    if modifiers != KeyModifiers::NONE && modifiers != KeyModifiers::SHIFT {
      return InputAction::None;
    }
    self.clear_completion();
    self.leave_history_navigation();
    self.input.insert(self.cursor, ch);
    self.cursor += ch.len_utf8();
    InputAction::None
  }

  /// Handles Ctrl-modified editing and exit shortcuts.
  fn handle_ctrl_key(&mut self, key: KeyEvent) -> InputAction {
    match key.code {
      KeyCode::Char('c' | 'd') => {
        self.clear_completion();
        InputAction::ExitRequested
      }
      KeyCode::Char('w') => {
        self.clear_completion();
        self.leave_history_navigation();
        self.clear_previous_word();
        InputAction::None
      }
      KeyCode::Char('u') => {
        self.clear_completion();
        self.leave_history_navigation();
        self.input.clear();
        self.cursor = 0;
        InputAction::None
      }
      KeyCode::Char('a') => {
        self.clear_completion();
        self.cursor = 0;
        InputAction::None
      }
      KeyCode::Char('e') => {
        self.clear_completion();
        self.cursor = self.input.len();
        InputAction::None
      }
      _ => InputAction::None,
    }
  }

  /// Handles Alt-modified shortcuts for word movement.
  fn handle_alt_key(&mut self, key: KeyEvent) -> InputAction {
    self.clear_completion();
    match key.code {
      KeyCode::Left | KeyCode::Char('b') => {
        self.move_cursor_word_left();
      }
      KeyCode::Right | KeyCode::Char('f') => {
        self.move_cursor_word_right();
      }
      _ => {}
    }
    InputAction::None
  }

  /// Moves backward through command history and updates the input buffer.
  fn select_previous_history(&mut self) {
    if let Some(input) = self.history.previous(&self.input) {
      self.input = input;
      self.cursor = self.input.len();
    }
  }

  /// Moves forward through command history or restores the draft input.
  fn select_next_history(&mut self) {
    if let Some(input) = self.history.next() {
      self.input = input;
      self.cursor = self.input.len();
    }
  }

  /// Exits history navigation mode and clears the draft snapshot.
  fn leave_history_navigation(&mut self) {
    self.history.leave_navigation();
  }

  /// Completes at the cursor using only preceding text to select candidates.
  ///
  /// When `reverse` is `true`, candidates are traversed backward.
  fn complete_input(&mut self, reverse: bool) {
    if let Some(state) = self.completion.as_mut() {
      if state.is_empty() {
        self.completion = None;
        return;
      }
      (self.input, self.cursor) = state.next_value(reverse);
      return;
    }

    let prefix = &self.input[..self.cursor];
    let Some((base, candidates)) =
      configuration_completion_seed(prefix, &self.configuration).or_else(
        || {
          completion_seed(
            prefix,
            self.protocol,
            &self.known_connectors,
            &self.profile_completions,
          )
        },
      )
    else {
      return;
    };
    if candidates.is_empty() {
      return;
    }

    let index = if reverse { candidates.len() - 1 } else { 0 };

    let multiple = candidates.len() > 1;
    let suffix = completion_suffix(&self.input, self.cursor).to_string();
    let state = CompletionState::new(base, candidates, index, suffix);
    (self.input, self.cursor) = state.value();
    if multiple {
      self.completion = Some(state);
    }
  }

  /// Deletes the word directly before the current cursor position.
  fn clear_previous_word(&mut self) {
    if self.cursor == 0 {
      return;
    }

    let mut start = self.cursor;

    while start > 0 {
      let previous = previous_char_boundary(&self.input, start);
      let ch = self.input[previous..start]
        .chars()
        .next()
        .expect("char boundary should contain one character");
      if !ch.is_whitespace() {
        break;
      }
      start = previous;
    }
    while start > 0 {
      let previous = previous_char_boundary(&self.input, start);
      let ch = self.input[previous..start]
        .chars()
        .next()
        .expect("char boundary should contain one character");
      if ch.is_whitespace() {
        break;
      }
      start = previous;
    }

    self.input.drain(start..self.cursor);
    self.cursor = start;
  }

  /// Moves the cursor one word to the left.
  fn move_cursor_word_left(&mut self) {
    let mut pos = self.cursor;
    while pos > 0 {
      let previous = previous_char_boundary(&self.input, pos);
      let ch = self.input[previous..pos]
        .chars()
        .next()
        .expect("char boundary should contain one character");
      if !ch.is_whitespace() {
        break;
      }
      pos = previous;
    }
    while pos > 0 {
      let previous = previous_char_boundary(&self.input, pos);
      let ch = self.input[previous..pos]
        .chars()
        .next()
        .expect("char boundary should contain one character");
      if ch.is_whitespace() {
        break;
      }
      pos = previous;
    }
    self.cursor = pos;
  }

  /// Moves the cursor one word to the right.
  fn move_cursor_word_right(&mut self) {
    let len = self.input.len();
    let mut pos = self.cursor;
    while pos < len {
      let next = next_char_boundary(&self.input, pos);
      let ch = self.input[pos..next]
        .chars()
        .next()
        .expect("char boundary should contain one character");
      if !ch.is_whitespace() {
        break;
      }
      pos = next;
    }
    while pos < len {
      let next = next_char_boundary(&self.input, pos);
      let ch = self.input[pos..next]
        .chars()
        .next()
        .expect("char boundary should contain one character");
      if ch.is_whitespace() {
        break;
      }
      pos = next;
    }
    self.cursor = pos;
  }

  /// Clears any active tab-completion state.
  fn clear_completion(&mut self) {
    if self.completion.take().is_some() {
      self.invalidate_view();
    }
  }

  /// Invalidates the prepared view, coalescing a batch of UI changes.
  fn invalidate_view(&mut self) {
    self.view_dirty = true;
  }

  /// Returns and clears the pending redraw flag.
  fn take_view_dirty(&mut self) -> bool {
    std::mem::take(&mut self.view_dirty)
  }

  /// Returns the confirmation text that temporarily covers the editable line.
  fn prompt_shadow(&self) -> Option<&str> {
    self
      .exit_confirmation
      .as_ref()
      .map(|_| EXIT_CONFIRMATION_PROMPT)
  }

  /// Updates the display and invalidates confirmation when work changes.
  fn apply_runtime_state(&mut self, state: SimulatorRuntimeState) {
    self.invalidate_view();
    if self
      .exit_confirmation
      .as_ref()
      .is_some_and(|confirmation| confirmation.signature != state)
    {
      self.exit_confirmation = None;
    }
    self.runtime_state = state;
  }

  /// Checks that the confirmed exit still describes the current work.
  fn exit_confirmation_confirmed_for_current_state(&self) -> bool {
    self.exit_confirmation.as_ref().is_some_and(|confirmation| {
      confirmation.confirmed && confirmation.signature == self.runtime_state
    })
  }

  /// Borrows the editable line even when a confirmation covers it.
  fn input(&self) -> &str {
    &self.input
  }

  /// Returns the insertion point as a byte offset into the input.
  fn cursor(&self) -> usize {
    self.cursor
  }

  /// Transfers buffered lines to the renderer in display order.
  fn drain_pending_logs(&mut self) -> Vec<LogEntry> {
    self.pending_logs.drain(..).collect()
  }

  /// Consumes a pending request to clear the terminal.
  fn take_screen_clear_requested(&mut self) -> bool {
    let requested = self.screen_clear_requested;
    self.screen_clear_requested = false;
    requested
  }

  /// Builds the compact taskbar text shown below the command composer.
  pub(super) fn taskbar_line(&self) -> String {
    format_taskbar_line(
      self.profile_name.as_deref(),
      &self.ws_url,
      self.runtime_state.connected,
    )
  }

  /// Redacts free-form terminal text before passing it to the log sinks.
  fn push_log<S: Into<String>>(&mut self, level: LogLevel, message: S) {
    self.append_log(level, &redact_text_secrets(&message.into()));
  }

  /// Appends redacted terminal text or an already sanitized simulator log.
  ///
  /// Multi-line messages are split so each line gets its own timestamped
  /// entry. On file write failure, file logging is disabled and an error line
  /// is appended to pending terminal output.
  fn append_log(&mut self, level: LogLevel, message: &str) {
    let mut sink_error: Option<String> = None;

    for line in message.lines() {
      let timestamp = log_timestamp_now();
      self.push_log_entry(LogEntry {
        timestamp: timestamp.clone(),
        level,
        message: line.to_string(),
      });

      if let Some(sink) = self.log_sink.as_mut()
        && let Err(error) = sink.append_line(&timestamp, level, line)
        && sink_error.is_none()
      {
        sink_error = Some(format!(
          "Failed to append logs to {}: {}",
          sink.path.display(),
          error
        ));
      }
    }

    if let Some(error) = sink_error {
      self.log_sink = None;
      self.push_log(LogLevel::Error, error);
    }
  }

  /// Appends one pending terminal log entry.
  fn push_log_entry(&mut self, entry: LogEntry) {
    self.invalidate_view();
    self.pending_logs.push_back(entry);
    while self.pending_logs.len() > MAX_LOG_LINES {
      let _ = self.pending_logs.pop_front();
    }
  }

  /// Applies a simulator snapshot by logging summary and connector details.
  fn push_snapshot(&mut self, snapshot: SimulatorSnapshot) {
    self.apply_runtime_state(snapshot.work);

    self.known_connectors =
      snapshot.connectors.iter().map(|item| item.id).collect();
    self.configuration = snapshot.configuration;
    self.profile_name.clone_from(&snapshot.profile);
    self.ws_url.clone_from(&snapshot.connection_url);
    self.requires_tls = snapshot.requires_tls;
    self.protocol = snapshot.protocol;
    let controller = snapshot
      .controller_status
      .map_or_else(String::new, |status| {
        format!(" controller={}", status.as_str())
      });

    let work = &self.runtime_state;
    let mut backlog = String::new();
    for (label, count) in [
      ("retained", work.retained_calls),
      ("deferred", work.deferred_statuses),
    ] {
      if count > 0 {
        write!(backlog, " {label}={count}")
          .expect("formatting a string cannot fail");
      }
    }
    let pending = work.pending.as_ref().map_or_else(
      || "-".to_string(),
      |request| format!("{} ({})", request.action, request.message_id),
    );
    self.push_log(
      LogLevel::Info,
      format!(
        "CP {} protocol={} connected={} heartbeat={} queue={}{backlog} \
         pending={pending}{controller}",
        display_taskbar_value(snapshot.cp_id.as_deref().unwrap_or("")),
        snapshot.protocol.label(),
        work.connected,
        display_heartbeat(snapshot.heartbeat_seconds),
        work.queue_depth,
      ),
    );

    for connector in snapshot.connectors {
      self.push_log(LogLevel::Info, format_connector_line(connector));
    }
  }
}

/// Formats one connector snapshot line for UI logging.
fn format_connector_line(connector: ConnectorSnapshot) -> String {
  let tx = connector.transaction.unwrap_or_else(|| "-".to_string());
  let mut measurements = String::new();
  for reading in &connector.meter_values {
    if reading.measurand == crate::ocpp::Measurand::EnergyActiveImportRegister {
      continue;
    }
    write!(
      measurements,
      " {}={}{}",
      reading.measurand.as_str(),
      reading.value,
      reading.unit,
    )
    .expect("formatting a string cannot fail");
  }
  format!(
    "Connector {} status={} meter={}Wh{} tx={}",
    connector.id, connector.status, connector.meter_wh, measurements, tx,
  )
}

/// Displays empty taskbar values as a stable placeholder.
fn display_taskbar_value(value: &str) -> &str {
  if value.is_empty() { "-" } else { value }
}

/// Shows the profile or URL alongside the current connection state.
fn format_taskbar_line(
  profile_name: Option<&str>,
  ws_url: &str,
  connected: bool,
) -> String {
  let target = profile_name.map_or_else(
    || format!("url {}", display_taskbar_value(ws_url)),
    |name| format!("profile {}", display_taskbar_value(name)),
  );
  let status = if connected {
    "connected"
  } else {
    "disconnected"
  };
  format!(" {target} | {status}")
}

/// Formats heartbeat interval for display.
fn display_heartbeat(value: Option<u64>) -> String {
  value.map_or_else(|| "-".to_string(), |seconds| format!("{seconds}s"))
}

/// Includes transaction reports and releases waiting for reconnection.
fn exit_requires_confirmation(state: &SimulatorRuntimeState) -> bool {
  state.active_transactions > 0
    || state.pending_reconnect
    || state.retained_calls > 0
    || state.deferred_statuses > 0
    || (state.connected && (state.queue_depth > 0 || state.pending.is_some()))
}

/// Accepts an unmodified or shifted `y` as explicit confirmation.
fn is_exit_confirmation_yes(key: KeyEvent) -> bool {
  matches!(key.code, KeyCode::Char('y' | 'Y'))
    && (key.modifiers == KeyModifiers::NONE
      || key.modifiers == KeyModifiers::SHIFT)
}

/// Returns the local timestamp string used in log entries.
fn log_timestamp_now() -> String {
  Local::now().format("%Y-%m-%d %H:%M:%S%.6f").to_string()
}

/// Returns the byte index of the previous UTF-8 character boundary.
fn previous_char_boundary(input: &str, index: usize) -> usize {
  input[..index]
    .char_indices()
    .next_back()
    .map_or(0, |(position, _)| position)
}

/// Returns the byte index of the next UTF-8 character boundary.
fn next_char_boundary(input: &str, index: usize) -> usize {
  input[index..]
    .char_indices()
    .nth(1)
    .map_or(input.len(), |(position, _)| index + position)
}

#[cfg(test)]
mod tests {
  use std::path::PathBuf;
  use std::sync::atomic::{AtomicU64, Ordering};
  use std::time::{SystemTime, UNIX_EPOCH};

  use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

  use crate::ocpp::{ConfigurationKey, OcppVersion};
  use crate::terminal::adapter::{
    ConfigurationSnapshot, SimulatorRuntimeState, UiEvent,
  };

  use super::render::layout::display_width;
  use super::{InputAction, LogLevel, TerminalApp};

  static TEMP_LOG_COUNTER: AtomicU64 = AtomicU64::new(0);

  #[tokio::test]
  async fn engine_snapshots_keep_terminal_text_and_order() {
    use crate::{MeterReading, MeterUpdate, Simulator, SimulatorSettings};

    for protocol in [OcppVersion::V1_6, OcppVersion::V2_1] {
      let settings = SimulatorSettings::builder()
        .protocol(protocol)
        .connectors(1)
        .build()
        .unwrap();
      let (sender, mut diagnostics) = tokio::sync::mpsc::unbounded_channel();
      let (simulator, _) =
        Simulator::start_with_diagnostics(settings, sender).unwrap();
      let handle = simulator.handle();
      let started = handle
        .start_transaction(1, "driver")
        .unwrap()
        .wait()
        .await
        .unwrap();
      for reading in
        [MeterReading::energy(42), MeterReading::soc(75.0).unwrap()]
      {
        handle
          .update_meter(1, MeterUpdate::Set(reading))
          .unwrap()
          .wait()
          .await
          .unwrap();
      }
      handle
        .submit_for_diagnostics(crate::simulator::Command::Status)
        .unwrap();
      simulator.shutdown().await.unwrap();
      let mut app = TerminalApp::new(protocol);
      while let Some(event) = diagnostics.recv().await {
        app.apply(event.into());
      }
      let lines: Vec<_> = app
        .drain_pending_logs()
        .into_iter()
        .map(|entry| entry.message)
        .collect();
      let mut summary = format!(
        "CP - protocol={} connected=false heartbeat=- queue=0 pending=-",
        protocol.label()
      );
      if protocol == OcppVersion::V1_6 {
        summary.push_str(" controller=Available");
      }
      let detail = if protocol == OcppVersion::V1_6 {
        "Charging meter=42Wh SoC=75.0Percent tx=local=1 remote=-".to_owned()
      } else {
        let uid = started.transaction.transaction_uid.unwrap();
        format!("Occupied meter=42Wh SoC=75.0Percent tx=id={uid}")
      };
      let connector = format!("Connector 1 status={detail}");
      assert!(
        lines
          .windows(2)
          .any(|pair| pair == [summary.as_str(), connector.as_str()]),
        "{lines:?}"
      );
    }
  }

  #[test]
  /// Verifies UI log entries are appended to configured log file sink.
  fn appends_logs_to_file() {
    let path = temp_log_path();
    let mut app = TerminalApp::new(OcppVersion::V2_1);
    app.enable_log_path(&path).expect("log file should open");

    app.push_info("hello");
    app.push_error("oops");

    let content = std::fs::read_to_string(&path).expect("log file should read");
    let first_line = content.lines().next().expect("first log line");
    assert!(first_line.contains(" [INFO] hello"));
    assert!(first_line.len() >= 20);
    assert_eq!(first_line.chars().nth(4), Some('-'));
    assert_eq!(first_line.chars().nth(7), Some('-'));
    assert_eq!(first_line.chars().nth(10), Some(' '));
    assert_eq!(first_line.chars().nth(13), Some(':'));
    assert_eq!(first_line.chars().nth(16), Some(':'));
    assert!(content.contains("[ERROR] oops"));

    let _ = std::fs::remove_file(path);
  }

  #[test]
  fn masks_ftps_credentials_in_terminal_and_file_logs() {
    let path = temp_log_path();
    let mut app = TerminalApp::new(OcppVersion::V1_6);
    app.enable_log_path(&path).unwrap();
    app
      .push_info("Upload FtPs://user:private@example.test/?token=confidential");
    app.push_error(r#"Upload https://example.test/?token="sample value""#);
    let trace = r#"[3,"msg",{"location":"https://example.test/file"}]"#;
    app.apply(UiEvent::Log {
      level: LogLevel::Rx,
      message: trace.to_owned(),
    });
    let file = std::fs::read_to_string(&path).unwrap();
    let terminal = app.drain_pending_logs();
    std::fs::remove_file(path).unwrap();
    let expected = [
      "Upload ftps://<redacted>@example.test/?token=<redacted>",
      "Upload <redacted>",
      trace,
    ];
    assert_eq!(terminal.len(), expected.len());
    for (entry, text) in terminal.iter().zip(expected) {
      assert_eq!(entry.message, text);
      assert!(file.lines().any(|line| line.ends_with(text)));
    }
    assert!(!file.contains("sample value"));
  }

  #[test]
  /// Verifies queued log lines are drained after terminal rendering.
  fn drains_pending_logs_for_terminal_output() {
    let mut app = TerminalApp::new(OcppVersion::V2_1);

    app.push_info("hello");
    app.push_error("oops");

    let logs = app.drain_pending_logs();
    assert_eq!(logs.len(), 2);
    assert_eq!(logs[0].level.label(), "INFO");
    assert_eq!(logs[0].message, "hello");
    assert_eq!(logs[1].level.label(), "ERROR");
    assert_eq!(logs[1].message, "oops");
    assert!(app.drain_pending_logs().is_empty());
  }

  #[test]
  /// Verifies safe exits do not ask for confirmation.
  fn safe_exit_requests_complete_immediately() {
    let mut app = TerminalApp::new(OcppVersion::V2_1);

    assert!(app.request_exit());
    assert!(app.prompt_shadow().is_none());
  }

  #[test]
  fn unsent_releases_require_confirmation_even_while_disconnected() {
    let mut app = TerminalApp::new(OcppVersion::V2_1);
    app.apply(UiEvent::RuntimeState(SimulatorRuntimeState {
      deferred_statuses: 1,
      ..SimulatorRuntimeState::default()
    }));
    assert!(!app.request_exit());
  }

  #[test]
  /// Verifies risky exits shadow the input line and preserve draft text.
  fn risky_exit_request_confirms_on_y_without_enter() {
    let mut app = TerminalApp::new(OcppVersion::V2_1);
    app.apply(UiEvent::RuntimeState(SimulatorRuntimeState {
      active_transactions: 1,
      ..SimulatorRuntimeState::default()
    }));
    for ch in "meter 1 100".chars() {
      press(&mut app, KeyCode::Char(ch));
    }

    assert!(!app.request_exit());
    assert_eq!(app.prompt_shadow(), Some(super::EXIT_CONFIRMATION_PROMPT));
    assert_eq!(app.input, "meter 1 100");

    let action = app
      .handle_key_event(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE));
    assert!(matches!(action, InputAction::ExitRequested));
    assert!(app.request_exit());
  }

  #[test]
  /// Verifies uppercase Y confirms exit without Enter.
  fn risky_exit_request_confirms_on_uppercase_y_without_enter() {
    let mut app = TerminalApp::new(OcppVersion::V2_1);
    app.apply(UiEvent::RuntimeState(SimulatorRuntimeState {
      active_transactions: 1,
      ..SimulatorRuntimeState::default()
    }));

    assert!(!app.request_exit());
    let action = app
      .handle_key_event(KeyEvent::new(KeyCode::Char('Y'), KeyModifiers::SHIFT));

    assert!(matches!(action, InputAction::ExitRequested));
    assert!(app.request_exit());
  }

  #[test]
  /// Verifies Esc cancels an exit confirmation without clearing draft input.
  fn escape_cancels_exit_confirmation_prompt() {
    let mut app = TerminalApp::new(OcppVersion::V2_1);
    app.apply(UiEvent::RuntimeState(SimulatorRuntimeState {
      connected: true,
      queue_depth: 1,
      ..SimulatorRuntimeState::default()
    }));
    for ch in "status".chars() {
      press(&mut app, KeyCode::Char(ch));
    }

    assert!(!app.request_exit());
    press(&mut app, KeyCode::Esc);

    assert!(app.prompt_shadow().is_none());
    assert_eq!(app.input, "status");
    assert!(!app.request_exit());
  }

  #[test]
  /// Verifies non-yes keys cancel the prompt without editing draft input.
  fn non_yes_key_cancels_exit_confirmation_without_editing_input() {
    let mut app = TerminalApp::new(OcppVersion::V2_1);
    app.apply(UiEvent::RuntimeState(SimulatorRuntimeState {
      active_transactions: 1,
      ..SimulatorRuntimeState::default()
    }));
    for ch in "status".chars() {
      press(&mut app, KeyCode::Char(ch));
    }

    assert!(!app.request_exit());
    press(&mut app, KeyCode::Char('s'));
    assert!(app.prompt_shadow().is_none());
    assert_eq!(app.input, "status");

    let action =
      app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(matches!(action, InputAction::Submitted(line) if line == "status"));
  }

  #[test]
  /// Verifies Ctrl-C and Ctrl-D keep the confirmation prompt active.
  fn ctrl_exit_keys_keep_exit_confirmation_prompt_active() {
    let mut app = TerminalApp::new(OcppVersion::V2_1);
    app.apply(UiEvent::RuntimeState(SimulatorRuntimeState {
      active_transactions: 1,
      ..SimulatorRuntimeState::default()
    }));

    assert!(!app.request_exit());
    press_with_modifiers(&mut app, KeyCode::Char('c'), KeyModifiers::CONTROL);
    assert_eq!(app.prompt_shadow(), Some(super::EXIT_CONFIRMATION_PROMPT));

    press_with_modifiers(&mut app, KeyCode::Char('d'), KeyModifiers::CONTROL);
    assert_eq!(app.prompt_shadow(), Some(super::EXIT_CONFIRMATION_PROMPT));
  }

  #[test]
  /// Verifies runtime-state updates are silent and reset stale confirmations.
  fn runtime_state_updates_are_silent_and_reset_exit_confirmation() {
    let mut app = TerminalApp::new(OcppVersion::V2_1);
    app.apply(UiEvent::RuntimeState(SimulatorRuntimeState {
      connected: true,
      pending: Some(crate::PendingRequest {
        action: "BootNotification".into(),
        message_id: "m1".into(),
        operation_id: None,
      }),
      ..SimulatorRuntimeState::default()
    }));

    assert!(app.drain_pending_logs().is_empty());
    assert_eq!(app.taskbar_line(), " url - | connected");
    assert!(!app.request_exit());

    app.apply(UiEvent::RuntimeState(SimulatorRuntimeState {
      connected: true,
      ..SimulatorRuntimeState::default()
    }));

    assert!(app.prompt_shadow().is_none());
    assert!(app.request_exit());
  }

  #[test]
  /// Verifies the taskbar prefers the active profile name.
  fn taskbar_prefers_profile_name() {
    let mut app = TerminalApp::new(OcppVersion::V2_1);
    app.set_connection_target(
      Some("demo".to_string()),
      Some("ws://example.test/ocpp".to_string()),
      false,
    );

    assert_eq!(app.taskbar_line(), " profile demo | disconnected");

    app.runtime_state.connected = true;
    assert_eq!(app.taskbar_line(), " profile demo | connected");
  }

  #[test]
  /// Verifies the taskbar falls back to the WebSocket URL.
  fn taskbar_uses_ws_url_without_profile() {
    let mut app = TerminalApp::new(OcppVersion::V2_1);
    app.set_connection_target(
      None,
      Some("ws://example.test/ocpp".to_string()),
      false,
    );

    assert_eq!(
      app.taskbar_line(),
      " url ws://example.test/ocpp | disconnected"
    );
  }

  #[test]
  /// Verifies taskbar URL display masks credentials.
  fn taskbar_redacts_ws_url_secrets() {
    let mut app = TerminalApp::new(OcppVersion::V2_1);
    app.set_connection_target(
      None,
      Some("wss://user:secret@example.test/ocpp?token=SECRET".to_string()),
      true,
    );

    assert!(app.requires_tls());
    assert_eq!(
      app.taskbar_line(),
      " url wss://<redacted>@example.test/ocpp?token=<redacted> | disconnected"
    );
  }

  #[test]
  /// Verifies non-ASCII insertion and deletion keep byte indices valid.
  fn edits_non_ascii_input_on_character_boundaries() {
    let mut app = TerminalApp::new(OcppVersion::V2_1);

    press(&mut app, KeyCode::Char('é'));
    press(&mut app, KeyCode::Char('x'));
    assert_eq!(app.input, "éx");
    assert_eq!(app.cursor, app.input.len());
    assert_eq!(display_width(&app.input[..app.cursor]), 2);

    press(&mut app, KeyCode::Left);
    assert_eq!(app.cursor, "é".len());
    press(&mut app, KeyCode::Backspace);
    assert_eq!(app.input, "x");
    assert_eq!(app.cursor, 0);

    press(&mut app, KeyCode::End);
    press(&mut app, KeyCode::Char('ø'));
    press(&mut app, KeyCode::Home);
    press(&mut app, KeyCode::Right);
    press(&mut app, KeyCode::Delete);
    assert_eq!(app.input, "x");
    assert_eq!(app.cursor, app.input.len());
  }

  #[test]
  /// Verifies word deletion treats UTF-8 text as character boundaries.
  fn clears_non_ascii_words_without_panicking() {
    let mut app = TerminalApp::new(OcppVersion::V2_1);

    for ch in "start café now".chars() {
      press(&mut app, KeyCode::Char(ch));
    }

    press_with_modifiers(&mut app, KeyCode::Char('w'), KeyModifiers::CONTROL);
    assert_eq!(app.input, "start café ");
    assert_eq!(app.cursor, app.input.len());

    press_with_modifiers(&mut app, KeyCode::Char('w'), KeyModifiers::CONTROL);
    assert_eq!(app.input, "start ");
    assert_eq!(app.cursor, app.input.len());

    press_with_modifiers(&mut app, KeyCode::Char('w'), KeyModifiers::CONTROL);
    assert_eq!(app.input, "");
    assert_eq!(app.cursor, 0);
  }

  #[test]
  /// Verifies Alt+Left navigates one word to the left.
  fn alt_left_moves_cursor_one_word_left() {
    let mut app = TerminalApp::new(OcppVersion::V2_1);
    for ch in "start 1 local".chars() {
      press(&mut app, KeyCode::Char(ch));
    }
    assert_eq!(app.cursor, app.input.len());

    press_with_modifiers(&mut app, KeyCode::Left, KeyModifiers::ALT);
    assert_eq!(app.cursor, "start 1 ".len());

    press_with_modifiers(&mut app, KeyCode::Left, KeyModifiers::ALT);
    assert_eq!(app.cursor, "start ".len());

    press_with_modifiers(&mut app, KeyCode::Left, KeyModifiers::ALT);
    assert_eq!(app.cursor, 0);

    // Should not go below zero.
    press_with_modifiers(&mut app, KeyCode::Left, KeyModifiers::ALT);
    assert_eq!(app.cursor, 0);
  }

  #[test]
  /// Verifies Alt+Right navigates one word to the right.
  fn alt_right_moves_cursor_one_word_right() {
    let mut app = TerminalApp::new(OcppVersion::V2_1);
    for ch in "start 1 local".chars() {
      press(&mut app, KeyCode::Char(ch));
    }
    press(&mut app, KeyCode::Home);
    assert_eq!(app.cursor, 0);

    press_with_modifiers(&mut app, KeyCode::Right, KeyModifiers::ALT);
    assert_eq!(app.cursor, "start".len());

    press_with_modifiers(&mut app, KeyCode::Right, KeyModifiers::ALT);
    assert_eq!(app.cursor, "start 1".len());

    press_with_modifiers(&mut app, KeyCode::Right, KeyModifiers::ALT);
    assert_eq!(app.cursor, app.input.len());

    // Should not go beyond the end.
    press_with_modifiers(&mut app, KeyCode::Right, KeyModifiers::ALT);
    assert_eq!(app.cursor, app.input.len());
  }

  #[test]
  /// Verifies Alt+Left/Right handles non-ASCII words correctly.
  fn alt_arrow_word_navigation_handles_non_ascii() {
    let mut app = TerminalApp::new(OcppVersion::V2_1);
    for ch in "café résumé".chars() {
      press(&mut app, KeyCode::Char(ch));
    }

    press_with_modifiers(&mut app, KeyCode::Left, KeyModifiers::ALT);
    assert_eq!(app.cursor, "café ".len());

    press_with_modifiers(&mut app, KeyCode::Right, KeyModifiers::ALT);
    assert_eq!(app.cursor, app.input.len());
  }

  #[test]
  fn escape_dismisses_completion_before_clearing_input() {
    let mut app = TerminalApp::new(OcppVersion::V2_1);
    press(&mut app, KeyCode::Tab);
    let completed = app.input.clone();
    let cursor = app.cursor;
    assert!(app.completion.is_some());
    press(&mut app, KeyCode::Esc);
    assert!(app.completion.is_none());
    assert_eq!(app.input, completed);
    assert_eq!(app.cursor, cursor);
    press(&mut app, KeyCode::Esc);
    assert_eq!(app.input, "");
  }

  #[test]
  fn enter_submits_the_selected_completion() {
    let mut app = TerminalApp::new(OcppVersion::V2_1);
    press(&mut app, KeyCode::Tab);
    let action =
      app.handle_key_event(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(matches!(action, InputAction::Submitted(line) if line == "status"));
    assert!(app.completion.is_none());
  }

  #[test]
  fn tab_completion_preserves_alias_spellings_and_cycles_short_aliases() {
    for key in [KeyCode::Tab, KeyCode::BackTab] {
      let mut app = TerminalApp::new(OcppVersion::V2_1);
      app.input = "qu".to_string();
      app.cursor = app.input.len();
      press(&mut app, key);
      assert_eq!(app.input, "quit ");
      assert_eq!(app.cursor, 5);
      assert!(app.completion.is_none());
    }
    let mut app = TerminalApp::new(OcppVersion::V2_1);
    app.input = "h".to_string();
    app.cursor = 1;
    press(&mut app, KeyCode::BackTab);
    assert_eq!(app.input, "h ");
    for expected in ["heartbeat ", "help ", "h "] {
      press(&mut app, KeyCode::Tab);
      assert_eq!(app.input, expected);
    }
    app.clear_completion();
    app.input = "?".to_string();
    app.cursor = 1;
    press(&mut app, KeyCode::Tab);
    assert_eq!(app.input, "? ");
    assert!(app.completion.is_none());
  }

  #[test]
  fn unique_completion_does_not_leave_a_menu_open() {
    let mut app = TerminalApp::new(OcppVersion::V2_1);
    app.input = "heart".to_string();
    app.cursor = app.input.len();
    press(&mut app, KeyCode::Tab);
    assert_eq!(app.input, "heartbeat ");
    assert!(app.completion.is_none());
  }

  #[test]
  fn completion_replaces_the_current_word_and_cycles_at_the_cursor() {
    let mut app = TerminalApp::new(OcppVersion::V2_1);
    app.input = "stale 1 caf\u{e9}".to_string();
    app.cursor = "sta".len();
    for (key, command) in [
      (KeyCode::Tab, "status"),
      (KeyCode::Tab, "start"),
      (KeyCode::BackTab, "status"),
      (KeyCode::BackTab, "standards"),
    ] {
      press(&mut app, key);
      assert_eq!(app.input, format!("{command} 1 caf\u{e9}"));
      assert_eq!(app.cursor, command.len());
    }
    press_with_modifiers(&mut app, KeyCode::Tab, KeyModifiers::SHIFT);
    assert_eq!(app.input, "start 1 caf\u{e9}");
    assert_eq!(app.cursor, "start".len());
  }

  #[test]
  fn completion_ignores_later_arguments_for_all_candidate_sources() {
    let mut app = TerminalApp::new(OcppVersion::V2_1);
    app.known_connectors = vec![1, 2];
    app.set_profile_completions(vec!["caf\u{e9}".to_string()]);
    app.configuration = [
      ConfigurationKey::HeartbeatInterval,
      ConfigurationKey::AuthorizeRemoteTxRequests,
    ]
    .map(|key| ConfigurationSnapshot {
      key,
      read_only: false,
    })
    .to_vec();
    for (input, prefix, expected, cursor) in [
      ("connect 1", "", "status 1", "status"),
      ("conxx 1", "con", "config 1", "config"),
      ("start 9 token", "start ", "start 1 token", "start 1"),
      ("stop 1  Local", "stop 1", "stop 1  Local", "stop 1"),
      (
        "connect caf\u{e9}xxx next",
        "connect caf\u{e9}",
        "connect caf\u{e9} next",
        "connect caf\u{e9}",
      ),
      (
        "measurand 1 Socxxx 25",
        "measurand 1 So",
        "measurand 1 SoC 25",
        "measurand 1 SoC",
      ),
      (
        "config set Heartxxx 25",
        "config set Heart",
        "config set HeartbeatInterval 25",
        "config set HeartbeatInterval",
      ),
      (
        "config set AuthorizeRemoteTxRequests true extra",
        "config set AuthorizeRemoteTxRequests t",
        "config set AuthorizeRemoteTxRequests true extra",
        "config set AuthorizeRemoteTxRequests true",
      ),
    ] {
      app.input = input.to_string();
      app.cursor = prefix.len();
      app.clear_completion();
      press(&mut app, KeyCode::Tab);
      assert_eq!(app.input, expected, "{input}");
      assert_eq!(app.cursor, cursor.len(), "{input}");
    }
  }

  #[test]
  fn completion_preserves_later_protocol_members_and_existing_quotes() {
    let mut app = TerminalApp::new(OcppVersion::V2_1);
    app.configuration = vec![ConfigurationSnapshot {
      key: ConfigurationKey::SupportedFileTransferProtocols,
      read_only: false,
    }];
    let command = "config set SupportedFileTransferProtocols ";
    for (value, prefix, expected, completed) in [
      ("Fxxx,FTP", "F", "FTP,FTP", "FTP"),
      (r#""Fxxx,FTP""#, r#""F"#, r#""FTP,FTP""#, r#""FTP"#),
      (r#""Hxxx""#, r#""H"#, r#""HTTP""#, r#""HTTP"#),
      (
        r#""HTTP,HTTPS,FTPS,Fxxx""#,
        r#""HTTP,HTTPS,FTPS,F"#,
        r#""HTTP,HTTPS,FTPS,FTP""#,
        r#""HTTP,HTTPS,FTPS,FTP"#,
      ),
      (
        r#""HTTP,HTTPS,FTPS,Fxxx ,FTP""#,
        r#""HTTP,HTTPS,FTPS,F"#,
        r#""HTTP,HTTPS,FTPS,FTP ,FTP""#,
        r#""HTTP,HTTPS,FTPS,FTP"#,
      ),
      (r#""HTTP, FTP""#, "", "HTTP", "HTTP"),
    ] {
      app.input = format!("{command}{value}");
      app.cursor = command.len() + prefix.len();
      app.clear_completion();
      press(&mut app, KeyCode::Tab);
      assert_eq!(app.input, format!("{command}{expected}"));
      assert_eq!(app.cursor, command.len() + completed.len());
      assert!(crate::terminal::commands::parse_command(&app.input).is_ok());
    }
  }

  #[test]
  fn completion_keeps_the_cursor_when_no_candidates_match() {
    let mut app = TerminalApp::new(OcppVersion::V2_1);
    for (input, prefix) in [
      ("unknown argument", "unk"),
      ("connect missing next", "connect miss"),
      ("data-transfer vendor message", "data-transfer ven"),
    ] {
      app.input = input.to_string();
      app.cursor = prefix.len();
      press(&mut app, KeyCode::Tab);
      assert_eq!(app.input, input);
      assert_eq!(app.cursor, prefix.len());
    }
  }

  #[test]
  fn cursor_movement_and_edits_reset_completion_candidates() {
    let mut app = TerminalApp::new(OcppVersion::V2_1);
    app.input = "connect profile".to_string();
    app.cursor = "con".len();
    press(&mut app, KeyCode::Tab);
    assert_eq!(app.input, "config profile");
    press(&mut app, KeyCode::Backspace);
    press(&mut app, KeyCode::Tab);
    assert_eq!(app.input, "config profile");

    press(&mut app, KeyCode::Home);
    press(&mut app, KeyCode::Tab);
    assert_eq!(app.input, "status profile");
    assert_eq!(app.cursor, "status".len());
  }

  /// Returns a unique temp path for file-logging tests.
  fn temp_log_path() -> PathBuf {
    let base = std::env::current_dir().expect("cwd");
    let timestamp = SystemTime::now()
      .duration_since(UNIX_EPOCH)
      .expect("time")
      .as_nanos();
    let sequence = TEMP_LOG_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    base.join(format!(".tmp-ocppsim-log-{pid}-{timestamp}-{sequence}.log"))
  }

  fn press(app: &mut TerminalApp, code: KeyCode) {
    press_with_modifiers(app, code, KeyModifiers::NONE);
  }

  fn press_with_modifiers(
    app: &mut TerminalApp,
    code: KeyCode,
    modifiers: KeyModifiers,
  ) {
    let action = app.handle_key_event(KeyEvent::new(code, modifiers));
    assert!(matches!(action, InputAction::None));
  }
}
