//! Stores submitted commands and preserves drafts during navigation.

/// Session command recall with a saved draft for navigation.
#[derive(Debug, Default)]
pub(super) struct CommandHistory {
  /// Recorded lines in submission order.
  entries: Vec<String>,
  /// Entry currently being recalled, or `None` while editing a draft.
  index: Option<usize>,
  /// Unsubmitted input saved before moving into history.
  draft: String,
}

impl CommandHistory {
  /// Creates an empty history with no active selection.
  pub(super) fn new() -> Self {
    Self::default()
  }

  /// Records a nonempty line unless it repeats the preceding entry.
  pub(super) fn record(&mut self, input: &str) {
    if input.is_empty() {
      return;
    }
    if self.entries.last().is_some_and(|entry| entry == input) {
      return;
    }
    self.entries.push(input.to_string());
  }

  /// Saves the draft on first use and moves back as far as the oldest entry.
  pub(super) fn previous(&mut self, current_input: &str) -> Option<String> {
    if self.entries.is_empty() {
      return None;
    }

    match self.index {
      None => {
        self.draft = current_input.to_string();
        self.index = Some(self.entries.len() - 1);
      }
      Some(index) => {
        if index > 0 {
          self.index = Some(index - 1);
        }
      }
    }

    self.index.map(|index| self.entries[index].clone())
  }

  /// Moves forward and restores the draft after the newest entry.
  pub(super) fn next(&mut self) -> Option<String> {
    let index = self.index?;

    if index + 1 < self.entries.len() {
      let next = index + 1;
      self.index = Some(next);
      return Some(self.entries[next].clone());
    }

    self.index = None;
    let draft = self.draft.clone();
    self.draft.clear();
    Some(draft)
  }

  /// Stops browsing and discards the saved draft without removing entries.
  pub(super) fn leave_navigation(&mut self) {
    self.index = None;
    self.draft.clear();
  }
}
