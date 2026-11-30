//! Logging of stored rows that cannot be read (docs/decisions/0025).

use std::collections::HashSet;
use std::sync::{LazyLock, Mutex, PoisonError};

/// Most rows remembered as already logged. Past it, new ones are logged at
/// `debug` only, so that neither memory nor the log grows with traffic.
const MAX_REMEMBERED: usize = 1024;

static LOGGED: LazyLock<Mutex<Remembered>> = LazyLock::new(Mutex::default);

#[derive(Debug, Default)]
struct Remembered(HashSet<(&'static str, String)>);

impl Remembered {
    /// Whether this is the first time, and there is room to remember it.
    fn first(&mut self, what: &'static str, id: &str) -> bool {
        let row = (what, id.to_owned());
        !self.0.contains(&row) && self.0.len() < MAX_REMEMBERED && self.0.insert(row)
    }
}

/// Log that `what` of the row `id` cannot be read: a warning the first time
/// in this process, as anyone who may read the row can make it be read as
/// often as they like. Never its contents.
pub fn log(what: &'static str, id: &str) {
    let first = LOGGED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .first(what, id);
    if first {
        tracing::warn!(what, id, "a stored row cannot be read");
    } else {
        tracing::debug!(what, id, "a stored row cannot be read");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_row_is_first_once_and_the_memory_is_bounded() {
        let mut seen = Remembered::default();
        assert!(seen.first("message", "m"));
        assert!(!seen.first("message", "m"));
        assert!(seen.first("message metadata", "m"));
        for i in 0..MAX_REMEMBERED {
            seen.first("group", &i.to_string());
        }
        assert!(!seen.first("channel", "c"));
        assert_eq!(seen.0.len(), MAX_REMEMBERED);
    }
}
