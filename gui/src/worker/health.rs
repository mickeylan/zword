// theme-lint: 0
//! Engine health checks the tab asks the worker for.

use std::sync::atomic::Ordering;

use super::Worker;

impl Worker {
    /// Whether this tab's engine was started without a local session (the
    /// private-session setting), so it has none on purpose.
    pub(crate) fn private_session(&self) -> bool {
        self.private_session.load(Ordering::Relaxed)
    }
}
