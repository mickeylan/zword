// theme-lint: 0
//! Binary diff reads. Each runs on a pane's [`crate::remote::Remote`]:
//! its `current` check stops the repeats once a newer request, another
//! pair of builds or a closed tab made the answer stale.
//!
//! `diff_binaries` answers `preparing` until both builds' function indexes
//! and features and the match are saved; [`Worker::diff_call`] repeats the
//! call and reports how far it has come.

use std::time::{Duration, Instant};

use serde_json::Value;

use super::{CALL_TIMEOUT, Worker, check_next_offset};
use crate::mcp::client::CallError;
use crate::mcp::diff::{
    DiffList, DiffPreparing, ListReply, PairReply, TOOL, Which, list_arguments, pair_arguments,
};
use crate::mcp::tools::{self, Status};

/// How long a diff may keep answering `preparing` before the read gives
/// up (the engine bounds the work; this only stops a stuck server).
const MAX_PREPARING: Duration = Duration::from_secs(20 * 60);
/// The pause between two calls while the diff prepares.
const PREPARING_PAUSE: Duration = Duration::from_millis(100);

impl Worker {
    /// Call `diff_binaries` with `arguments`, repeating it while the engine
    /// prepares (each `preparing` answer goes to `progress`) or is busy.
    pub fn diff_call(
        &self,
        arguments: Value,
        progress: &dyn Fn(Option<DiffPreparing>),
        current: &dyn Fn() -> bool,
    ) -> Result<Value, String> {
        let client = self.client().ok_or("zword-mcp is not running")?;
        let old = arguments["old_binary_id"].as_str().unwrap_or_default();
        let new = arguments["new_binary_id"].as_str().unwrap_or_default();
        let started = Instant::now();
        loop {
            if !current() {
                return Err("Request superseded".into());
            }
            let reply = match client.call_tool(TOOL, arguments.clone(), CALL_TIMEOUT) {
                Ok(reply) | Err(CallError::ReplyBudget(reply)) => reply,
                Err(error) => return Err(format!("{TOOL}: {error}")),
            };
            if let Some(tools::ReplyError::Other(message)) = tools::reply_error(&reply) {
                return Err(format!("{TOOL}: {message}"));
            }
            let pause = match Status::parse(&reply["status"]) {
                Status::Preparing => {
                    progress(DiffPreparing::parse(&reply, old, new));
                    if started.elapsed() > MAX_PREPARING {
                        return Err(format!(
                            "{TOOL}: still preparing after {} minutes",
                            MAX_PREPARING.as_secs() / 60
                        ));
                    }
                    PREPARING_PAUSE
                }
                Status::Busy => Duration::from_millis(
                    reply["retry_after_ms"]
                        .as_u64()
                        .unwrap_or(250)
                        .clamp(50, 5_000),
                ),
                _ => {
                    progress(None);
                    return Ok(reply);
                }
            };
            std::thread::sleep(pause);
        }
    }

    /// One page of a diff list of the builds `old` and `new`.
    pub fn read_diff_list(
        &self,
        old: &str,
        new: &str,
        list: DiffList,
        offset: usize,
        progress: &dyn Fn(Option<DiffPreparing>),
        current: &dyn Fn() -> bool,
    ) -> Result<ListReply, String> {
        let reply = self.diff_call(list_arguments(old, new, list, offset), progress, current)?;
        check_builds(&reply, old, new)?;
        let page = ListReply::parse(list, &reply)?;
        if let ListReply::Page(page) = &page {
            check_next_offset(offset, page.next_offset)?;
        }
        Ok(page)
    }

    /// One page of the pair that `function` (an address in the `side`
    /// build) belongs to: its code changes and hunk lines from `offset`.
    #[allow(clippy::too_many_arguments)]
    pub fn read_diff_pair(
        &self,
        old: &str,
        new: &str,
        function: u64,
        side: Which,
        offset: usize,
        progress: &dyn Fn(Option<DiffPreparing>),
        current: &dyn Fn() -> bool,
    ) -> Result<PairReply, String> {
        let reply = self.diff_call(
            pair_arguments(old, new, function, side, offset),
            progress,
            current,
        )?;
        check_builds(&reply, old, new)?;
        let pair = PairReply::parse(&reply)?;
        if let PairReply::Pair(detail) = &pair {
            check_next_offset(offset, detail.lines.next_offset)?;
            // The engine answers the pair of the function containing
            // the address: never one that starts after it.
            if detail.pair.side(side).address > function {
                return Err(format!(
                    "The diff answered the pair of {:#x}, not of {function:#x}.",
                    detail.pair.side(side).address
                ));
            }
        }
        Ok(pair)
    }
}

/// An answer that names its builds must name the two asked for.
fn check_builds(reply: &Value, old: &str, new: &str) -> Result<(), String> {
    let named = |key: &str| reply[key]["binary_id"].as_str();
    match (named("old"), named("new")) {
        (Some(o), Some(n)) if o != old || n != new => {
            Err("The diff answered for other builds than the two asked for.".into())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_answer_for_other_builds_is_refused() {
        let reply = json!({"old": {"binary_id": "a"}, "new": {"binary_id": "b"}});
        assert!(check_builds(&reply, "a", "b").is_ok());
        assert!(check_builds(&reply, "b", "a").is_err());
        assert!(check_builds(&json!({"status": "unsupported"}), "a", "b").is_ok());
    }

    #[test]
    fn a_diff_without_a_server_fails_at_once() {
        let (worker, _) = Worker::new(|| {});
        let progress = |_: Option<DiffPreparing>| {};
        let error = worker
            .read_diff_list("a", "b", DiffList::Changed, 0, &progress, &|| true)
            .unwrap_err();
        assert_eq!(error, "zword-mcp is not running");
    }
}
