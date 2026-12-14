// theme-lint: 0
//! Cross-reference reads: pages of `xrefs` and of the string table, and
//! [`Lookup`], which answers one small question per address (how many use
//! this string, which instruction is at this site) for the rows on show.
//!
//! Each read runs on a pane's [`Remote`], so a newer request or a new
//! binary drops older answers.

use std::collections::{HashMap, HashSet};

use super::{Worker, check_next_offset};
use crate::mcp::tools::StringPage;
use crate::mcp::xrefs::{self, Users, XrefPage, XrefTarget};
use crate::remote::Remote;

/// One page of cross-references to `target`.
pub fn read_xrefs(
    worker: &Worker,
    binary_id: &str,
    target: &XrefTarget,
    offset: usize,
    current: &dyn Fn() -> bool,
) -> Result<XrefPage, String> {
    let reply = worker.call(
        "xrefs",
        target.arguments(binary_id, offset, xrefs::PAGE),
        current,
    )?;
    let page = XrefPage::parse(&reply)?;
    check_next_offset(offset, page.next_offset)?;
    Ok(page)
}

/// One page of 256 strings matching `query`.
pub fn read_strings(
    worker: &Worker,
    binary_id: &str,
    query: &str,
    offset: usize,
    current: &dyn Fn() -> bool,
) -> Result<StringPage, String> {
    let reply = worker.call(
        "search_strings",
        xrefs::strings_arguments(binary_id, query, offset),
        current,
    )?;
    let page = StringPage::parse(&reply)?;
    check_next_offset(offset, page.next_offset)?;
    Ok(page)
}

/// Who uses the string (or any address) at `address`.
pub fn read_users(
    worker: &Worker,
    binary_id: &str,
    address: u64,
    current: &dyn Fn() -> bool,
) -> Result<Users, String> {
    let reply = worker.call("xrefs", Users::arguments(binary_id, address), current)?;
    Users::parse(&reply)
}

/// The instruction at `site`, as text.
pub fn read_preview(
    worker: &Worker,
    binary_id: &str,
    site: u64,
    current: &dyn Fn() -> bool,
) -> Result<String, String> {
    let reply = worker.call(
        "instructions_at",
        xrefs::preview_arguments(binary_id, site),
        current,
    )?;
    xrefs::parse_preview(&reply, site)
}

/// How one address is looked up.
pub type LookupFn<V> = fn(&Worker, &str, u64, &dyn Fn() -> bool) -> Result<V, String>;

/// Lookups a batch asks for at most: a screenful, answered in one go.
pub const LOOKUP_BATCH: usize = 48;

/// Answers to one question per address, asked for the rows on show.
///
/// Each frame the view says which addresses it shows ([`Lookup::want`]);
/// while no batch is in flight the next batch of unanswered ones goes out
/// ([`Lookup::pump`]). Answers stay until [`Lookup::reset`].
pub struct Lookup<V> {
    job: LookupFn<V>,
    done: HashMap<u64, Result<V, String>>,
    /// Asked for since the last batch went out, in the order asked.
    wanted: Vec<u64>,
    in_flight: HashSet<u64>,
    remote: Remote<Vec<(u64, Result<V, String>)>>,
    /// Answers ever received: a view keyed on it redraws after new ones.
    revision: u64,
}

impl<V: Send + 'static> Lookup<V> {
    pub fn new(job: LookupFn<V>) -> Self {
        Self {
            job,
            done: HashMap::new(),
            wanted: Vec::new(),
            in_flight: HashSet::new(),
            remote: Remote::default(),
            revision: 0,
        }
    }

    /// Forget every answer and the batch in flight (a new binary).
    pub fn reset(&mut self) {
        self.remote.cancel();
        self.done.clear();
        self.wanted.clear();
        self.in_flight.clear();
        self.revision += 1;
    }

    pub fn get(&self, address: u64) -> Option<&Result<V, String>> {
        self.done.get(&address)
    }

    /// Ask for `address` (once; answered and in-flight ones are skipped).
    pub fn want(&mut self, address: u64) {
        if !self.done.contains_key(&address)
            && !self.in_flight.contains(&address)
            && !self.wanted.contains(&address)
        {
            self.wanted.push(address);
        }
    }

    /// Answers known, and whether a batch is in flight.
    pub fn known(&self) -> usize {
        self.done.len()
    }

    pub fn busy(&self) -> bool {
        self.remote.pending()
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Take the answers that arrived and send the next batch.
    pub fn pump(&mut self, ctx: &egui::Context, worker: &Worker, binary_id: &str) {
        if let Some(result) = self.remote.poll() {
            self.in_flight.clear();
            if let Ok(answers) = result {
                for (address, answer) in answers {
                    self.done.insert(address, answer);
                }
                self.revision += 1;
            }
        }
        if self.remote.pending() || self.wanted.is_empty() {
            return;
        }
        let batch: Vec<u64> = self
            .wanted
            .drain(..self.wanted.len().min(LOOKUP_BATCH))
            .collect();
        self.in_flight.extend(batch.iter().copied());
        let job = self.job;
        let binary_id = binary_id.to_owned();
        self.remote.request(ctx, worker, move |worker, current| {
            let mut answers = Vec::with_capacity(batch.len());
            for address in batch {
                if !current() {
                    break;
                }
                answers.push((address, job(worker, &binary_id, address, current)));
            }
            Ok(answers)
        });
    }

    /// Drop what was asked for but not yet sent (the rows scrolled away).
    pub fn forget_unsent(&mut self) {
        self.wanted.clear();
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn double(_: &Worker, _: &str, address: u64, _: &dyn Fn() -> bool) -> Result<u64, String> {
        if address == 0 {
            Err("zero".into())
        } else {
            Ok(address * 2)
        }
    }

    fn settle(lookup: &mut Lookup<u64>, ctx: &egui::Context, worker: &Worker) {
        for _ in 0..400 {
            lookup.pump(ctx, worker, "b");
            if !lookup.busy() && lookup.wanted.is_empty() {
                return;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        panic!("lookup did not settle");
    }

    #[test]
    fn a_lookup_answers_each_address_once_in_batches() {
        let ctx = egui::Context::default();
        let (worker, _) = Worker::new(|| {});
        let mut lookup = Lookup::new(double as LookupFn<u64>);
        for address in 0..(LOOKUP_BATCH as u64 + 5) {
            lookup.want(address);
        }
        lookup.want(3);
        lookup.pump(&ctx, &worker, "b");
        assert!(lookup.busy());
        assert_eq!(lookup.wanted.len(), 5, "one batch at a time");
        settle(&mut lookup, &ctx, &worker);
        assert_eq!(lookup.known(), LOOKUP_BATCH + 5);
        assert_eq!(lookup.get(7), Some(&Ok(14)));
        assert_eq!(lookup.get(0), Some(&Err("zero".into())));
        let revision = lookup.revision();
        lookup.want(7);
        assert!(
            lookup.wanted.is_empty(),
            "answered addresses are not asked again"
        );
        lookup.reset();
        assert_eq!(lookup.known(), 0);
        assert!(lookup.revision() > revision);
    }

    #[test]
    fn unsent_wishes_can_be_dropped() {
        let mut lookup = Lookup::new(double as LookupFn<u64>);
        lookup.want(1);
        lookup.want(2);
        lookup.forget_unsent();
        assert!(lookup.wanted.is_empty());
    }
}
