//! What the profile selection finds in a graph, kept for a caller that
//! selects from the same graph more than once.
//!
//! `profile::for_graph_with_callees` asks a graph a fixed set of questions
//! (is there a packed conversion, a call, a word only a later schema
//! lifts), and most of them read every instruction. A sweep selects several
//! times from one candidate's graph: its own profile, the profiles other
//! candidates asked signatures under, the profile of the signature it
//! answers. A [`GraphFacts`] keeps each answer the first selection found,
//! so the later ones do not read the graph again.
//!
//! The questions keep their signatures. While a selection runs for a
//! graph ([`GraphFacts::select_with_callees`]), the answers are held by the
//! selecting thread, and a question asked of that graph (the same
//! reference, which the selection borrows for as long as the answers are
//! held) is answered from them ([`once`]). Any other graph, and any question
//! outside a selection, is answered by reading the graph, as before.

use std::cell::RefCell;

use super::calls::CalleeSource;
use super::profile::{self, SemanticProfile};
use crate::analysis::FunctionGraph;

/// A question the selection asks of a graph. With the IR schema a question
/// is asked for, it names one answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fact {
    Aarch64PeGaps,
    Aarch64System,
    Aarch64SimdConversions,
    Aarch64ConditionalCompares,
    Aarch64OpenJumps,
    TindexChanges,
    Aarch64ScalarFloats,
    MayWriteAarch64X1,
    Arm64eX1Words,
    MipsHiLo,
    ModeledDit,
    Aarch64VectorCompareAdd,
    Aarch64Aes,
    LinuxExit,
    DarwinExit,
    X86VexExtract,
    X86Leavew,
    X86PackedConvert,
    X86XmmArgumentWrite,
    PeX64Call,
    PeResourceLoader,
    Aarch64GuardedTable,
    Aarch64SignedAdd,
}

/// The answers one graph can hold. A selection asks fewer questions than
/// this of one graph; a question past it is answered by reading the graph.
const MAX_ANSWERS: usize = 32;

#[derive(Clone, Copy)]
struct Answers {
    len: usize,
    asked: [(Fact, u32); MAX_ANSWERS],
    /// Bit `i` is the answer to `asked[i]`.
    answers: u32,
}

impl Answers {
    const NONE: Self = Self {
        len: 0,
        asked: [(Fact::Aarch64PeGaps, 0); MAX_ANSWERS],
        answers: 0,
    };

    fn get(&self, fact: Fact, schema: u32) -> Option<bool> {
        self.asked[..self.len]
            .iter()
            .position(|&asked| asked == (fact, schema))
            .map(|index| self.answers >> index & 1 != 0)
    }

    fn set(&mut self, fact: Fact, schema: u32, answer: bool) {
        if self.len < MAX_ANSWERS && self.get(fact, schema).is_none() {
            self.asked[self.len] = (fact, schema);
            self.answers |= u32::from(answer) << self.len;
            self.len += 1;
        }
    }
}

/// The answers of one graph. Every selection made with it must be given
/// the same graph, unchanged: it may have moved in between.
pub(crate) struct GraphFacts {
    answers: std::cell::Cell<Answers>,
    /// What tells one graph from another cheaply, for the debug check that
    /// the caller kept to one graph.
    #[cfg(debug_assertions)]
    graph: std::cell::Cell<Option<(u64, usize, usize, usize)>>,
}

impl Default for GraphFacts {
    fn default() -> Self {
        Self {
            answers: std::cell::Cell::new(Answers::NONE),
            #[cfg(debug_assertions)]
            graph: std::cell::Cell::new(None),
        }
    }
}

/// The graph whose answers the thread holds, by the address of the
/// reference its selection borrows, and the answers.
struct Held {
    graph: usize,
    answers: Answers,
}

thread_local! {
    static HELD: RefCell<Option<Held>> = const { RefCell::new(None) };
}

fn address_of(graph: &FunctionGraph) -> usize {
    std::ptr::from_ref(graph) as usize
}

/// Puts the answers back, and what the thread held before, when the
/// selection ends, also by a panic.
struct Selecting<'a> {
    facts: &'a GraphFacts,
    /// The selection borrows the graph for as long as the thread holds its
    /// answers, so no other graph can be at its address meanwhile.
    _graph: &'a FunctionGraph,
    outer: Option<Held>,
}

impl Drop for Selecting<'_> {
    fn drop(&mut self) {
        let outer = self.outer.take();
        let held = HELD.with(|held| std::mem::replace(&mut *held.borrow_mut(), outer));
        if let Some(held) = held {
            self.facts.answers.set(held.answers);
        }
    }
}

impl GraphFacts {
    fn selecting<'a>(&'a self, graph: &'a FunctionGraph) -> Selecting<'a> {
        #[cfg(debug_assertions)]
        {
            let seen = (
                graph.entry,
                graph.instruction_count,
                graph.blocks.len(),
                graph.warnings.len(),
            );
            debug_assert!(
                self.graph
                    .replace(Some(seen))
                    .is_none_or(|first| first == seen),
                "the facts of one graph were asked of another",
            );
        }
        let inner = Held {
            graph: address_of(graph),
            answers: self.answers.get(),
        };
        let outer = HELD.with(|held| held.borrow_mut().replace(inner));
        Selecting {
            facts: self,
            _graph: graph,
            outer,
        }
    }

    /// `profile::for_graph_with_callees`, reading the graph only for what
    /// no earlier selection with these facts asked.
    pub(crate) fn select_with_callees(
        &self,
        requested: &'static SemanticProfile,
        graph: &FunctionGraph,
        callees: &dyn CalleeSource,
    ) -> &'static SemanticProfile {
        let _selecting = self.selecting(graph);
        profile::for_graph_with_callees(requested, graph, callees)
    }

    /// `profile::for_graph`, as [`Self::select_with_callees`].
    pub(crate) fn select(
        &self,
        requested: &'static SemanticProfile,
        graph: &FunctionGraph,
    ) -> &'static SemanticProfile {
        let _selecting = self.selecting(graph);
        profile::for_graph(requested, graph)
    }
}

/// The answer to `fact` for `graph` under `schema` (zero for a question
/// that reads no schema): the one the thread holds for this graph, or
/// `read`'s, which is then held if the thread holds this graph's answers.
/// `read` must be a function of the graph and the schema alone.
pub(crate) fn once(
    graph: &FunctionGraph,
    fact: Fact,
    schema: u32,
    read: impl FnOnce() -> bool,
) -> bool {
    let address = address_of(graph);
    let known = HELD.with(|held| match &*held.borrow() {
        Some(held) if held.graph == address => Some(held.answers.get(fact, schema)),
        _ => None,
    });
    let Some(known) = known else {
        return read();
    };
    if let Some(answer) = known {
        return answer;
    }
    // `read` may ask other questions of the graph: nothing is borrowed
    // while it runs.
    let answer = read();
    HELD.with(|held| {
        if let Some(held) = &mut *held.borrow_mut()
            && held.graph == address
        {
            held.answers.set(fact, schema, answer);
        }
    });
    answer
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn graph(entry: u64) -> FunctionGraph {
        let mut graph = crate::ir::linux_exit_tests::graph(false);
        graph.entry = entry;
        graph
    }

    /// A question is read once per graph and schema while the graph's
    /// answers are held, and every time otherwise.
    #[test]
    fn an_answer_is_read_once_for_the_selected_graph_only() {
        let (first, second) = (graph(0x1000), graph(0x2000));
        let reads = Cell::new(0);
        let ask = |graph: &FunctionGraph, schema: u32, answer: bool| {
            once(graph, Fact::LinuxExit, schema, || {
                reads.set(reads.get() + 1);
                answer
            })
        };
        // Outside a selection every question reads.
        assert!(ask(&first, 1, true));
        assert!(ask(&first, 1, true));
        assert_eq!(reads.replace(0), 2);
        let facts = GraphFacts::default();
        {
            let _selecting = facts.selecting(&first);
            assert!(ask(&first, 1, true));
            // Held: the second answer offered is not read.
            assert!(ask(&first, 1, false));
            assert_eq!(reads.replace(0), 1);
            // Another schema is another answer.
            assert!(!ask(&first, 2, false));
            assert_eq!(reads.replace(0), 1);
            // Another graph is read every time and holds nothing.
            assert!(!ask(&second, 1, false));
            assert!(ask(&second, 1, true));
            assert_eq!(reads.replace(0), 2);
            // A selection inside, for another graph, has its own answers
            // and gives these back.
            let other = GraphFacts::default();
            {
                let _inner = other.selecting(&second);
                assert!(!ask(&second, 1, false));
                assert!(!ask(&second, 1, true));
                assert!(ask(&first, 1, true));
                assert_eq!(reads.replace(0), 2);
            }
            assert!(ask(&first, 1, false));
            assert_eq!(reads.replace(0), 0);
        }
        // After the selection the question reads again,
        assert!(!ask(&first, 1, false));
        assert_eq!(reads.replace(0), 1);
        // and the next selection with the same facts still holds the
        // answers, also for the graph moved elsewhere.
        let moved = Box::new(first);
        let _selecting = facts.selecting(&moved);
        assert!(ask(&moved, 1, false));
        assert!(!ask(&moved, 2, true));
        assert_eq!(reads.get(), 0);
    }

    /// Past the answers one graph can hold, a question is read.
    #[test]
    fn a_full_set_of_answers_reads_the_rest() {
        let graph = graph(0x1000);
        let facts = GraphFacts::default();
        let _selecting = facts.selecting(&graph);
        for schema in 0..MAX_ANSWERS as u32 + 4 {
            assert_eq!(
                once(&graph, Fact::X86Leavew, schema, || schema % 3 == 0),
                schema % 3 == 0
            );
        }
        for schema in 0..MAX_ANSWERS as u32 {
            assert_eq!(
                once(&graph, Fact::X86Leavew, schema, || unreachable!()),
                schema % 3 == 0
            );
        }
        let read = Cell::new(false);
        assert!(once(&graph, Fact::X86Leavew, MAX_ANSWERS as u32, || {
            read.set(true);
            true
        }));
        assert!(read.get());
    }

    /// The selection with facts is the selection without, on graphs that
    /// select different layers, asked in either order.
    #[test]
    fn selecting_with_facts_selects_the_same_profile() {
        let graphs = [
            crate::ir::linux_exit_tests::graph(true),
            crate::ir::linux_exit_tests::graph(false),
            crate::ir::darwin_exit_tests::graph(true),
            crate::ir::tindex_changes_tests::graph("next", "macho"),
        ];
        let callees = super::super::calls::NoCallees;
        for graph in &graphs {
            let facts = GraphFacts::default();
            let current = profile::current();
            let expected = profile::for_graph_with_callees(current, graph, &callees);
            for _ in 0..2 {
                assert_eq!(
                    facts.select_with_callees(current, graph, &callees),
                    expected
                );
                assert_eq!(
                    facts.select_with_callees(expected, graph, &callees),
                    profile::for_graph_with_callees(expected, graph, &callees)
                );
                assert_eq!(
                    facts.select(current, graph),
                    profile::for_graph(current, graph)
                );
            }
        }
    }
}
