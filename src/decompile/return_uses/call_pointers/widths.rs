//! How much of each argument register a body reads (bit 124).
//!
//! The walk of `flow` keeps one bit per argument register: whether the
//! register may still hold its value at entry on some path to the
//! instruction at hand. Each instruction that reads such a register raises
//! the register's level to the width it reads. A write of 32 or 64 bits
//! ends the value, and a call hands every remaining one to its target in
//! the position it arrived in. A copy of all 64 bits, a store of them, an
//! address and 64-bit arithmetic are whole reads: the compilers copy a
//! narrower value with a 32-bit move. So the level is a bound on what the
//! body and, after `solve`, its callees take of the value, not a guess from
//! the uses that were seen.
//!
//! A call of an import ends every value. One of a function of the image may
//! not: a compiler that has seen the callee (GCC, `-fipa-ra`) keeps a value
//! in an argument register the callee does not write. What an instruction
//! reads after such a call counts if some callee of the body may leave the
//! register. A later call counts for nothing: a register that the body did
//! not set for it is most often no argument of it.

use super::flow::{clears, writes};
use super::{ARGS, Edge, Summary};
use iced_x86::{Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register};

/// Levels 1, 2 and 3 are reads of at most the low 8, 16 and 32 bits.
pub(super) const WHOLE: u8 = 4;

/// The level of a read of `bytes` bytes.
pub(super) fn level(bytes: usize) -> u8 {
    match bytes {
        1 => 1,
        2 => 2,
        3 | 4 => 3,
        _ => WHOLE,
    }
}

/// The argument registers that may still hold their value at entry, one bit
/// per position, and of them those that no call has had yet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Held {
    pub(super) live: u8,
    pub(super) fresh: u8,
}

impl Held {
    pub(super) fn all(count: usize) -> Self {
        let live = (1 << count) - 1;
        Self { live, fresh: live }
    }

    /// Meet `other` in place, and whether that changed this one.
    pub(super) fn join(&mut self, other: Self) -> bool {
        let before = *self;
        self.live |= other.live;
        self.fresh |= other.fresh;
        before != *self
    }

    fn end(&mut self, registers: u8) {
        self.live &= !registers;
        self.fresh &= !registers;
    }
}

/// What one body does with its argument registers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Reads {
    /// The level of each, read before any call or handed to the first one.
    pub(super) low: [u8; ARGS],
    /// The same after a call of a local function.
    late: [u8; ARGS],
    /// Those that may hold their value where the body ends.
    pub(super) kept: u8,
    /// Those that a callee may have left their value.
    spared: u8,
}

impl Reads {
    /// `registers` are read at `level`, as far as they are held.
    pub(super) fn read(&mut self, held: Held, registers: u8, level: u8) {
        let mut registers = registers & held.live;
        while registers != 0 {
            let i = registers.trailing_zeros() as usize;
            registers &= registers - 1;
            let levels = if held.fresh >> i & 1 != 0 {
                &mut self.low
            } else {
                &mut self.late
            };
            levels[i] = levels[i].max(level);
        }
    }

    /// A call hands `registers` on to code that reads them at `level`. Only
    /// the first call does: what a later one finds in a register it was not
    /// given is most often no argument of it.
    pub(super) fn hand(&mut self, held: Held, registers: u8, level: u8) {
        self.read(held, registers & held.fresh, level);
    }

    /// A call had `held`, of a callee that may leave `kept` as they are.
    pub(super) fn called(&mut self, held: Held, kept: u8) {
        self.spared |= held.live & kept;
    }

    /// All calls are known: the reads after them that can be of the value
    /// at entry count as the others.
    pub(super) fn settle(&mut self) {
        for i in 0..ARGS {
            if self.spared >> i & 1 != 0 {
                self.low[i] = self.low[i].max(self.late[i]);
            }
        }
    }
}

/// The argument position of each general register of any width, as a bit.
pub(super) struct Positions([u8; 256]);

impl Positions {
    pub(super) fn new(registers: &[Register]) -> Self {
        let mut positions = [0; 256];
        for reg in Register::values().filter(|reg| reg.is_gpr()) {
            let full = reg.full_register();
            if let Some(i) = registers.iter().position(|&known| known == full) {
                positions[reg as usize] = 1 << i;
            }
        }
        Self(positions)
    }

    fn of(&self, reg: Register) -> u8 {
        self.0[reg as usize]
    }
}

/// The argument registers of one body, as far as a path has come.
pub(super) struct Entry<'a> {
    pub(super) held: &'a mut Held,
    pub(super) reads: &'a mut Reads,
    pub(super) positions: &'a Positions,
}

impl Entry<'_> {
    fn read(&mut self, reg: Register, bytes: usize) {
        let register = self.positions.of(reg);
        if register & self.held.live != 0 {
            let high = matches!(
                reg,
                Register::AH | Register::BH | Register::CH | Register::DH
            );
            let bytes = bytes.min(if high { 2 } else { reg.size() });
            self.reads.read(*self.held, register, level(bytes));
        }
    }

    /// A write of the low 8 or 16 bits leaves the rest of the value.
    fn write(&mut self, reg: Register) {
        let register = self.positions.of(reg);
        if register & self.held.live != 0 {
            if reg.size() < 4 {
                self.reads.read(*self.held, register, WHOLE);
            } else {
                self.held.end(register);
            }
        }
    }

    /// What `ins`, no call or jump, does with the registers. `reads` is
    /// whether it reads its first operand, if it is a move or one that
    /// `flow::plain` knows.
    pub(super) fn step(
        &mut self,
        ins: &Instruction,
        reads: Option<bool>,
        factory: &mut InstructionInfoFactory,
    ) {
        let (dst, src) = (ins.op0_register(), ins.op1_register());
        let Some(reads) = reads else {
            return self.other(ins, factory);
        };
        // These name every register they use.
        let (base, index) = (ins.memory_base(), ins.memory_index());
        let of = |reg| self.positions.of(reg);
        if (of(dst) | of(src) | of(base) | of(index)) & self.held.live == 0 {
            return;
        }
        if ins.op0_kind() == OpKind::Memory || ins.op1_kind() == OpKind::Memory {
            self.read(base, 8);
            self.read(index, 8);
        }
        if !clears(ins) {
            self.read(src, 8);
        }
        if reads {
            self.read(dst, 8);
        }
        if writes(ins.mnemonic()) {
            self.write(dst);
        }
    }

    fn other(&mut self, ins: &Instruction, factory: &mut InstructionInfoFactory) {
        let dst = ins.op0_register();
        match ins.mnemonic() {
            Mnemonic::Lea => {
                // The low bits of a sum depend only on those of its terms.
                self.read(ins.memory_base(), dst.size());
                self.read(ins.memory_index(), dst.size());
                return self.write(dst);
            }
            // These name every register but the stack pointer and RAX.
            Mnemonic::Push => {
                self.read(ins.memory_base(), 8);
                self.read(ins.memory_index(), 8);
                return self.read(dst, 8);
            }
            Mnemonic::Pop if dst != Register::None => return self.write(dst),
            Mnemonic::Nop | Mnemonic::Endbr64 | Mnemonic::Cdqe => return,
            _ => {}
        }
        let info = factory.info(ins);
        for used in info.used_registers() {
            if matches!(
                used.access(),
                OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite
            ) {
                self.read(used.register(), 8);
            }
        }
        for used in info.used_registers() {
            if matches!(used.access(), OpAccess::Write | OpAccess::ReadWrite) {
                self.write(used.register());
            }
        }
    }
}

/// The levels of all rows: what each body reads, and what the callees it
/// hands a register to read. `into[to[j]..to[j + 1]]` are the edges that
/// lead to the row `j`.
pub(super) fn solve(rows: &mut [Summary], edges: &[Edge], into: &[u32], to: &[u32]) {
    raise(rows, edges, into, to, (0..rows.len() as u32).collect());
    // A callee that reads a later register but not this one has a gap in
    // its arguments there. The text shows the register as an argument, and
    // nothing says how wide that argument is.
    let mut gaps = Vec::new();
    for edge in edges.iter().filter(|edge| edge.fresh != 0) {
        let low = rows[edge.callee as usize].reads.low;
        let read = low.iter().rposition(|&level| level != 0).unwrap_or(0);
        let gap = (0..read)
            .filter(|&i| low[i] == 0)
            .fold(0, |gap, i| gap | 1 << i);
        let caller = &mut rows[edge.caller as usize].reads;
        let before = caller.low;
        caller.read(Held::all(ARGS), edge.fresh & gap, WHOLE);
        if caller.low != before {
            gaps.push(edge.caller);
        }
    }
    raise(rows, edges, into, to, gaps);
}

/// Raise the callers of the rows in `queue` to the levels of the callees
/// they hand a value to, and theirs, to the least fixed point. A recursive
/// call adds nothing of its own.
fn raise(rows: &mut [Summary], edges: &[Edge], into: &[u32], to: &[u32], mut queue: Vec<u32>) {
    let mut queued = vec![false; rows.len()];
    queue.dedup();
    for &row in &queue {
        queued[row as usize] = true;
    }
    while let Some(callee) = queue.pop() {
        let j = callee as usize;
        queued[j] = false;
        let low = rows[j].reads.low;
        if low == [0; ARGS] {
            continue;
        }
        for &edge in &into[to[j] as usize..to[j + 1] as usize] {
            let edge = &edges[edge as usize];
            if edge.fresh == 0 {
                continue;
            }
            let caller = &mut rows[edge.caller as usize].reads.low;
            let mut grew = false;
            for (i, &level) in low.iter().enumerate() {
                if edge.fresh & 1 << i != 0 && level > caller[i] {
                    caller[i] = level;
                    grew = true;
                }
            }
            if grew && !std::mem::replace(&mut queued[edge.caller as usize], true) {
                queue.push(edge.caller);
            }
        }
    }
}
