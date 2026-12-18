//! What a function shows about the operands of an ARM integer division.
//!
//! `UDIV` and `SDIV` give zero for a zero divisor, and `SDIV` gives the
//! most negative value for that value divided by minus one. C leaves both
//! undefined, so `n / d` says what the instruction does only where neither
//! can happen. [`plain_quotient`] decides that from the values alone: a
//! constant, a range or a set bit of the operand itself, and the conditions
//! of the branches that every path to the division takes.
//!
//! Every fact has the form "the low bits of this value are never `target`".
//! A branch condition shows it when the condition would have come out the
//! other way for `target`, whatever the comparison is: `d != 0`, `d > 1`
//! and `(d & 0xff) >= 3` all rule out a zero `d`.

use super::eval::compare;
use super::hir::{BlockId, Class, Function, Op, Terminator, ValueId};
use crate::ir::BinaryOp;

/// Values, branches and conditions looked at for one division. A proof that
/// needs more is given up, and the division prints as the helper.
const MAX_STEPS: u32 = 1024;
const MAX_DEPTH: u32 = 12;

/// Whether C's `/` at `bits` computes the quotient the instruction in
/// `block` does, for every value its operands can have there. An operand
/// is `None` when it is the zero register.
pub(super) fn plain_quotient(
    function: &Function,
    block: BlockId,
    dividend: Option<ValueId>,
    divisor: Option<ValueId>,
    bits: u16,
    signed: bool,
) -> bool {
    let Some(divisor) = divisor else {
        return false;
    };
    let mut facts = Facts {
        function,
        steps: MAX_STEPS,
    };
    let at = Place {
        block,
        condition: None,
    };
    facts.never(divisor, bits, 0, at, 0)
        && (!signed
            || facts.never(divisor, bits, mask(bits), at, 0)
            || dividend.is_none_or(|value| facts.never(value, bits, 1 << (bits - 1), at, 0)))
}

fn mask(bits: u16) -> u128 {
    if bits >= 128 {
        u128::MAX
    } else {
        (1 << bits) - 1
    }
}

/// The low `bits` bits of the low `from` bits of `value` extended.
fn extended(value: u128, from: u16, signed: bool, bits: u16) -> u128 {
    let value = value & mask(from);
    let negative = signed && from > 0 && value >> (from - 1) & 1 == 1;
    let high = if negative { !mask(from) } else { 0 };
    (value | high) & mask(bits)
}

/// A value and what its low bits are supposed to be.
#[derive(Clone, Copy)]
struct Given {
    value: ValueId,
    bits: u16,
    target: u128,
}

/// Where a value is judged: in a block, and under a one-bit condition that
/// is known there, of the edge out of the block or of the selection whose
/// arm is judged.
#[derive(Clone, Copy)]
struct Place {
    block: BlockId,
    condition: Option<(ValueId, bool)>,
}

struct Facts<'a> {
    function: &'a Function,
    steps: u32,
}

impl Facts<'_> {
    fn step(&mut self, depth: u32) -> bool {
        self.steps = self.steps.saturating_sub(1);
        self.steps > 0 && depth < MAX_DEPTH
    }

    fn bits(&self, id: ValueId) -> u16 {
        self.function.value(id).bits
    }

    fn constant(&self, id: ValueId) -> Option<u128> {
        match self.function.value(id).op {
            Op::Const(constant) => Some(constant.get() & mask(self.bits(id))),
            _ => None,
        }
    }

    /// Whether the low `bits` bits of `id` are never `target` at `at`, by
    /// what computes them or by the conditions known there.
    fn never(&mut self, id: ValueId, bits: u16, target: u128, at: Place, depth: u32) -> bool {
        let function = self.function;
        let value = function.value(id);
        if !self.step(depth) || value.class != Class::Int || value.bits < bits {
            return false;
        }
        let target = target & mask(bits);
        let given = Given {
            value: id,
            bits,
            target,
        };
        if self.most(id, bits, depth) < target
            || at
                .condition
                .is_some_and(|(condition, holds)| self.refutes(condition, holds, given, depth + 1))
        {
            return true;
        }
        let mut operand = |id, bits, target| self.never(id, bits, target, at, depth + 1);
        let shown = match &value.op {
            Op::Const(constant) => constant.get() & mask(bits) != target,
            Op::Ext { signed, v } => {
                let from = function.value(*v).bits;
                from < bits && extended(target, from, *signed, bits) != target
                    || operand(*v, from.min(bits), target)
            }
            Op::Extract { lo: 0, v } => operand(*v, bits, target),
            Op::Not(v) => operand(*v, bits, !target),
            Op::Neg(v) => operand(*v, bits, target.wrapping_neg()),
            Op::Bin(op, a, b) => {
                let (a, b) = (*a, *b);
                // Whole for a count, and cut to the bits looked at for the
                // rest, whose low bits depend on the operands' alone.
                let whole = match function.value(b).op {
                    Op::Const(constant) => Some(constant.get()),
                    _ => None,
                };
                let constant = whole.map(|constant| constant & mask(bits));
                match (op, constant) {
                    (BinaryOp::Add, Some(c)) => operand(a, bits, target.wrapping_sub(c)),
                    (BinaryOp::Subtract, Some(c)) => operand(a, bits, target.wrapping_add(c)),
                    (BinaryOp::Xor, Some(c)) => operand(a, bits, target ^ c),
                    // The low bits shifted in are zero, the rest are `a`'s.
                    (BinaryOp::ShiftLeft, Some(_)) => match whole {
                        Some(c) if c < u128::from(bits) => {
                            let count = c as u16;
                            target & mask(count) != 0 || operand(a, bits - count, target >> count)
                        }
                        _ => target != 0,
                    },
                    // A bit the constant sets, or clears, against the target.
                    (BinaryOp::Or, Some(c)) if c & !target != 0 => true,
                    (BinaryOp::And, Some(c)) if target & !c != 0 => true,
                    (BinaryOp::Or, _) if target == 0 => operand(a, bits, 0) || operand(b, bits, 0),
                    (BinaryOp::And, _) if target == mask(bits) => {
                        operand(a, bits, target) || operand(b, bits, target)
                    }
                    _ => false,
                }
            }
            // Each arm where the condition selects it.
            Op::Select { c, t, f } => [(*t, true), (*f, false)].into_iter().all(|(arm, holds)| {
                let at = Place {
                    condition: Some((*c, holds)),
                    ..at
                };
                self.never(arm, bits, target, at, depth + 1)
            }),
            // Each input at the end of the block it comes from.
            Op::Phi { inputs, .. } => inputs.iter().all(|&(from, input)| {
                let condition = match function.blocks.get(from as usize).map(|block| &block.term) {
                    Some(&Terminator::Branch { cond, then_, else_ }) if then_ != else_ => function
                        .blocks
                        .get(then_ as usize)
                        .map(|block| (cond, block.phis.contains(&id))),
                    _ => None,
                };
                let at = Place {
                    block: from,
                    condition,
                };
                self.never(input, bits, target, at, depth + 1)
            }),
            _ => false,
        };
        shown || self.guarded(given, at.block, depth)
    }

    /// Whether a branch every path to `block` takes rules `given` out: the
    /// blocks that dominate `block` and are entered only by one side of a
    /// branch.
    fn guarded(&mut self, given: Given, block: BlockId, depth: u32) -> bool {
        let function = self.function;
        let mut at = block;
        while let Some(here) = function.blocks.get(at as usize) {
            if !self.step(depth) {
                return false;
            }
            // The one edge into the block is the only way there: the block
            // it leaves is also its immediate dominator.
            if let [from] = here.preds[..]
                && from == here.idom
                && let Some(before) = function.blocks.get(from as usize)
                && let Terminator::Branch { cond, then_, else_ } = before.term
                && then_ != else_
                && self.refutes(cond, then_ == at, given, depth + 1)
            {
                return true;
            }
            if here.idom == at {
                return false;
            }
            at = here.idom;
        }
        false
    }

    /// Whether the one-bit `cond` is not `holds` when `given` is so: then a
    /// path on which it is `holds` rules `given` out.
    fn refutes(&mut self, cond: ValueId, holds: bool, given: Given, depth: u32) -> bool {
        if !self.step(depth) || self.bits(cond) != 1 {
            return false;
        }
        match self.function.value(cond).op {
            Op::Not(inner) => self.refutes(inner, !holds, given, depth + 1),
            Op::Bin(op @ (BinaryOp::And | BinaryOp::Or), a, b) => {
                let left = self.refutes(a, holds, given, depth + 1);
                // Both sides of a conjunction that holds, or of a
                // disjunction that does not, are known; otherwise one is.
                if (op == BinaryOp::And) == holds {
                    left || self.refutes(b, holds, given, depth + 1)
                } else {
                    left && self.refutes(b, holds, given, depth + 1)
                }
            }
            Op::Cmp { pred, a, b } => {
                let bits = self.bits(a);
                self.low_given(a, bits, given, depth + 1)
                    .zip(self.low_given(b, bits, given, depth + 1))
                    .is_some_and(|(left, right)| compare(pred, left, right, bits) != holds)
            }
            _ => false,
        }
    }

    /// The low `bits` bits of `id` when `given` is so, where that alone
    /// decides them.
    fn low_given(&mut self, id: ValueId, bits: u16, given: Given, depth: u32) -> Option<u128> {
        if !self.step(depth) || self.bits(id) < bits {
            return None;
        }
        if id == given.value && bits <= given.bits {
            return Some(given.target & mask(bits));
        }
        match self.function.value(id).op {
            Op::Const(constant) => Some(constant.get() & mask(bits)),
            Op::Extract { lo: 0, v } => self.low_given(v, bits, given, depth + 1),
            Op::Ext { signed, v } => {
                let from = self.bits(v);
                let low = self.low_given(v, from.min(bits), given, depth + 1)?;
                Some(extended(low, from.min(bits), signed, bits))
            }
            Op::Bin(
                op @ (BinaryOp::Add
                | BinaryOp::Subtract
                | BinaryOp::And
                | BinaryOp::Or
                | BinaryOp::Xor),
                a,
                b,
            ) => {
                let a = self.low_given(a, bits, given, depth + 1)?;
                let b = self.low_given(b, bits, given, depth + 1)?;
                let value = match op {
                    BinaryOp::Add => a.wrapping_add(b),
                    BinaryOp::Subtract => a.wrapping_sub(b),
                    BinaryOp::And => a & b,
                    BinaryOp::Or => a | b,
                    _ => a ^ b,
                };
                Some(value & mask(bits))
            }
            _ => None,
        }
    }

    /// A number the low `bits` bits of `id` are never above.
    fn most(&mut self, id: ValueId, bits: u16, depth: u32) -> u128 {
        let own = self.bits(id);
        let widest = mask(bits.min(own));
        if !self.step(depth) {
            return widest;
        }
        match self.function.value(id).op {
            Op::Const(constant) => constant.get() & widest,
            Op::Ext { signed: false, v } => self.most(v, self.bits(v).min(bits), depth + 1),
            Op::Extract { lo: 0, v } => self.most(v, bits.min(own), depth + 1),
            Op::Bin(BinaryOp::And, a, b) => {
                self.most(a, bits, depth + 1)
                    .min(self.most(b, bits, depth + 1))
            }
            // The whole value is shifted, so only its own width has a bound.
            Op::Bin(BinaryOp::ShiftRight, a, b) if bits == own => match self.constant(b) {
                Some(count) if count < u128::from(bits) => self.most(a, bits, depth + 1) >> count,
                _ => widest,
            },
            _ => widest,
        }
    }
}
