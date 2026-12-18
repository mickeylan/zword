//! Returns through something other than the caller's return address.
//!
//! AArch64 `RET Xn` and the ARM32 return forms (`BX LR`, `POP {..., PC}`,
//! `MOV PC, LR`) branch to the value of a register or stack slot. They
//! return to the caller only while that value is the link the caller
//! passed: the entry value of X30 or LR, or what a frame slot holding it
//! reloads. `mov x30, x1; ret`, `ret x1` and `push {r1}; pop {pc}` are
//! indirect jumps to a value of the function's own choosing, and the
//! caller's code after the call may never run.
//!
//! The return-targets layer (`PassSet::RETURN_TARGETS`, semantic profile
//! bit 87) makes such an exit the indirect jump it is, with an unresolved
//! continuation: `__jump_indirect(target);` and status partial. Only a
//! target that provably is not the caller's link is changed:
//!
//! - a constant, or the entry value of another register;
//! - a value computed from those alone, or the entry link plus or minus a
//!   constant;
//! - a load of a place the function stored one of those to, with no call
//!   between the store and the load;
//! - a load through a register other than the stack and frame pointers
//!   from a place the function did not store to, with no call before the
//!   load (the saved context of a `longjmp` or a task switch).
//!
//! A call's result and memory after a call are not judged. The machine
//! outliner moves prologues and epilogues into callees that share the
//! frame: one stores the signed link, another reloads it and hands it
//! back in X30. On a 13,905-function Mach-O arm64 image, judging a call's
//! result as "not the link" turned 342 ordinary returns into jumps.
//!
//! A value joined from several paths is judged only when every path gives
//! the same answer. Go's arm64 stack check re-enters the function after
//! `runtime.morestack` with the link that call wrote, so the link a Go
//! prologue saves is a join of the entry link and a constant: it stays a
//! return.
//!
//! Every other target keeps the return: the entry link itself, a load
//! from the frame whose store is not found (a fragment, a variable frame)
//! or was of the entry link, an authenticated or stripped pointer
//! (FEAT_PAuth) of such a value, and anything the walk cannot follow.
//!
//! Not covered: the SSA form keeps X30 and LR across a call, as it keeps
//! every register a callee preserves, although `BL` writes the link; only
//! a Go arm64 call writes its return address there, and that constant is
//! left unjudged so both conventions read alike. A
//! `ret` after a call that neither saved nor restored the link (`bl f;
//! ret`) therefore still has the entry link as its target here and stays a
//! return. Telling it from a link restored through another register
//! (`mov x20, x30; bl f; mov x30, x20; ret`) needs the last writer of the
//! link on each path, which this pass does not compute.

use super::hir::{
    Function, IntrinsicDef, Issue, IssueKind, MAX_ISSUES, Op, Status, Terminator, ValueId, VarId,
};
use super::origin::InsnIx;
use crate::ir::{CallConvention, Effect, Location, Value as IrValue};
use crate::ssa::Variable;

/// Most values one target's judgement reads.
const BUDGET: u32 = 512;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// The caller's link, or a reload of it.
    Link,
    /// Provably something else.
    Other,
    Unknown,
}

/// The base of an address and the byte offset from it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Base {
    Entry(VarId),
    Slot(super::hir::SlotId),
    Absolute,
}

struct Walk<'a> {
    function: &'a Function,
    link: Option<VarId>,
    /// The stack pointer and the frame pointers: a load through one reads
    /// the function's frame, or its caller's.
    frame: Vec<VarId>,
    /// The return addresses of the function's own calls: the link a call
    /// wrote is not judged (see the module documentation).
    call_links: &'a [u64],
    budget: u32,
    path: Vec<ValueId>,
}

fn register(function: &Function, root: &str) -> Option<VarId> {
    function
        .vars
        .iter()
        .position(|var| matches!(&var.variable, Variable::Register { root: name } if name == root))
        .map(|index| index as VarId)
}

/// The link register, and the stack and frame pointers, of the two ARM
/// conventions whose return is a branch to a register.
fn roles(convention: CallConvention) -> Option<(&'static str, &'static [&'static str])> {
    match convention {
        CallConvention::Aapcs64 | CallConvention::GoInternalArm64 => Some(("x30", &["sp", "x29"])),
        CallConvention::Aapcs32 | CallConvention::Aapcs32Vfp => {
            Some(("arm_r14", &["arm_r13", "arm_r7", "arm_r11"]))
        }
        _ => None,
    }
}

impl Walk<'_> {
    fn place(&self, mut id: ValueId) -> Option<(Base, i128)> {
        let mut offset = 0i128;
        for _ in 0..16 {
            let value = self.function.values.get(id as usize)?;
            let bits = u32::from(value.bits.clamp(1, 64));
            let signed = |constant: u128| {
                let shift = 128 - bits;
                ((constant << shift) as i128) >> shift
            };
            match &value.op {
                Op::LiveIn(var) => return Some((Base::Entry(*var), offset)),
                Op::SlotAddr(slot) => return Some((Base::Slot(*slot), offset)),
                Op::Const(constant) => {
                    return Some((Base::Absolute, offset + signed(constant.get())));
                }
                Op::Bin(op @ (crate::ir::BinaryOp::Add | crate::ir::BinaryOp::Subtract), a, b) => {
                    let Op::Const(constant) = &self.function.value(*b).op else {
                        return None;
                    };
                    let delta = signed(constant.get());
                    offset += if *op == crate::ir::BinaryOp::Add {
                        delta
                    } else {
                        -delta
                    };
                    id = *a;
                }
                _ => return None,
            }
        }
        None
    }

    /// The value the function stored at the place a load reads, following
    /// the memory states back from the load: `Err` with whether the walk
    /// reached the function's entry without finding one.
    fn stored(&mut self, mut memory: ValueId, place: (Base, i128)) -> Result<ValueId, bool> {
        loop {
            if self.budget == 0 {
                return Err(false);
            }
            self.budget -= 1;
            match &self.function.value(memory).op {
                Op::Store { mem_in, addr, v } => {
                    if self.place(*addr) == Some(place) {
                        return Ok(*v);
                    }
                    memory = *mem_in;
                }
                Op::LiveIn(_) => return Err(true),
                // A call ends the walk: an outlined prologue is a callee
                // that stores the link in this frame.
                _ => return Err(false),
            }
        }
    }

    /// The pointer an authentication, signing or stripping reads.
    fn pac_pointer(&self, id: ValueId) -> Option<ValueId> {
        let of = match self.function.value(id).op {
            Op::Result { of, .. } => of,
            _ => id,
        };
        let Op::Intrinsic { name, args } = &self.function.value(of).op else {
            return None;
        };
        let IntrinsicDef::Effect { effect, reads, .. } =
            self.function.intrinsics.get(*name as usize)?
        else {
            return None;
        };
        let Effect::Aarch64PointerAuth { pointer, .. } = effect.as_ref() else {
            return None;
        };
        let IrValue::Read { location } = pointer else {
            return None;
        };
        let Location::Register { slice } = location.as_ref() else {
            return None;
        };
        let position = reads
            .iter()
            .position(|&var| self.function.var_is(var, &slice.root))?;
        args.get(position).copied()
    }

    fn judge(&mut self, id: ValueId) -> Verdict {
        if self.budget == 0 || self.path.contains(&id) {
            return Verdict::Unknown;
        }
        self.budget -= 1;
        self.path.push(id);
        let verdict = self.judge_op(id);
        self.path.pop();
        verdict
    }

    fn judge_op(&mut self, id: ValueId) -> Verdict {
        let function = self.function;
        let Some(value) = function.values.get(id as usize) else {
            return Verdict::Unknown;
        };
        match &value.op {
            Op::LiveIn(var) if Some(*var) == self.link => Verdict::Link,
            Op::LiveIn(var) => match function
                .vars
                .get(usize::from(*var))
                .map(|var| &var.variable)
            {
                Some(Variable::Register { .. }) => Verdict::Other,
                _ => Verdict::Unknown,
            },
            Op::Const(constant)
                if u64::try_from(constant.get())
                    .is_ok_and(|address| self.call_links.contains(&address)) =>
            {
                Verdict::Unknown
            }
            Op::Const(_) => Verdict::Other,
            // What a call hands back is not judged: an outlined epilogue
            // reloads the saved link and returns it in X30.
            Op::CallResult { .. } | Op::Unknown { .. } => Verdict::Unknown,
            // A join is judged only when every path agrees: one path with
            // the caller's link leaves the exit a return on that path.
            Op::Phi { inputs, .. } => {
                let mut verdict = None;
                for &(_, input) in inputs.iter() {
                    let input = self.judge(input);
                    if input == Verdict::Unknown || verdict.is_some_and(|known| known != input) {
                        return Verdict::Unknown;
                    }
                    verdict = Some(input);
                }
                verdict.unwrap_or(Verdict::Unknown)
            }
            Op::Load { mem, addr } => {
                let Some(place) = self.place(*addr) else {
                    return Verdict::Unknown;
                };
                match self.stored(*mem, place) {
                    Ok(stored) => self.judge(stored),
                    // Nothing the function stored: its caller's frame, or
                    // memory some other code filled in.
                    Err(true) => match place.0 {
                        Base::Entry(var) if self.frame.contains(&var) => Verdict::Unknown,
                        Base::Slot(_) => Verdict::Unknown,
                        Base::Entry(var)
                            if matches!(
                                function.vars.get(usize::from(var)).map(|var| &var.variable),
                                Some(Variable::Register { .. })
                            ) =>
                        {
                            Verdict::Other
                        }
                        _ => Verdict::Unknown,
                    },
                    Err(false) => Verdict::Unknown,
                }
            }
            Op::Intrinsic { .. } | Op::Result { .. } => match self.pac_pointer(id) {
                Some(pointer) => self.judge(pointer),
                None => Verdict::Unknown,
            },
            // The link moved by a constant is another address.
            Op::Bin(crate::ir::BinaryOp::Add | crate::ir::BinaryOp::Subtract, a, b)
                if matches!(&function.value(*b).op, Op::Const(c) if c.get() != 0)
                    && self.judge(*a) == Verdict::Link =>
            {
                Verdict::Other
            }
            Op::Bin(..) | Op::Not(_) | Op::Neg(_) | Op::Ext { .. } | Op::Extract { .. } => {
                // A computation of constants and other registers' entry
                // values alone is not the link.
                let mut operands = Vec::new();
                value.op.for_each_operand(|operand| operands.push(operand));
                if !operands.is_empty()
                    && operands
                        .into_iter()
                        .all(|operand| self.judge(operand) == Verdict::Other)
                {
                    Verdict::Other
                } else {
                    Verdict::Unknown
                }
            }
            _ => Verdict::Unknown,
        }
    }
}

/// Turn each return of `function` whose target provably is not the
/// caller's link into an indirect jump with an unresolved continuation
/// (see the module documentation). Returns how many were changed.
pub(crate) fn run(function: &mut Function, convention: CallConvention) -> usize {
    let Some((link, frame)) = roles(convention) else {
        return 0;
    };
    let link = register(function, link);
    let frame: Vec<VarId> = frame
        .iter()
        .filter_map(|root| register(function, root))
        .collect();
    let call_links: Vec<u64> = function
        .values
        .iter()
        .filter_map(|value| match &value.op {
            Op::Call(site) => site.link_address,
            _ => None,
        })
        .collect();
    let mut changed = Vec::new();
    for (index, block) in function.blocks.iter().enumerate() {
        let Terminator::Return {
            target: Some(target),
            ..
        } = block.term
        else {
            continue;
        };
        let mut walk = Walk {
            function,
            link,
            frame: frame.clone(),
            call_links: &call_links,
            budget: BUDGET,
            path: Vec::new(),
        };
        if walk.judge(target) == Verdict::Other {
            changed.push(index);
        }
    }
    for &index in &changed {
        let block = &mut function.blocks[index];
        let Terminator::Return {
            values,
            target: Some(target),
            ..
        } = std::mem::replace(&mut block.term, Terminator::NoReturn)
        else {
            unreachable!("the block was a register return");
        };
        block.term = Terminator::IndirectJump {
            target,
            targets: Vec::new(),
            values,
        };
        let address = (block.first_insn + block.insn_count)
            .checked_sub(1)
            .and_then(|last: InsnIx| function.insns.get(last as usize))
            .map(|insn| insn.address);
        let issue = Issue {
            kind: IssueKind::UnresolvedContinuation,
            address,
        };
        if !function.issues.contains(&issue) {
            if function.issues.len() < MAX_ISSUES {
                function.issues.push(issue);
            } else {
                function.omitted_issues += 1;
            }
        }
    }
    if !changed.is_empty() {
        function
            .issues
            .sort_by_key(|issue| (issue.kind, issue.address));
        if function.status == Status::Complete {
            function.status = Status::Partial;
        }
    }
    changed.len()
}
