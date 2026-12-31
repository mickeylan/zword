//! Dispatch tables that 16-bit DOS code reads with a `jmp word ptr cs:[reg]`.
//!
//! The TSR handler `TFDED.COM` registers for INT 62h dispatches on a byte it
//! reads from its caller's memory:
//!
//! ```text
//! 0x160  32 e4        xor ah,ah          ; the byte becomes 0..=255
//! 0x167  03 c0        add ax,ax          ; two bytes per entry
//! 0x169  05 c8 06     add ax,6C8h        ; table base
//! 0x16c  8b d8        mov bx,ax
//! 0x16e  2e ff 27     jmp word ptr cs:[bx]
//! ```
//!
//! Recovering the targets needs the *value* of `bx` at the jump, not a guard:
//! there is no compare, and the selector comes from data. What can be proved
//! is a set of possible values, by interpreting the dispatch's basic block
//! forward. Every 16-bit register starts unconstrained (`0..=0xFFFF`), and
//! the few instructions below narrow or widen that set exactly. The set is
//! kept as an interval with a step (`lo..=hi`, every `step`), which makes
//! `and` with a mask, `shr`, `shl`, `add reg,imm`, `add reg,reg`,
//! `mov reg,reg`, `xor ah,ah`, `lodsb`, `lodsw` and loads tractable. Any other
//! write to a tracked register widens it back to `0..=0xFFFF`, which can only
//! lose precision, never invent a target.
//!
//! The rows of the table are then read from the image at those addresses.
//! Only rows whose word is an executable address become targets, and the scan
//! stops at the first unmapped target. This does NOT establish that later
//! rows are data or unreachable; those possibilities remain unresolved. Both limits
//! are reported as [`ENCODING_OPEN`]: the evidence then says the listed rows
//! are not proven to be every row the selector can take, and the function
//! stays partial instead of claiming a complete switch. A selector whose
//! proven range is exactly the listed rows (the masked form at `0x340`) yields
//! a bounded selector, but still remains conditional: runtime table-memory
//! stability and callback CS state are not proved. It therefore uses OPEN too.
//!
//! Scope of [`infer`]: `dos-com` only, conditional on CS retaining the COM
//! load segment. Under that assumption a CS-relative word maps directly into
//! the image. Explicit CS-changing transfers are refused. An MZ image's
//! functions are reached with CS set by the loader to the segment of their
//! code block, so an MZ table is handled separately by [`infer_guarded`],
//! which requires an unsigned guard to bound the selector before trusting
//! the table bytes.

use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess,
    OpKind, Register,
};

use crate::analysis::FunctionGraph;
use crate::image::Image;
use crate::jump_table::{Dispatch, JumpTableEntry, JumpTableEvidence};

/// Conditional static-image targets in the mapped COM segment. Runtime memory
/// stability, callback CS and exhaustive target coverage remain unproved.
pub(crate) const ENCODING_OPEN: &str = "x86_16_cs_word_offsets_open";

/// Guarded CS word-offset dispatch in a 16-bit DOS MZ code segment.
///
/// The dispatch block is entered only through the in-range arm of an
/// unsigned comparison that bounds the selector to `0..=high`, and every row
/// of the table is a word that, added to the code segment's base, maps to an
/// executable address in that segment's 64 KiB real-mode window (which can
/// include a following declared segment loaded at the next linear addresses).
/// `switch::recover_one` re-proves the
/// bound from the HIR guard and checks, for each selector value, that the
/// target expression over the recorded bytes is the row's destination. The
/// loader fixes CS to the segment of the code block, recorded as
/// `target_base`, the same base the graph's addresses are linearized at;
/// there is no open-selector caveat because the guard proves the range.
pub(crate) const ENCODING_GUARDED: &str = "x86_16_mz_cs_word_offsets_guarded";

/// Upper bound on rows read from one table. A 16-bit selector can span 65536
/// addresses; a table of that size is data, not a dispatch.
const MAX_ROWS: u32 = 256;

/// Whether `evidence` was recovered by a selector whose range is not proven.
pub(crate) fn open_selector(evidence: &JumpTableEvidence) -> bool {
    evidence.encoding == ENCODING_OPEN
}

/// A set of 16-bit values `{lo, lo + step, ..., hi}`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Span {
    lo: u16,
    hi: u16,
    step: u16,
}

impl Span {
    const FULL: Span = Span {
        lo: 0,
        hi: 0xFFFF,
        step: 1,
    };

    fn only(value: u16) -> Span {
        Span {
            lo: value,
            hi: value,
            step: 1,
        }
    }

    fn add(self, value: u16) -> Option<Span> {
        let lo = u32::from(self.lo) + u32::from(value);
        let hi = u32::from(self.hi) + u32::from(value);
        (hi <= u32::from(u16::MAX)).then_some(Span {
            lo: lo as u16,
            hi: hi as u16,
            step: self.step,
        })
    }

    fn double(self) -> Option<Span> {
        let lo = u32::from(self.lo) * 2;
        let hi = u32::from(self.hi) * 2;
        (hi <= u32::from(u16::MAX) && self.step <= 0x7FFF).then_some(Span {
            lo: lo as u16,
            hi: hi as u16,
            step: self.step * 2,
        })
    }

    fn shift_right(self, bits: u32) -> Span {
        if bits >= 16 {
            return Span::only(0);
        }
        Span {
            lo: self.lo >> bits,
            hi: self.hi >> bits,
            // Shifting collapses a strided set; keep the interval.
            step: 1,
        }
    }

    /// `value & mask`. Every result is at most `mask`, and every bit below the
    /// lowest set bit of `mask` is cleared, so the results are multiples of
    /// `1 << trailing_zeros(mask)`.
    fn mask(self, mask: u16) -> Span {
        if mask == u16::MAX {
            return self;
        }
        let step = if mask == 0 {
            1
        } else {
            1u16 << mask.trailing_zeros().min(15)
        };
        Span {
            lo: 0,
            hi: self.hi.min(mask),
            step,
        }
    }

    /// The values also satisfying an unsigned `<= high` guard. A strided set
    /// is left to the conservative path, which loses the inference rather
    /// than intersecting the stride wrongly.
    fn bounded_to(self, high: u16) -> Option<Span> {
        if self.step != 1 || self.lo > self.hi || self.lo > high {
            return None;
        }
        Some(Span {
            lo: self.lo,
            hi: self.hi.min(high),
            step: 1,
        })
    }

    /// The row count of this span, when it is small enough to enumerate.
    fn rows(self) -> Option<u32> {
        if self.step == 0 || self.lo > self.hi {
            return None;
        }
        let count = (u32::from(self.hi) - u32::from(self.lo)) / u32::from(self.step) + 1;
        (count <= MAX_ROWS).then_some(count)
    }
}

#[derive(Clone, Copy)]
enum Half {
    Low,
    High,
}

/// The 16-bit register a (possibly 8-bit) operand names, and which half of it.
fn register_operand(register: Register) -> Option<(Register, Option<Half>)> {
    use Register as R;
    Some(match register {
        R::AX => (R::AX, None),
        R::CX => (R::CX, None),
        R::DX => (R::DX, None),
        R::BX => (R::BX, None),
        R::SP => (R::SP, None),
        R::BP => (R::BP, None),
        R::SI => (R::SI, None),
        R::DI => (R::DI, None),
        R::AL => (R::AX, Some(Half::Low)),
        R::AH => (R::AX, Some(Half::High)),
        R::CL => (R::CX, Some(Half::Low)),
        R::CH => (R::CX, Some(Half::High)),
        R::DL => (R::DX, Some(Half::Low)),
        R::DH => (R::DX, Some(Half::High)),
        R::BL => (R::BX, Some(Half::Low)),
        R::BH => (R::BX, Some(Half::High)),
        _ => return None,
    })
}

fn register_slot(register: Register) -> Option<usize> {
    use Register as R;
    Some(match register {
        R::AX => 0,
        R::CX => 1,
        R::DX => 2,
        R::BX => 3,
        R::SP => 4,
        R::BP => 5,
        R::SI => 6,
        R::DI => 7,
        _ => return None,
    })
}

/// The value of the 16-bit register after reading `span`, given that only
/// `half` of it was written with `value`.
fn write_half(span: Span, half: Half, value: Span) -> Span {
    match half {
        // Writing AL keeps AH. When AH is zero the whole register is the
        // written byte; when it is not, the high byte is unknown.
        Half::Low if span.hi <= 0xFF => value,
        Half::Low => Span::FULL,
        // Writing AH keeps AL. The byte forms handled here (`xor ah,ah`,
        // `mov ah,0`) are only trusted once AH is proved zero, and then the
        // low half is unchanged.
        Half::High if value == Span::only(0) && span.hi <= 0xFF => span,
        Half::High if value == Span::only(0) => Span { lo: 0, hi: 0xFF, step: 1 },
        Half::High => Span::FULL,
    }
}

struct State {
    spans: [Span; 8],
    /// Registers with the same id are known to hold the same value. A guard
    /// can bound one of them and leave the others bounded too.
    ids: [u64; 8],
    next_id: u64,
}

impl State {
    fn new() -> State {
        State {
            spans: [Span::FULL; 8],
            ids: [0, 1, 2, 3, 4, 5, 6, 7],
            next_id: 8,
        }
    }

    fn get(&self, register: Register) -> Option<Span> {
        register_slot(register).map(|slot| self.spans[slot])
    }

    fn fresh_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn overwrite_slot(&mut self, slot: usize, span: Span) {
        self.spans[slot] = span;
        self.ids[slot] = self.fresh_id();
    }

    /// Writes a new value to `register`.
    fn set(&mut self, register: Register, span: Span) {
        if let Some(slot) = register_slot(register) {
            self.overwrite_slot(slot, span);
        }
    }

    /// Copies the source value to the destination, keeping the two equal.
    fn copy(&mut self, destination: Register, source: Register) {
        if let (Some(destination), Some(source)) =
            (register_slot(destination), register_slot(source))
        {
            self.spans[destination] = self.spans[source];
            self.ids[destination] = self.ids[source];
        }
    }

    fn equal(&self, left: Register, right: Register) -> bool {
        match (register_slot(left), register_slot(right)) {
            (Some(left), Some(right)) => self.ids[left] == self.ids[right],
            _ => false,
        }
    }

    /// Narrows `register` and every register known to hold the same value.
    fn bound(&mut self, register: Register, span: Span) {
        if let Some(slot) = register_slot(register) {
            let id = self.ids[slot];
            for index in 0..self.spans.len() {
                if self.ids[index] == id {
                    self.spans[index] = span;
                }
            }
        }
    }
}

fn immediate(instruction: &Instruction) -> Option<u16> {
    match instruction.op1_kind() {
        OpKind::Immediate8 => Some(u16::from(instruction.immediate8())),
        OpKind::Immediate16 => Some(instruction.immediate16()),
        OpKind::Immediate8to16 => Some(instruction.immediate8to16() as u16),
        _ => None,
    }
}

/// Whether `span` fits in a byte, so an 8-bit operation on its low half is the
/// same as the operation on the whole register (AH is proved zero).
fn byte_sized(span: Span) -> bool {
    span.hi <= 0xFF && span.lo <= span.hi
}

fn narrow(
    state: &mut State,
    register: Register,
    half: Option<Half>,
    next: Option<Span>,
    handled: &mut [bool; 8],
) {
    let Some((register, _)) = register_operand(register) else {
        return;
    };
    let Some(slot) = register_slot(register) else {
        return;
    };
    let current = state.spans[slot];
    let value = match (half, next) {
        (None, Some(span)) => span,
        (None, None) => Span::FULL,
        (Some(half), Some(span)) => write_half(current, half, span),
        (Some(_), None) => Span::FULL,
    };
    state.overwrite_slot(slot, value);
    handled[slot] = true;
}

/// Applies one instruction of the dispatch's block to `state`.
///
/// Recognized forms narrow a span; every other write to a tracked register
/// widens it, so an unrecognized instruction can only make the recovered row
/// set larger, never fabricate one.
fn apply(instruction: &Instruction, state: &mut State, info: &mut InstructionInfoFactory) {
    if matches!(instruction.flow_control(), FlowControl::Call | FlowControl::IndirectCall
        | FlowControl::Interrupt | FlowControl::Exception | FlowControl::XbeginXabortXend) {
        *state = State::new();
        return;
    }
    let mnemonic = instruction.mnemonic();
    let op0 = instruction.op0_kind();
    let mut handled = [false; 8];

    match mnemonic {
        Mnemonic::Mov if op0 == OpKind::Register => {
            match instruction.op1_kind() {
                OpKind::Register => {
                    let dst = instruction.op0_register();
                    let src = instruction.op1_register();
                    match (register_operand(dst), register_operand(src)) {
                        (Some((dst16, None)), Some((src16, None))) => {
                            state.copy(dst16, src16);
                            if let Some(slot) = register_slot(dst16) {
                                handled[slot] = true;
                            }
                        }
                        (Some((_, Some(half))), Some((_, Some(_)))) => {
                            // `mov al,ah` and friends: the halves differ.
                            narrow(state, dst, Some(half), None, &mut handled);
                        }
                        _ => {}
                    }
                }
                OpKind::Immediate8 | OpKind::Immediate16 | OpKind::Immediate8to16 => {
                    if let Some(value) = immediate(instruction)
                        && let Some((dst16, half)) = register_operand(instruction.op0_register())
                    {
                        narrow(state, dst16, half, Some(Span::only(value)), &mut handled);
                    }
                }
                _ => {}
            }
        }
        Mnemonic::Add if op0 == OpKind::Register => {
            let register = instruction.op0_register();
            if instruction.op1_kind() == OpKind::Register
                && instruction.op1_register() == register
            {
                narrow(
                    state,
                    register,
                    None,
                    state.get(register).and_then(Span::double),
                    &mut handled,
                );
            } else if instruction.op1_kind() == OpKind::Register
                && let (Some((destination, None)), Some((source, None))) = (
                    register_operand(register),
                    register_operand(instruction.op1_register()),
                )
                && state.equal(destination, source)
            {
                narrow(
                    state,
                    register,
                    None,
                    state.get(register).and_then(Span::double),
                    &mut handled,
                );
            } else if let Some(value) = immediate(instruction) {
                narrow(
                    state,
                    register,
                    None,
                    state.get(register).and_then(|span| span.add(value)),
                    &mut handled,
                );
            }
        }
        Mnemonic::Shl | Mnemonic::Sal if op0 == OpKind::Register => {
            if immediate(instruction) == Some(1) {
                let register = instruction.op0_register();
                let half = register_operand(register).and_then(|(_, half)| half);
                let byte = state.get(register).is_some_and(byte_sized);
                if half.is_none() || byte {
                    narrow(
                        state,
                        register,
                        half,
                        state.get(register).and_then(Span::double),
                        &mut handled,
                    );
                }
            }
        }
        Mnemonic::Shr if op0 == OpKind::Register => {
            let register = instruction.op0_register();
            let half = register_operand(register).and_then(|(_, half)| half);
            let root = register_operand(register).map(|(root, _)| root).unwrap_or(register);
            let byte = matches!(half, Some(Half::Low)) && state.get(root).is_some_and(byte_sized);
            if let Some(bits) = immediate(instruction).map(|value| u32::from(value & 31))
                && (half.is_none() || byte)
            {
                narrow(
                    state,
                    register,
                    half,
                    state.get(root).map(|span| span.shift_right(bits)),
                    &mut handled,
                );
            }
        }
        Mnemonic::And if op0 == OpKind::Register => {
            let register = instruction.op0_register();
            let half = register_operand(register).and_then(|(_, half)| half);
            let root = register_operand(register).map(|(root, _)| root).unwrap_or(register);
            let byte = matches!(half, Some(Half::Low)) && state.get(root).is_some_and(byte_sized);
            if let Some(mask) = immediate(instruction)
                && (half.is_none() || byte)
            {
                narrow(
                    state,
                    register,
                    half,
                    state.get(root).map(|span| span.mask(mask)),
                    &mut handled,
                );
            }
        }
        Mnemonic::Xor | Mnemonic::Sub
            if op0 == OpKind::Register
                && instruction.op1_kind() == OpKind::Register
                && instruction.op0_register() == instruction.op1_register() =>
        {
            let register = instruction.op0_register();
            let (register16, half) = register_operand(register).unwrap_or((register, None));
            narrow(
                state,
                register16,
                half,
                Some(Span::only(0)),
                &mut handled,
            );
        }
        Mnemonic::Lodsb => {
            let ax = state.get(Register::AX).unwrap_or(Span::FULL);
            state.set(
                Register::AX,
                if byte_sized(ax) {
                    Span {
                        lo: 0,
                        hi: 0xFF,
                        step: 1,
                    }
                } else {
                    Span::FULL
                },
            );
            if let Some(slot) = register_slot(Register::AX) {
                handled[slot] = true;
            }
        }
        Mnemonic::Lodsw => {
            // The word comes from caller memory and replaces all of AX.
            state.set(Register::AX, Span::FULL);
            if let Some(slot) = register_slot(Register::AX) {
                handled[slot] = true;
            }
        }
        Mnemonic::In if op0 == OpKind::Register => {
            let register = instruction.op0_register();
            let half = register_operand(register).and_then(|(_, half)| half);
            narrow(
                state,
                register,
                half,
                Some(if half.is_some() {
                    Span { lo: 0, hi: 0xFF, step: 1 }
                } else { Span::FULL }),
                &mut handled,
            );
        }
        Mnemonic::Xchg if op0 == OpKind::Register
            && instruction.op1_kind() == OpKind::Register =>
        {
            if let (Some((left, None)), Some((right, None))) = (
                register_operand(instruction.op0_register()),
                register_operand(instruction.op1_register()),
            ) && let (Some(left_slot), Some(right_slot)) =
                (register_slot(left), register_slot(right))
            {
                state.spans.swap(left_slot, right_slot);
                state.ids.swap(left_slot, right_slot);
                handled[left_slot] = true;
                handled[right_slot] = true;
            }
        }
        _ => {}
    }

    // Deny everything not recognized above: each written register widens.
    for used in info.info(instruction).used_registers() {
        if !matches!(
            used.access(),
            OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
        ) {
            continue;
        }
        // iced names the full written root for wide operands. Their low
        // 16 bits are clobbered too, even though wide arithmetic is not modeled.
        let written = match used.register() {
            Register::EAX | Register::RAX => Register::AX,
            Register::EBX | Register::RBX => Register::BX,
            Register::ECX | Register::RCX => Register::CX,
            Register::EDX | Register::RDX => Register::DX,
            Register::ESP | Register::RSP => Register::SP,
            Register::EBP | Register::RBP => Register::BP,
            Register::ESI | Register::RSI => Register::SI,
            Register::EDI | Register::RDI => Register::DI,
            other => other,
        };
        let Some((register, _)) = register_operand(written) else {
            continue;
        };
        let Some(slot) = register_slot(register) else {
            continue;
        };
        if !handled[slot] {
            state.overwrite_slot(slot, Span::FULL);
        }
    }
}

/// The register a `jmp word ptr cs:[reg]` reads, when the jump has exactly
/// that shape: CS override, base register only, no index and no displacement.
fn jump_pointer(instruction: &Instruction) -> Option<Register> {
    if instruction.code() != iced_x86::Code::Jmp_rm16
        || instruction.flow_control() != FlowControl::IndirectBranch
        || instruction.op0_kind() != OpKind::Memory
        || instruction.memory_segment() != Register::CS
        || instruction.memory_index() != Register::None
        || instruction.memory_displ_size() != 0
        || instruction.memory_displacement64() != 0
    {
        return None;
    }
    let (register, None) = register_operand(instruction.memory_base())? else {
        return None;
    };
    register_slot(register).map(|_| register)
}

/// The register and displacement of a `jmp word ptr cs:[reg+disp]` that reads
/// a 16-bit word from the code segment: CS override, base register only, no
/// index, and at most a 16-bit displacement.
fn jump_pointer_displaced(instruction: &Instruction) -> Option<(Register, u16)> {
    if instruction.code() != iced_x86::Code::Jmp_rm16
        || instruction.flow_control() != FlowControl::IndirectBranch
        || instruction.op0_kind() != OpKind::Memory
        || instruction.memory_segment() != Register::CS
        || instruction.memory_index() != Register::None
        || instruction.memory_displ_size() > 2
    {
        return None;
    }
    let (register, None) = register_operand(instruction.memory_base())? else {
        return None;
    };
    register_slot(register)?;
    Some((register, instruction.memory_displacement64() as u16))
}

/// The unsigned bound an instruction compares a 16-bit register against.
fn compare_bound(instruction: &Instruction) -> Option<(Register, u16)> {
    if instruction.mnemonic() != Mnemonic::Cmp || instruction.op0_kind() != OpKind::Register {
        return None;
    }
    let (register, None) = register_operand(instruction.op0_register())? else {
        return None;
    };
    register_slot(register)?;
    Some((register, immediate(instruction)?))
}

/// The guard of a dispatch block: the block's last instruction is a
/// conditional branch on an unsigned comparison, its other arm is the
/// default, and the dispatch arm admits exactly `0..=high`.
struct Guard {
    compare_address: u64,
    branch_address: u64,
    bounded: Register,
    high: u16,
    default_address: u64,
}

/// The linear address a 16-bit conditional branch jumps to, from inside the
/// segment starting at `segment_base`. The offset wraps in the segment, so
/// iced's own target (computed from a truncated 16-bit IP) is not used.
fn branch_target_offset(
    address: u64,
    size: u32,
    bytes: &[u8],
    segment_base: u64,
) -> Option<u64> {
    let size_usize = size as usize;
    if bytes.len() < size_usize {
        return None;
    }
    let relative = match bytes {
        [0x70..=0x7f, relative, ..] if size_usize == 2 => i64::from(*relative as i8),
        [0x0f, 0x80..=0x8f, low, high, ..] if size_usize == 4 => {
            i64::from(i16::from_le_bytes([*low, *high]))
        }
        _ => return None,
    };
    let offset = address.checked_sub(segment_base)?;
    if offset > 0xffff {
        return None;
    }
    let next = (offset as i64 + i64::from(size)) & 0xffff;
    let target = ((next + relative) & 0xffff) as u64;
    segment_base.checked_add(target)
}

fn branch_target(
    branch: &crate::analysis::InstructionRecord,
    instruction: &Instruction,
    segment_base: u64,
) -> Option<u64> {
    if instruction.flow_control() != FlowControl::ConditionalBranch {
        return None;
    }
    branch_target_offset(
        branch.address,
        branch.size,
        branch.bytes.as_slice(),
        segment_base,
    )
}

fn guard_of(
    block: &crate::analysis::Block,
    dispatch: u64,
    segment_base: u64,
) -> Option<Guard> {
    let branch = block.instructions.last()?;
    let branch_instruction = decode(branch)?;
    if branch_instruction.flow_control() != FlowControl::ConditionalBranch {
        return None;
    }
    let taken = branch_target(branch, &branch_instruction, segment_base)?;
    let fallthrough = branch.address.checked_add(u64::from(branch.size))?;
    if fallthrough >= segment_base.checked_add(0x10000)? {
        return None;
    }
    // Whether the dispatch is reached when the branch condition holds.
    let when = if taken == dispatch && fallthrough != dispatch {
        true
    } else if fallthrough == dispatch && taken != dispatch {
        false
    } else {
        return None;
    };
    let compare = block.instructions.len().checked_sub(2)?;
    let compare = block.instructions.get(compare)?;
    let (bounded, constant) = compare_bound(&decode(compare)?)?;
    let high = match (branch_instruction.mnemonic(), when) {
        (Mnemonic::Ja, false) | (Mnemonic::Jbe, true) => Some(constant),
        (Mnemonic::Jae, false) | (Mnemonic::Jb, true) => constant.checked_sub(1),
        _ => None,
    }?;
    if u32::from(high) >= MAX_ROWS {
        return None;
    }
    Some(Guard {
        compare_address: compare.address,
        branch_address: branch.address,
        bounded,
        high,
        default_address: if when { fallthrough } else { taken },
    })
}

/// The one code segment that contains `address` under the DOS loader layout.
fn containing_segment(image: &Image, address: u64) -> Option<&crate::image::Segment> {
    let mut found = None;
    for segment in &image.info.segments {
        if segment.executable
            && segment.address <= address
            && address < segment.address.checked_add(segment.memory_size)?
        {
            if found.is_some() {
                return None;
            }
            found = Some(segment);
        }
    }
    found
}

/// Whether `target` lies in the 64 KiB window of the real-mode segment at
/// `base`. A near `CS:` jump keeps its segment register and only its 16-bit
/// offset, so a target may be in another declared segment loaded at the next
/// linear addresses of the same window; it is a target of this jump whenever
/// the image maps it as executable.
fn same_segment_window(base: u64, target: u64) -> Option<u64> {
    let offset = target.checked_sub(base)?;
    (offset <= u64::from(u16::MAX)).then_some(target)
}

/// Reads a guarded MZ table whose rows are the selector values `0..=high`,
/// addressed by `cs_base + displacement + 2 * value`.
#[allow(clippy::too_many_arguments)]
fn table_guarded(
    image: &Image,
    segment: &crate::image::Segment,
    block_start: u64,
    jump: &Instruction,
    pointer: Register,
    displacement: u16,
    span: Span,
    guard: &Guard,
) -> Option<Dispatch> {
    let count = span.rows()?;
    if count != u32::from(guard.high) + 1
        || span.lo != 0
        || span.step != 2
        || u32::from(span.hi) != 2 * u32::from(guard.high)
    {
        return None;
    }
    let base = segment.address;
    let end = base.checked_add(segment.memory_size)?;
    let table_offset = u32::from(displacement) + u32::from(span.lo);
    let table_address = base.checked_add(u64::from(table_offset))?;
    if table_offset > u32::from(u16::MAX) || table_address >= end {
        return None;
    }
    let mut entries = Vec::with_capacity(count as usize);
    let mut file_offset = None;
    for index in 0..count {
        let offset = table_offset.checked_add(index.checked_mul(u32::from(span.step))?)?;
        if offset > u32::from(u16::MAX) {
            return None;
        }
        let entry_address = base.checked_add(u64::from(offset))?;
        if entry_address.checked_add(2)? > end {
            return None;
        }
        let mapped = image.read_mapped_bytes(entry_address, 2).ok()?;
        if mapped.bytes.len() < 2 {
            return None;
        }
        let word = u16::from_le_bytes([mapped.bytes[0], mapped.bytes[1]]);
        let target = base.checked_add(u64::from(word))?;
        if same_segment_window(base, target).is_none()
            || !image.is_executable_address(target)
        {
            return None;
        }
        if index == 0 {
            file_offset = Some(mapped.file_offset);
        }
        entries.push(JumpTableEntry {
            index,
            entry_address,
            file_offset: mapped.file_offset,
            bytes: format!("{:02x}{:02x}", mapped.bytes[0], mapped.bytes[1]),
            target_address: target,
        });
    }
    Some(Dispatch {
        jump_address: jump.ip(),
        protected_start: block_start,
        compare_address: guard.compare_address,
        evidence: JumpTableEvidence {
            encoding: ENCODING_GUARDED.to_owned(),
            selector: format!("{pointer:?}").to_ascii_lowercase(),
            guard_address: guard.branch_address,
            alternate_guard_address: None,
            reentry_guards: Vec::new(),
            default_address: Some(guard.default_address),
            table_address,
            table_file_offset: file_offset?,
            target_base: Some(base),
            index_remap: None,
            selector_proof: None,
            entries,
            assumptions: Vec::new(),
        },
    })
}

/// Recovers every guarded CS word-offset dispatch in a 16-bit DOS MZ
/// function graph.
///
/// Each candidate is a block ending in `jmp word ptr cs:[reg+disp]` with one
/// predecessor: a guard block whose last instruction is an unsigned compare
/// and branch, one arm of which is the dispatch. The guard block's earlier
/// instructions are interpreted from unknown entry values; the compared
/// register and every register copied into it are then bounded to
/// `0..=high` at the dispatch entry, while every other register stays
/// unknown, so a dispatch that reads an unconstrained value is refused. The
/// dispatch block's own instructions are interpreted from there, and the
/// jump register must equal two times the row (zero-based, in order), which
/// matches the word table rows to selector values.
pub(crate) fn infer_guarded(image: &Image, graph: &FunctionGraph) -> Vec<Dispatch> {
    if image.info.format != crate::dos::FORMAT
        || image.info.architecture != crate::dos::ARCHITECTURE
    {
        return Vec::new();
    }
    let mut dispatches = Vec::new();
    'blocks: for block in &graph.blocks {
        let Some(record) = block.instructions.last() else {
            continue;
        };
        let Some(jump) = decode(record) else {
            continue;
        };
        let Some((pointer, displacement)) = jump_pointer_displaced(&jump) else {
            continue;
        };
        let Some(segment) = containing_segment(image, block.start) else {
            continue;
        };
        let mut preds = graph
            .blocks
            .iter()
            .filter(|other| other.successors.contains(&block.start));
        let Some(guard_block) = preds.next() else {
            continue;
        };
        if preds.next().is_some() || guard_block.start == block.start {
            continue;
        }
        let Some(guard) = guard_of(guard_block, block.start, segment.address) else {
            continue;
        };
        let Some(compare_index) = guard_block
            .instructions
            .iter()
            .position(|record| record.address == guard.compare_address)
        else {
            continue;
        };
        let mut state = State::new();
        let mut info = InstructionInfoFactory::new();
        // The guard block's definitions reach the dispatch too: a register
        // copied into the compared one is equal to it when the guard narrows
        // it. Start from unknown entry values and keep those copies.
        for record in &guard_block.instructions[..compare_index] {
            let Some(instruction) = decode(record) else {
                continue 'blocks;
            };
            apply(&instruction, &mut state, &mut info);
        }
        let Some(bound) = state
            .get(guard.bounded)
            .and_then(|span| span.bounded_to(guard.high))
        else {
            continue;
        };
        state.bound(guard.bounded, bound);
        for record in &block.instructions[..block.instructions.len() - 1] {
            let Some(instruction) = decode(record) else {
                continue 'blocks;
            };
            apply(&instruction, &mut state, &mut info);
        }
        let Some(span) = state.get(pointer) else {
            continue;
        };
        if let Some(dispatch) = table_guarded(
            image,
            segment,
            block.start,
            &jump,
            pointer,
            displacement,
            span,
            &guard,
        ) {
            dispatches.push(dispatch);
        }
    }
    dispatches
}

fn decode(record: &crate::analysis::InstructionRecord) -> Option<Instruction> {
    let size = record.size as usize;
    let bytes = record.bytes.as_slice();
    if size == 0 || size > bytes.len() {
        return None;
    }
    let mut decoder = Decoder::with_ip(16, &bytes[..size], record.address, DecoderOptions::NONE);
    let instruction = decoder.decode();
    (!instruction.is_invalid() && instruction.len() == size).then_some(instruction)
}

/// Reads the table a dispatch block selects and returns its evidence.
fn table(
    image: &Image,
    block_start: u64,
    jump: &Instruction,
    pointer: Register,
    span: Span,
) -> Option<Dispatch> {
    let count = span.rows()?;
    let step = u64::from(span.step);
    let mut entries = Vec::new();
    let mut file_offset = None;
    let mut address = u64::from(span.lo);
    let mut open = false;
    for index in 0..count {
        let mapped = match image.read_mapped_bytes(address, 2) {
            Ok(mapped) => mapped,
            Err(_) if index == 0 => return None,
            Err(_) => {
                open = true;
                break;
            }
        };
        let word = u16::from_le_bytes([mapped.bytes[0], mapped.bytes[1]]);
        if !image.is_executable_address(u64::from(word)) {
            // Stop exploration, not a claim that later rows are unreachable.
            // COM mapping alone is not independent code/data validation.
            open = true;
            break;
        }
        if index == 0 {
            file_offset = Some(mapped.file_offset);
        }
        entries.push(JumpTableEntry {
            index,
            entry_address: address,
            file_offset: mapped.file_offset,
            bytes: format!("{:02x}{:02x}", mapped.bytes[0], mapped.bytes[1]),
            target_address: u64::from(word),
        });
        address = address.checked_add(step)?;
    }
    if entries.is_empty() {
        return None;
    }
    // A bounded selector does not prove the table memory is immutable.
    // These are static-image exploration edges only, never a closed switch.
    let encoding = ENCODING_OPEN;
    let mut assumptions = vec![
        "conditional static-image targets: table words are file values; runtime writes/aliasing may change them, and target membership in a COM executable segment is not independent code validation".to_owned(),
        "CS is assumed to retain the COM load segment; external interrupt/callback entry state is not proved by the file".to_owned(),
    ];
    if open {
        assumptions.push(format!(
            "the selector of the dispatch at 0x{:x} is not proven to stay within the {} table rows whose targets are mapped; rows past them were not followed",
            jump.ip(),
            entries.len()
        ));
    }
    Some(Dispatch {
        jump_address: jump.ip(),
        protected_start: block_start,
        compare_address: jump.ip(),
        evidence: JumpTableEvidence {
            encoding: encoding.to_owned(),
            selector: format!("{pointer:?}").to_ascii_lowercase(),
            guard_address: jump.ip(),
            alternate_guard_address: None,
            index_remap: None,
            selector_proof: None,
            reentry_guards: Vec::new(),
            default_address: None,
            table_address: u64::from(span.lo),
            table_file_offset: file_offset?,
            target_base: None,
            entries,
            assumptions,
        },
    })
}

/// Local memory-write audit, not a whole-program non-alias proof. A direct
/// CS store is compared with table offsets (including 16-bit wrapping).
/// Other segments, indexed/implicit stores, calls and interrupts remain
/// unresolved: a missing explicit CS store never establishes immutability.
#[derive(Debug, Default)]
pub(crate) struct TableWriteAudit {
    pub direct_cs_overlaps: Vec<u64>,
    pub unresolved_sites: Vec<u64>,
}

pub(crate) fn write_audit(graph: &FunctionGraph, start: u16, end: u16) -> TableWriteAudit {
    let mut audit = TableWriteAudit::default();
    let mut info = InstructionInfoFactory::new();
    for record in graph.blocks.iter().flat_map(|block| &block.instructions) {
        let Some(instruction) = decode(record) else {
            audit.unresolved_sites.push(record.address);
            continue;
        };
        if matches!(instruction.flow_control(), FlowControl::Call | FlowControl::IndirectCall
            | FlowControl::Interrupt | FlowControl::Exception) {
            audit.unresolved_sites.push(record.address);
        }
        for memory in info.info(&instruction).used_memory() {
            if !matches!(memory.access(), OpAccess::Write | OpAccess::CondWrite
                | OpAccess::ReadWrite | OpAccess::ReadCondWrite) { continue; }
            let size = memory.memory_size().size();
            if memory.segment() == Register::CS && memory.base() == Register::None
                && memory.index() == Register::None && size > 0 {
                if (0..size).any(|byte| {
                    let offset = (memory.displacement() as u16).wrapping_add(byte as u16);
                    start <= offset && offset <= end
                }) { audit.direct_cs_overlaps.push(record.address); }
            } else {
                audit.unresolved_sites.push(record.address);
            }
        }
    }
    audit.direct_cs_overlaps.sort_unstable();
    audit.direct_cs_overlaps.dedup();
    audit.unresolved_sites.sort_unstable();
    audit.unresolved_sites.dedup();
    audit
}

/// Recovers every CS word-offset dispatch in `graph`.
pub(crate) fn infer(image: &Image, graph: &FunctionGraph) -> Vec<Dispatch> {
    if image.info.format != crate::dos::com::FORMAT
        || image.info.architecture != crate::dos::ARCHITECTURE
    {
        return Vec::new();
    }
    // Refuse known CS-changing paths rather than translating their pointers
    // using the COM loader base. External callback state remains conditional.
    let mut cs_info = InstructionInfoFactory::new();
    for record in graph.blocks.iter().flat_map(|block| &block.instructions) {
        let Some(instruction) = decode(record) else { return Vec::new(); };
        if instruction.is_jmp_far() || instruction.is_call_far()
            || cs_info.info(&instruction).used_registers().iter().any(|used|
                used.register() == Register::CS && matches!(used.access(),
                    OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite)) {
            return Vec::new();
        }
    }
    let mut dispatches = Vec::new();
    'blocks: for block in &graph.blocks {
        let Some(record) = block.instructions.last() else {
            continue;
        };
        let Some(jump) = decode(record) else {
            continue;
        };
        let Some(pointer) = jump_pointer(&jump) else {
            continue;
        };
        let mut state = State::new();
        let mut info = InstructionInfoFactory::new();
        let body = &block.instructions[..block.instructions.len() - 1];
        for record in body {
            let Some(instruction) = decode(record) else {
                continue 'blocks;
            };
            apply(&instruction, &mut state, &mut info);
        }
        let Some(span) = state.get(pointer) else {
            continue;
        };
        if span.rows().is_none() {
            continue;
        }
        if let Some(mut dispatch) = table(image, block.start, &jump, pointer, span) {
            let end = span.hi.saturating_add(1);
            let audit = write_audit(graph, span.lo, end);
            dispatch.evidence.assumptions.push(format!(
                "inference-graph write audit over CS offsets {:04x}..={:04x}: direct CS overlap sites={:x?}; unresolved alias/transfer sites={} (first 8={:x?}); this is not a whole-program stability proof",
                span.lo, end, audit.direct_cs_overlaps, audit.unresolved_sites.len(),
                &audit.unresolved_sites[..audit.unresolved_sites.len().min(8)]));
            dispatches.push(dispatch);
        }
    }
    dispatches
}

/// Whether `graph` contains `dispatch` as a jump with the same table evidence.
///
/// Check the applied annotation only. The refinement caller must separately
/// re-infer from current block boundaries; this check alone is circular and
/// does not prove runtime table immutability.
pub(crate) fn confirms(graph: &FunctionGraph, dispatch: &Dispatch) -> bool {
    let applied = graph.blocks.iter().flat_map(|block| &block.instructions).find_map(
        |record| {
            (record.address == dispatch.jump_address)
                .then_some(record.jump_table.as_deref())
                .flatten()
        },
    );
    let Some(applied) = applied else {
        return false;
    };
    applied.encoding == dispatch.evidence.encoding
        && applied.table_address == dispatch.evidence.table_address
        && applied.entries.len() == dispatch.evidence.entries.len()
        && applied
            .entries
            .iter()
            .zip(&dispatch.evidence.entries)
            .all(|(left, right)| {
                left.entry_address == right.entry_address
                    && left.target_address == right.target_address
            })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state_after(bytes: &[u8]) -> State {
        let mut decoder = Decoder::with_ip(16, bytes, 0x100, DecoderOptions::NONE);
        let mut state = State::new();
        let mut info = InstructionInfoFactory::new();
        while decoder.can_decode() {
            let instruction = decoder.decode();
            assert!(!instruction.is_invalid());
            apply(&instruction, &mut state, &mut info);
        }
        state
    }

    #[test]
    fn high_byte_nonzero_and_word_input_do_not_invent_byte_bounds() {
        for bytes in [
            &[0xb4, 1][..], // mov ah,1
            &[0x31, 0xc0, 0xb4, 1], // xor ax,ax; mov ah,1
            &[0x31, 0xc0, 0xed], // xor ax,ax; in ax,dx
            &[0x31, 0xc0, 0x66, 0xb8, 0, 1, 0, 0], // mov eax,100h
            &[0x31, 0xc0, 0xe8, 0, 0], // call clobbers selector facts
        ] {
            assert_eq!(state_after(bytes).get(Register::AX), Some(Span::FULL), "{bytes:x?}");
        }
        assert_eq!(state_after(&[0x32, 0xe4]).get(Register::AX),
            Some(Span { lo: 0, hi: 255, step: 1 }));
    }

    #[test]
    fn half_writes_overapproximate_every_concrete_input() {
        for value in [0, 1, 0x7f, 0xff] {
            let span = write_half(Span::FULL, Half::High, Span::only(value));
            for original in 0..=u16::MAX {
                let actual = (original & 255) | (value << 8);
                assert!(actual >= span.lo && actual <= span.hi
                    && (actual - span.lo) % span.step == 0);
            }
        }
    }

    #[test]
    fn tfded_masked_byte_selector_includes_all_inputs() {
        let state = state_after(&[0xac, 0x32, 0xe4, 0xd0, 0xe8, 0xd0, 0xe8,
            0xd0, 0xe8, 0x24, 0x1e, 0x05, 0x88, 0x06, 0x8b, 0xd8]);
        let span = state.get(Register::BX).unwrap();
        assert_eq!(span, Span { lo: 0x688, hi: 0x6a6, step: 2 });
        for input in 0..=255u16 {
            let actual = ((input >> 3) & 0x1e) + 0x688;
            assert!(actual >= span.lo && actual <= span.hi && (actual - span.lo) % span.step == 0);
        }
        assert_eq!(state_after(&[0xb8, 0x34, 0x12, 0xc1, 0xe8, 32]).get(Register::AX),
            Some(Span::only(0x1234)));
    }

    #[test]
    fn pointer_requires_near_word_not_a_far_or_wide_jump() {
        for bytes in [&[0x2e, 0xff, 0x2f][..], &[0x66, 0x2e, 0xff, 0x27]] {
            let mut decoder = Decoder::with_ip(16, bytes, 0x100, DecoderOptions::NONE);
            assert!(jump_pointer(&decoder.decode()).is_none());
        }
        let mut decoder = Decoder::with_ip(16, &[0x2e, 0xff, 0x27], 0x100, DecoderOptions::NONE);
        assert_eq!(jump_pointer(&decoder.decode()), Some(Register::BX));
    }

    #[test]
    fn guard_bound_reaches_a_register_copied_into_the_compared_one() {
        // mov ax,dx; add ax,dx; xchg bx,ax, with the guard bounding AX.
        let mut decoder =
            Decoder::with_ip(16, &[0x8b, 0xc2, 0x03, 0xc2, 0x93], 0x100, DecoderOptions::NONE);
        let mut state = State::new();
        let mut info = InstructionInfoFactory::new();
        apply(&decoder.decode(), &mut state, &mut info);
        let bound = Span { lo: 0, hi: 10, step: 1 };
        state.bound(Register::AX, bound);
        assert_eq!(state.get(Register::DX), Some(bound));
        apply(&decoder.decode(), &mut state, &mut info);
        apply(&decoder.decode(), &mut state, &mut info);
        assert_eq!(
            state.get(Register::BX),
            Some(Span {
                lo: 0,
                hi: 20,
                step: 2
            })
        );
    }

    #[test]
    fn guarded_near_target_stays_inside_the_code_segment_window() {
        let base = 0x10000;
        // The whole 64 KiB window, including bytes the loader mapped for the
        // next declared segment, is reachable by a near CS jump.
        assert_eq!(same_segment_window(base, 0x1b8ec), Some(0x1b8ec));
        assert_eq!(same_segment_window(base, 0x1ffff), Some(0x1ffff));
        assert_eq!(same_segment_window(base, 0x20000), None);
        assert_eq!(same_segment_window(base, 0x0ffff), None);
    }

    #[test]
    fn guarded_branch_target_stays_linear_in_its_segment() {
        // jbe short 6723h at 0x3671e: iced's 16-bit IP would give 0x6723.
        assert_eq!(
            branch_target_offset(0x3671e, 2, &[0x76, 0x03], 0x2cf20),
            Some(0x36723)
        );
        // ja short 1Ch at 0x1d58d.
        assert_eq!(
            branch_target_offset(0x1d58d, 2, &[0x77, 0x1c], 0x10000),
            Some(0x1d5ab)
        );
        // A backward branch wraps inside the segment, not past its base.
        assert_eq!(
            branch_target_offset(0x10010, 2, &[0x76, 0xfb], 0x10000),
            Some(0x1000d)
        );
        // A near branch (rel16) is measured from the end of its 4 bytes.
        assert_eq!(
            branch_target_offset(0x10000, 4, &[0x0f, 0x84, 0x10, 0x00], 0x10000),
            Some(0x10014)
        );
    }
}
