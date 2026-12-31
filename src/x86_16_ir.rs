//! Conservative real-mode lifts, following Ghidra ia.sinc MOV/NOP, PUSH/POP
//! (`push22`/`pop22`), the ALU constructors (`addflags`/`subflags`/
//! `logicalflags`/`negflags` with `resultflags`), the rel8/rel16/rel32
//! constructors, and Mem16 (ia.sinc:1119-1135).
//!
//! SegmentBase variables carry selector << 4, not raw selectors, matching
//! x86-16-real.pspec's segmentop. `MOV Sreg,Rmr16` (ia.sinc:4018,
//! `{ Sreg = Rmr16; }`) therefore writes the source selector shifted left
//! four, which is that same segmentop applied at the definition instead of at
//! a use. Only a register source is lifted; a memory source, CS (a CS write
//! changes instruction fetch, which this IR does not model) and FS/GS (not
//! real-mode registers) stay opaque.
//! Register-only `XCHG` and the accumulator sign-extension pair `CBW`/`CWD`
//! follow ia.sinc:2972,2978,5222-5230. Memory `XCHG` stays opaque through
//! schema 103; schema 104 adds it as [`Effect::X86Exchange`], the single
//! locked transaction `lockable.sinc` builds (`alwaysLock` and `UNLOCK`).
//! `MOVZX`/`MOVSX` (`0f b6`/`b7`/`be`/`bf`) extend an 8- or 16-bit register
//! or Mem16 source into a 16-bit destination, or a 32-bit one under a
//! `0x66` operand-size override. Their memory source uses the same Mem16
//! default-segment and offset-wrap rules as `MOV`, so the two share
//! `operand_location`.
//! `LEA` (`8d`) publishes only the Mem16 effective offset of its source: the
//! destination word receives the 16-bit wrapping sum of the base, index and
//! displacement, without the segment base Ghidra's `segmentop` would add for
//! a load. A `0x66` operand-size override makes the destination 32-bit and a
//! `0x67` address-size override makes the address arithmetic 32-bit, so both
//! stay opaque. A segment prefix does not change the offset and is accepted.
//! `INT imm8` follows ia.sinc:3703 `tmp = imm8; intloc = swi(tmp); call
//! [intloc];`: the return offset and the CS selector are pushed, `SP` drops by
//! four, and the 32-bit far pointer at `0:4*imm8` is called indirectly through
//! segment `0`, whose base lowers like any other `SegmentBase` read. The
//! handler's own effects stay opaque. `INT3`, `INTO`, `INT1`, far calls and
//! far returns stay opaque. Near `RET` (`0xc3`) and `RET imm16` (`0xc2`) read the
//! return word from `SS:SP` explicitly. `RET` targets Ghidra's
//! `segment(CS,IP)` through the tracked `cs` segment base, while `RET imm16`
//! targets its `zext(IP)`, and `SP` advances by the popped word plus the
//! immediate. A prefix or another operand size makes the return opaque rather
//! than guessing a wider pop. `LEAVE` follows ia.sinc's 16-bit frame shape,
//! `SP = BP; pop(BP)`: the word at the restored `SS:SP` is read into `BP`,
//! then `SP` advances past it. A `0x66` operand-size override pops a dword and
//! a `0x67` address-size override changes the stack address size, so both stay
//! opaque. Shifts follow ia.sinc's `shiftflags` through the shared
//! `FlagRule::X86Shift`; `IMUL Reg16,rm16` and the `0x69`/`0x6b` forms use
//! `FlagRule::X86SignedMultiply` (`imultflags`); one-operand `MUL`/`IMUL` and
//! `DIV`/`IDIV` use `Effect::X86WideMultiplySlices` and
//! `Effect::X86DivideSlices`, which name the real-mode `AX`/`DX` instead of
//! the 64-bit `rax`/`rdx` the shared effects name. CS-relative memory reads
//! the tracked `cs` base, which stands in for Ghidra's `currentCS`; a CS write
//! stays opaque because it changes instruction fetch. `PUSHF` (`0x9c`) and
//! `POPF` (`0x9d`) move the flag word through `SS:SP` exactly as `push22`/
//! `pop22` do (`ia.sinc:4446`/`4357`), with `ia.sinc:2100` `packflags` and
//! `:2078` `unpackflags` deciding the bits: NT `0x4000`, OF `0x0800`, DF
//! `0x0400`, IF `0x0200`, TF `0x0100`, SF `0x0080`, ZF `0x0040`, AF `0x0010`,
//! PF `0x0004`, CF `0x0001`. IOPL is left zero because Ghidra comments it out,
//! and the reserved bit 1 is left zero because zword tracks no reset value for
//! it; nothing else in the word is guessed. `CLI`/`STI` and `CLC`/`STC`/`CMC`
//! write the one flag they name. Far calls and far returns, nested `ENTER`
//! frames and the `0x66`/`0x67` forms stay opaque. The fixed-vector
//! interrupts and `WAIT`/`HLT` arrive with schema 98 below.
//!
//! Structural difference: the shared X86 FlagRule computes AF for arithmetic,
//! whereas ia.sinc's resultflags leaves AF unimplemented. Reusing the closed
//! flag-rule vocabulary avoids changing existing SSA/evaluator contracts.
//! `PUSHF` therefore packs the AF the shared rule computes. `LAHF`/`SAHF` are
//! modeled from schema 92. The decimal-adjust family (`DAA`, `DAS`, `AAA`,
//! `AAS`, `AAM imm8`, `AAD imm8`) is modeled from schema 96 through
//! [`Effect::X86DecimalAdjust`], whose flag updates are exactly the ones the
//! `ia.sinc` rules assign. From schema 97 `IRET`, `JMP rm16` and `JMPF Mem`
//! are exact. From schema 98 `WAIT` (`ia.sinc:5165`, an empty body), `HLT`
//! (`:3589`, `goto inst_start`) are lifted. Schema 99 lifts multi-bit
//! `RCL`/`RCR` with Ghidra's modulo-9/17 ring and preserved OF. `INT1`/`INT3`
//! stay opaque:
//! their `swi` userop does not specify an IVT read or a stack frame.
//! `INTO` also requires a conditional call, absent from this effect list.
use super::{
    BinaryOp, ControlTarget, Effect, EffectiveAddress, EffectiveAddressParts, FlagRule,
    InstructionIr, LiftStatus, Location, RegisterSlice, Value, X86DecimalOp,
    X86RotateCarrySemantics, arithmetic_effects, binary_constant, decode_hex_into, location_bits,
    opaque, operand_immediate, read,
};
use crate::analysis::InstructionRecord;
use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind, Register};

/// Whether an x87 ESC instruction can change CPU-visible state.
fn x87_visible_effect(instruction: &iced_x86::Instruction) -> bool {
    match instruction.mnemonic() {
        Mnemonic::Fstsw
        | Mnemonic::Fnstsw
        | Mnemonic::Fstcw
        | Mnemonic::Fnstcw
        | Mnemonic::Fstenv
        | Mnemonic::Fnstenv
        | Mnemonic::Fsave
        | Mnemonic::Fnsave
        | Mnemonic::Fnstdw
        | Mnemonic::Fnstsg
        | Mnemonic::Fstsg
        | Mnemonic::Fstdw
        | Mnemonic::Fcomi
        | Mnemonic::Fcomip
        | Mnemonic::Fucomi
        | Mnemonic::Fucomip
        | Mnemonic::Fstpnce => true,
        Mnemonic::Fst
        | Mnemonic::Fstp
        | Mnemonic::Fist
        | Mnemonic::Fistp
        | Mnemonic::Fisttp
        | Mnemonic::Fbstp => instruction.op0_kind() == OpKind::Memory,
        _ => false,
    }
}

pub(super) fn lift_record(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, false, false, false, false, false, false, false, false, false, false, false, false,
        false, false, false, false, false, false, false, false, false, false, false, false, false,
        false, false, false, false, false, false, false, false, false,
    )
}

pub(super) fn lift_with_stack(record: &InstructionRecord, model_stack: bool) -> InstructionIr {
    lift(
        record,
        model_stack,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
    )
}

pub(super) fn lift_with_arithmetic(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, false, false, false, false, false, false, false, false, false, false,
        false, false, false, false, false, false, false, false, false, false, false, false, false,
        false, false, false, false, false, false, false, false, false,
    )
}

pub(super) fn lift_with_exchange(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, false, false, false, false, false, false, false, false, false,
        false, false, false, false, false, false, false, false, false, false, false, false, false,
        false, false, false, false, false, false, false, false, false,
    )
}

pub(super) fn lift_with_leave(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, false, false, false, false, false, false, false, false,
        false, false, false, false, false, false, false, false, false, false, false, false, false,
        false, false, false, false, false, false, false, false, false,
    )
}

pub(super) fn lift_with_return(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, true, false, false, false, false, false, false, false,
        false, false, false, false, false, false, false, false, false, false, false, false, false,
        false, false, false, false, false, false, false, false, false,
    )
}

pub(super) fn lift_with_extension(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, true, true, false, false, false, false, false, false,
        false, false, false, false, false, false, false, false, false, false, false, false, false,
        false, false, false, false, false, false, false, false, false,
    )
}

pub(super) fn lift_with_lea(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, true, true, true, false, false, false, false, false, false,
        false, false, false, false, false, false, false, false, false, false, false, false, false,
        false, false, false, false, false, false, false, false,
    )
}

/// Schema 69: `MOV Sreg,Rmr16` (`ia.sinc:4018`) writes a segment base.
pub(super) fn lift_with_segment(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, true, true, true, true, false, false, false, false, false,
        false, false, false, false, false, false, false, false, false, false, false, false, false,
        false, false, false, false, false, false, false, false,
    )
}

/// Schema 70: `MOV Rmr16,Sreg` (`ia.sinc:4012`) reads one back.
pub(super) fn lift_with_segment_read(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, true, true, true, true, true, false, false, false, false,
        false, false, false, false, false, false, false, false, false, false, false, false, false,
        false, false, false, false, false, false, false, false,
    )
}

/// Schema 71: `PUSH Sreg`/`POP Sreg` move the selector through `push22`.
pub(super) fn lift_with_segment_stack(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, true, true, true, true, true, true, false, false, false,
        false, false, false, false, false, false, false, false, false, false, false, false, false,
        false, false, false, false, false, false, false, false,
    )
}

/// Schema 72: `MOV Sreg,m16` (`ia.sinc:4019`) loads the selector from memory.
pub(super) fn lift_with_segment_memory(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, true, true, true, true, true, true, true, false, false,
        false, false, false, false, false, false, false, false, false, false, false, false, false,
        false, false, false, false, false, false, false, false,
    )
}

/// Schema 73: `CALL rel16` pushes its return offset first (`ia.sinc:2913`).
pub(super) fn lift_with_call(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, true, true, true, true, true, true, true, true, false,
        false, false, false, false, false, false, false, false, false, false, false, false, false,
        false, false, false, false, false, false, false, false,
    )
}

/// Schema 74: `PUSHA`/`POPA` move eight words (`ia.sinc:4441,4353`).
pub(super) fn lift_with_push_all(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true,
        false, false, false, false, false, false, false, false, false, false, false, false, false,
        false, false, false, false, false, false, false, false,
    )
}

/// Schema 75: `ENTER imm16,0` (`ia.sinc:3363`) without frame copying.
pub(super) fn lift_with_enter(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        false, false, false, false, false, false, false, false, false, false, false, false, false,
        false, false, false, false, false, false, false,
    )
}

/// Schema 77: `SHL`/`SHR`/`SAR` by one, `CL` or an immediate.
pub(super) fn lift_with_shift(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, false, false, false, false, false, false, false, false, false, false, false,
        false, false, false, false, false, false, false,
    )
}

/// Schema 83: the real-mode string instructions and the direction-flag
/// writes they depend on.
pub(super) fn lift_with_string(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, false, false, false, false, false, false,
        false, false, false, false, false, false,
    )
}
/// Schema 84: `PUSHF`/`POPF` and the `CLI`/`STI` writes to the
/// interrupt flag.
pub(super) fn lift_with_flags(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true, false, false, false, false, false,
        false, false, false, false, false, false,
    )
}
/// Schema 85: `RETF` and `RETF imm16`, the far returns.
pub(super) fn lift_with_far_return(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true, true, false, false, false, false,
        false, false, false, false, false, false,
    )
}
/// Schema 86: `MOV m16,Sreg`, the segment store into memory.
pub(super) fn lift_with_segment_write(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true, true, true, false, false, false,
        false, false, false, false, false, false,
    )
}
/// Schema 87: `CALL rm16`, the indirect near call.
pub(super) fn lift_with_indirect_call(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true, true, true, true, false, false,
        false, false, false, false, false, false,
    )
}
/// Schema 88: arithmetic destinations in CS-relative memory.
pub(super) fn lift_with_cs_destination(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true, true, true, true, true, false, false,
        false, false, false, false, false,
    )
}
/// Schema 89: `CALLF Mem`, the far indirect call.
pub(super) fn lift_with_far_call(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true, true, true, true, true, true, false,
        false, false, false, false, false,
    )
}
/// Schema 90: `LDS`/`LES`/`LSS`, the far pointer loads.
pub(super) fn lift_with_far_load(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        false, false, false, false, false,
    )
}
/// Schema 91: `IN`/`OUT` and the `INS`/`OUTS` string forms.
pub(super) fn lift_with_port_io(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, false, false, false, false,
    )
}
/// Schema 92: `LAHF`/`SAHF`, the `AH` half of the flag word.
pub(super) fn lift_with_ah_flags(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, false, false, false,
    )
}
/// Schema 93: the nested `ENTER` frame chain.
pub(super) fn lift_with_enter_frames(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, false, false,
    )
}
/// Schema 94: the rotates `ROL`/`ROR`/`RCL`/`RCR` and `XLAT`.
pub(super) fn lift_with_rotate(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true,
    )
}

/// Schema 95: exact multi-bit `ROL`/`ROR` and everything schema 94 lifts.
pub(super) fn lift_with_rotate_multi(record: &InstructionRecord) -> InstructionIr {
    lift_features(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, false, false, false, false, false, false, false, false,
        false, false,
    )
}

/// Schema 96: the decimal-adjust family `DAA`, `DAS`, `AAA`, `AAS`,
/// `AAM imm8` and `AAD imm8`, and everything schema 95 lifts.
pub(super) fn lift_with_decimal(record: &InstructionRecord) -> InstructionIr {
    lift_features(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, false, false, false, false, false, false, false,
        false, false,
    )
}

/// Schema 97: `IRET`, `JMP rm16` and `JMP m1616`, and everything schema 96
/// lifts.
pub(super) fn lift_with_iret_jump(record: &InstructionRecord) -> InstructionIr {
    lift_features(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true, false, false, false, false, false,
        false, false,
    )
}

/// Schema 98: `WAIT`, `HLT`, and everything schema 97 lifts.
/// Fixed-vector swi and conditional INTO calls remain opaque.
pub(super) fn lift_with_system(record: &InstructionRecord) -> InstructionIr {
    lift_features(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true, true, false, false, false, false,
        false, false,
    )
}

/// Schema 99: multi-bit `RCL`/`RCR` with a `CL` or immediate count, and
/// everything schema 98 lifts. Ghidra reduces the ring count modulo 9 or 17
/// and preserves OF unless the reduced count is one.
pub(super) fn lift_with_rotate_carry_multi(record: &InstructionRecord) -> InstructionIr {
    lift_features(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true, true, true, false, false, false,
        false, false,
    )
}

/// Schema 100: the far control and pointer family of schema 99, with the
/// contiguous 32-bit far-pointer reads of `CALLF Mem` and `LDS`/`LES`/`LSS`
/// and the `CS` state of direct `JMPF ptr1616`.
pub(super) fn lift_with_far_pointer(record: &InstructionRecord) -> InstructionIr {
    lift_features(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true, true, true, true, false, false,
        false, false,
    )
}

/// Schema 101: the source-segment override of the real-mode `MOVS`, `CMPS`
/// and `LODS` forms, and everything schema 100 lifts. `ia.sinc:1119-1125`
/// selects `CS`, `SS`, `DS` or `ES` through `seg16`; `FS`/`GS` and a `0x67`
/// address size stay opaque.
pub(super) fn lift_with_string_segment(record: &InstructionRecord) -> InstructionIr {
    lift_features(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true, true, true, true, true, false, false,
        false,
    )
}

/// Schema 102: flat real-mode `ENTER` remains exact. One-level forms need
/// a grouped two-store representation; generic copies additionally require
/// sequential source/destination overlap. Both stay explicitly Opaque.
/// Schema 101 remains available unchanged for replay.
pub(super) fn lift_with_enter_frames_overlap(record: &InstructionRecord) -> InstructionIr {
    lift_features(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true, true, true, true, true, true, false,
        false,
    )
}

/// Schema 103: the whole 16-bit-address `ENTER` family as one sequential
/// stack effect, CS-relative ALU/segment sources, and schema 102's lifts.
/// Memory `XCHG` and `swi`/`INTO` stay explicit Opaque.
pub(super) fn lift_with_enter_grouped(record: &InstructionRecord) -> InstructionIr {
    lift_features(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        false,
    )
}

/// Schema 104: the memory `XCHG` family as [`Effect::X86Exchange`], and
/// everything schema 103 lifts. Register-only `XCHG` keeps its schema 64
/// form; `swi`/`INTO` remain explicit Opaque.
pub(super) fn lift_with_memory_exchange(record: &InstructionRecord) -> InstructionIr {
    lift_features(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true,
    )
}

/// Schema 82: one-operand `DIV`/`IDIV`, whose `AX`/`DX` dividend pair and
/// results are named through `Effect::X86DivideSlices`.
pub(super) fn lift_with_divide(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, true, false, false, false, false, false, false, false,
        false, false, false, false, false, false,
    )
}

/// Schema 81: one-operand `MUL`/`IMUL`, whose `AX` and `DX` halves are named
/// through `Effect::X86WideMultiplySlices`.
pub(super) fn lift_with_multiply_pair(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, true, false, false, false, false, false, false, false, false,
        false, false, false, false, false, false,
    )
}

/// Schema 80: `IMUL` with an explicit destination, `ia.sinc:3639`
/// `tmp:4 = sext(Reg16) * sext(rm16); Reg16 = tmp(0); high:2 = tmp(2);
/// imultflags(Reg16,tmp);` and its `0x69`/`0x6b` immediate forms.
pub(super) fn lift_with_multiply(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, true, false, false, false, false, false, false, false, false,
        false, false, false, false, false, false, false,
    )
}

/// Schema 79: the real-mode counter branches `JCXZ`/`LOOP`/`LOOPZ`/`LOOPNZ`.
pub(super) fn lift_with_count_branch(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, true, false, false, false, false, false, false, false, false, false,
        false, false, false, false, false, false, false,
    )
}

/// Schema 78: `INT imm8` as ia.sinc's `call [intloc]`.
pub(super) fn lift_with_interrupt(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, true, true, false, false, false, false, false, false, false, false, false, false,
        false, false, false, false, false, false, false,
    )
}

/// Schema 76: CS-relative memory operands, read through the tracked CS base.
pub(super) fn lift_with_cs_memory(record: &InstructionRecord) -> InstructionIr {
    lift(
        record, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
        true, false, false, false, false, false, false, false, false, false, false, false, false,
        false, false, false, false, false, false, false,
    )
}

fn lift(
    record: &InstructionRecord,
    model_stack: bool,
    arithmetic: bool,
    exchange: bool,
    leave: bool,
    model_return: bool,
    extension: bool,
    lea: bool,
    segment: bool,
    segment_read: bool,
    segment_stack: bool,
    segment_memory: bool,
    call_stack: bool,
    push_all: bool,
    enter: bool,
    cs_memory: bool,
    shift: bool,
    interrupt: bool,
    count_branch: bool,
    multiply: bool,
    multiply_pair: bool,
    divide: bool,
    string: bool,
    flags: bool,
    far_return: bool,
    segment_write: bool,
    indirect_call: bool,
    cs_destination: bool,
    far_call: bool,
    far_load: bool,
    port_io: bool,
    ah_flags: bool,
    enter_frames: bool,
    rotate: bool,
    translate: bool,
) -> InstructionIr {
    lift_features(
        record,
        model_stack,
        arithmetic,
        exchange,
        leave,
        model_return,
        extension,
        lea,
        segment,
        segment_read,
        segment_stack,
        segment_memory,
        call_stack,
        push_all,
        enter,
        cs_memory,
        shift,
        interrupt,
        count_branch,
        multiply,
        multiply_pair,
        divide,
        string,
        flags,
        far_return,
        segment_write,
        indirect_call,
        cs_destination,
        far_call,
        far_load,
        port_io,
        ah_flags,
        enter_frames,
        rotate,
        translate,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn lift_features(
    record: &InstructionRecord,
    model_stack: bool,
    arithmetic: bool,
    exchange: bool,
    leave: bool,
    model_return: bool,
    extension: bool,
    lea: bool,
    segment: bool,
    segment_read: bool,
    segment_stack: bool,
    segment_memory: bool,
    call_stack: bool,
    push_all: bool,
    enter: bool,
    cs_memory: bool,
    shift: bool,
    interrupt: bool,
    count_branch: bool,
    multiply: bool,
    multiply_pair: bool,
    divide: bool,
    string: bool,
    flags: bool,
    far_return: bool,
    segment_write: bool,
    indirect_call: bool,
    cs_destination: bool,
    far_call: bool,
    far_load: bool,
    port_io: bool,
    ah_flags: bool,
    enter_frames: bool,
    rotate: bool,
    translate: bool,
    rotate_multi: bool,
    decimal: bool,
    iret: bool,
    indirect_jump: bool,
    system: bool,
    rotate_carry_multi: bool,
    far_pointer: bool,
    string_segment: bool,
    enter_frames_overlap: bool,
    enter_grouped: bool,
    memory_exchange: bool,
) -> InstructionIr {
    let mut bytes = [0; 15];
    let Some(length) = decode_hex_into(&record.bytes, &mut bytes) else {
        return opaque(record, "invalid source byte encoding");
    };
    if length == 0 || length > bytes.len() || length != record.size as usize {
        return opaque(
            record,
            "source byte length does not match instruction record",
        );
    }
    let instruction = crate::x86_16::decode(&bytes[..length], record.address);
    if instruction.is_invalid() || instruction.len() != length {
        return opaque(
            record,
            "source bytes do not decode to the recorded 16-bit instruction",
        );
    }
    // iced reports a string form's implicit source as `[DS:SI]`, so the base
    // is not the index: read the `0x67` address-size override from the
    // leading legacy prefixes instead.
    let address_size_32 = bytes[..length]
        .iter()
        .take_while(|byte| {
            matches!(
                **byte,
                0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0x66 | 0x67 | 0xf0 | 0xf2 | 0xf3
            )
        })
        .any(|byte| *byte == 0x67);
    // A `lock` prefix is lifted only for the memory `XCHG` forms of schema
    // 104, where `lockable.sinc` always builds the same LOCK/UNLOCK pair
    // whether or not the prefix is present. Every other locked form stays
    // opaque. A repeat prefix is lifted only where the schema models it,
    // which is the string family (`ia.sinc`'s `rep`/`repe`/`reptail` macros)
    // and, from schema 91, the port string forms.
    let memory_exchange_form = memory_exchange
        && instruction.mnemonic() == Mnemonic::Xchg
        && (instruction.op_kind(0) == OpKind::Memory || instruction.op_kind(1) == OpKind::Memory);
    let string_prefix = (string
        && matches!(
            instruction.mnemonic(),
            Mnemonic::Movsb
                | Mnemonic::Movsw
                | Mnemonic::Stosb
                | Mnemonic::Stosw
                | Mnemonic::Lodsb
                | Mnemonic::Lodsw
                | Mnemonic::Cmpsb
                | Mnemonic::Cmpsw
                | Mnemonic::Scasb
                | Mnemonic::Scasw
        ))
        || (port_io
            && matches!(
                instruction.mnemonic(),
                Mnemonic::Insb | Mnemonic::Insw | Mnemonic::Outsb | Mnemonic::Outsw
            ));
    if (instruction.has_lock_prefix() && !memory_exchange_form)
        || ((instruction.has_rep_prefix() || instruction.has_repne_prefix()) && !string_prefix)
    {
        return opaque(
            record,
            "atomic or repeat semantics are not modeled for real mode",
        );
    }
    let mut prefix_end = 0;
    while prefix_end < bytes.len()
        && matches!(
            bytes[prefix_end],
            0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0x66 | 0x67 | 0xf0 | 0xf2 | 0xf3
        )
    {
        prefix_end += 1;
    }
    // D8..DF are the 8086 ESC opcodes: on an 8086 without an 8087 they
    // change no integer register, flag or memory; with an 8087 they touch
    // only the floating-point stack and status, which this IR does not model.
    // Keep forms that write memory, AX or CPU flags opaque.
    let x87_escape = bytes
        .get(prefix_end)
        .is_some_and(|byte| (0xd8..=0xdf).contains(byte));
    let mut status = LiftStatus::Exact;
    let effects = match instruction.flow_control() {
        FlowControl::Next if instruction.mnemonic() == Mnemonic::Nop => vec![Effect::Nop],
        FlowControl::Next if x87_escape => {
            if x87_visible_effect(&instruction) {
                return opaque(
                    record,
                    "floating-point state or memory effects are not modeled",
                );
            }
            vec![Effect::Nop]
        }
        // ia.sinc:3589 `:HLT { goto inst_start; }` and :5165 `:WAIT { }`.
        _ if system && instruction.code() == Code::Hlt => {
            vec![Effect::Branch {
                target: ControlTarget::Direct {
                    address: record.address,
                },
                condition: None,
            }]
        }
        _ if system && instruction.code() == Code::Wait => vec![Effect::Nop],
        // ia.sinc:3701/3702 call the swi userop result, then return [0:1].
        _ if system && matches!(instruction.code(), Code::Int1 | Code::Int3) => {
            // `swi` is an uninterpreted Ghidra userop, not an IVT load.
            // Do not invent stack writes or a concrete target for it.
            return opaque(
                record,
                "Ghidra swi userop and terminal interrupt call are not modeled",
            );
        }
        // ia.sinc:3704 `:INTO` calls vector 4 only when OF=1. A conditional
        // call has no linear effect, so the form stays opaque.
        _ if system && instruction.code() == Code::Into => {
            return opaque(record, "INTO's conditional interrupt call is not modeled");
        }
        // ia.sinc MOV CRmr8/16/32,imm and MOV Rmr,Reg: assignment preserves
        // the remainder of the enclosing register. Segment-register writes
        // are deliberately excluded: SegmentBase is not a raw selector.
        // ia.sinc:4018 `MOV Sreg,Rmr16`: `Sreg = Rmr16`. The register holds
        // the selector; this tree's `Variable::SegmentBase` holds the flat
        // base, which `x86-16-real.pspec`'s `segmentop` computes as
        // `(zext(base) << 4) + zext(inner)`, so the write is the selector
        // shifted left four. Only a register source is modeled, CS is not
        // (a CS write changes instruction fetch, which this IR does not
        // model), and FS/GS do not exist in real mode.
        FlowControl::Next
            if segment
                && instruction.mnemonic() == Mnemonic::Mov
                && instruction.code() == Code::Mov_Sreg_rm16 =>
        {
            match lift_segment_move(&instruction, segment_memory, enter_grouped) {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        // ia.sinc:4012 `MOV Rmr16,Sreg`: `Rmr16 = Sreg`. The selector is the
        // tracked base shifted back by the same four bits segmentop adds.
        FlowControl::Next
            if segment_read
                && instruction.mnemonic() == Mnemonic::Mov
                && instruction.code() == Code::Mov_rm16_Sreg =>
        {
            match lift_segment_read(&instruction, segment_write) {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        FlowControl::Next if instruction.mnemonic() == Mnemonic::Mov => {
            let Some(destination) = operand_location(&instruction, 0, cs_memory) else {
                return opaque(record, "unsupported real-mode destination or segment state");
            };
            let bits = location_bits(&destination);
            let value = if let Some(source) = operand_location(&instruction, 1, cs_memory) {
                if location_bits(&source) != bits {
                    return opaque(record, "mixed-width move is not modeled");
                }
                read(source)
            } else {
                let Some(value) = operand_immediate(&instruction, 1, bits) else {
                    return opaque(record, "real-mode memory operands are not modeled yet");
                };
                value
            };
            vec![Effect::Write {
                destination,
                value,
                zero_extend_upper: false,
            }]
        }
        FlowControl::Next if model_stack && instruction.mnemonic() == Mnemonic::Push => {
            match lift_push(&instruction, segment_stack) {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        FlowControl::Next if model_stack && instruction.mnemonic() == Mnemonic::Pop => {
            match lift_pop(&instruction, segment_stack) {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        FlowControl::Next
            if shift
                && matches!(
                    instruction.mnemonic(),
                    Mnemonic::Shl | Mnemonic::Sal | Mnemonic::Shr | Mnemonic::Sar
                ) =>
        {
            match lift_shift(&instruction) {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        FlowControl::Next if enter && instruction.mnemonic() == Mnemonic::Enter => {
            let lifted = if enter_grouped {
                lift_enter_grouped(&instruction, address_size_32)
            } else if enter_frames_overlap {
                lift_enter_frames_overlap(&instruction, address_size_32)
            } else {
                lift_enter(&instruction, enter_frames)
            };
            match lifted {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        FlowControl::Next if push_all && instruction.mnemonic() == Mnemonic::Pusha => {
            match lift_push_all(&instruction) {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        FlowControl::Next if push_all && instruction.mnemonic() == Mnemonic::Popa => {
            match lift_pop_all(&instruction) {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        FlowControl::Next if leave && instruction.mnemonic() == Mnemonic::Leave => {
            match lift_leave(&instruction, &bytes[..length]) {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        FlowControl::Next
            if string
                && matches!(
                    instruction.mnemonic(),
                    Mnemonic::Movsb
                        | Mnemonic::Movsw
                        | Mnemonic::Movsd
                        | Mnemonic::Movsq
                        | Mnemonic::Stosb
                        | Mnemonic::Stosw
                        | Mnemonic::Stosd
                        | Mnemonic::Stosq
                        | Mnemonic::Lodsb
                        | Mnemonic::Lodsw
                        | Mnemonic::Lodsd
                        | Mnemonic::Lodsq
                        | Mnemonic::Cmpsb
                        | Mnemonic::Cmpsw
                        | Mnemonic::Cmpsd
                        | Mnemonic::Cmpsq
                        | Mnemonic::Scasb
                        | Mnemonic::Scasw
                        | Mnemonic::Scasd
                        | Mnemonic::Scasq
                ) =>
        {
            match lift_string(&instruction, string_segment, address_size_32) {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        // `ia.sinc:4446` `:PUSHF`, `:4357` `:POPF`, and the single-flag
        // writers `CLI`, `STI`, `CLC`, `STC` and `CMC`.
        FlowControl::Next
            if flags
                && matches!(
                    instruction.code(),
                    Code::Pushfw
                        | Code::Popfw
                        | Code::Cli
                        | Code::Sti
                        | Code::Clc
                        | Code::Stc
                        | Code::Cmc
                ) =>
        {
            match lift_flags(&instruction, &bytes[..length]) {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        // `ia.sinc:4645`/`:4660` (ROL/ROR) and `:4468`/`:4526` (RCL/RCR).
        FlowControl::Next
            if rotate
                && matches!(
                    instruction.mnemonic(),
                    Mnemonic::Rol | Mnemonic::Ror | Mnemonic::Rcl | Mnemonic::Rcr
                ) =>
        {
            let carry = matches!(instruction.mnemonic(), Mnemonic::Rcl | Mnemonic::Rcr);
            let result = if carry {
                lift_rotate_carry(
                    &instruction,
                    instruction.mnemonic() == Mnemonic::Rcl,
                    rotate_carry_multi,
                )
            } else {
                lift_rotate(&instruction, rotate_multi)
            };
            match result {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        // `ia.sinc:5235` `:XLAT seg16^BX … { AL = *tmp; }`.
        FlowControl::Next if translate && instruction.code() == Code::Xlat_m8 => {
            match lift_translate(&instruction, &bytes[..length]) {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        // `ia.sinc:2495` `:AAA`, `:2503` `:AAS`, `:2487` `:AAD imm8`,
        // `:2491` `:AAM imm8`, `:3239` `:DAA` and `:3247` `:DAS`. The rules
        // are 8-bit only (`bit64=0`, `vexMode=0`) and name no operand-size
        // or address-size condition, so a `0x66`/`0x67` prefix leaves the
        // same accumulator semantics.
        FlowControl::Next
            if decimal
                && matches!(
                    instruction.code(),
                    Code::Daa | Code::Das | Code::Aaa | Code::Aas | Code::Aam_imm8 | Code::Aad_imm8
                ) =>
        {
            match lift_decimal(&instruction) {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        // `ia.sinc:3798` `:LAHF { AH=(SF<<7)|(ZF<<6)|(AF<<4)|(PF<<2)|2|CF; }`
        // and `ia.sinc:4676` `:SAHF { SF=(AH&0x80)!=0; … CF=(AH&0x01)!=0; }`.
        FlowControl::Next
            if ah_flags && matches!(instruction.mnemonic(), Mnemonic::Lahf | Mnemonic::Sahf) =>
        {
            match lift_ah_flags(&instruction) {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        FlowControl::Next
            if string && matches!(instruction.mnemonic(), Mnemonic::Cld | Mnemonic::Std) =>
        {
            vec![Effect::X86FlagUpdate {
                flag: crate::ir::X86Flag::Direction,
                update: if instruction.mnemonic() == Mnemonic::Cld {
                    crate::ir::X86BitUpdate::Reset
                } else {
                    crate::ir::X86BitUpdate::Set
                },
            }]
        }
        FlowControl::Next
            if divide
                && matches!(instruction.mnemonic(), Mnemonic::Div | Mnemonic::Idiv)
                && instruction.op_count() == 1 =>
        {
            match lift_wide_divide(&instruction) {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        FlowControl::Next
            if multiply_pair
                && matches!(instruction.mnemonic(), Mnemonic::Mul | Mnemonic::Imul)
                && instruction.op_count() == 1 =>
        {
            match lift_wide_multiply_pair(&instruction) {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        FlowControl::Next
            if multiply
                && instruction.mnemonic() == Mnemonic::Imul
                && instruction.op_count() >= 2 =>
        {
            match lift_imul(&instruction) {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        FlowControl::Next if arithmetic && is_alu(instruction.mnemonic()) => {
            match lift_alu(&instruction, cs_destination, enter_grouped) {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        FlowControl::Next if exchange && instruction.mnemonic() == Mnemonic::Xchg => {
            match lift_exchange(&instruction, memory_exchange) {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        FlowControl::Next
            if exchange && matches!(instruction.mnemonic(), Mnemonic::Cbw | Mnemonic::Cwd) =>
        {
            match lift_sign_extension(&instruction) {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        FlowControl::Next
            if extension && matches!(instruction.mnemonic(), Mnemonic::Movzx | Mnemonic::Movsx) =>
        {
            match lift_extension(&instruction) {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        FlowControl::Next if lea && instruction.mnemonic() == Mnemonic::Lea => {
            match lift_lea(&instruction) {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        // `ia.sinc:3728` `:IRET { pop22(IP); EIP = zext(IP); pop22(CS);
        // pop22(flags); return [EIP]; }`.
        FlowControl::Return
            if iret && matches!(instruction.mnemonic(), Mnemonic::Iret | Mnemonic::Iretd) =>
        {
            match lift_iret(&instruction) {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        // `ia.sinc:3773` `:JMP rm16` and `:3783` `:JMPF Mem` for the real-mode
        // 16-bit forms. A narrower fallback keeps the wide `0x66` forms and
        // any other indirect branch out of the model.
        FlowControl::IndirectBranch
            if indirect_jump && matches!(instruction.code(), Code::Jmp_rm16 | Code::Jmp_m1616) =>
        {
            match lift_indirect_jump(&instruction, &bytes[..length]) {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        FlowControl::IndirectBranch if indirect_jump => {
            return opaque(
                record,
                "only the 16-bit real-mode indirect jump forms are modeled",
            );
        }
        // `ia.sinc:4608` `:RETF` pops the offset and the selector; the near
        // `RET` above pops only the offset.
        FlowControl::Return
            if far_return
                && matches!(
                    instruction.code(),
                    Code::Retfw | Code::Retfw_imm16 | Code::Retfd | Code::Retfd_imm16
                ) =>
        {
            match lift_far_return(&instruction) {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        FlowControl::Return if model_return => match lift_return(&instruction) {
            Ok(effects) => effects,
            Err(reason) => return opaque(record, reason),
        },
        FlowControl::Interrupt if interrupt => {
            status = LiftStatus::Partial;
            match lift_interrupt(&instruction) {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        FlowControl::ConditionalBranch
            if count_branch
                && matches!(instruction.flow_control(), FlowControl::ConditionalBranch)
                && matches!(
                    instruction.mnemonic(),
                    Mnemonic::Jcxz | Mnemonic::Loop | Mnemonic::Loope | Mnemonic::Loopne
                ) =>
        {
            match lift_count_branch(&instruction) {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        FlowControl::Next
            if far_load
                && matches!(
                    instruction.mnemonic(),
                    Mnemonic::Lds | Mnemonic::Les | Mnemonic::Lss
                ) =>
        {
            match lift_far_load_with(&instruction, far_pointer) {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        FlowControl::Next
            if port_io
                && matches!(
                    instruction.mnemonic(),
                    Mnemonic::In
                        | Mnemonic::Out
                        | Mnemonic::Insb
                        | Mnemonic::Insw
                        | Mnemonic::Outsb
                        | Mnemonic::Outsw
                ) =>
        {
            match lift_port(&instruction, &bytes[..length]) {
                Ok(effects) => effects,
                Err(reason) => return opaque(record, reason),
            }
        }
        FlowControl::IndirectCall if far_call && instruction.code() == Code::Call_m1616 => {
            match lift_far_call_with(&instruction, cs_memory, far_pointer) {
                Ok(effects) => {
                    status = LiftStatus::Partial;
                    effects
                }
                Err(reason) => return opaque(record, reason),
            }
        }
        FlowControl::IndirectCall
            if indirect_call && matches!(instruction.code(), Code::Call_rm16) =>
        {
            match lift_indirect_call(&instruction, &bytes[..length]) {
                Ok(effects) => {
                    status = LiftStatus::Partial;
                    effects
                }
                Err(reason) => return opaque(record, reason),
            }
        }
        FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch | FlowControl::Call => {
            let Some(address) = crate::x86_16::direct_target(&instruction) else {
                return opaque(record, "real-mode indirect target is not modeled yet");
            };
            let target = ControlTarget::Direct { address };
            if instruction.flow_control() == FlowControl::Call {
                status = LiftStatus::Partial;
                // `ia.sinc:2952` `:CALLF ptr1616 { push22(CS); build ptr1616;
                // push22(&:2 inst_next); call ptr1616; }`: the frame holds the
                // old selector above the return offset, and the flat far
                // pointer is the target `direct_target` already reports.
                if far_call && instruction.code() == Code::Call_ptr1616 {
                    let mut effects = vec![
                        stack_write(stack_slot(-2), segment_selector("cs")),
                        stack_write(
                            stack_slot(-4),
                            Value::Constant {
                                value: u64::from(instruction.next_ip() as u16),
                                bits: 16,
                            },
                        ),
                        adjust_stack(BinaryOp::Subtract, 4),
                        Effect::Call { target },
                    ];
                    effects.push(Effect::Opaque {
                        reason: "real-mode callee effects are not modeled".to_owned(),
                    });
                    effects
                } else if call_stack && instruction.code() == Code::Call_rel16 {
                    // ia.sinc:2913 `:CALL rel16 … { push22(&:2 inst_next); call
                    // rel16; }`: the pushed word is the 16-bit offset of the
                    // next instruction, which `RET` re-adds to the CS base.
                    let mut effects = vec![
                        stack_write(
                            stack_slot(-2),
                            Value::Constant {
                                value: u64::from(instruction.next_ip() as u16),
                                bits: 16,
                            },
                        ),
                        adjust_stack(BinaryOp::Subtract, 2),
                        Effect::Call { target },
                    ];
                    // The callee's register effects stay unknown.
                    effects.push(Effect::Opaque {
                        reason: "real-mode callee effects are not modeled".to_owned(),
                    });
                    effects
                } else {
                    vec![
                        Effect::Call { target },
                        Effect::Opaque {
                            reason: "real-mode call stack and segment effects are not modeled"
                                .to_owned(),
                        },
                    ]
                }
            } else {
                // LOOP/JCXZ have counter semantics, unlike flag-based Jcc.
                let condition = if instruction.flow_control() == FlowControl::ConditionalBranch {
                    if instruction.condition_code() == iced_x86::ConditionCode::None {
                        return opaque(record, "real-mode counter branch is not modeled yet");
                    }
                    Some(format!("{:?}", instruction.condition_code()))
                } else {
                    None
                };
                // `ia.sinc:3781` `:JMPF ptr1616 { goto ptr1616; }` with the
                // real-mode `ptr1616` constructor (`:1520`): `reloc = j16*0x10
                // + imm16; CS = j16; export *[ram]:4 reloc;`. Schema 100
                // publishes both the CS base and the flat target.
                if far_pointer
                    && matches!(
                        instruction.op0_kind(),
                        OpKind::FarBranch16 | OpKind::FarBranch32
                    )
                {
                    match lift_direct_far_jump(&instruction) {
                        Ok(effects) => {
                            status = LiftStatus::Exact;
                            effects
                        }
                        Err(reason) => return opaque(record, reason),
                    }
                } else {
                    // Far jumps also change CS, so their target alone is partial.
                    let mut effects = vec![Effect::Branch { target, condition }];
                    if matches!(
                        instruction.op0_kind(),
                        OpKind::FarBranch16 | OpKind::FarBranch32
                    ) {
                        status = LiftStatus::Partial;
                        effects.push(Effect::Opaque {
                            reason: "far-jump CS update is not modeled".to_owned(),
                        });
                    }
                    effects
                }
            }
        }
        _ => {
            return opaque(
                record,
                "real-mode instruction or its flag, segment or interrupt effects are not \
                 modeled yet",
            );
        }
    };
    InstructionIr {
        address: record.address,
        size: record.size,
        bytes: record.bytes.as_str().into(),
        status,
        effects,
        pe_import: None,
    }
}

/// The ALU instructions of `ia.sinc` this slice lifts, at 8, 16 or 32 bits.
fn is_alu(mnemonic: Mnemonic) -> bool {
    matches!(
        mnemonic,
        Mnemonic::Add
            | Mnemonic::Adc
            | Mnemonic::Sub
            | Mnemonic::Sbb
            | Mnemonic::Cmp
            | Mnemonic::And
            | Mnemonic::Or
            | Mnemonic::Xor
            | Mnemonic::Test
            | Mnemonic::Inc
            | Mnemonic::Dec
            | Mnemonic::Neg
            | Mnemonic::Not
    )
}

fn lift_alu(
    instruction: &iced_x86::Instruction,
    cs_destination: bool,
    cs_source: bool,
) -> Result<Vec<Effect>, &'static str> {
    match instruction.mnemonic() {
        Mnemonic::Inc | Mnemonic::Dec | Mnemonic::Neg | Mnemonic::Not => {
            lift_unary_alu(instruction, cs_destination)
        }
        _ => lift_binary_alu(instruction, cs_destination, cs_source),
    }
}

/// `ia.sinc`'s two-operand ALU constructors. The result replaces the
/// destination for `ADD`, `ADC`, `SUB`, `SBB`, `AND`, `OR` and `XOR`; `CMP`
/// and `TEST` write only the flags. `0x83`'s `usimm8_16`/`usimm8_32` sign
/// extension is what `operand_immediate` reports for `Immediate8to16`/`32`.
fn lift_binary_alu(
    instruction: &iced_x86::Instruction,
    cs_destination: bool,
    cs_source: bool,
) -> Result<Vec<Effect>, &'static str> {
    if instruction.op_count() != 2 {
        return Err("real-mode arithmetic operand count is not modeled");
    }
    // The destination is an ordinary `rm16`, so an explicit override (a CS
    // base included) wins over the default segment.
    let Some(destination) = operand_location(instruction, 0, cs_destination) else {
        return Err("real-mode arithmetic destination is not modeled");
    };
    let bits = location_bits(&destination);
    if !matches!(bits, 8 | 16 | 32) {
        return Err("real-mode arithmetic operand width is not modeled");
    }
    let left = read(destination.clone());
    let right = if cs_source {
        operand_location(instruction, 1, true)
            .map(read)
            .or_else(|| operand_value(instruction, 1, bits))
    } else {
        operand_value(instruction, 1, bits)
    };
    let Some(right) = right else {
        return Err("real-mode arithmetic source is not modeled");
    };
    let (op, rule, writes_result) = match instruction.mnemonic() {
        Mnemonic::Add => (BinaryOp::Add, FlagRule::X86Add, true),
        Mnemonic::Adc => (BinaryOp::Add, FlagRule::X86AddCarry, true),
        Mnemonic::Sub => (BinaryOp::Subtract, FlagRule::X86Subtract, true),
        Mnemonic::Sbb => (BinaryOp::Subtract, FlagRule::X86SubtractBorrow, true),
        // ia.sinc CMP and TEST compute flags and leave the destination.
        Mnemonic::Cmp => (BinaryOp::Subtract, FlagRule::X86Subtract, false),
        Mnemonic::Test => (BinaryOp::And, FlagRule::X86Logic, false),
        Mnemonic::And => (BinaryOp::And, FlagRule::X86Logic, true),
        Mnemonic::Or => (BinaryOp::Or, FlagRule::X86Logic, true),
        Mnemonic::Xor => (BinaryOp::Xor, FlagRule::X86Logic, true),
        _ => return Err("real-mode arithmetic instruction is not modeled"),
    };
    Ok(
        if matches!(rule, FlagRule::X86AddCarry | FlagRule::X86SubtractBorrow) {
            // ia.sinc addCarryFlags/subCarryFlags snapshot CF before computing
            // both the result and flags. A plain binary operation loses CF.
            super::x86_core::carry_arithmetic(destination, right, op, rule)
        } else if writes_result {
            arithmetic_effects(destination, op, left, right, Some(rule))
        } else {
            vec![Effect::Flags {
                op,
                rule,
                left,
                right,
                bits,
            }]
        },
    )
}

/// The real-mode string instructions. `ia.sinc`'s `dseSI1`/`dseSI2` read
/// `seg16:SI` and `eseDI1`/`eseDI2` write and read `ES:DI`, advancing the
/// index in 16-bit arithmetic (`ia.sinc:1454`, `1460`). The repeat prefix
/// rules are those of the 64-bit lifter: `repe`/`repne` only for the
/// comparing forms, and `repne` never for a move, store or load.
/// `ia.sinc:3798` `:LAHF { AH=(SF<<7)|(ZF<<6)|(AF<<4)|(PF<<2)|2|CF; }` and
/// `ia.sinc:4676` `:SAHF { SF = (AH & 0x80) != 0; ZF = (AH & 0x40) != 0;
/// AF = (AH & 0x10) != 0; PF = (AH & 0x04) != 0; CF = (AH & 0x01) != 0; }`.
/// Neither rule names `opsize` or an address size, so a `0x66`/`0x67` prefix
/// leaves them unchanged; real mode keeps `AH` at `eax` bit 8.
fn lift_ah_flags(instruction: &iced_x86::Instruction) -> Result<Vec<Effect>, &'static str> {
    let ah = RegisterSlice {
        root: "eax".into(),
        low_bit: 8,
        bits: 8,
    };
    match instruction.mnemonic() {
        Mnemonic::Lahf => Ok(vec![Effect::X86LoadAhReal { destination: ah }]),
        // The flag rule reads the byte and preserves OF, exactly `SAHF`;
        // `right` is unused by `FlagRule::X86StoreAh`.
        Mnemonic::Sahf => Ok(vec![Effect::Flags {
            op: BinaryOp::Or,
            rule: crate::ir::FlagRule::X86StoreAh,
            left: read(Location::Register { slice: ah }),
            right: Value::Constant { value: 0, bits: 8 },
            bits: 8,
        }]),
        _ => Err("a non-real-mode AH flag form is not modeled"),
    }
}

fn lift_string(
    instruction: &iced_x86::Instruction,
    string_segment: bool,
    address_size_32: bool,
) -> Result<Vec<Effect>, &'static str> {
    use crate::ir::X86StringOp::*;
    let (op, element_bits) = match instruction.code() {
        // iced reports the prefix separately (`has_rep_prefix`), so each
        // form has one code.
        Code::Movsb_m8_m8 => (Move, 8),
        Code::Movsw_m16_m16 => (Move, 16),
        Code::Stosb_m8_AL => (Store, 8),
        Code::Stosw_m16_AX => (Store, 16),
        Code::Lodsb_AL_m8 => (Load, 8),
        Code::Lodsw_AX_m16 => (Load, 16),
        Code::Cmpsb_m8_m8 => (Compare, 8),
        Code::Cmpsw_m16_m16 => (Compare, 16),
        Code::Scasb_AL_m8 => (Scan, 8),
        Code::Scasw_AX_m16 => (Scan, 16),
        _ => return Err("real-mode string form is not modeled"),
    };
    // `ia.sinc:1119-1125` `seg16` reads the source through the prefix's
    // segment: `DS` with no prefix or `3Eh`, `CS`, `SS` or `ES` for the
    // others. FS/GS do not exist in this real-mode model, and `STOS`/`SCAS`
    // name only `ES:DI`, so a prefix on them stays the `ES:DI` form Ghidra
    // builds.
    let source_segment = if op.reads_source_index() {
        match instruction.segment_prefix() {
            Register::None => None,
            // An explicit `DS:` selects the same `DS:SI` the default states.
            Register::DS => None,
            prefix if string_segment => Some(
                segment_register(prefix)
                    .ok_or("a real-mode FS/GS source segment is not modeled")?
                    .to_owned(),
            ),
            _ => return Err("a real-mode string source segment override is not modeled"),
        }
    } else {
        None
    };
    // `ia.sinc:1452-1461` spells the 16-bit indices `SI`/`DI`; a `0x67`
    // address size would name `ESI`/`EDI` and the 32-bit `dseSI*`/`eseDI*`
    // forms.
    if string_segment && address_size_32 {
        return Err("a 32-bit address-size real-mode string form is not modeled");
    }
    if instruction.has_lock_prefix() {
        return Err("a locked real-mode string instruction is not modeled");
    }
    let repeat = match (instruction.has_rep_prefix(), instruction.has_repne_prefix()) {
        (false, false) => crate::ir::X86Repeat::None,
        (true, false) if op.compares() => crate::ir::X86Repeat::WhileEqual,
        (true, false) => crate::ir::X86Repeat::Count,
        (false, true) if op.compares() => crate::ir::X86Repeat::WhileNotEqual,
        _ => return Err("a repne-prefixed real-mode move, store or load is not modeled"),
    };
    Ok(vec![Effect::X86StringReal {
        op,
        element_bits,
        repeat,
        source_segment,
    }])
}

/// `ia.sinc:3273` `:DIV rm8 { AL = AX / rm8ext; AH = AX % rm8ext; }`,
/// `:DIV rm16 { tmp:4 = (zext(DX) << 16) | zext(AX); AX = tmp / rm16ext;
/// DX = tmp % rm16ext; }`, and `ia.sinc:3601`/`3606` for `IDIV`, which uses
/// `sext` and the signed `s/` and `s%`. The dividend and results are the
/// real-mode `eax`/`edx` slices, as for the multiply pair.
fn lift_wide_divide(instruction: &iced_x86::Instruction) -> Result<Vec<Effect>, &'static str> {
    if instruction.op_count() != 1 {
        return Err("real-mode divide operand count is not modeled");
    }
    let Some(divisor) = operand_location(instruction, 0, false) else {
        return Err("real-mode divide source is not modeled");
    };
    let bits = location_bits(&divisor);
    if !matches!(bits, 8 | 16) {
        return Err("real-mode divide operand width is not modeled");
    }
    let word = |root: &str| RegisterSlice {
        root: root.into(),
        low_bit: 0,
        bits: 16,
    };
    Ok(vec![Effect::X86DivideSlices {
        divisor: read(divisor),
        bits,
        signed: instruction.mnemonic() == Mnemonic::Idiv,
        accumulator: word("eax"),
        high: (bits == 16).then(|| word("edx")),
    }])
}

/// `ia.sinc:4224` `:MUL rm8 { AX=zext(AL)*zext(rm8); multflags(AH); }`,
/// `:MUL rm16 { tmp:4=zext(AX)*zext(rm16); DX=tmp(2); AX=tmp(0);
/// multflags(DX); }`, and `ia.sinc:3629`/`3630` for the `IMUL` pair with
/// `sext`. The implicit accumulator is `eax`/`edx` here because a real-mode
/// `AX`/`DX` is a 16-bit slice of those roots.
fn lift_wide_multiply_pair(
    instruction: &iced_x86::Instruction,
) -> Result<Vec<Effect>, &'static str> {
    if instruction.op_count() != 1 {
        return Err("real-mode multiply operand count is not modeled");
    }
    let Some(source) = operand_location(instruction, 0, false) else {
        return Err("real-mode multiply source is not modeled");
    };
    let bits = location_bits(&source);
    if !matches!(bits, 8 | 16) {
        return Err("real-mode multiply operand width is not modeled");
    }
    let word_slice = |root: &str| RegisterSlice {
        root: root.into(),
        low_bit: 0,
        bits: 16,
    };
    let accumulator = word_slice("eax");
    let high = (bits == 16).then(|| word_slice("edx"));
    Ok(vec![Effect::X86WideMultiplySlices {
        multiplier: read(source),
        bits,
        signed: instruction.mnemonic() == Mnemonic::Imul,
        accumulator,
        high,
    }])
}

/// `ia.sinc:3639` `:IMUL Reg16,rm16` and the `0x69`/`0x6b` three-operand
/// forms. Each computes `tmp:4 = sext(left) * sext(right)`, writes the low
/// half to the destination and updates CF/OF from
/// `imultflags(low,total)`: `CF = sext(low) != total`. That is exactly
/// `FlagRule::X86SignedMultiply`, which the 32-bit lifter already uses for
/// the same rule, so this copies `x86_32_ir::lift_imul`.
fn lift_imul(instruction: &iced_x86::Instruction) -> Result<Vec<Effect>, &'static str> {
    if !matches!(instruction.op_count(), 2 | 3) {
        return Err("real-mode multiply operand count is not modeled");
    }
    let Some(destination) = operand_location(instruction, 0, false) else {
        return Err("real-mode multiply destination is not modeled");
    };
    if !matches!(destination, Location::Register { .. }) {
        return Err("real-mode multiply destination is not a register");
    }
    let bits = location_bits(&destination);
    if !matches!(bits, 8 | 16 | 32) {
        return Err("real-mode multiply operand width is not modeled");
    }
    let operand_count = instruction.op_count();
    let Some(left) = operand_value(instruction, operand_count - 2, bits) else {
        return Err("real-mode multiply multiplicand is not modeled");
    };
    let Some(right) = operand_value(instruction, operand_count - 1, bits) else {
        return Err("real-mode multiply multiplier is not modeled");
    };
    Ok(arithmetic_effects(
        destination,
        BinaryOp::Multiply,
        left,
        right,
        Some(FlagRule::X86SignedMultiply),
    ))
}

/// `ia.sinc` `INC`/`DEC` (carry preserved), `NEG` (`negflags` then the
/// two's complement) and `NOT` (`~Rmr`, without a flag write).
fn lift_unary_alu(
    instruction: &iced_x86::Instruction,
    cs_destination: bool,
) -> Result<Vec<Effect>, &'static str> {
    if instruction.op_count() != 1 {
        return Err("real-mode arithmetic operand count is not modeled");
    }
    let Some(destination) = operand_location(instruction, 0, cs_destination) else {
        return Err("real-mode arithmetic destination is not modeled");
    };
    let bits = location_bits(&destination);
    if !matches!(bits, 8 | 16 | 32) {
        return Err("real-mode arithmetic operand width is not modeled");
    }
    let value = read(destination.clone());
    let (op, left, right, rule) = match instruction.mnemonic() {
        Mnemonic::Inc => (
            BinaryOp::Add,
            value,
            Value::Constant { value: 1, bits },
            Some(FlagRule::X86Increment),
        ),
        Mnemonic::Dec => (
            BinaryOp::Subtract,
            value,
            Value::Constant { value: 1, bits },
            Some(FlagRule::X86Decrement),
        ),
        Mnemonic::Neg => (
            BinaryOp::Subtract,
            Value::Constant { value: 0, bits },
            value,
            Some(FlagRule::X86Subtract),
        ),
        Mnemonic::Not => (
            BinaryOp::Xor,
            value,
            Value::Constant {
                value: u64::from(u32::MAX) >> (32 - bits),
                bits,
            },
            None,
        ),
        _ => return Err("real-mode arithmetic instruction is not modeled"),
    };
    Ok(arithmetic_effects(destination, op, left, right, rule))
}

/// `ia.sinc`'s register `XCHG`: both results use pre-instruction values.
/// A memory form is the `lockable.sinc:1228-1249` transaction: `alwaysLock`
/// builds LOCK() whether or not an `F0` prefix is present, the memory word
/// and the register swap from the pre-instruction state, and `UNLOCK()`
/// closes the pair. Schema 104 lifts it as one [`Effect::X86Exchange`]
/// instead of two ordinary writes, so the pair stays indivisible. Earlier
/// schemas keep the memory forms Opaque.
fn lift_exchange(
    instruction: &iced_x86::Instruction,
    memory_exchange: bool,
) -> Result<Vec<Effect>, &'static str> {
    if instruction.op_count() != 2 {
        return Err("real-mode exchange operand count is not modeled");
    }
    let left = operand_location(instruction, 0, true);
    let right = operand_location(instruction, 1, true);
    let (Some(left), Some(right)) = (&left, &right) else {
        return Err("real-mode exchange operands are not modeled");
    };
    match (left, right) {
        (Location::Register { slice: left }, Location::Register { slice: right }) => {
            lift_register_exchange(left.clone(), right.clone())
        }
        (Location::Memory { address, bits }, Location::Register { slice })
        | (Location::Register { slice }, Location::Memory { address, bits }) => {
            if !memory_exchange {
                return Err("memory exchange lock/unlock userops are not modeled");
            }
            if !matches!(bits, 8 | 16) {
                return Err("a non-byte or non-word memory exchange is not modeled");
            }
            if u16::from(slice.bits) != *bits {
                return Err("mixed-width memory exchange is not modeled");
            }
            Ok(vec![Effect::X86Exchange {
                address: address.clone(),
                register: slice.clone(),
                bits: *bits,
            }])
        }
        _ => Err("real-mode exchange operands are not modeled"),
    }
}

fn lift_register_exchange(
    left: RegisterSlice,
    right: RegisterSlice,
) -> Result<Vec<Effect>, &'static str> {
    if left.bits != right.bits {
        return Err("mixed-width exchange is not modeled");
    }
    if left == right {
        return Ok(vec![Effect::Nop]);
    }
    if left.root == right.root {
        // The only disjoint slices of a shared root are its two byte aliases.
        // Publish one 16-bit result so the write preserves the rest of the
        // root.
        let destination = Location::Register {
            slice: RegisterSlice {
                root: left.root,
                low_bit: 0,
                bits: 16,
            },
        };
        let value = Value::ByteSwap {
            value: Box::new(read(destination.clone())),
            bits: 16,
            lane_bits: 16,
        };
        return Ok(vec![write(destination, value)]);
    }
    Ok(vec![
        write(
            Location::Register {
                slice: left.clone(),
            },
            read(Location::Register {
                slice: right.clone(),
            }),
        ),
        write(
            Location::Register { slice: right },
            read(Location::Register { slice: left }),
        ),
    ])
}

/// ia.sinc:2972 CBW (`AX = sext(AL)`) and :2978 CWD
/// (`tmp:4 = sext(AX); DX = tmp(2)`). The high half equals AX s>>15.
fn lift_sign_extension(instruction: &iced_x86::Instruction) -> Result<Vec<Effect>, &'static str> {
    let (source, destination) = match instruction.mnemonic() {
        Mnemonic::Cbw => (Register::AL, Register::AX),
        Mnemonic::Cwd => (Register::AX, Register::DX),
        _ => return Err("real-mode sign extension is not modeled"),
    };
    let source = register_slice(source).ok_or("real-mode sign-extension source is not modeled")?;
    let destination =
        register_slice(destination).ok_or("real-mode sign-extension destination is not modeled")?;
    let bits = u16::from(destination.bits);
    let value = if source.bits == destination.bits {
        // The high word of Ghidra's sext(AX) replicates AX's sign bit.
        binary_constant(
            BinaryOp::ShiftArithmeticRight,
            read(Location::Register { slice: source }),
            u64::from(bits - 1),
            bits,
        )
    } else {
        Value::Extend {
            value: Box::new(read(Location::Register { slice: source })),
            bits,
            signed: true,
        }
    };
    Ok(vec![write(
        Location::Register { slice: destination },
        value,
    )])
}

/// ia.sinc's `MOVZX`/`MOVSX`: the 8- or 16-bit source is zero- or
/// sign-extended to the destination width. The destination is a general
/// register; the source is a register or a Mem16 load with the MOV rules
/// above. A 16-bit source in a 16-bit destination is still an extension in
/// the encoding, and the operation is exact.
fn lift_extension(instruction: &iced_x86::Instruction) -> Result<Vec<Effect>, &'static str> {
    if instruction.op_count() != 2 {
        return Err("real-mode extending move operand count is not modeled");
    }
    let Some(destination @ Location::Register { .. }) = operand_location(instruction, 0, false)
    else {
        return Err("real-mode extending move destination is not modeled");
    };
    let Some(source) = operand_location(instruction, 1, false) else {
        return Err("real-mode extending move source is not modeled");
    };
    let bits = location_bits(&destination);
    let source_bits = location_bits(&source);
    if !matches!(bits, 16 | 32) || !matches!(source_bits, 8 | 16) || source_bits > bits {
        return Err("real-mode extending move width is not modeled");
    }
    Ok(vec![write(
        destination,
        Value::Extend {
            value: Box::new(read(source)),
            bits,
            signed: instruction.mnemonic() == Mnemonic::Movsx,
        },
    )])
}

/// ia.sinc:3834 `LEA Reg16,addr16`: Reg16 = addr16. The destination
/// receives the effective offset, not memory contents. The offset alone: a
/// segment base would only be added by `segmentop` for a load, so the
/// `Value::Address` published here carries no segment and no linear width.
fn lift_lea(instruction: &iced_x86::Instruction) -> Result<Vec<Effect>, &'static str> {
    if instruction.code() != Code::Lea_r16_m {
        return Err("real-mode load-effective-address width is not modeled");
    }
    let Some(destination @ Location::Register { .. }) = operand_location(instruction, 0, false)
    else {
        return Err("real-mode load-effective-address destination is not modeled");
    };
    if location_bits(&destination) != 16 {
        return Err("real-mode load-effective-address width is not modeled");
    }
    let Some((base, index, displacement, absolute)) = mem16_parts(instruction) else {
        return Err("real-mode load-effective-address operand is not modeled");
    };
    let address = EffectiveAddress::from(EffectiveAddressParts {
        segment: None,
        base,
        index,
        index_signed: false,
        scale: instruction.memory_index_scale(),
        displacement,
        address_bits: 16,
        linear_bits: None,
        absolute,
    });
    Ok(vec![write(
        destination,
        Value::Address { address, bits: 16 },
    )])
}

fn operand_value(
    instruction: &iced_x86::Instruction,
    operand: u32,
    expected_bits: u16,
) -> Option<Value> {
    if let Some(location) = operand_location(instruction, operand, false) {
        return (location_bits(&location) == expected_bits).then(|| read(location));
    }
    operand_immediate(instruction, operand, expected_bits)
}

/// The 16-bit `SP` slice a real-mode stack transfer reads and writes. The rest
/// of the enclosing `esp` root is outside the instruction, as for every other
/// real-mode register write.
fn stack_pointer() -> RegisterSlice {
    RegisterSlice {
        root: "esp".into(),
        low_bit: 0,
        bits: 16,
    }
}

/// The stack slot `ia.sinc`'s `push22`/`pop22` address as `SS:SP+disp`: Mem16,
/// so the 16-bit offset wraps before the flat `segment << 4` base is added.
fn stack_slot(displacement: i64) -> Location {
    Location::Memory {
        address: stack_address(displacement),
        bits: 16,
    }
}

/// The `SS:SP+disp` address `push22`/`pop22` compute.
fn stack_address(displacement: i64) -> EffectiveAddress {
    EffectiveAddress::from(EffectiveAddressParts {
        segment: Some("ss".to_owned()),
        base: Some(stack_pointer()),
        index: None,
        index_signed: false,
        scale: 1,
        displacement,
        address_bits: 16,
        linear_bits: Some(32),
        absolute: None,
    })
}

/// `ia.sinc:4608` `:RETF { pop22(IP); pop22(CS); EIP = segment(CS,IP);
/// return [EIP]; }` and `ia.sinc:4629` `:RETF imm16 { pop22(IP);
/// EIP=zext(IP); pop22(CS); SP=SP+imm16; return [EIP]; }`.
///
/// The popped selector becomes the new `CS`, which is this tree's
/// `SelectorBase`, so the return continues at `(selector << 4) + IP` for the
/// plain form and at the bare `zext(IP)` for the `imm16` form, exactly as the
/// near returns differ (`ia.sinc:4600` against `:4621`). The target is
/// computed from the stack words rather than read back from `CS`, so it does
/// not depend on the order of the two effects.
fn lift_far_return(instruction: &iced_x86::Instruction) -> Result<Vec<Effect>, &'static str> {
    let (segment_cs, extra_bytes) = match instruction.code() {
        Code::Retfw if instruction.len() == 1 => (true, 0),
        Code::Retfw_imm16 if instruction.len() == 3 => {
            (false, u64::from(instruction.immediate16()))
        }
        _ => return Err("prefixed or wide far returns are not modeled"),
    };
    let offset = read(stack_slot(0));
    let selector = read(stack_slot(2));
    let target = if segment_cs {
        Value::Binary {
            op: BinaryOp::Add,
            left: Box::new(selector_base(selector.clone())),
            right: Box::new(Value::Extend {
                value: Box::new(offset),
                bits: 32,
                signed: false,
            }),
            bits: 32,
        }
    } else {
        Value::Extend {
            value: Box::new(offset),
            bits: 32,
            signed: false,
        }
    };
    Ok(vec![
        segment_base_write("cs", selector_base(selector)),
        adjust_stack(BinaryOp::Add, 4 + extra_bytes),
        Effect::RegisterReturn { target },
    ])
}

/// `ia.sinc:3728` `:IRET { pop22(IP); EIP = zext(IP); pop22(CS);
/// pop22(flags); return [EIP]; }`. The return target is the bare 16-bit
/// offset, not `segment(CS,IP)`, exactly as Ghidra writes it. The three popped
/// words leave `SP` six bytes higher.
fn lift_iret(instruction: &iced_x86::Instruction) -> Result<Vec<Effect>, &'static str> {
    if instruction.code() != Code::Iretw || instruction.len() != 1 {
        return Err("prefixed or wide IRET is not modeled");
    }
    let offset = read(stack_slot(0));
    Ok(vec![
        segment_base_write("cs", selector_base(read(stack_slot(2)))),
        // Ghidra pops the raw `flags` varnode (offset 0x280), not
        // `unpackflags`: the split CF/SF/etc varnodes at 0x200 stay intact.
        write(
            Location::Register {
                slice: RegisterSlice {
                    root: "flags".into(),
                    low_bit: 0,
                    bits: 16,
                },
            },
            read(stack_slot(4)),
        ),
        adjust_stack(BinaryOp::Add, 6),
        Effect::RegisterReturn {
            target: Value::Extend {
                value: Box::new(offset),
                bits: 32,
                signed: false,
            },
        },
    ])
}

/// `ia.sinc:3781` `:JMPF ptr1616 { goto ptr1616; }` with the real-mode
/// `ptr1616` constructor at `ia.sinc:1520`: `reloc = j16*0x10 + imm16;
/// CS = j16; export *[ram]:4 reloc;`. The selector is the immediate segment,
/// so the published CS base is `j16 << 4` and the branch target is the flat
/// `reloc`; a `0x66` form is `ptr1632` (`:3782`) and stays out of this slice.
fn lift_direct_far_jump(instruction: &iced_x86::Instruction) -> Result<Vec<Effect>, &'static str> {
    if instruction.mnemonic() != Mnemonic::Jmp || instruction.op0_kind() != OpKind::FarBranch16 {
        return Err("only the 16-bit real-mode direct far jump is modeled");
    }
    let selector = instruction.far_branch_selector();
    let offset = instruction.far_branch16();
    Ok(vec![
        segment_base_write(
            "cs",
            selector_base(Value::Constant {
                value: u64::from(selector),
                bits: 16,
            }),
        ),
        Effect::Branch {
            target: ControlTarget::Direct {
                address: crate::x86_16::segmented(selector, u64::from(offset)),
            },
            condition: None,
        },
    ])
}

/// `ia.sinc:3773` `:JMP rm16 … { local dest:4 = segment(currentCS,rm16);
/// goto [dest]; }` and `:3783` `:JMPF Mem { local farptr:4 = *Mem; CS =
/// farptr(2); local target = segment(CS,farptr:2); goto [target]; }`. The
/// `addrsize=1` and `opsize=1` rules target bare or wider offsets and stay
/// out of this slice.
fn lift_indirect_jump(
    instruction: &iced_x86::Instruction,
    bytes: &[u8],
) -> Result<Vec<Effect>, &'static str> {
    match instruction.code() {
        Code::Jmp_rm16 => {
            // A register target has no memory operand for `mem16_parts` to
            // reject, so inspect only the prefix bytes before `FF /4`.
            if instruction.op0_kind() == OpKind::Register
                && bytes[..instruction.len().saturating_sub(2)].contains(&0x67)
            {
                return Err("an address-size indirect jump is not modeled");
            }
            let location = operand_location(instruction, 0, true)
                .ok_or("a real-mode indirect jump target is not modeled")?;
            if location_bits(&location) != 16 {
                return Err("a non-word indirect jump target is not modeled");
            }
            Ok(vec![Effect::Branch {
                target: ControlTarget::Indirect {
                    value: cs_relative(read(location)),
                },
                condition: None,
            }])
        }
        Code::Jmp_m1616 => {
            let location = operand_location(instruction, 0, true)
                .ok_or("a real-mode far jump pointer is not modeled")?;
            if location_bits(&location) != 32 {
                return Err("a non-32-bit far jump pointer is not modeled");
            }
            // Ghidra reads one contiguous dword after translating Mem. Do
            // not wrap the selector's address independently at offset FFFF.
            let pointer = read(location);
            let offset = Value::Binary {
                op: BinaryOp::And,
                left: Box::new(pointer.clone()),
                right: Box::new(Value::Constant {
                    value: 0xffff,
                    bits: 16,
                }),
                bits: 16,
            };
            let selector = Value::Binary {
                op: BinaryOp::And,
                left: Box::new(Value::Binary {
                    op: BinaryOp::ShiftRight,
                    left: Box::new(pointer),
                    right: Box::new(Value::Constant {
                        value: 16,
                        bits: 32,
                    }),
                    bits: 32,
                }),
                right: Box::new(Value::Constant {
                    value: 0xffff,
                    bits: 16,
                }),
                bits: 16,
            };
            Ok(vec![
                segment_base_write("cs", selector_base(selector.clone())),
                Effect::Branch {
                    target: ControlTarget::Indirect {
                        value: Value::Binary {
                            op: BinaryOp::Add,
                            left: Box::new(selector_base(selector)),
                            right: Box::new(Value::Extend {
                                value: Box::new(offset),
                                bits: 32,
                                signed: false,
                            }),
                            bits: 32,
                        },
                    },
                    condition: None,
                },
            ])
        }
        _ => Err("only the 16-bit real-mode indirect jump forms are modeled"),
    }
}

/// `ia.sinc:4446` `:PUSHF { packflags(flags); push22(flags); }`,
/// `ia.sinc:4357` `:POPF { pop22(flags); unpackflags(flags); }`, and the
/// flag-only instructions Ghidra writes as one-flag assignments:
/// `ia.sinc:3002` `:CLI { IF = 0; }`, `:4908` `:STI { IF = 1; }`,
/// `:2996` `:CLC { CF = 0; }`, `:4902` `:STC { CF = 1; }` and `:3015`
/// `:CMC { CF = CF==0; }`.
fn lift_flags(
    instruction: &iced_x86::Instruction,
    bytes: &[u8],
) -> Result<Vec<Effect>, &'static str> {
    use crate::ir::{X86BitUpdate, X86Flag};
    let update = |flag, update| Ok(vec![Effect::X86FlagUpdate { flag, update }]);
    // `0x67` makes the stack address 32-bit (`push42`/`pop42` in ia.sinc), so
    // the two stack forms reject it exactly as `LEAVE` does.
    if matches!(instruction.code(), Code::Pushfw | Code::Popfw) && bytes.contains(&0x67) {
        return Err("a 32-bit stack address size is not modeled");
    }
    match instruction.code() {
        Code::Pushfw => Ok(vec![
            Effect::X86PushFlags {
                address: stack_address(-2),
            },
            adjust_stack(BinaryOp::Subtract, 2),
        ]),
        Code::Popfw => Ok(vec![
            Effect::X86PopFlags {
                address: stack_address(0),
            },
            adjust_stack(BinaryOp::Add, 2),
        ]),
        Code::Cli => update(X86Flag::Interrupt, X86BitUpdate::Reset),
        Code::Sti => update(X86Flag::Interrupt, X86BitUpdate::Set),
        Code::Clc => update(X86Flag::Carry, X86BitUpdate::Reset),
        Code::Stc => update(X86Flag::Carry, X86BitUpdate::Set),
        Code::Cmc => update(X86Flag::Carry, X86BitUpdate::Complement),
        _ => Err("this real-mode flag instruction is not modeled"),
    }
}

/// `SP = SP + bytes`, wrapped at 16 bits.
fn adjust_stack(op: BinaryOp, bytes: u64) -> Effect {
    let destination = Location::Register {
        slice: stack_pointer(),
    };
    Effect::Write {
        value: binary_constant(op, read(destination.clone()), bytes, 16),
        destination,
        zero_extend_upper: false,
    }
}

/// A real-mode register or memory write. Every slice keeps the rest of its
/// enclosing root, because real mode has no wider register whose upper half
/// this write would clear.
fn write(destination: Location, value: Value) -> Effect {
    Effect::Write {
        destination,
        value,
        zero_extend_upper: false,
    }
}

fn stack_write(destination: Location, value: Value) -> Effect {
    write(destination, value)
}

/// The word a real-mode `PUSH` or `POP` moves, from the decoder's own
/// stack-pointer increment. A `0x66` prefix moves a dword and stays out of
/// this slice.
fn stack_word(instruction: &iced_x86::Instruction) -> Result<u64, &'static str> {
    let bytes = instruction.stack_pointer_increment().abs();
    if bytes != 2 {
        return Err("real-mode stack transfer of this width is not modeled");
    }
    Ok(2)
}

/// `ia.sinc` `push22`: store the word at `SS:SP-2`, then leave `SP` there.
fn lift_push(
    instruction: &iced_x86::Instruction,
    segment_stack: bool,
) -> Result<Vec<Effect>, &'static str> {
    let bytes = stack_word(instruction)?;
    let value = match instruction.op0_kind() {
        // Follow Ghidra push22 exactly: mysave = x precedes SP -= 2,
        // including PUSH SP. Do not substitute CPU-generation heuristics.
        // `ia.sinc:4426` `PUSH ES { push22(ES); }`: the pushed word is the
        // selector, which this tree keeps as `selector << 4`.
        OpKind::Register
            if matches!(
                instruction.op0_register(),
                Register::ES | Register::CS | Register::SS | Register::DS
            ) =>
        {
            if !segment_stack {
                return Err("real-mode segment-register stack transfers are not modeled");
            }
            let Some(segment) = segment_register(instruction.op0_register()) else {
                return Err("an unsupported segment register is not modeled");
            };
            segment_selector(segment)
        }
        OpKind::Register | OpKind::Memory => {
            let location = operand_location(instruction, 0, false)
                .ok_or("real-mode memory or segment operand is not modeled yet")?;
            if location_bits(&location) != 16 {
                return Err("real-mode stack transfer of this width is not modeled");
            }
            read(location)
        }
        // `push imm8` sign-extends to the stack width (`push22(sext(imm8))`).
        _ => operand_immediate(instruction, 0, 16)
            .ok_or("real-mode stack immediate is not modeled yet")?,
    };
    Ok(vec![
        stack_write(stack_slot(-(bytes as i64)), value),
        adjust_stack(BinaryOp::Subtract, bytes),
    ])
}

/// `ia.sinc` `pop22`: read the word at `SS:SP`, then raise `SP` past it.
///
/// No 16-bit addressing mode names `SP`, so the destination of a memory form
/// can never be addressed through the incremented pointer.
fn lift_pop(
    instruction: &iced_x86::Instruction,
    segment_stack: bool,
) -> Result<Vec<Effect>, &'static str> {
    let bytes = stack_word(instruction)?;
    // `ia.sinc:4338` `POP ES { pop22(ES); }`: the popped word is the selector
    // and becomes the base the stack and string operations use.
    if let Some(segment) = segment_register(instruction.op0_register()) {
        if instruction.op0_kind() != OpKind::Register {
            return Err("a non-register segment destination is not modeled");
        }
        if !segment_stack {
            return Err("real-mode segment-register stack transfers are not modeled");
        }
        return Ok(vec![
            adjust_stack(BinaryOp::Add, bytes),
            segment_base_write(segment, selector_base(read(stack_slot(0)))),
        ]);
    }
    if instruction.op0_kind() == OpKind::Register
        && matches!(
            instruction.op0_register(),
            Register::ES | Register::CS | Register::SS | Register::DS
        )
    {
        return Err("an unsupported segment register is not modeled");
    }
    let destination = operand_location(instruction, 0, false)
        .ok_or("real-mode memory or segment operand is not modeled yet")?;
    if location_bits(&destination) != 16 {
        return Err("real-mode stack transfer of this width is not modeled");
    }
    // `POP SP` leaves the loaded word as the pointer: the increment happens
    // before the destination is written.
    if matches!(&destination, Location::Register { slice } if slice.root == "esp") {
        return Ok(vec![stack_write(destination, read(stack_slot(0)))]);
    }
    Ok(vec![
        adjust_stack(BinaryOp::Add, bytes),
        stack_write(destination, read(stack_slot(0))),
    ])
}

/// `ia.sinc:3762` `:JCXZ rel8 { if (CX==0) goto rel8; }`, `:LOOP` (`CX = CX
/// -1; if (CX!=0) goto rel8;`), and `:LOOPZ`/`:LOOPNZ`, which also test ZF.
/// The decrement is a separate write, as in the 64-bit lifter.
fn lift_count_branch(instruction: &iced_x86::Instruction) -> Result<Vec<Effect>, &'static str> {
    let Some(target) = crate::x86_16::direct_target(instruction) else {
        return Err("a real-mode counter branch target is not modeled");
    };
    let (decrement, zero_flag) = match instruction.code() {
        Code::Jcxz_rel8_16 => (false, None),
        Code::Loop_rel8_16_CX => (true, None),
        Code::Loope_rel8_16_CX => (true, Some(true)),
        Code::Loopne_rel8_16_CX => (true, Some(false)),
        _ => return Err("a real-mode counter branch is not modeled"),
    };
    let counter = RegisterSlice {
        root: "ecx".into(),
        low_bit: 0,
        bits: 16,
    };
    let mut effects = Vec::with_capacity(2);
    if decrement {
        let register = Location::Register {
            slice: counter.clone(),
        };
        effects.push(write(
            register.clone(),
            Value::Binary {
                op: BinaryOp::Subtract,
                left: Box::new(read(register)),
                right: Box::new(Value::Constant { value: 1, bits: 16 }),
                bits: 16,
            },
        ));
    }
    effects.push(Effect::X86CountBranch {
        target,
        counter,
        decrement,
        zero_flag,
    });
    Ok(effects)
}

/// The immediate vector of an `INT imm8` instruction record, or `None` for
/// any other instruction (including the trap and breakpoint forms the
/// lifter leaves opaque). The SSA call-site layer uses it to keep the
/// inputs of the call the lift already records.
pub(crate) fn interrupt_vector(instruction: &InstructionIr) -> Option<u8> {
    let mut bytes = [0u8; 15];
    let length = decode_hex_into(&instruction.bytes, &mut bytes)?;
    if length == 0 || length != instruction.size as usize {
        return None;
    }
    let decoded = crate::x86_16::decode(&bytes[..length], instruction.address);
    (decoded.code() == Code::Int_imm8).then(|| decoded.immediate8())
}

/// `ia.sinc:3703` `:INT imm8 { tmp:1 = imm8; intloc:$(SIZE) = swi(tmp);
/// call [intloc]; }`. The far call pushes the return offset and the CS
/// selector, then transfers through the 32-bit pointer at `0:4*imm8`.
fn lift_interrupt(instruction: &iced_x86::Instruction) -> Result<Vec<Effect>, &'static str> {
    if instruction.code() != Code::Int_imm8 {
        return Err("a trap, overflow or breakpoint interrupt is not modeled");
    }
    lift_interrupt_vector(instruction, instruction.immediate8())
}

/// Frozen pre-98 INT imm8 approximation, retained for replay. Ghidra's
/// `swi` userop does not itself specify these stack writes or an IVT load;
/// do not reuse this approximation for newly supported instructions.
fn lift_interrupt_vector(
    instruction: &iced_x86::Instruction,
    vector: u8,
) -> Result<Vec<Effect>, &'static str> {
    let entry = u64::from(vector) * 4;
    let pointer = Value::Read {
        location: Box::new(Location::Memory {
            address: EffectiveAddress::from(EffectiveAddressParts {
                segment: Some("0".to_owned()),
                base: None,
                index: None,
                index_signed: false,
                scale: 1,
                displacement: 0,
                address_bits: 16,
                linear_bits: Some(32),
                absolute: Some(entry),
            }),
            bits: 32,
        }),
    };
    Ok(vec![
        stack_write(
            stack_slot(-2),
            Value::Constant {
                value: u64::from(instruction.next_ip() as u16),
                bits: 16,
            },
        ),
        stack_write(stack_slot(-4), segment_selector("cs")),
        adjust_stack(BinaryOp::Subtract, 4),
        Effect::Call {
            target: ControlTarget::Indirect { value: pointer },
        },
        Effect::Opaque {
            reason: "interrupt handler effects are not modeled".to_owned(),
        },
    ])
}

/// `ia.sinc` `SHL`/`SHR`/`SAR`: the shared x86 shift rule, as in the 64-bit
/// lifter. In real mode the count is masked to five bits at every width.
fn lift_shift(instruction: &iced_x86::Instruction) -> Result<Vec<Effect>, &'static str> {
    if instruction.op_count() != 2 {
        return Err("a real-mode shift operand count is not modeled");
    }
    let Some(destination) = operand_location(instruction, 0, false) else {
        return Err("a real-mode shift destination is not modeled");
    };
    let bits = location_bits(&destination);
    if !matches!(bits, 8 | 16) {
        return Err("a real-mode shift width is not modeled");
    }
    let op = match instruction.mnemonic() {
        Mnemonic::Shl | Mnemonic::Sal => BinaryOp::X86ShiftLeft,
        Mnemonic::Shr => BinaryOp::X86ShiftRight,
        Mnemonic::Sar => BinaryOp::X86ShiftArithmeticRight,
        _ => return Err("a real-mode shift is not modeled"),
    };
    let Some(count) = operand_value(instruction, 1, 8) else {
        return Err("a real-mode shift count is not modeled");
    };
    let rule = match &count {
        Value::Constant { value, .. } if (value & 31) == 0 => None,
        _ => Some(FlagRule::X86Shift),
    };
    if matches!(destination, Location::Memory { .. })
        && !matches!(&count, Value::Constant { value, .. } if (value & 31) != 0)
    {
        return Err("a zero shift count may suppress a memory write");
    }
    let left = read(destination.clone());
    Ok(arithmetic_effects(destination, op, left, count, rule))
}

/// `ia.sinc:4645` `:ROL rm16,n1 { CF = rm16 s< 0; rm16 = (rm16 << 1) |
/// zext(CF); OF = CF ^ (rm16 s< 0); }` and the `CL`/`imm8` forms
/// `{ local cnt = CL & 0xf; … rolflags(rm16, CL & 0x1f); }`, with `:ROR`
/// (`ia.sinc:4660`) taking the mirror image.
///
/// The rotation is `count & 0xf` in Ghidra and `count % 16` here, the same
/// value; the flags are read with `count & 0x1f` in both, because the shared
/// rule masks a 16-bit operand with `0x1f`. `rolflags` (`ia.sinc:2192`) and
/// `rorflags` (`:2197`) preserve CF at a zero count and OF unless the count is
/// one. Schema 94 admits only the masked counts zero and one, which
/// `FlagRule::X86Rotate` states exactly. Schema 95 adds
/// [`FlagRule::X86RotatePreserveOf`] for the remaining known or `CL` counts:
/// it writes CF at every nonzero masked count and keeps OF above one.
fn lift_rotate(
    instruction: &iced_x86::Instruction,
    rotate_multi: bool,
) -> Result<Vec<Effect>, &'static str> {
    if instruction.op_count() != 2 {
        return Err("a real-mode rotate operand count is not modeled");
    }
    let Some(destination) = operand_location(instruction, 0, false) else {
        return Err("a real-mode rotate destination is not modeled");
    };
    let bits = location_bits(&destination);
    if !matches!(bits, 8 | 16) {
        return Err("a real-mode rotate width is not modeled");
    }
    let op = match instruction.mnemonic() {
        Mnemonic::Rol => BinaryOp::RotateLeft,
        Mnemonic::Ror => BinaryOp::RotateRight,
        _ => return Err("a real-mode rotate is not modeled"),
    };
    let Some(count) = operand_value(instruction, 1, 8) else {
        return Err("a real-mode rotate count is not modeled");
    };
    let masked = match &count {
        Value::Constant { value, .. } => Some(value & 31),
        _ => None,
    };
    if !rotate_multi && !matches!(masked, Some(0) | Some(1)) {
        return Err("Ghidra preserves OF for multi-bit rotates; schema 94 has no rule for it");
    }
    // A constant count of zero writes a register unchanged and leaves a memory
    // destination untouched, so only the register form is a plain move.
    let rule = match masked {
        Some(0) => None,
        Some(1) => Some(FlagRule::X86Rotate),
        _ if rotate_multi => Some(FlagRule::X86RotatePreserveOf),
        _ => return Err("Ghidra preserves OF for multi-bit rotates; schema 94 has no rule for it"),
    };
    if matches!(destination, Location::Memory { .. })
        && !matches!(&count, Value::Constant { value, .. } if (value & 31) != 0)
    {
        return Err("a zero rotate count may suppress a memory write");
    }
    let left = read(destination.clone());
    Ok(arithmetic_effects(destination, op, left, count, rule))
}

/// `ia.sinc:4468` `macro rcl16(dest, rotate_count) { local cnt =
/// (rotate_count & 0x1f) % 17; local tmp:4 = (zext(CF) << 16) | zext(dest);
/// tmp = (tmp << cnt) | (tmp >> (17 - cnt)); dest = tmp(0);
/// conditionalAssign(CF, cnt==0, CF, (tmp & 0x10000) != 0);
/// conditionalAssign(OF, cnt==1, CF ^ (dest s< 0), OF); }` and
/// `:RCR` (`ia.sinc:4526`), the same ring turned the other way.
/// `Effect::X86RotateCarry` is the 64-bit lifter's shape for exactly this
/// macro: mask, reduce modulo `bits + 1`, rotate the `CF:dest` ring.
///
/// Schema 94 to 98 admit only a constant masked count of zero or one, where
/// the shared effect's masked semantics agree with Ghidra. Schema 99 lifts
/// every known or `CL` count with [`X86RotateCarrySemantics::Ghidra`], which
/// reduces the ring count modulo 9 or 17 and preserves OF unless the reduced
/// count is one.
fn lift_rotate_carry(
    instruction: &iced_x86::Instruction,
    left: bool,
    rotate_carry_multi: bool,
) -> Result<Vec<Effect>, &'static str> {
    if instruction.op_count() != 2 {
        return Err("a real-mode rotate operand count is not modeled");
    }
    let Some(destination) = operand_location(instruction, 0, false) else {
        return Err("a real-mode rotate destination is not modeled");
    };
    let bits = location_bits(&destination);
    if !matches!(bits, 8 | 16) {
        return Err("a real-mode rotate width is not modeled");
    }
    let Some(count) = operand_value(instruction, 1, 8) else {
        return Err("a real-mode rotate count is not modeled");
    };
    let masked = match &count {
        Value::Constant { value, .. } => Some(value & 31),
        _ => None,
    };
    let semantics = if rotate_carry_multi {
        // A zero reduced count leaves a memory destination unwritten, and
        // this IR has no conditional write. A `CL` count may be zero at run
        // time, so only a constant nonzero reduced count is exact there.
        let ring = if bits == 8 { 9 } else { 17 };
        if matches!(destination, Location::Memory { .. })
            && !matches!(masked, Some(value) if value % ring != 0)
        {
            return Err("a zero or unknown carry-rotate count may suppress a memory write");
        }
        X86RotateCarrySemantics::Ghidra
    } else {
        // ia.sinc:4468/4526 preserve OF unless the reduced count is one.
        // The shared effect uses the masked count and undefines OF otherwise.
        // Until a versioned rule represents that difference, do not guess.
        if !matches!(masked, Some(0) | Some(1)) {
            return Err("multi-bit carry rotates need Ghidra's preserved OF rule");
        }
        X86RotateCarrySemantics::Masked
    };
    Ok(vec![Effect::X86RotateCarry {
        destination,
        count,
        left,
        bits,
        semantics,
    }])
}

/// `ia.sinc:5235` `:XLAT seg16^BX is vexMode=0 & addrsize=0 & seg16 &
/// byte=0xd7; BX { tmp:$(SIZE) = 0; ptr2(tmp,BX+zext(AL)); AL = *tmp; }`:
/// one byte from `seg16:(BX + zext(AL))` into `AL`.
fn lift_translate(
    instruction: &iced_x86::Instruction,
    bytes: &[u8],
) -> Result<Vec<Effect>, &'static str> {
    if instruction.code() != Code::Xlat_m8 {
        return Err("a non-byte XLAT is not modeled");
    }
    // The quoted rule is the `addrsize=0` one; `ia.sinc` has a separate
    // `addrsize=1` rule that indexes with a 32-bit base, which this tree does
    // not model, so a `0x67` override stays opaque. XLAT has a single-byte
    // opcode and no operands, so every other byte is a prefix.
    if bytes.len() > 1 && bytes[..bytes.len() - 1].contains(&0x67) {
        return Err("a 32-bit address size XLAT is not modeled");
    }
    let segment = default_segment(instruction, true)
        .filter(|segment| !matches!(*segment, "fs" | "gs"))
        .ok_or("a real-mode translate segment is not modeled")?;
    let byte_register = |root: &str, bits: u8| RegisterSlice {
        root: root.into(),
        low_bit: 0,
        bits,
    };
    // `BX + zext(AL)`: a 16-bit base and the 8-bit accumulator as an index,
    // so the sum wraps at 16 bits like `ptr2`.
    let address = EffectiveAddress::from(EffectiveAddressParts {
        segment: Some(segment.to_owned()),
        base: Some(byte_register("ebx", 16)),
        index: Some(byte_register("eax", 8)),
        index_signed: false,
        scale: 1,
        displacement: 0,
        address_bits: 16,
        linear_bits: Some(32),
        absolute: None,
    });
    Ok(vec![write(
        Location::Register {
            slice: byte_register("eax", 8),
        },
        read(Location::Memory { address, bits: 8 }),
    )])
}

/// Schema 102's check of the 16-bit-address `ENTER` constructors. The
/// flat `low5=0x00` form (`ia.sinc:3406`) reuses the old single-store lift.
/// The one-level `:3412` has two stores, which conflict on the IR Memory
/// output without a grouped representation. Every other value reaches the
/// generic `:3447` rule,
/// whose `segment(seg16,BPt)` reads and `segment(SS,SPt)` writes are staged
/// sequentially. A dynamic entry `BP` can make a source word alias the saved
/// `BP` or an earlier destination, which the pre-instruction-read IR cannot
/// express, so those forms stay Opaque. A `0x67` prefix selects Ghidra's
/// 32-bit stack constructors instead (schema 100's `push42` forms) and is not
/// this 16-bit-addressed model.
fn lift_enter_frames_overlap(
    instruction: &iced_x86::Instruction,
    address_size_32: bool,
) -> Result<Vec<Effect>, &'static str> {
    if address_size_32 {
        return Err("a 32-bit address-size ENTER is not modeled");
    }
    if !matches!(
        instruction.code(),
        Code::Enterw_imm16_imm8 | Code::Enterd_imm16_imm8
    ) {
        return Err("an ENTER form is not modeled");
    }
    let frames = u16::from(instruction.immediate8_2nd());
    match frames & 0x1f {
        0 => {
            // This specialized Ghidra constructor constrains addrsize, not
            // opsize: even 66 uses push22/BP/SP. Normalize only this stage's
            // decoded code for the word helper, not older schema dispatch.
            let mut word = *instruction;
            word.set_code(Code::Enterw_imm16_imm8);
            lift_enter(&word, true)
        }
        1 => Err("a one-level ENTER requires two writes to one resulting memory state"),
        _ => Err("a nested ENTER frame copy's sequential stack/source overlap is not modeled"),
    }
}

/// Schema 103's whole 16-bit-address `ENTER` family as one
/// [`Effect::X86EnterFrame`]. The flat and one-level rules (`ia.sinc:3406` and
/// `:3412`) constrain address size but not operand size, so a `0x66` form uses
/// their word pushes; the generic `:3447` rule requires 16-bit operand size,
/// so a wide generic form stays opaque. `seg16` is the copy's source segment
/// (`DS` by default, overridable by `CS`/`SS`/`ES`); `FS`/`GS` do not exist in
/// this model. A `0x67` address size selects Ghidra's 32-bit stack
/// constructors and stays opaque.
fn lift_enter_grouped(
    instruction: &iced_x86::Instruction,
    address_size_32: bool,
) -> Result<Vec<Effect>, &'static str> {
    if address_size_32 {
        return Err("a 32-bit address-size ENTER is not modeled");
    }
    if !matches!(
        instruction.code(),
        Code::Enterw_imm16_imm8 | Code::Enterd_imm16_imm8
    ) {
        return Err("an ENTER form is not modeled");
    }
    let frames = instruction.immediate8_2nd();
    let (copies, pushes_frame_word) = crate::ir::x86_enter_shape(frames);
    if copies > 0 && instruction.code() != Code::Enterw_imm16_imm8 {
        return Err("a generic ENTER frame copy with a 32-bit operand size is not modeled");
    }
    let source_segment = if copies == 0 {
        None
    } else {
        let segment = default_segment(instruction, true)
            .filter(|segment| !matches!(*segment, "fs" | "gs"))
            .ok_or("a real-mode ENTER source segment is not modeled")?;
        (segment != "ds").then(|| segment.to_owned())
    };
    debug_assert_eq!(pushes_frame_word, frames & 0x1f != 0);
    Ok(vec![Effect::X86EnterFrame {
        allocation: instruction.immediate16(),
        frames,
        source_segment,
    }])
}

/// `ia.sinc:3363` `:ENTER imm16,enterFrames … enterFrames & low5=0x00
/// { push42(BP); BP = SP; SP = SP - imm16; }`. Nested frames copy words and
/// stay opaque; only the zero-nesting form is modeled.
fn lift_enter(
    instruction: &iced_x86::Instruction,
    enter_frames: bool,
) -> Result<Vec<Effect>, &'static str> {
    if instruction.code() != Code::Enterw_imm16_imm8 {
        return Err("a wide ENTER is not modeled");
    }
    let allocation = instruction.immediate16();
    // push22(BP) leaves SP two below the entry value, and BP becomes that.
    let frame = Value::Binary {
        op: BinaryOp::Subtract,
        left: Box::new(read(Location::Register {
            slice: stack_pointer(),
        })),
        right: Box::new(Value::Constant { value: 2, bits: 16 }),
        bits: 16,
    };
    // `ia.sinc:3406` selects the flat form on `enterFrames & low5=0x00` and
    // `ia.sinc:3412` the one-level form on `enterFrames & low5=0x01`; both
    // test only the low five bits, while `ia.sinc:3447`'s generic rule builds
    // `enterFrames - 1` from the whole byte. This lift reproduces that exactly.
    let frames = u16::from(instruction.immediate8_2nd());
    if !enter_frames && frames != 0 {
        // Every earlier schema rejects a nonzero nesting level outright.
        return Err("a nested ENTER frame copy is not modeled");
    }
    let copies = match frames & 0x1f {
        0 => {
            let lowered = Value::Binary {
                op: BinaryOp::Subtract,
                left: Box::new(frame.clone()),
                right: Box::new(Value::Constant {
                    value: u64::from(allocation),
                    bits: 16,
                }),
                bits: 16,
            };
            return Ok(vec![
                stack_write(stack_slot(-2), read(word_register("ebp"))),
                write(word_register("ebp"), frame),
                write(
                    Location::Register {
                        slice: stack_pointer(),
                    },
                    lowered,
                ),
            ]);
        }
        // `ia.sinc:3412` pushes the frame word without a copy; `ia.sinc:3447`
        // copies `enterFrames - 1` words first.
        1 => 0,
        _ => usize::from(frames - 1),
    };
    // `ia.sinc:3447`: `BPt`/`SPt` walk down from `BP` and from the post-push
    // `SP`, copying `enterFrames - 1` words of the caller's frame chain, and
    // both registers then step down by the same `2 * (enterFrames - 1)`.
    let mut effects = Vec::with_capacity(copies + 4);
    effects.push(stack_write(stack_slot(-2), read(word_register("ebp"))));
    for level in 1..=copies {
        let offset = 2 * level as i64;
        effects.push(write(
            stack_slot(-2 - offset),
            read(Location::Memory {
                address: bp_address(-offset),
                bits: 16,
            }),
        ));
    }
    // `push22(frameTemp)` stores the frame word itself, two below the copies.
    let slot = -4 - 2 * copies as i64;
    effects.push(stack_write(stack_slot(slot), frame.clone()));
    effects.push(write(word_register("ebp"), frame));
    let lowered = Value::Binary {
        op: BinaryOp::Subtract,
        left: Box::new(read(Location::Register {
            slice: stack_pointer(),
        })),
        right: Box::new(Value::Constant {
            value: u64::from(allocation) + 4 + 2 * copies as u64,
            bits: 16,
        }),
        bits: 16,
    };
    effects.push(write(
        Location::Register {
            slice: stack_pointer(),
        },
        lowered,
    ));
    Ok(effects)
}

/// The `SS:BP+disp` address `ia.sinc:3447`'s frame-chain copy reads.
fn bp_address(displacement: i64) -> EffectiveAddress {
    EffectiveAddress::from(EffectiveAddressParts {
        segment: Some("ss".to_owned()),
        base: Some(RegisterSlice {
            root: "ebp".into(),
            low_bit: 0,
            bits: 16,
        }),
        index: None,
        index_signed: false,
        scale: 1,
        displacement,
        address_bits: 16,
        linear_bits: Some(32),
        absolute: None,
    })
}

/// A word slice of a real-mode register root.
fn word_register(root: &str) -> Location {
    Location::Register {
        slice: RegisterSlice {
            root: root.into(),
            low_bit: 0,
            bits: 16,
        },
    }
}

/// `ia.sinc:4441` `:PUSHA { local tmp=SP; push22(AX); push22(CX); push22(DX);
/// push22(BX); push22(tmp); push22(BP); push22(SI); push22(DI); }`.
///
/// Every IR effect reads the state before the instruction, so the saved `tmp`
/// slot is the entry `SP` itself and the stores are offsets from it.
fn lift_push_all(instruction: &iced_x86::Instruction) -> Result<Vec<Effect>, &'static str> {
    if instruction.code() != Code::Pushaw {
        return Err("a wide PUSHA is not modeled");
    }
    let mut effects = Vec::with_capacity(9);
    for (root, displacement) in [
        ("eax", -2),
        ("ecx", -4),
        ("edx", -6),
        ("ebx", -8),
        ("esp", -10),
        ("ebp", -12),
        ("esi", -14),
        ("edi", -16),
    ] {
        effects.push(stack_write(
            stack_slot(displacement),
            read(word_register(root)),
        ));
    }
    effects.push(adjust_stack(BinaryOp::Subtract, 16));
    Ok(effects)
}

/// `ia.sinc:4353` `:POPA { pop22(DI); pop22(SI); pop22(BP); tmp:2=0;
/// pop22(tmp); pop22(BX); pop22(DX); pop22(CX); pop22(AX); }`. The saved `SP`
/// slot is discarded, so `SP` rises past it with the rest.
fn lift_pop_all(instruction: &iced_x86::Instruction) -> Result<Vec<Effect>, &'static str> {
    if instruction.code() != Code::Popaw {
        return Err("a wide POPA is not modeled");
    }
    let mut effects = Vec::with_capacity(8);
    for (root, displacement) in [
        ("edi", 0),
        ("esi", 2),
        ("ebp", 4),
        ("ebx", 8),
        ("edx", 10),
        ("ecx", 12),
        ("eax", 14),
    ] {
        effects.push(write(word_register(root), read(stack_slot(displacement))));
    }
    effects.push(adjust_stack(BinaryOp::Add, 16));
    Ok(effects)
}

/// ia.sinc:3853: SP = BP; pop22(BP). All IR effects read the old state:
/// collapse the intermediate SP write into SS:old-BP and old-BP+2.
fn lift_leave(
    instruction: &iced_x86::Instruction,
    bytes: &[u8],
) -> Result<Vec<Effect>, &'static str> {
    if instruction.code() != iced_x86::Code::Leavew || bytes.contains(&0x67) {
        return Err("LEAVE address or operand size override is not modeled");
    }
    let base_pointer = Location::Register {
        slice: register_slice(Register::BP).ok_or("real-mode frame base pointer is not modeled")?,
    };
    let stack_pointer = Location::Register {
        slice: stack_pointer(),
    };
    let Location::Memory { mut address, bits } = stack_slot(0) else {
        unreachable!()
    };
    address.base = register_slice(Register::BP);
    Ok(vec![
        stack_write(
            stack_pointer,
            binary_constant(BinaryOp::Add, read(base_pointer.clone()), 2, 16),
        ),
        stack_write(base_pointer, read(Location::Memory { address, bits })),
    ])
}

/// ia.sinc's real-mode near returns, which pop the 16-bit `IP` from `SS:SP`:
/// `RET` targets `segment(CS,IP)`, while `RET imm16` targets `zext(IP)` and
/// then advances `SP` by the immediate.
///
/// A prefix or a wider operand size changes the popped width (Ghidra's
/// `pop42`/`pop24` forms) or the address size, so those returns stay opaque
/// instead of guessing.
fn lift_return(instruction: &iced_x86::Instruction) -> Result<Vec<Effect>, &'static str> {
    let (segment_cs, extra_bytes) = match instruction.code() {
        Code::Retnw if instruction.len() == 1 => (true, 0),
        Code::Retnw_imm16 if instruction.len() == 3 => {
            (false, u64::from(instruction.immediate16()))
        }
        _ => return Err("prefixed or wide near returns are not modeled"),
    };
    let target = if segment_cs {
        cs_relative(read(stack_slot(0)))
    } else {
        // ia.sinc's `RET imm16`: `EIP = zext(IP)`, unlike `RET`'s segmented
        // target.
        Value::Extend {
            value: Box::new(read(stack_slot(0))),
            bits: 32,
            signed: false,
        }
    };
    Ok(vec![
        adjust_stack(BinaryOp::Add, 2 + extra_bytes),
        Effect::RegisterReturn { target },
    ])
}

/// `EIP = segment(CS,IP)` from ia.sinc's near `RET`: the
/// `(zext(CS) << 4) + zext(IP)` of `x86-16-real.pspec`'s `segmentop`. `CS` is
/// the tracked segment base, never a constant chosen here.
fn cs_relative(offset: Value) -> Value {
    Value::Binary {
        op: BinaryOp::Add,
        left: Box::new(Value::Address {
            address: EffectiveAddress::from(EffectiveAddressParts {
                segment: Some("cs".to_owned()),
                base: None,
                index: None,
                index_signed: false,
                scale: 1,
                displacement: 0,
                address_bits: 16,
                linear_bits: Some(32),
                absolute: Some(0),
            }),
            bits: 32,
        }),
        right: Box::new(Value::Extend {
            value: Box::new(offset),
            bits: 32,
            signed: false,
        }),
        bits: 32,
    }
}

/// `ia.sinc:694` `attach variables Sreg [ ES CS SS DS FS GS _ _ ]`, real-mode
/// half: FS/GS do not exist in real mode.
fn segment_register(register: Register) -> Option<&'static str> {
    match register {
        Register::ES => Some("es"),
        Register::CS => Some("cs"),
        Register::SS => Some("ss"),
        Register::DS => Some("ds"),
        _ => None,
    }
}

/// A selector stored where this tree keeps a base: x86-16-real.pspec's
/// segmentop is `(zext(base) << 4) + zext(inner)`, so a loaded or pushed
/// selector becomes a base by shifting left four.
fn selector_base(selector: Value) -> Value {
    Value::Binary {
        op: BinaryOp::ShiftLeft,
        left: Box::new(selector),
        right: Box::new(Value::Constant { value: 4, bits: 32 }),
        bits: 32,
    }
}

fn segment_base_write(segment: &str, value: Value) -> Effect {
    Effect::Write {
        destination: Location::SegmentBase {
            segment: segment.to_owned(),
        },
        value,
        zero_extend_upper: false,
    }
}

/// The selector a segment register holds: ia.sinc's `Sreg` read, which is
/// this tree's base shifted back by the four bits segmentop adds.
fn segment_selector(segment: &str) -> Value {
    Value::Binary {
        op: BinaryOp::ShiftRight,
        left: Box::new(read(Location::SegmentBase {
            segment: segment.to_owned(),
        })),
        right: Box::new(Value::Constant { value: 4, bits: 64 }),
        bits: 64,
    }
}

/// ia.sinc:4012 `MOV Rmr16,Sreg`. A memory destination and the non-real-mode
/// FS/GS stay opaque; reading CS is allowed because only a CS write changes
/// instruction fetch.
fn lift_segment_read(
    instruction: &iced_x86::Instruction,
    segment_write: bool,
) -> Result<Vec<Effect>, &'static str> {
    // `ia.sinc:4012` `:MOV m16,Sreg is vexMode=0 & byte=0x8c; (mod != 3 &
    // Sreg) ... & m16 { m16 = Sreg; }`: the word stored is the selector, which
    // this tree keeps as `base >> 4`, read through the same Mem16 rules as
    // any other word store.
    if instruction.op0_kind() != OpKind::Register {
        if !segment_write {
            return Err("a segment read into memory is not modeled");
        }
        let Some(segment) = segment_register(instruction.op1_register()) else {
            return Err("an unsupported segment register is not modeled");
        };
        // The destination is an ordinary `m16`, so an explicit override wins
        // and the tracked CS base serves a CS-relative store.
        let location = operand_location(instruction, 0, true)
            .ok_or("a real-mode memory segment destination is not modeled")?;
        if location_bits(&location) != 16 {
            return Err("a non-word segment store is not modeled");
        }
        return Ok(vec![write(location, segment_selector(segment))]);
    }
    let Some(destination) = register_slice(instruction.op0_register()) else {
        return Err("a non-general segment destination is not modeled");
    };
    if destination.bits != 16 {
        return Err("a non-word segment destination is not modeled");
    }
    let Some(segment) = segment_register(instruction.op1_register()) else {
        return Err("an unsupported segment register is not modeled");
    };
    Ok(vec![Effect::Write {
        destination: Location::Register { slice: destination },
        value: segment_selector(segment),
        zero_extend_upper: false,
    }])
}

/// The word at `offset` bytes past a memory operand. `Mem16` stores a
/// displacement-only address in `absolute`, so both spellings advance.
fn word_after(location: &Location, offset: u64) -> Result<Value, &'static str> {
    let Location::Memory { address, .. } = location else {
        return Err("a register far pointer is not modeled");
    };
    let mut parts = address.clone().into_parts();
    parts.absolute = match parts.absolute {
        Some(absolute) => Some(absolute + offset),
        None => {
            parts.displacement +=
                i64::try_from(offset).map_err(|_| "a far pointer offset is not modeled")?;
            None
        }
    };
    Ok(read(Location::Memory {
        address: EffectiveAddress::from(parts),
        bits: 16,
    }))
}

/// The offset and selector words of one contiguous 32-bit far-pointer read,
/// the way `local farptr:4 = *Mem` names them in Ghidra: the Mem16 address is
/// translated once, then four flat bytes are read. A pointer whose effective
/// offset is `FFFF` therefore ends at the next linear byte, not at offset
/// `0001` of the same segment.
fn far_pointer_words(location: &Location) -> Result<(Value, Value), &'static str> {
    let Location::Memory { address, .. } = location else {
        return Err("a register far pointer is not modeled");
    };
    let pointer = read(Location::Memory {
        address: address.clone(),
        bits: 32,
    });
    let offset = Value::Binary {
        op: BinaryOp::And,
        left: Box::new(pointer.clone()),
        right: Box::new(Value::Constant {
            value: 0xffff,
            bits: 16,
        }),
        bits: 16,
    };
    let selector = Value::Binary {
        op: BinaryOp::And,
        left: Box::new(Value::Binary {
            op: BinaryOp::ShiftRight,
            left: Box::new(pointer),
            right: Box::new(Value::Constant {
                value: 16,
                bits: 32,
            }),
            bits: 32,
        }),
        right: Box::new(Value::Constant {
            value: 0xffff,
            bits: 16,
        }),
        bits: 16,
    };
    Ok((offset, selector))
}

/// ia.sinc:2956 `:CALLF Mem … { local farptr:4 = * Mem; push22(CS);
/// push22(&:2 inst_next); CS = farptr(2); local addrptr = segment(CS,farptr:2);
/// call [addrptr]; }`: the frame is the old selector above the return offset,
/// and the call continues at the loaded selector and offset.
fn lift_far_call(
    instruction: &iced_x86::Instruction,
    cs_memory: bool,
) -> Result<Vec<Effect>, &'static str> {
    lift_far_call_with(instruction, cs_memory, false)
}

/// `ia.sinc:2956` with the schema-100 correction: `farptr:4` is one flat
/// dword read. Computing the selector with a second effective address at
/// `offset + 2` would wrap a pointer at `FFFF` back to `0001` in the same
/// segment, but Ghidra's `*Mem` reads four contiguous bytes.
fn lift_far_call_with(
    instruction: &iced_x86::Instruction,
    cs_memory: bool,
    contiguous: bool,
) -> Result<Vec<Effect>, &'static str> {
    if instruction.code() != Code::Call_m1616 {
        return Err("only the real-mode far indirect call is modeled");
    }
    let location = operand_location(instruction, 0, cs_memory)
        .ok_or("a real-mode far pointer is not modeled")?;
    if location_bits(&location) != 32 {
        return Err("a non-32-bit far pointer is not modeled");
    }
    let (offset, selector) = if contiguous {
        far_pointer_words(&location)?
    } else {
        (word_after(&location, 0)?, word_after(&location, 2)?)
    };
    Ok(vec![
        // CS = farptr(2) and the target both read the loaded selector, so the
        // order of the writes does not matter.
        stack_write(stack_slot(-2), segment_selector("cs")),
        stack_write(
            stack_slot(-4),
            Value::Constant {
                value: u64::from(instruction.next_ip() as u16),
                bits: 16,
            },
        ),
        adjust_stack(BinaryOp::Subtract, 4),
        segment_base_write("cs", selector_base(selector.clone())),
        Effect::Call {
            target: ControlTarget::Indirect {
                value: Value::Binary {
                    op: BinaryOp::Add,
                    left: Box::new(selector_base(selector)),
                    right: Box::new(Value::Extend {
                        value: Box::new(offset),
                        bits: 32,
                        signed: false,
                    }),
                    bits: 32,
                },
            },
        },
        Effect::Opaque {
            reason: "real-mode callee effects are not modeled".to_owned(),
        },
    ])
}

/// `ia.sinc:765` `define pcodeop in;` / `:766` `define pcodeop out;` with the
/// register and string rules Ghidra gives them: `:IN AL, imm8 { tmp:1 = imm8;
/// AL = in(tmp); }` (`:3672`), `:OUT imm8,AL { tmp:1 = imm8; out(tmp,AL); }`
/// (`:4291`), and `:INSB^rep^reptail eseDI1,DX { … eseDI1 = in(DX); … }`
/// (`:3696`) / `:OUTSB^rep^reptail DX,dseSI1 { … out(dseSI1,DX); … }`
/// (`:4298`). The port is the immediate byte or `DX`, and only the `rep`
/// prefix belongs to the string forms.
fn lift_port(
    instruction: &iced_x86::Instruction,
    bytes: &[u8],
) -> Result<Vec<Effect>, &'static str> {
    // The accumulator's low byte or word; `ia.sinc` names `AL`/`AX`.
    let word_slice = |bits: u8| RegisterSlice {
        root: "eax".into(),
        low_bit: 0,
        bits,
    };
    let port = |immediate: Option<u64>,
                register: Option<Register>|
     -> Result<Value, &'static str> {
        match (immediate, register) {
            // `tmp:1 = imm8`: the port is the immediate byte.
            (Some(port), None) => Ok(Value::Constant {
                value: port,
                bits: 8,
            }),
            (None, Some(register)) => Ok(read(Location::Register {
                slice: register_slice(register).ok_or("a non-word port register is not modeled")?,
            })),
            _ => Err("an unspecified port is not modeled"),
        }
    };
    match instruction.code() {
        Code::In_AL_imm8 | Code::In_AX_imm8 | Code::In_AL_DX | Code::In_AX_DX => {
            let bits = if matches!(instruction.code(), Code::In_AL_imm8 | Code::In_AL_DX) {
                8
            } else {
                16
            };
            let immediate = matches!(instruction.code(), Code::In_AL_imm8 | Code::In_AX_imm8)
                .then(|| u64::from(instruction.immediate8()));
            let port = port(immediate, immediate.is_none().then_some(Register::DX))?;
            Ok(vec![Effect::X86PortIn {
                port,
                destination: word_slice(bits),
                bits: u16::from(bits),
            }])
        }
        Code::Out_imm8_AL | Code::Out_imm8_AX | Code::Out_DX_AL | Code::Out_DX_AX => {
            let bits = if matches!(instruction.code(), Code::Out_imm8_AL | Code::Out_DX_AL) {
                8
            } else {
                16
            };
            let immediate = matches!(instruction.code(), Code::Out_imm8_AL | Code::Out_imm8_AX)
                .then(|| u64::from(instruction.immediate8()));
            let port = port(immediate, immediate.is_none().then_some(Register::DX))?;
            Ok(vec![Effect::X86PortOut {
                port,
                source: word_slice(bits),
                bits: u16::from(bits),
            }])
        }
        Code::Insb_m8_DX | Code::Insw_m16_DX | Code::Outsb_DX_m8 | Code::Outsw_DX_m16 => {
            // `eseDI1`/`dseSI1` address through the 16-bit index; `0x67`
            // would make it 32-bit and the form is not modeled.
            if bytes.contains(&0x67) {
                return Err("an address-size port string form is not modeled");
            }
            let (op, bits) = match instruction.code() {
                Code::Insb_m8_DX => (crate::ir::X86PortOp::In, 8),
                Code::Insw_m16_DX => (crate::ir::X86PortOp::In, 16),
                Code::Outsb_DX_m8 => (crate::ir::X86PortOp::Out, 8),
                _ => (crate::ir::X86PortOp::Out, 16),
            };
            // `ia.sinc:1544` `rep` matches either prefix byte (`repprefx=1 &
            // repneprefx=0` or `repprefx=0 & repneprefx=1`), and `ia.sinc:1551`
            // `reptail` does the same, so `rep` and `repne` are the same counted
            // loop on these forms -- unlike the `repetail` of `cmps`/`scas`.
            let repeat = match (instruction.has_rep_prefix(), instruction.has_repne_prefix()) {
                (false, false) => crate::ir::X86Repeat::None,
                _ => crate::ir::X86Repeat::Count,
            };
            Ok(vec![Effect::X86PortString {
                op,
                element_bits: bits,
                repeat,
            }])
        }
        _ => Err("a non-real-mode port form is not modeled"),
    }
}

/// ia.sinc:3809 `:LDS Reg16,Mem { tmp:4 = *Mem; DS = tmp(2); Reg16 = tmp(0); }`
/// and its LES/LSS siblings: the low word is the register's new value, the
/// high word the selector of the loaded segment.
fn lift_far_load(instruction: &iced_x86::Instruction) -> Result<Vec<Effect>, &'static str> {
    lift_far_load_with(instruction, false)
}

/// `ia.sinc:3809`/`:3812`/`:3819` with the schema-100 correction: `tmp:4 =
/// *Mem` is one flat dword read, so a pointer at effective offset `FFFF`
/// crosses into the next linear bytes instead of re-wrapping the selector
/// word to offset `0001` of the same segment.
fn lift_far_load_with(
    instruction: &iced_x86::Instruction,
    contiguous: bool,
) -> Result<Vec<Effect>, &'static str> {
    let segment = match instruction.code() {
        Code::Lds_r16_m1616 => "ds",
        Code::Les_r16_m1616 => "es",
        Code::Lss_r16_m1616 => "ss",
        _ => return Err("only the real-mode register far pointer loads are modeled"),
    };
    let Some(Location::Register { slice }) = operand_location(instruction, 0, false) else {
        return Err("a far pointer load destination is not a word register");
    };
    if slice.bits != 16 {
        return Err("a non-word far pointer load is not modeled");
    }
    let location = operand_location(instruction, 1, true)
        .ok_or("a real-mode far pointer source is not modeled")?;
    if location_bits(&location) != 32 {
        return Err("a non-32-bit far pointer load is not modeled");
    }
    let (value, selector) = if contiguous {
        far_pointer_words(&location)?
    } else {
        (word_after(&location, 0)?, word_after(&location, 2)?)
    };
    Ok(vec![
        segment_base_write(segment, selector_base(selector)),
        write(Location::Register { slice }, value),
    ])
}

/// ia.sinc:2939 `:CALL rm16 … { local dest:4 = segment(currentCS,rm16);
/// push22(&:2 inst_next); call [dest]; }`: the call continues at the flat
/// address the tracked CS base and the loaded word form.
fn lift_indirect_call(
    instruction: &iced_x86::Instruction,
    bytes: &[u8],
) -> Result<Vec<Effect>, &'static str> {
    if !matches!(instruction.code(), Code::Call_rm16) {
        return Err("a prefixed or far indirect call is not modeled");
    }
    // Ghidra's `addrsize=1` rule calls the bare offset (`local dest:2 = rm16`)
    // without the segment base, so a `0x67` address size stays out of this
    // slice rather than being modeled with the wrong target.
    if bytes.contains(&0x67) {
        return Err("an address-size indirect call is not modeled");
    }
    let location = operand_location(instruction, 0, true)
        .ok_or("a real-mode indirect call target is not modeled")?;
    if location_bits(&location) != 16 {
        return Err("a non-word indirect call target is not modeled");
    }
    let mut effects = vec![
        // push22(&:2 inst_next): the return offset is the next instruction.
        stack_write(
            stack_slot(-2),
            Value::Constant {
                value: u64::from(instruction.next_ip() as u16),
                bits: 16,
            },
        ),
        adjust_stack(BinaryOp::Subtract, 2),
        Effect::Call {
            target: ControlTarget::Indirect {
                value: cs_relative(read(location)),
            },
        },
    ];
    // The callee's register effects stay unknown, as for the direct form.
    effects.push(Effect::Opaque {
        reason: "real-mode callee effects are not modeled".to_owned(),
    });
    Ok(effects)
}

/// ia.sinc:4018 `MOV Sreg,Rmr16`. Ghidra assigns the selector; this tree's
/// SegmentBase is the flat base of x86-16-real.pspec's segmentop, so the
/// selector is shifted left four.
fn lift_segment_move(
    instruction: &iced_x86::Instruction,
    segment_memory: bool,
    cs_source: bool,
) -> Result<Vec<Effect>, &'static str> {
    // CS would change instruction fetch; FS/GS do not exist in real mode.
    let Some(destination) = segment_register(instruction.op0_register()) else {
        return Err("an unsupported segment register is not modeled");
    };
    if destination == "cs" {
        return Err("a CS write changes instruction fetch and is not modeled");
    }
    // `ia.sinc:4019` `MOV Sreg,m16`: the selector comes from a word in
    // memory, read through the same Mem16 rules as any other word load.
    let source = if instruction.op1_kind() == OpKind::Register {
        let Some(source) = register_slice(instruction.op1_register()) else {
            return Err("a non-general segment source is not modeled");
        };
        if source.bits != 16 {
            return Err("a non-word segment source is not modeled");
        }
        read(Location::Register { slice: source })
    } else {
        if !segment_memory {
            return Err("a memory segment load is not modeled");
        }
        let location = operand_location(instruction, 1, cs_source)
            .ok_or("a real-mode memory segment source is not modeled")?;
        if location_bits(&location) != 16 {
            return Err("a non-word segment load is not modeled");
        }
        read(location)
    };
    Ok(vec![segment_base_write(destination, selector_base(source))])
}

/// The decimal-adjust family. Each Ghidra rule reads `AL` (and, for `AAA`/
/// `AAS`, `AH`) plus `AF`/`CF`, and writes the accumulator, `AF` and the
/// flags named in [`Effect::X86DecimalAdjust`].
fn lift_decimal(instruction: &iced_x86::Instruction) -> Result<Vec<Effect>, &'static str> {
    let (op, immediate) = match instruction.code() {
        Code::Daa => (X86DecimalOp::Daa, None),
        Code::Das => (X86DecimalOp::Das, None),
        Code::Aaa => (X86DecimalOp::Aaa, None),
        Code::Aas => (X86DecimalOp::Aas, None),
        // `ia.sinc:2497` divides AL by imm8. The IR does not represent the
        // divide exception, so do not claim an exact normal path for AAM 0.
        Code::Aam_imm8 if instruction.immediate8() == 0 => {
            return Err("AAM zero's divide exception is not modeled");
        }
        Code::Aam_imm8 => (X86DecimalOp::Aam, Some(instruction.immediate8())),
        Code::Aad_imm8 => (X86DecimalOp::Aad, Some(instruction.immediate8())),
        _ => return Err("a non-decimal real-mode instruction is not modeled"),
    };
    Ok(vec![Effect::X86DecimalAdjust { op, immediate }])
}

/// Reads one operand. `cs` admits a CS-relative address: Ghidra names
/// `currentCS` there (`ia.sinc:1132`), and this IR tracks the CS base as a
/// `Variable::SegmentBase` read, so the operand lowers like any other.
fn operand_location(
    instruction: &iced_x86::Instruction,
    operand: u32,
    cs: bool,
) -> Option<Location> {
    match instruction.op_kind(operand) {
        OpKind::Register => Some(Location::Register {
            slice: register_slice(instruction.op_register(operand))?,
        }),
        OpKind::Memory => {
            let bits = instruction.memory_size().size().checked_mul(8)?;
            if !matches!(bits, 8 | 16 | 32) {
                return None;
            }
            let (base, index, displacement, absolute) = mem16_parts(instruction)?;
            let segment = default_segment(instruction, cs)?;
            Some(Location::Memory {
                address: EffectiveAddress::from(EffectiveAddressParts {
                    segment: Some(segment.to_owned()),
                    base,
                    index,
                    index_signed: false,
                    scale: instruction.memory_index_scale(),
                    displacement,
                    address_bits: 16,
                    linear_bits: Some(32),
                    absolute,
                }),
                bits: bits as u16,
            })
        }
        _ => None,
    }
}

/// The segment a Mem16 operand addresses by default: `ia.sinc:1119-1135`,
/// where an explicit override wins and the `BP` forms use `SS`. `cs` admits a
/// CS-relative address, which the `cs_memory` stage gates.
fn default_segment(instruction: &iced_x86::Instruction, cs: bool) -> Option<&'static str> {
    match instruction.segment_prefix() {
        Register::None if instruction.memory_base() == Register::BP => Some("ss"),
        Register::None | Register::DS => Some("ds"),
        Register::SS => Some("ss"),
        Register::ES => Some("es"),
        Register::FS => Some("fs"),
        Register::GS => Some("gs"),
        Register::CS if cs => Some("cs"),
        _ => None,
    }
}

/// The base, index, displacement and optional absolute offset of a Mem16
/// operand. Only 16-bit registers and a 16-bit displacement name Mem16, so a
/// `0x67` address-size override is rejected here rather than read as Mem32.
fn mem16_parts(
    instruction: &iced_x86::Instruction,
) -> Option<(
    Option<RegisterSlice>,
    Option<RegisterSlice>,
    i64,
    Option<u64>,
)> {
    let base = match instruction.memory_base() {
        Register::None => None,
        register => Some(register_slice(register)?),
    };
    let index = match instruction.memory_index() {
        Register::None => None,
        register => Some(register_slice(register)?),
    };
    // Only Mem16 is ported here, not Ghidra's distinct Mem32 rules.
    if base
        .iter()
        .chain(index.iter())
        .any(|slice| slice.bits != 16)
    {
        return None;
    }
    let absolute = if base.is_none() && index.is_none() {
        if instruction.memory_displ_size() != 2 {
            return None;
        }
        Some(u64::from(instruction.memory_displacement32() as u16))
    } else {
        None
    };
    let displacement = if absolute.is_some() {
        0
    } else {
        i64::from(instruction.memory_displacement32() as i16)
    };
    Some((base, index, displacement, absolute))
}

fn register_slice(register: Register) -> Option<RegisterSlice> {
    let root = match register.full_register32() {
        Register::EAX => "eax",
        Register::EBX => "ebx",
        Register::ECX => "ecx",
        Register::EDX => "edx",
        Register::ESP => "esp",
        Register::EBP => "ebp",
        Register::ESI => "esi",
        Register::EDI => "edi",
        _ => return None,
    };
    let bits = (register.size() * 8) as u8;
    if !matches!(bits, 8 | 16 | 32) {
        return None;
    }
    Some(RegisterSlice {
        root: root.into(),
        bits,
        low_bit: if matches!(
            register,
            Register::AH | Register::BH | Register::CH | Register::DH
        ) {
            8
        } else {
            0
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::{Flow, RecordBytes, Successors};
    use crate::ir::{X86BitUpdate, X86Repeat, X86StringOp};

    /// A record for `bytes`, decoded at `0x10000`: the flat address of `CS:0`
    /// for a `.com` loaded at segment `0x1000`, which is the real-mode code
    /// segment the DOS loader reports.
    fn record(bytes: &str) -> InstructionRecord {
        InstructionRecord {
            address: 0x10000,
            size: u32::try_from(bytes.len() / 2).unwrap_or(0),
            bytes: RecordBytes::from_hex(bytes).expect("test instruction bytes are hexadecimal"),
            text: String::new(),
            flow: Flow::default(),
            successors: Successors::new(),
            jump_table: None,
            go_call: None,
            thumb_it: None,
            pe_import: None,
            xbe_kernel_import: None,
        }
    }

    /// One wrapper per schema, each calling the stage the schema froze.
    fn lift(bytes: &str) -> InstructionIr {
        lift_with_stack(&record(bytes), true)
    }

    fn lift_arith(bytes: &str) -> InstructionIr {
        lift_with_arithmetic(&record(bytes))
    }

    fn lift_exchange(bytes: &str) -> InstructionIr {
        lift_with_exchange(&record(bytes))
    }

    fn lift_memory_exchange(bytes: &str) -> InstructionIr {
        lift_with_memory_exchange(&record(bytes))
    }

    fn lift_leave(bytes: &str) -> InstructionIr {
        lift_with_leave(&record(bytes))
    }

    fn lift_return(bytes: &str) -> InstructionIr {
        lift_with_return(&record(bytes))
    }

    fn lift_extend(bytes: &str) -> InstructionIr {
        lift_with_extension(&record(bytes))
    }

    fn lift_lea(bytes: &str) -> InstructionIr {
        lift_with_lea(&record(bytes))
    }

    fn lift_segment(bytes: &str) -> InstructionIr {
        lift_with_segment(&record(bytes))
    }

    fn lift_segment_read(bytes: &str) -> InstructionIr {
        lift_with_segment_read(&record(bytes))
    }

    fn lift_segment_stack(bytes: &str) -> InstructionIr {
        lift_with_segment_stack(&record(bytes))
    }

    fn lift_segment_memory(bytes: &str) -> InstructionIr {
        lift_with_segment_memory(&record(bytes))
    }

    fn lift_call(bytes: &str) -> InstructionIr {
        lift_with_call(&record(bytes))
    }

    fn lift_push_all(bytes: &str) -> InstructionIr {
        lift_with_push_all(&record(bytes))
    }

    fn lift_enter(bytes: &str) -> InstructionIr {
        lift_with_enter(&record(bytes))
    }

    fn lift_cs_memory(bytes: &str) -> InstructionIr {
        lift_with_cs_memory(&record(bytes))
    }

    fn lift_shift(bytes: &str) -> InstructionIr {
        lift_with_shift(&record(bytes))
    }

    fn lift_interrupt(bytes: &str) -> InstructionIr {
        lift_with_interrupt(&record(bytes))
    }

    fn lift_count_branch(bytes: &str) -> InstructionIr {
        lift_with_count_branch(&record(bytes))
    }

    fn lift_multiply(bytes: &str) -> InstructionIr {
        lift_with_multiply(&record(bytes))
    }

    fn lift_multiply_pair(bytes: &str) -> InstructionIr {
        lift_with_multiply_pair(&record(bytes))
    }

    fn lift_divide(bytes: &str) -> InstructionIr {
        lift_with_divide(&record(bytes))
    }

    fn lift_string(bytes: &str) -> InstructionIr {
        lift_with_string(&record(bytes))
    }

    fn lift_flags(bytes: &str) -> InstructionIr {
        lift_with_flags(&record(bytes))
    }

    fn lift_far_return(bytes: &str) -> InstructionIr {
        lift_with_far_return(&record(bytes))
    }

    fn lift_segment_write(bytes: &str) -> InstructionIr {
        lift_with_segment_write(&record(bytes))
    }

    fn lift_indirect_call(bytes: &str) -> InstructionIr {
        lift_with_indirect_call(&record(bytes))
    }

    fn lift_cs_destination(bytes: &str) -> InstructionIr {
        lift_with_cs_destination(&record(bytes))
    }

    fn lift_far_call(bytes: &str) -> InstructionIr {
        lift_with_far_call(&record(bytes))
    }

    fn lift_far_load(bytes: &str) -> InstructionIr {
        lift_with_far_load(&record(bytes))
    }

    fn lift_port(bytes: &str) -> InstructionIr {
        lift_with_port_io(&record(bytes))
    }

    fn lift_ah_flags(bytes: &str) -> InstructionIr {
        lift_with_ah_flags(&record(bytes))
    }

    fn lift_enter_frames(bytes: &str) -> InstructionIr {
        lift_with_enter_frames(&record(bytes))
    }

    fn lift_rotate(bytes: &str) -> InstructionIr {
        lift_with_rotate(&record(bytes))
    }

    fn lift_rotate_multi(bytes: &str) -> InstructionIr {
        lift_with_rotate_multi(&record(bytes))
    }

    fn lift_rotate_carry_multi(bytes: &str) -> InstructionIr {
        lift_with_rotate_carry_multi(&record(bytes))
    }

    fn lift_decimal_adjust(bytes: &str) -> InstructionIr {
        lift_with_decimal(&record(bytes))
    }

    fn lift_iret_jump(bytes: &str) -> InstructionIr {
        lift_with_iret_jump(&record(bytes))
    }

    fn lift_system(bytes: &str) -> InstructionIr {
        lift_with_system(&record(bytes))
    }

    fn lift_far_pointer(bytes: &str) -> InstructionIr {
        lift_with_far_pointer(&record(bytes))
    }

    fn lift_string_segment(bytes: &str) -> InstructionIr {
        lift_with_string_segment(&record(bytes))
    }

    fn lift_enter_overlap(bytes: &str) -> InstructionIr {
        lift_with_enter_frames_overlap(&record(bytes))
    }

    fn lift_enter_grouped(bytes: &str) -> InstructionIr {
        lift_with_enter_grouped(&record(bytes))
    }

    /// The 32-bit pointer read under a `selector_base(selector)` expression,
    /// for the schema-100 far-pointer forms.
    fn pointer_under_base(base: &Value) -> &Value {
        let Value::Binary {
            op: BinaryOp::ShiftLeft,
            left: selector,
            ..
        } = base
        else {
            panic!("unexpected selector base {base:?}");
        };
        let Value::Binary {
            op: BinaryOp::And,
            left: shift,
            ..
        } = selector.as_ref()
        else {
            panic!("unexpected selector {selector:?}");
        };
        let Value::Binary {
            op: BinaryOp::ShiftRight,
            left: pointer,
            ..
        } = shift.as_ref()
        else {
            panic!("unexpected selector shift {shift:?}");
        };
        pointer
    }

    #[test]
    fn extending_moves_follow_source_width_and_signedness() {
        use crate::decompile::eval::{Machine, initial_register};
        for (bytes, signed, source_bits, bits, shift) in [
            ("0fb6c4", false, 8, 16, 8),
            ("0fbec4", true, 8, 16, 8),
            ("660fb6c0", false, 8, 32, 0),
            ("660fbec0", true, 8, 32, 0),
            ("660fb7c0", false, 16, 32, 0),
            ("660fbfc0", true, 16, 32, 0),
            ("0fb7c0", false, 16, 16, 0),
            ("0fbfc0", true, 16, 16, 0),
        ] {
            assert_eq!(lift_with_return(&record(bytes)).status, LiftStatus::Opaque);
            let ir = lift_extend(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            let [
                Effect::Write {
                    destination: Location::Register { slice },
                    value,
                    zero_extend_upper: false,
                },
            ] = ir.effects.as_slice()
            else {
                panic!("unexpected extension {:?}", ir.effects);
            };
            assert_eq!(u16::from(slice.bits), bits);
            let mut signs = [false; 2];
            for seed in 0..64 {
                let source =
                    (initial_register(seed, "eax") >> shift) & ((1u128 << source_bits) - 1);
                let negative = source & (1 << (source_bits - 1)) != 0;
                signs[usize::from(negative)] = true;
                let expected = if signed && negative {
                    source | (!0u128 << source_bits)
                } else {
                    source
                } & ((1u128 << bits) - 1);
                assert_eq!(
                    Machine::new(seed).value(value).unwrap(),
                    Some(expected),
                    "{bytes}, seed {seed}"
                );
            }
            assert_eq!(signs, [true, true]);
        }
        for (bytes, segment) in [("0fb646fe", "ss"), ("3e0fbe46fe", "ds"), ("260fb600", "es")] {
            let ir = lift_extend(bytes);
            assert_eq!(ir.status, LiftStatus::Exact);
            assert!(
                matches!(ir.effects.as_slice(), [Effect::Write { value: Value::Extend { value, .. }, .. }]
                if matches!(value.as_ref(), Value::Read { location }
                    if matches!(location.as_ref(), Location::Memory { address, bits: 8 }
                        if address.segment.as_deref() == Some(segment) && address.address_bits == 16)))
            );
        }
        assert_eq!(lift_extend("c3").status, LiftStatus::Exact);
        for bytes in ["670fb600", "2e0fb600", "f00fb6c0", "cd21"] {
            assert_eq!(lift_extend(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
    }
    #[test]
    fn load_effective_address_publishes_the_mem16_offset_only() {
        use crate::decompile::eval::{Machine, initial_register};
        // LEA AX,[BX+SI+4]; LEA AX,[BX+SI]; LEA AX,[BP+4]; LEA AX,[BP-2];
        // LEA AX,[BX+2]; LEA DX,[1234h].
        for (bytes, root, base, index, displacement) in [
            ("8d4004", "eax", Some("ebx"), Some("esi"), 4),
            ("8d00", "eax", Some("ebx"), Some("esi"), 0),
            ("8d4604", "eax", Some("ebp"), None, 4),
            ("8d46fe", "eax", Some("ebp"), None, -2),
            ("8d4702", "eax", Some("ebx"), None, 2),
            ("8d163412", "edx", None, None, 0x1234),
        ] {
            let rec = record(bytes);
            // The extension schema leaves LEA opaque; the LEA schema lifts it.
            assert_eq!(
                lift_with_extension(&rec).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
            let ir = lift_lea(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            // Source provenance: the lift keeps the record's own bytes, size
            // and address.
            assert_eq!(ir.bytes, bytes, "{bytes}");
            assert_eq!(ir.size, rec.size, "{bytes}");
            assert_eq!(ir.address, rec.address, "{bytes}");
            let [
                Effect::Write {
                    destination: Location::Register { slice },
                    value,
                    zero_extend_upper: false,
                },
            ] = ir.effects.as_slice()
            else {
                panic!("unexpected LEA effects: {:?}", ir.effects);
            };
            assert_eq!(
                (slice.root.as_str(), slice.low_bit, slice.bits),
                (root, 0, 16),
                "{bytes}"
            );
            let Value::Address { address, bits: 16 } = value else {
                panic!("LEA must publish an address: {value:?}");
            };
            // Offset-only: no segment base and no linear width.
            assert_eq!(address.segment, None, "{bytes}");
            assert_eq!(address.address_bits, 16, "{bytes}");
            assert_eq!(address.linear_bits, None, "{bytes}");
            for seed in 0..32 {
                let machine = Machine::new(seed);
                let base = base.map_or(0, |register| initial_register(seed, register) & 0xffff);
                let index = index.map_or(0, |register| initial_register(seed, register) & 0xffff);
                let expected = ((base + index) as i64 + displacement) as u64 & 0xffff;
                assert_eq!(
                    machine.value(value).unwrap(),
                    Some(u128::from(expected)),
                    "{bytes}, seed {seed}"
                );
            }
        }
        // A segment prefix does not change the offset LEA publishes.
        for bytes in ["2e8d4004", "268d4004", "368d4004", "3e8d4004"] {
            let ir = lift_lea(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            assert!(matches!(
                ir.effects.as_slice(),
                [Effect::Write { value: Value::Address { address, .. }, .. }]
                    if address.segment.is_none()
            ));
        }
        // A 32-bit destination (0x66), a 32-bit address size (0x67), a lock
        // prefix, a register source and unrelated instructions stay opaque.
        for bytes in ["668d4004", "678d4004", "f08d4004", "8dc0", "cd21"] {
            assert_eq!(lift_lea(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
    }
    #[test]
    fn arithmetic_is_versioned_and_preserves_operand_widths() {
        for bytes in [
            "050100",
            "150100",
            "2d0100",
            "1d0100",
            "3d0100",
            "a90100",
            "250100",
            "0d0100",
            "350100",
            "40",
            "48",
            "f7d8",
            "f7d0",
            "80c4ff",
            "660501000000",
            "8306fffffe",
            "26830201",
        ] {
            let rec = record(bytes);
            assert_eq!(lift_record(&rec).status, LiftStatus::Opaque, "{bytes}");
            assert_eq!(
                lift_with_stack(&rec, true).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
            let ir = lift_arith(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            for effect in &ir.effects {
                if let Effect::Write {
                    zero_extend_upper, ..
                } = effect
                {
                    assert!(!zero_extend_upper, "{bytes}");
                }
            }
        }
        for bytes in ["3d0100", "a90100"] {
            assert!(matches!(
                lift_arith(bytes).effects.as_slice(),
                [Effect::Flags { bits: 16, .. }]
            ));
        }
        assert!(matches!(
            lift_arith("f7d0").effects.as_slice(),
            [Effect::Write { .. }]
        ));
        for bytes in [
            "f00100", "67830001", "2e830001", "d1e0", "f7e3", "c3", "cd21",
        ] {
            assert_eq!(lift_arith(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
    }
    #[test]
    fn carry_result_uses_incoming_cf_at_word_and_byte_boundaries() {
        use crate::decompile::eval::{Machine, initial_flags, initial_register};
        let mut carries = [false; 2];
        for seed in 0..64 {
            let carry = initial_flags(seed).cf.unwrap();
            carries[usize::from(carry)] = true;
            for (bytes, subtract, bits, shift) in [
                ("83d0ff", false, 16, 0),
                ("83d8ff", true, 16, 0),
                ("80d4ff", false, 8, 8),
                ("80dcff", true, 8, 8),
            ] {
                let ir = lift_arith(bytes);
                let [
                    Effect::Write { value, .. },
                    Effect::Flags {
                        rule,
                        op,
                        left,
                        right,
                        bits: width,
                    },
                ] = ir.effects.as_slice()
                else {
                    panic!("missing carry result/flags: {bytes}");
                };
                let mask = (1u128 << bits) - 1;
                let a = (initial_register(seed, "eax") >> shift) & mask;
                let b = mask;
                let expected = if subtract {
                    a.wrapping_sub(b).wrapping_sub(u128::from(carry))
                } else {
                    a + b + u128::from(carry)
                } & mask;
                let machine = Machine::new(seed);
                assert_eq!(
                    machine.value(value).unwrap(),
                    Some(expected),
                    "seed {seed}, {bytes}"
                );
                let flags = crate::decompile::eval::flags(
                    *rule,
                    *op,
                    machine.value(left).unwrap(),
                    machine.value(right).unwrap(),
                    *width,
                    Some(&initial_flags(seed)),
                )
                .unwrap();
                let expected_cf = if subtract {
                    a < b + u128::from(carry)
                } else {
                    a + b + u128::from(carry) > mask
                };
                assert_eq!(flags.cf, Some(expected_cf));
                assert_eq!(flags.zf, Some(expected == 0));
            }
        }
        assert_eq!(carries, [true, true]);
    }
    #[test]
    fn increment_decrement_preserve_cf_and_logic_clears_cf_of() {
        use crate::decompile::eval::{Machine, initial_flags};
        for seed in 0..32 {
            let machine = Machine::new(seed);
            let previous = initial_flags(seed);
            for bytes in ["40", "48", "25ffff", "0d0000", "350000", "f7d8"] {
                let ir = lift_arith(bytes);
                let [
                    _,
                    Effect::Flags {
                        rule,
                        op,
                        left,
                        right,
                        bits,
                    },
                ] = ir.effects.as_slice()
                else {
                    panic!("missing flags: {bytes}");
                };
                let flags = crate::decompile::eval::flags(
                    *rule,
                    *op,
                    machine.value(left).unwrap(),
                    machine.value(right).unwrap(),
                    *bits,
                    Some(&previous),
                )
                .unwrap();
                match bytes {
                    "40" | "48" => assert_eq!(flags.cf, previous.cf),
                    "f7d8" => assert_eq!(flags.cf, Some(machine.value(right).unwrap() != Some(0))),
                    _ => {
                        assert_eq!(flags.cf, Some(false));
                        assert_eq!(flags.of, Some(false));
                    }
                }
            }
        }
    }
    #[test]
    fn moves_preserve_word_and_high_byte_aliases() {
        for (bytes, low, bits) in [("b83412", 0, 16), ("b47f", 8, 8), ("66b834120000", 0, 32)] {
            let ir = lift(bytes);
            assert_eq!(ir.status, LiftStatus::Exact);
            assert!(
                matches!(&ir.effects[..], [Effect::Write { destination: Location::Register { slice }, zero_extend_upper: false, .. }]
                if slice.root == "eax" && slice.low_bit == low && slice.bits == bits)
            );
        }
        assert_eq!(lift("89d8").status, LiftStatus::Exact);
        assert_eq!(lift("90").effects, vec![Effect::Nop]);
    }
    #[test]
    fn unsupported_addressing_stack_and_services_stay_explicitly_opaque() {
        for bytes in [
            "2e8b4600",
            "678b00",
            "67a100010000",
            "8ed8",
            "8cd8",
            "c3",
            "cb",
            "cd21",
            "e2fe",
        ] {
            assert_eq!(lift(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
    }
    #[test]
    fn original_lifter_keeps_stack_forms_opaque() {
        for bytes in ["50", "58", "54", "5c", "6afe"] {
            let current = lift(bytes);
            let old = lift_record(&InstructionRecord {
                address: current.address,
                size: current.size,
                bytes: RecordBytes::from_hex(bytes)
                    .expect("test instruction bytes are hexadecimal"),
                text: String::new(),
                flow: Flow::default(),
                successors: Successors::new(),
                jump_table: None,
                go_call: None,
                thumb_it: None,
                pe_import: None,
                xbe_kernel_import: None,
            });
            assert_eq!(old.status, LiftStatus::Opaque, "{bytes}");
            assert_eq!(current.status, LiftStatus::Exact, "{bytes}");
        }
    }
    #[test]
    fn push_and_pop_move_one_stack_word_through_ss_sp() {
        // PUSH AX: the word goes to SS:SP-2, then SP holds that address.
        let push = lift("50");
        assert_eq!(push.status, LiftStatus::Exact);
        let [
            Effect::Write {
                destination: Location::Memory { address, bits: 16 },
                value: stored,
                zero_extend_upper: false,
            },
            Effect::Write {
                destination: Location::Register { slice },
                value: pointer,
                zero_extend_upper: false,
            },
        ] = push.effects.as_slice()
        else {
            panic!("unexpected PUSH effects: {:?}", push.effects);
        };
        assert_eq!(address.segment.as_deref(), Some("ss"));
        assert_eq!(address.displacement, -2);
        assert_eq!(address.address_bits, 16);
        assert_eq!(address.linear_bits, Some(32));
        assert!(address.absolute.is_none());
        assert_eq!(
            address.base.as_ref(),
            Some(&register_slice(Register::SP).unwrap())
        );
        assert!(matches!(
            stored,
            Value::Read { location }
                if matches!(location.as_ref(), Location::Register { slice }
                    if slice.root == "eax" && slice.low_bit == 0 && slice.bits == 16)
        ));
        assert_eq!((slice.root.as_str(), slice.bits), ("esp", 16));
        assert_eq!(
            *pointer,
            binary_constant(
                BinaryOp::Subtract,
                read(Location::Register {
                    slice: slice.clone()
                }),
                2,
                16,
            )
        );

        // POP AX advances SP, then takes the word from the old SS:SP.
        let pop = lift("58");
        assert_eq!(pop.status, LiftStatus::Exact);
        assert_eq!(
            pop.effects,
            vec![
                adjust_stack(BinaryOp::Add, 2),
                stack_write(
                    Location::Register {
                        slice: register_slice(Register::AX).unwrap()
                    },
                    read(stack_slot(0)),
                ),
            ]
        );

        // `push imm16` and `push imm8`, which sign-extends to the stack width.
        for (bytes, value) in [("683412", 0x1234_u64), ("6afe", 0xfffe)] {
            assert_eq!(
                lift(bytes).effects,
                vec![
                    stack_write(stack_slot(-2), Value::Constant { value, bits: 16 }),
                    adjust_stack(BinaryOp::Subtract, 2),
                ],
                "{bytes}"
            );
        }

        // POP SP leaves the loaded word as the pointer.
        assert_eq!(
            lift("5c").effects,
            vec![stack_write(
                Location::Register {
                    slice: stack_pointer()
                },
                read(stack_slot(0)),
            )]
        );

        // An explicit operand keeps its own addressing: a memory word is read
        // or written through DS, not through the stack's SS.
        let pushed = lift("ff363412");
        assert_eq!(pushed.status, LiftStatus::Exact);
        assert!(matches!(
            &pushed.effects[0],
            Effect::Write { value: Value::Read { location }, .. }
                if matches!(location.as_ref(), Location::Memory { address, bits: 16 }
                    if address.segment.as_deref() == Some("ds")
                        && address.absolute == Some(0x1234))
        ));
        let popped = lift("8f063412");
        assert_eq!(popped.status, LiftStatus::Exact);
        assert!(matches!(
            &popped.effects[..],
            [
                Effect::Write { destination: Location::Register { .. }, .. },
                Effect::Write {
                    destination: Location::Memory { address, bits: 16 },
                    value: Value::Read { location },
                    ..
                }
            ] if address.segment.as_deref() == Some("ds")
                && address.absolute == Some(0x1234)
                && matches!(location.as_ref(), Location::Memory { address, .. }
                    if address.segment.as_deref() == Some("ss")
                        && address.displacement == 0)
        ));
    }
    #[test]
    fn leave_reads_old_bp_and_updates_sp_without_conflicting_writes() {
        use crate::decompile::eval::{Machine, initial_register, initial_segment};
        assert_eq!(lift_with_exchange(&record("c9")).status, LiftStatus::Opaque);
        for bytes in ["66c9", "67c9", "6667c9"] {
            assert_eq!(
                lift_with_leave(&record(bytes)).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
        }
        let ir = lift_with_leave(&record("c9"));
        assert_eq!(ir.status, LiftStatus::Exact);
        let [
            Effect::Write {
                destination: Location::Register { slice: sp },
                value: sp_value,
                zero_extend_upper: false,
            },
            Effect::Write {
                destination: Location::Register { slice: bp },
                value: bp_value,
                zero_extend_upper: false,
            },
        ] = ir.effects.as_slice()
        else {
            panic!("unexpected LEAVE effects: {:?}", ir.effects);
        };
        assert_eq!((sp.root.as_str(), sp.bits), ("esp", 16));
        assert_eq!((bp.root.as_str(), bp.bits), ("ebp", 16));
        let wrapping = (0..200_000u64)
            .find(|seed| initial_register(*seed, "ebp") & 0xffff >= 0xfffe)
            .unwrap();
        for seed in std::iter::once(wrapping).chain(0..32) {
            let machine = Machine::new(seed);
            let old_bp = initial_register(seed, "ebp") & 0xffff;
            let linear = (initial_segment(seed, "ss") + old_bp) & 0xffff_ffff;
            assert_eq!(
                machine.value(sp_value).unwrap(),
                Some((old_bp + 2) & 0xffff)
            );
            assert_eq!(
                machine.value(bp_value).unwrap(),
                machine.load(linear as u64, 16)
            );
        }
    }

    #[test]
    fn unsupported_stack_forms_stay_explicitly_opaque() {
        // A segment selector is not a tracked value, and flags, the register
        // file, frame setup, calls, returns and interrupts are outside the
        // bounded slice.
        for bytes in [
            "0e", "06", "16", "1e", "07", "17", "1f", "9c", "9d", "60", "61", "c8000000", "c9",
            "c3", "cb", "cd21", "e2fe",
        ] {
            assert_eq!(lift(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
        // Ghidra push22 snapshots its operand before decrementing SP.
        assert_eq!(lift("54").status, LiftStatus::Exact);
        assert_eq!(
            lift("54").effects,
            vec![
                stack_write(
                    stack_slot(-2),
                    read(Location::Register {
                        slice: stack_pointer()
                    })
                ),
                adjust_stack(BinaryOp::Subtract, 2),
            ]
        );
        assert!(matches!(
            &lift("0e").effects[..],
            [Effect::Opaque { reason }] if reason.contains("segment-register")
        ));
        // A 0x66 prefix moves a dword, which is not this slice.
        for bytes in ["6650", "6658", "66ff363412"] {
            assert!(matches!(
                &lift(bytes).effects[..],
                [Effect::Opaque { reason }] if reason.contains("width")
            ));
        }
    }
    #[test]
    fn mem16_follows_ghidra_default_segments_and_overrides() {
        for (bytes, segment, absolute, displacement) in [
            ("8b00", "ds", None, 0), // BX+SI
            ("8b02", "ss", None, 0), // BP+SI
            ("8b03", "ss", None, 0), // BP+DI
            ("8b46fe", "ss", None, -2),
            ("8b863412", "ss", None, 0x1234),
            ("8b063412", "ds", Some(0x1234), 0),
            ("a1ffff", "ds", Some(0xffff), 0),
            ("3e8b4600", "ds", None, 0),
            ("268b4600", "es", None, 0),
            ("368b00", "ss", None, 0),
            ("648b00", "fs", None, 0),
            ("658b00", "gs", None, 0),
        ] {
            let ir = lift(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            let mut buffer = [0u8; 15];
            let length = decode_hex_into(bytes, &mut buffer).unwrap();
            let instruction =
                Decoder::with_ip(16, &buffer[..length], 0x10000, DecoderOptions::NONE).decode();
            let Some(Location::Memory { address, bits: 16 }) =
                operand_location(&instruction, 1, false)
            else {
                panic!("missing memory operand for {bytes}");
            };
            assert_eq!(address.segment.as_deref(), Some(segment), "{bytes}");
            assert_eq!(address.address_bits, 16);
            assert_eq!(address.linear_bits, Some(32));
            assert_eq!(address.absolute, absolute);
            assert_eq!(address.displacement, displacement);
        }
        for bytes in ["8900", "c70634127856", "a33412", "8a00", "668b00"] {
            assert_eq!(lift(bytes).status, LiftStatus::Exact, "{bytes}");
        }
    }
    #[test]
    fn mem16_evaluator_wraps_offset_before_adding_flat_segment_base() {
        use crate::decompile::eval::{Machine, initial_register, initial_segment};
        let mut saw_wrap = false;
        for seed in 0..32 {
            for (bytes, segment, base, index) in [
                ("8b00", "ds", "ebx", "esi"),
                ("8b02", "ss", "ebp", "esi"),
                ("268b03", "es", "ebp", "edi"),
            ] {
                let ir = lift(bytes);
                let [Effect::Write { value, .. }] = ir.effects.as_slice() else {
                    panic!("missing load for {bytes}");
                };
                let sum = (initial_register(seed, base) & 0xffff)
                    + (initial_register(seed, index) & 0xffff);
                saw_wrap |= sum > 0xffff;
                // pspec segmentop: zero-extend the 16-bit inner offset,
                // then add the linear segment base. Never wrap the sum to 16 bits.
                let linear = (initial_segment(seed, segment) + (sum & 0xffff)) & 0xffff_ffff;
                let machine = Machine::new(seed);
                assert_eq!(
                    machine.value(value).unwrap(),
                    machine.load(linear as u64, 16),
                    "seed {seed}, {bytes}"
                );
            }
        }
        assert!(
            saw_wrap,
            "test must exercise 16-bit effective-offset overflow"
        );
    }
    #[test]
    fn stack_effects_follow_the_ss_base_and_wrap_sixteen_bits() {
        use crate::decompile::eval::{Machine, initial_register, initial_segment};
        let push = lift("50");
        let [
            Effect::Write {
                destination: slot,
                value: stored,
                ..
            },
            Effect::Write { value: pointer, .. },
        ] = push.effects.as_slice()
        else {
            panic!("unexpected PUSH effects: {:?}", push.effects);
        };
        // A seed whose SP is below the word the push writes: the 16-bit
        // effective offset wraps to 0xfffe or 0xffff, and only then is the
        // flat `segment << 4` base added.
        let wrapping = (0..200_000u64)
            .find(|seed| initial_register(*seed, "esp") & 0xffff < 2)
            .expect("a seed whose SP wraps in the push");
        assert!(initial_register(wrapping, "esp") & 0xffff < 2);
        for seed in std::iter::once(wrapping).chain(0..32) {
            let machine = Machine::new(seed);
            let sp = initial_register(seed, "esp") & 0xffff;
            let offset = sp.wrapping_sub(2) & 0xffff;
            let linear = (initial_segment(seed, "ss") + offset) & 0xffff_ffff;
            assert_eq!(
                machine.value(stored).unwrap(),
                Some(initial_register(seed, "eax") & 0xffff),
                "seed {seed}"
            );
            assert_eq!(
                machine.value(&read(slot.clone())).unwrap(),
                machine.load(linear as u64, 16)
            );
            assert_eq!(machine.value(pointer).unwrap(), Some(offset), "seed {seed}");
        }

        // POP reads the word at the pre-instruction SS:SP, then raises SP.
        let pop = lift("58");
        let [
            Effect::Write { value: pointer, .. },
            Effect::Write { value: loaded, .. },
        ] = pop.effects.as_slice()
        else {
            panic!("unexpected POP effects: {:?}", pop.effects);
        };
        for seed in 0..32 {
            let machine = Machine::new(seed);
            let sp = initial_register(seed, "esp") & 0xffff;
            let linear = (initial_segment(seed, "ss") + sp) & 0xffff_ffff;
            assert_eq!(
                machine.value(loaded).unwrap(),
                machine.load(linear as u64, 16),
                "seed {seed}"
            );
            assert_eq!(
                machine.value(pointer).unwrap(),
                Some(sp.wrapping_add(2) & 0xffff),
                "seed {seed}"
            );
        }
    }
    #[test]
    fn segment_moves_write_the_selector_shifted_left_four() {
        use crate::decompile::eval::{Machine, initial_register};
        // 8e /r is `MOV Sreg,Rmr16`; the reg field selects the segment.
        for (bytes, segment) in [("8ed8", "ds"), ("8ec0", "es"), ("8ed0", "ss")] {
            // The older stages still refuse the transfer, so the new stage is
            // what makes it exact.
            assert_eq!(lift_lea(bytes).status, LiftStatus::Opaque, "{bytes}");
            let ir = lift_segment(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            let [
                Effect::Write {
                    destination,
                    value,
                    zero_extend_upper: false,
                },
            ] = ir.effects.as_slice()
            else {
                panic!("unexpected segment move {:?}", ir.effects);
            };
            assert_eq!(
                destination,
                &Location::SegmentBase {
                    segment: segment.to_owned()
                }
            );
            // ia.sinc assigns the selector; x86-16-real.pspec's segmentop is
            // `(zext(base) << 4) + zext(inner)`, which is the shift here.
            assert!(matches!(value, Value::Binary {
                op: BinaryOp::ShiftLeft,
                left,
                right,
                bits: 32,
            } if matches!(left.as_ref(), Value::Read { location }
                    if matches!(location.as_ref(), Location::Register { slice }
                        if slice.root == "eax" && slice.bits == 16))
                && matches!(right.as_ref(), Value::Constant { value: 4, bits: 32 })));
            for seed in 0..64 {
                let selector = initial_register(seed, "eax") & 0xffff;
                assert_eq!(
                    Machine::new(seed).value(value).unwrap(),
                    Some((selector << 4) & 0xffff_ffff),
                    "{bytes}, seed {seed}"
                );
            }
        }
    }

    #[test]
    fn segment_reads_return_the_selector_of_the_tracked_base() {
        use crate::decompile::eval::{Machine, initial_segment};
        // 8c /r is `MOV Rmr16,Sreg`; the reg field selects the segment.
        for (bytes, segment) in [
            ("8cd8", "ds"),
            ("8cc8", "cs"),
            ("8cd0", "ss"),
            ("8cc0", "es"),
        ] {
            // The write-only schema 69 still refuses the read.
            assert_eq!(lift_segment(bytes).status, LiftStatus::Opaque, "{bytes}");
            let ir = lift_segment_read(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            let [
                Effect::Write {
                    destination: Location::Register { slice },
                    value,
                    zero_extend_upper: false,
                },
            ] = ir.effects.as_slice()
            else {
                panic!("unexpected segment read {:?}", ir.effects);
            };
            assert_eq!((slice.root.as_str(), slice.bits), ("eax", 16));
            assert!(matches!(value, Value::Binary {
                op: BinaryOp::ShiftRight,
                left,
                right,
                bits: 64,
            } if matches!(left.as_ref(), Value::Read { location }
                    if location.as_ref() == &Location::SegmentBase {
                        segment: segment.to_owned()
                    })
                && matches!(right.as_ref(), Value::Constant { value: 4, bits: 64 })));
            for seed in 0..64 {
                let base = initial_segment(seed, segment);
                // The definition is 64-bit; the word write keeps its low 16.
                assert_eq!(
                    Machine::new(seed)
                        .value(value)
                        .unwrap()
                        .map(|value| value & 0xffff),
                    Some((base >> 4) & 0xffff),
                    "{bytes}, seed {seed}"
                );
            }
        }
        // A memory destination, FS/GS and a non-word destination stay opaque.
        for bytes in ["8c1e0000", "8ce0", "8ce8", "668cd8"] {
            assert_eq!(
                lift_segment_read(bytes).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
        }
    }

    #[test]
    fn segment_stack_transfers_move_the_selector_through_ss_sp() {
        use crate::decompile::eval::{Machine, initial_register, initial_segment};
        // ia.sinc:4426 `PUSH ES { push22(ES); }` and its ES/CS/SS/DS siblings.
        for (bytes, segment) in [("1e", "ds"), ("06", "es"), ("0e", "cs"), ("16", "ss")] {
            // The read schema predates these, and must keep them opaque.
            assert_eq!(
                lift_segment_read(bytes).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
            let ir = lift_segment_stack(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            let [
                Effect::Write {
                    destination: Location::Memory { address, bits },
                    value,
                    zero_extend_upper: false,
                },
                Effect::Write {
                    destination: Location::Register { slice },
                    ..
                },
            ] = ir.effects.as_slice()
            else {
                panic!("unexpected segment push {:?}", ir.effects);
            };
            assert_eq!(
                (
                    bits,
                    address.segment.as_deref(),
                    address.displacement,
                    address.address_bits
                ),
                (&16, Some("ss"), -2, 16),
                "{bytes}"
            );
            assert_eq!((slice.root.as_str(), slice.bits), ("esp", 16), "{bytes}");
            // The pushed word is the selector, the base shifted back four.
            for seed in 0..64 {
                let selector = (initial_segment(seed, segment) >> 4) & 0xffff;
                assert_eq!(
                    Machine::new(seed)
                        .value(value)
                        .unwrap()
                        .map(|value| value & 0xffff),
                    Some(selector),
                    "{bytes}, seed {seed}"
                );
            }
        }
        // ia.sinc:4338 `POP ES { pop22(ES); }`: raise SP, then store the base.
        for (bytes, segment) in [("1f", "ds"), ("07", "es"), ("17", "ss")] {
            assert_eq!(
                lift_segment_read(bytes).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
            let ir = lift_segment_stack(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            let [
                Effect::Write {
                    destination: pointer,
                    ..
                },
                Effect::Write {
                    destination,
                    value,
                    zero_extend_upper: false,
                },
            ] = ir.effects.as_slice()
            else {
                panic!("unexpected segment pop {:?}", ir.effects);
            };
            assert!(
                matches!(pointer, Location::Register { slice }
                    if slice.root == "esp" && slice.bits == 16),
                "{bytes}"
            );
            assert_eq!(
                destination,
                &Location::SegmentBase {
                    segment: segment.to_owned()
                },
                "{bytes}"
            );
            assert!(matches!(
                value,
                Value::Binary {
                    op: BinaryOp::ShiftLeft,
                    ..
                }
            ));
            for seed in 0..32 {
                let machine = Machine::new(seed);
                let sp = initial_register(seed, "esp") & 0xffff;
                let linear = ((initial_segment(seed, "ss") + sp) & 0xffff_ffff) as u64;
                let word = machine.load(linear, 16).unwrap_or(0);
                assert_eq!(
                    machine.value(value).unwrap().map(|value| value & 0xffff),
                    Some((word << 4) & 0xffff),
                    "{bytes}, seed {seed}"
                );
            }
        }
        // FS/GS do not exist in real mode, and POP CS is not encodable.
        for bytes in ["0fa0", "0fa1", "0fa8", "0fa9"] {
            assert_eq!(
                lift_segment_stack(bytes).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
        }
    }

    #[test]
    fn imul_writes_the_low_half_and_sets_cf_of_from_the_full_product() {
        // ia.sinc:3639 `tmp:4 = sext(Reg16) * sext(rm16); Reg16 = tmp(0);
        // high:2 = tmp(2); imultflags(Reg16,tmp)`, and 0x69/0x6b for the
        // immediate forms.
        for bytes in ["0fafc3", "69c33412", "6bc304"] {
            let ir = lift_multiply(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            let [
                Effect::Write {
                    destination: Location::Register { slice },
                    value:
                        Value::Binary {
                            op: BinaryOp::Multiply,
                            bits: 16,
                            ..
                        },
                    ..
                },
                Effect::Flags {
                    op: BinaryOp::Multiply,
                    rule: FlagRule::X86SignedMultiply,
                    bits: 16,
                    ..
                },
            ] = ir.effects.as_slice()
            else {
                panic!("unexpected IMUL effects for {bytes}: {:?}", ir.effects);
            };
            assert_eq!(
                (slice.root.as_str(), slice.low_bit, slice.bits),
                ("eax", 0, 16)
            );
        }
        // The one-operand form writes DX:AX and is not this rule.
        assert_eq!(lift_multiply("f7eb").status, LiftStatus::Opaque);
        // The schema before this one still refuses it.
        assert_eq!(lift_count_branch("0fafc3").status, LiftStatus::Opaque);
    }

    #[test]
    fn one_operand_mul_and_imul_write_ax_and_dx_by_name() {
        // ia.sinc:4225 `:MUL rm16 { tmp:4=zext(AX)*zext(rm16); DX=tmp(2);
        // AX=tmp(0); multflags(DX); }` and :3630 for `IMUL`.
        for (bytes, signed, high) in [
            ("f7e3", false, true),
            ("f7eb", true, true),
            ("f6e3", false, false),
            ("f6eb", true, false),
        ] {
            let ir = lift_multiply_pair(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            let [
                Effect::X86WideMultiplySlices {
                    bits,
                    signed: is_signed,
                    accumulator,
                    high: written,
                    ..
                },
            ] = ir.effects.as_slice()
            else {
                panic!(
                    "unexpected one-operand multiply effects for {bytes}: {:?}",
                    ir.effects
                );
            };
            assert_eq!(*bits, if high { 16 } else { 8 }, "{bytes}");
            assert_eq!(*is_signed, signed, "{bytes}");
            assert_eq!(
                (
                    accumulator.root.as_str(),
                    accumulator.low_bit,
                    accumulator.bits
                ),
                ("eax", 0, 16),
                "{bytes}"
            );
            assert_eq!(
                written
                    .as_ref()
                    .map(|slice| (slice.root.as_str(), slice.bits)),
                high.then_some(("edx", 16)),
                "{bytes}"
            );
        }
        // The explicit-destination IMUL keeps the shape its own schema gave
        // it, even under the later one.
        let explicit = lift_multiply_pair("0fafc3");
        assert!(matches!(
            explicit.effects.as_slice(),
            [Effect::Write { .. }, Effect::Flags { .. }]
        ));
        // The schema before this one still refuses the one-operand form.
        assert_eq!(lift_multiply("f7e3").status, LiftStatus::Opaque);
    }

    #[test]
    fn one_operand_divide_names_the_dividend_and_both_results() {
        // ia.sinc:3278 `:DIV rm16 { tmp:4 = (zext(DX) << 16) | zext(AX);
        // AX = tmp / rm16ext; DX = tmp % rm16ext; }`, and 3606 for `IDIV`.
        for (bytes, signed, high) in [
            ("f7f3", false, true),
            ("f7fb", true, true),
            ("f6f3", false, false),
            ("f6fb", true, false),
        ] {
            let ir = lift_divide(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            let [
                Effect::X86DivideSlices {
                    bits,
                    signed: is_signed,
                    accumulator,
                    high: remainder,
                    ..
                },
            ] = ir.effects.as_slice()
            else {
                panic!("unexpected divide effects for {bytes}: {:?}", ir.effects);
            };
            assert_eq!(*bits, if high { 16 } else { 8 }, "{bytes}");
            assert_eq!(*is_signed, signed, "{bytes}");
            assert_eq!(
                (accumulator.root.as_str(), accumulator.bits),
                ("eax", 16),
                "{bytes}"
            );
            assert_eq!(
                remainder
                    .as_ref()
                    .map(|slice| (slice.root.as_str(), slice.bits)),
                high.then_some(("edx", 16)),
                "{bytes}"
            );
        }
        // The schema before this one still refuses the divide.
        assert_eq!(lift_multiply_pair("f7f3").status, LiftStatus::Opaque);
    }

    #[test]
    fn string_instructions_name_the_real_mode_indices_and_repeat() {
        // ia.sinc:4190 `:MOVSB { eseDI1 = dseSI1; }`, 4912 `:STOSB`,
        // 3914 `:LODSB`, 3054 `:CMPSB` and 4741 `:SCASB`, with the `repe`/
        // `repne` macros choosing the stopping rule.
        for (bytes, op, bits, repeat) in [
            ("a4", X86StringOp::Move, 8, X86Repeat::None),
            ("a5", X86StringOp::Move, 16, X86Repeat::None),
            ("f3a4", X86StringOp::Move, 8, X86Repeat::Count),
            ("f3a5", X86StringOp::Move, 16, X86Repeat::Count),
            ("aa", X86StringOp::Store, 8, X86Repeat::None),
            ("ab", X86StringOp::Store, 16, X86Repeat::None),
            ("f3aa", X86StringOp::Store, 8, X86Repeat::Count),
            ("ac", X86StringOp::Load, 8, X86Repeat::None),
            ("ad", X86StringOp::Load, 16, X86Repeat::None),
            ("a6", X86StringOp::Compare, 8, X86Repeat::None),
            ("a7", X86StringOp::Compare, 16, X86Repeat::None),
            ("f3a6", X86StringOp::Compare, 8, X86Repeat::WhileEqual),
            ("f2a7", X86StringOp::Compare, 16, X86Repeat::WhileNotEqual),
            ("ae", X86StringOp::Scan, 8, X86Repeat::None),
            ("af", X86StringOp::Scan, 16, X86Repeat::None),
            ("f3ae", X86StringOp::Scan, 8, X86Repeat::WhileEqual),
        ] {
            let ir = lift_string(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            assert_eq!(
                ir.effects.as_slice(),
                [Effect::X86StringReal {
                    op,
                    element_bits: bits,
                    repeat,
                    source_segment: None,
                }],
                "{bytes}"
            );
        }
        // `repne` is reserved for the comparing forms.
        assert_eq!(lift_string("f2a4").status, LiftStatus::Opaque);
        // A source segment override is a different `seg16` than `DS`.
        assert_eq!(lift_string("64a4").status, LiftStatus::Opaque);
        // The schema before this one still refuses the string form.
        assert_eq!(lift_divide("a4").status, LiftStatus::Opaque);
    }

    #[test]
    fn string_source_segment_overrides_follow_seg16_and_keep_es_destination() {
        // ia.sinc:1119-1125 `seg16`: no prefix or `3Eh` is `DS`, `26h` is
        // `ES`, `2Eh` is `CS` and `36h` is `SS`. `dseSI1`/`dseSI2`
        // (1452/1454) read `[seg16:SI]`; `eseDI1`/`eseDI2` (1458/1460) keep
        // the destination at `ES:DI`.
        for (bytes, op, bits, repeat, segment) in [
            ("26a4", X86StringOp::Move, 8, X86Repeat::None, Some("es")),
            ("36a5", X86StringOp::Move, 16, X86Repeat::None, Some("ss")),
            ("2ea6", X86StringOp::Compare, 8, X86Repeat::None, Some("cs")),
            ("26ad", X86StringOp::Load, 16, X86Repeat::None, Some("es")),
            (
                "26f3a5",
                X86StringOp::Move,
                16,
                X86Repeat::Count,
                Some("es"),
            ),
            ("f326a4", X86StringOp::Move, 8, X86Repeat::Count, Some("es")),
            // An explicit `DS:` names the same segment as the default.
            ("3ea4", X86StringOp::Move, 8, X86Repeat::None, None),
            // STOS names only `ES:DI`, so the prefix does not select a
            // source segment.
            ("26aa", X86StringOp::Store, 8, X86Repeat::None, None),
        ] {
            let ir = lift_string_segment(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}: {:?}", ir.effects);
            assert_eq!(
                ir.effects.as_slice(),
                [Effect::X86StringReal {
                    op,
                    element_bits: bits,
                    repeat,
                    source_segment: segment.map(str::to_owned),
                }],
                "{bytes}"
            );
        }
        // FS/GS do not exist in the real-mode model, and a 32-bit address
        // size would name `ESI`/`EDI` and the `dseSI*`/`eseDI*` wide forms.
        for bytes in [
            "64a4", "65a4", "67a4", "2667a4", "66a5", "67aa", "67af", "f367ab",
        ] {
            assert_eq!(
                lift_string_segment(bytes).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
        }
        // Schema 100 keeps the bytes it replayed: an override stays opaque.
        assert_eq!(lift_string("26a4").status, LiftStatus::Opaque);
        assert_eq!(lift_far_pointer("26a4").status, LiftStatus::Opaque);
    }

    #[test]
    fn far_indirect_calls_push_the_old_selector_and_call_the_loaded_pointer() {
        // REKO3.COM `call dword ptr cs:[75Ah]` is 2e ff 1e 5a 07. ia.sinc:2956
        // `:CALLF Mem { local farptr:4 = * Mem; push22(CS);
        // push22(&:2 inst_next); CS = farptr(2); local addrptr =
        // segment(CS,farptr:2); call [addrptr]; }`.
        let bytes = "2eff1e5a07";
        // The schemas before this one refuse the far indirect call.
        assert_eq!(
            lift_cs_destination(bytes).status,
            LiftStatus::Opaque,
            "{bytes}"
        );
        let ir = lift_far_call(bytes);
        assert_eq!(ir.status, LiftStatus::Partial);
        let [
            Effect::Write {
                destination: low_frame,
                value: old_selector,
                ..
            },
            Effect::Write {
                destination: high_frame,
                value: return_offset,
                ..
            },
            Effect::Write {
                destination: Location::Register { slice },
                value: adjustment,
                ..
            },
            Effect::Write {
                destination: Location::SegmentBase { segment },
                value: new_base,
                ..
            },
            Effect::Call {
                target: ControlTarget::Indirect { value: target },
            },
            Effect::Opaque { .. },
        ] = ir.effects.as_slice()
        else {
            panic!("unexpected far call effects {:?}", ir.effects);
        };
        // push22(CS) then push22(&:2 inst_next): the old selector sits at
        // SS:SP-2 and the return offset below it.
        for (location, displacement) in [(low_frame, -2), (high_frame, -4)] {
            let Location::Memory { address, bits: 16 } = location else {
                panic!("unexpected frame slot {location:?}");
            };
            assert_eq!(
                (address.segment.as_deref(), address.displacement),
                (Some("ss"), displacement)
            );
        }
        // The pushed selector is this tree's CS base shifted back.
        assert!(matches!(
            old_selector,
            Value::Binary {
                op: BinaryOp::ShiftRight,
                ..
            }
        ));
        // The record is 5 bytes at flat 0x10000, so the next offset is 5.
        assert_eq!(*return_offset, Value::Constant { value: 5, bits: 16 });
        assert_eq!((slice.root.as_str(), slice.bits), ("esp", 16));
        assert!(matches!(
            adjustment,
            Value::Binary {
                op: BinaryOp::Subtract,
                right,
                ..
            } if **right == Value::Constant { value: 4, bits: 16 }
        ));
        // CS = farptr(2) is the selector word at cs:[75ch].
        assert_eq!(segment, "cs");
        assert!(matches!(
            new_base,
            Value::Binary {
                op: BinaryOp::ShiftLeft,
                bits: 32,
                ..
            }
        ));
        // The call target is segment(CS,farptr:2), both words read from the
        // far pointer rather than from the tracked segment variables.
        let Value::Binary {
            op: BinaryOp::Add,
            left,
            right,
            bits: 32,
        } = target
        else {
            panic!("unexpected far call target {target:?}");
        };
        let Value::Binary {
            op: BinaryOp::ShiftLeft,
            left: selector,
            ..
        } = left.as_ref()
        else {
            panic!("unexpected far call base {left:?}");
        };
        let Value::Read { location } = selector.as_ref() else {
            panic!("unexpected far selector {selector:?}");
        };
        let Location::Memory { address, bits: 16 } = location.as_ref() else {
            panic!("unexpected far selector location {location:?}");
        };
        let parts = address.clone().into_parts();
        assert_eq!(
            (parts.segment.as_deref(), parts.absolute),
            (Some("cs"), Some(0x75c))
        );
        let Value::Extend { value: offset, .. } = right.as_ref() else {
            panic!("unexpected far offset {right:?}");
        };
        let Value::Read { location } = offset.as_ref() else {
            panic!("unexpected far offset read {offset:?}");
        };
        let Location::Memory { address, bits: 16 } = location.as_ref() else {
            panic!("unexpected far offset location {location:?}");
        };
        let parts = address.clone().into_parts();
        assert_eq!(
            (parts.segment.as_deref(), parts.absolute),
            (Some("cs"), Some(0x75a))
        );
        // The wide forms stay out.
        for bytes in ["66ff1e5a07", "67ff1e5a07"] {
            assert_eq!(lift_far_call(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
    }

    #[test]
    fn the_flag_byte_loads_from_and_stores_to_the_accumulator_high_byte() {
        use crate::ir::FlagRule;
        // ia.sinc:3798 `:LAHF { AH=(SF<<7)|(ZF<<6)|(AF<<4)|(PF<<2)|2|CF; }`.
        let ir = lift_ah_flags("9f");
        assert_eq!(ir.status, LiftStatus::Exact);
        let [Effect::X86LoadAhReal { destination }] = ir.effects.as_slice() else {
            panic!("unexpected LAHF {:?}", ir.effects);
        };
        assert_eq!(
            (
                destination.root.as_str(),
                destination.low_bit,
                destination.bits
            ),
            ("eax", 8, 8),
            "AH is the high byte of the 16-bit accumulator"
        );
        // The schema before this one keeps both forms opaque.
        assert_eq!(lift_port("9f").status, LiftStatus::Opaque);

        // ia.sinc:4676 `:SAHF { SF=(AH&0x80)!=0; … CF=(AH&0x01)!=0; }`: the
        // five arithmetic flags load from the byte, OF is preserved.
        let ir = lift_ah_flags("9e");
        assert_eq!(ir.status, LiftStatus::Exact);
        let [
            Effect::Flags {
                op,
                rule,
                left,
                right,
                bits,
            },
        ] = ir.effects.as_slice()
        else {
            panic!("unexpected SAHF {:?}", ir.effects);
        };
        assert_eq!((*op, *rule, *bits), (BinaryOp::Or, FlagRule::X86StoreAh, 8));
        assert!(matches!(right, Value::Constant { value: 0, bits: 8 }));
        assert!(rule.reads_previous(), "OF survives SAHF");
        assert!(
            matches!(left, Value::Read { location }
            if location.as_ref()
                == &Location::Register {
                    slice: RegisterSlice {
                        root: "eax".into(),
                        low_bit: 8,
                        bits: 8,
                    }
                }),
            "{left:?}"
        );
        assert_eq!(lift_port("9e").status, LiftStatus::Opaque);

        // Neither ia.sinc rule names `opsize` or an address size, so a
        // `0x66`/`0x67` prefix leaves the same lift.
        for bytes in ["669f", "679f", "669e"] {
            assert_eq!(lift_ah_flags(bytes).status, LiftStatus::Exact, "{bytes}");
        }
    }

    #[test]
    fn port_reads_and_writes_name_the_port_and_the_accumulator() {
        use crate::ir::{X86PortOp, X86Repeat};
        // ia.sinc:3672 `:IN AL, imm8 { tmp:1 = imm8; AL = in(tmp); }` and
        // ia.sinc:4291 `:OUT imm8,AL { tmp:1 = imm8; out(tmp,AL); }`.
        let forms: [(&str, u16); 2] = [("e443", 8), ("e542", 16)];
        let ports: [u64; 2] = [0x43, 0x42];
        for (bytes, bits) in forms {
            // The schema before this one keeps the port read opaque.
            assert_eq!(lift_far_load(bytes).status, LiftStatus::Opaque, "{bytes}");
            let ir = lift_port(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            let [
                Effect::X86PortIn {
                    port,
                    destination,
                    bits: found,
                },
            ] = ir.effects.as_slice()
            else {
                panic!("unexpected port read {:?}", ir.effects);
            };
            assert_eq!(*found, bits, "{bytes}");
            assert_eq!(
                (destination.root.as_str(), destination.low_bit),
                ("eax", 0),
                "{bytes}"
            );
            assert_eq!(u16::from(destination.bits), bits, "{bytes}");
            // `tmp:1 = imm8`: the immediate port is one byte wide.
            let Value::Constant {
                value,
                bits: port_bits,
            } = port
            else {
                panic!("unexpected immediate port {port:?}");
            };
            assert_eq!(
                (*value, *port_bits),
                (ports[usize::from(bits == 16)], 8),
                "{bytes}"
            );

            let out = if bits == 8 { "e643" } else { "e743" };
            let ir = lift_port(out);
            assert_eq!(ir.status, LiftStatus::Exact, "{out}");
            let [
                Effect::X86PortOut {
                    port,
                    source,
                    bits: found,
                },
            ] = ir.effects.as_slice()
            else {
                panic!("unexpected port write {:?}", ir.effects);
            };
            assert_eq!(*found, bits, "{out}");
            assert_eq!(
                (source.root.as_str(), source.low_bit, u16::from(source.bits)),
                ("eax", 0, bits),
                "{out}"
            );
            assert!(matches!(
                port,
                Value::Constant {
                    value: 0x43,
                    bits: 8
                }
            ));
        }
        // The `DX` forms take the port from the register: `:IN AL, DX { AL =
        // in(DX); }` and `:OUT DX,AL { out(DX,AL); }`.
        for bytes in ["ec", "ed", "ee", "ef"] {
            let ir = lift_port(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            let (port, accumulator_bits) = match ir.effects.as_slice() {
                [
                    Effect::X86PortIn {
                        port,
                        destination,
                        bits,
                    },
                ] => {
                    assert_eq!(
                        (destination.root.as_str(), u16::from(destination.bits)),
                        ("eax", *bits)
                    );
                    (port, *bits)
                }
                [Effect::X86PortOut { port, source, bits }] => {
                    assert_eq!(
                        (source.root.as_str(), u16::from(source.bits)),
                        ("eax", *bits)
                    );
                    (port, *bits)
                }
                effects => panic!("unexpected port form {bytes}: {effects:?}"),
            };
            // `ec`/`ee` move a byte, `ed`/`ef` a word.
            assert_eq!(
                accumulator_bits,
                if bytes.ends_with('c') || bytes.ends_with('e') {
                    8
                } else {
                    16
                },
                "{bytes}"
            );
            assert!(
                matches!(port, Value::Read { location }
                if location.as_ref()
                    == &Location::Register {
                        slice: RegisterSlice {
                            root: "edx".into(),
                            low_bit: 0,
                            bits: 16,
                        }
                    }),
                "{bytes}: {port:?}"
            );
        }
        // `INS`/`OUTS` with and without `rep`: ia.sinc:3696 `:INSB^rep^reptail
        // eseDI1,DX { … eseDI1 = in(DX); … }` stores at ES:DI and ia.sinc:4298
        // `:OUTSB^rep^reptail DX,dseSI1 { … out(dseSI1,DX); … }` reads DS:SI.
        let strings: [(&str, X86PortOp, u16, X86Repeat); 7] = [
            ("6c", X86PortOp::In, 8, X86Repeat::None),
            ("6d", X86PortOp::In, 16, X86Repeat::None),
            ("6e", X86PortOp::Out, 8, X86Repeat::None),
            ("6f", X86PortOp::Out, 16, X86Repeat::None),
            ("f36c", X86PortOp::In, 8, X86Repeat::Count),
            ("f36f", X86PortOp::Out, 16, X86Repeat::Count),
            // ia.sinc:1544: `rep` matches either prefix byte.
            ("f26c", X86PortOp::In, 8, X86Repeat::Count),
        ];
        for (bytes, op, bits, repeat) in strings {
            assert_eq!(lift_far_load(bytes).status, LiftStatus::Opaque, "{bytes}");
            let ir = lift_port(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            let [
                Effect::X86PortString {
                    op: found_op,
                    element_bits,
                    repeat: found_repeat,
                },
            ] = ir.effects.as_slice()
            else {
                panic!("unexpected port string {:?}", ir.effects);
            };
            assert_eq!(
                (*found_op, *element_bits, *found_repeat),
                (op, bits, repeat),
                "{bytes}"
            );
        }
        // The wide forms stay opaque: ia.sinc's rules take `opsize=0`. A
        // `0x67` on the register forms names no operand, so those still lift;
        // on the string forms it would make `eseDI*`/`dseSI*` 32-bit.
        for bytes in ["66e543", "66ef", "676c", "66f36f"] {
            assert_eq!(lift_port(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
    }

    #[test]
    fn far_pointer_loads_replace_the_register_and_the_segment_base() {
        // TFDED.COM `lds dx,es:[25Eh]` is 26 c5 16 5e 02. ia.sinc:3809
        // `:LDS Reg16,Mem { tmp:4 = *Mem; DS = tmp(2); Reg16 = tmp(0); }`, and
        // LES/LSS differ only in the segment they write.
        for (bytes, register, segment) in [
            ("26c5165e02", "edx", "ds"),
            ("c41e0000", "ebx", "es"),
            ("0fb21e0000", "ebx", "ss"),
        ] {
            // The schema before this one keeps the far load opaque.
            assert_eq!(lift_far_call(bytes).status, LiftStatus::Opaque, "{bytes}");
            let ir = lift_far_load(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            let [
                Effect::Write {
                    destination: Location::SegmentBase { segment: written },
                    value: base,
                    ..
                },
                Effect::Write {
                    destination: Location::Register { slice },
                    value: offset,
                    ..
                },
            ] = ir.effects.as_slice()
            else {
                panic!("unexpected far load {:?}", ir.effects);
            };
            assert_eq!(written, segment, "{bytes}");
            assert!(matches!(
                base,
                Value::Binary {
                    op: BinaryOp::ShiftLeft,
                    bits: 32,
                    ..
                }
            ));
            assert_eq!((slice.root.as_str(), slice.bits), (register, 16));
            // The register takes the low word and the base the high one.
            let word = |value: &Value| {
                let Value::Read { location } = value else {
                    panic!("unexpected far load value {value:?}");
                };
                let Location::Memory { address, bits: 16 } = location.as_ref() else {
                    panic!("unexpected far load location {location:?}");
                };
                let parts = address.clone().into_parts();
                (parts.segment, parts.absolute, parts.displacement)
            };
            let selector = {
                let Value::Binary { left, .. } = base else {
                    unreachable!()
                };
                word(left)
            };
            let (source_segment, source_offset) = match bytes {
                "26c5165e02" => ("es", 0x25e),
                _ => ("ds", 0),
            };
            assert_eq!(
                word(offset),
                (Some(source_segment.to_owned()), Some(source_offset), 0),
                "{bytes}"
            );
            // Both words come from the same far pointer, so the selector is
            // the word right after the offset even when the load overwrites
            // the segment it reads through.
            assert_eq!(
                selector,
                (Some(source_segment.to_owned()), Some(source_offset + 2), 0),
                "{bytes}"
            );
        }
        // FS/GS do not exist in real mode and the wide forms stay out.
        for bytes in ["0fb41e0000", "0fb51e0000", "66c51e0000", "67c51e0000"] {
            assert_eq!(lift_far_load(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
    }

    #[test]
    fn direct_far_calls_push_the_old_selector_and_call_the_far_pointer() {
        // ia.sinc:2952 `:CALLF ptr1616 { push22(CS); build ptr1616;
        // push22(&:2 inst_next); call ptr1616; }`. END.EXE contains
        // `call far ptr 1000h:1554h`, which is 9a 54 15 00 10.
        let bytes = "9a54150010";
        // The schemas before this one push only the offset.
        let ir = lift_far_call(bytes);
        assert_eq!(ir.status, LiftStatus::Partial);
        let [
            Effect::Write {
                destination: low_frame,
                value: old_selector,
                ..
            },
            Effect::Write {
                destination: high_frame,
                value: return_offset,
                ..
            },
            Effect::Write {
                destination: Location::Register { slice },
                value: adjustment,
                ..
            },
            Effect::Call {
                target: ControlTarget::Direct { address },
            },
            Effect::Opaque { .. },
        ] = ir.effects.as_slice()
        else {
            panic!("unexpected far call effects {:?}", ir.effects);
        };
        for (location, displacement) in [(low_frame, -2), (high_frame, -4)] {
            let Location::Memory { address, bits: 16 } = location else {
                panic!("unexpected frame slot {location:?}");
            };
            assert_eq!(
                (address.segment.as_deref(), address.displacement),
                (Some("ss"), displacement)
            );
        }
        assert!(matches!(
            old_selector,
            Value::Binary {
                op: BinaryOp::ShiftRight,
                ..
            }
        ));
        assert_eq!(*return_offset, Value::Constant { value: 5, bits: 16 });
        assert_eq!((slice.root.as_str(), slice.bits), ("esp", 16));
        assert!(matches!(
            adjustment,
            Value::Binary {
                op: BinaryOp::Subtract,
                right,
                ..
            } if **right == Value::Constant { value: 4, bits: 16 }
        ));
        // segment(1000h,1554h) = 0x10000 + 0x1554.
        assert_eq!(*address, 0x1_1554);
        let earlier = lift_indirect_call(bytes);
        assert_eq!(earlier.status, LiftStatus::Partial);
        assert!(
            !earlier
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::Write {
                    destination: Location::Memory { address, .. },
                    ..
                } if address.segment.as_deref() == Some("ss"))),
            "the earlier schema pushes no frame: {:?}",
            earlier.effects
        );
    }

    #[test]
    fn arithmetic_destinations_reach_cs_relative_memory() {
        // The forms SBOPL2.COM contains, `xor cs:[bx+di],dh` and
        // `and cs:[bp+si+41h],cl`: the destination is an ordinary `rm8`, so an
        // explicit CS override wins and the store goes to the tracked CS base.
        for (bytes, op, width) in [("2e3031", BinaryOp::Xor, 8), ("2e206241", BinaryOp::And, 8)] {
            // The schemas before this one refuse the CS-relative destination.
            assert_eq!(
                lift_indirect_call(bytes).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
            let ir = lift_cs_destination(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            let Some(Effect::Write {
                destination: Location::Memory { address, bits },
                value,
                ..
            }) = ir.effects.first()
            else {
                panic!("unexpected alu effects {:?}", ir.effects);
            };
            assert_eq!(*bits, width, "{bytes}");
            assert_eq!(address.segment.as_deref(), Some("cs"), "{bytes}");
            assert!(matches!(
                value,
                Value::Binary { op: found, .. } if *found == op
            ));
            assert!(
                ir.effects
                    .iter()
                    .any(|effect| matches!(effect, Effect::Flags { .. })),
                "{bytes}"
            );
        }
        // The default segment still comes from the addressing mode, and a
        // non-CS override is unchanged.
        let ir = lift_cs_destination("1835");
        let [
            Effect::Write {
                destination: Location::Memory { address, .. },
                ..
            },
            ..,
        ] = ir.effects.as_slice()
        else {
            panic!("unexpected alu effects {:?}", ir.effects);
        };
        assert_eq!(address.segment.as_deref(), Some("ds"));
        let ir = lift_cs_destination("362835");
        let [
            Effect::Write {
                destination: Location::Memory { address, .. },
                ..
            },
            ..,
        ] = ir.effects.as_slice()
        else {
            panic!("unexpected alu effects {:?}", ir.effects);
        };
        assert_eq!(address.segment.as_deref(), Some("ss"));
    }

    #[test]
    fn indirect_near_calls_push_the_return_offset_and_call_the_loaded_word() {
        // ia.sinc:2939 `:CALL rm16 … { local dest:4 = segment(currentCS,rm16);
        // push22(&:2 inst_next); call [dest]; }`. `ff d1` calls CX and
        // `ff 17` calls the word at [BX]; both push the next offset first.
        for (bytes, register) in [("ffd1", "ecx"), ("ff17", "ebx")] {
            // The schema before this one keeps the indirect call opaque.
            assert_eq!(
                lift_segment_write(bytes).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
            let ir = lift_indirect_call(bytes);
            assert_eq!(ir.status, LiftStatus::Partial, "{bytes}");
            let [
                Effect::Write {
                    destination,
                    value: pushed,
                    zero_extend_upper: false,
                },
                Effect::Write {
                    destination: Location::Register { slice },
                    value: adjustment,
                    zero_extend_upper: false,
                },
                Effect::Call {
                    target: ControlTarget::Indirect { value: target },
                },
                Effect::Opaque { .. },
            ] = ir.effects.as_slice()
            else {
                panic!("unexpected indirect call {:?}", ir.effects);
            };
            // push22(&:2 inst_next): the word goes to SS:SP-2.
            let Location::Memory { address, bits: 16 } = destination else {
                panic!("unexpected push destination {destination:?}");
            };
            assert_eq!(
                (address.segment.as_deref(), address.displacement),
                (Some("ss"), -2)
            );
            // `&:2 inst_next`: the 16-bit offset of the next instruction
            // inside the CS segment (record base 0x10000 at 0x1000:0000).
            assert_eq!(*pushed, Value::Constant { value: 2, bits: 16 });
            assert_eq!((slice.root.as_str(), slice.bits), ("esp", 16));
            let Effect::Write {
                destination: adjustment_destination,
                value: expected_adjustment,
                ..
            } = adjust_stack(BinaryOp::Subtract, 2)
            else {
                unreachable!()
            };
            assert_eq!(*adjustment, expected_adjustment);
            assert_eq!(
                adjustment_destination,
                Location::Register {
                    slice: stack_pointer()
                }
            );
            // call [segment(currentCS, rm16)]: the tracked CS base plus the
            // loaded word, zero-extended to the flat address width.
            let Value::Binary {
                op: BinaryOp::Add,
                left,
                right,
                bits: 32,
            } = target
            else {
                panic!("unexpected call target {target:?}");
            };
            let Value::Address { address, bits: 32 } = left.as_ref() else {
                panic!("unexpected call base {left:?}");
            };
            let parts = address.clone().into_parts();
            assert_eq!(
                (parts.segment.as_deref(), parts.absolute),
                (Some("cs"), Some(0))
            );
            let Value::Extend {
                value: operand,
                bits: 32,
                signed: false,
            } = right.as_ref()
            else {
                panic!("unexpected call operand {right:?}");
            };
            assert!(
                matches!(
                    operand.as_ref(),
                    Value::Read {
                        location
                    } if matches!(location.as_ref(), Location::Register { slice }
                        if slice.root == register && slice.bits == 16)
                ) || matches!(
                    operand.as_ref(),
                    Value::Read {
                        location
                    } if matches!(location.as_ref(), Location::Memory { bits: 16, address }
                        if address.base.is_some())
                ),
                "{bytes}: {operand:?}"
            );
        }
        // The far indirect call, the address-size override and the wide forms
        // stay opaque.
        for bytes in ["ff1e750a", "67ff17", "66ff17", "ff18"] {
            assert_eq!(
                lift_indirect_call(bytes).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
        }
    }

    #[test]
    fn segment_stores_put_the_selector_word_into_memory() {
        use crate::decompile::eval::{Machine, initial_segment};
        // ia.sinc:4012 `:MOV m16,Sreg { m16 = Sreg; }` stores the selector, so
        // the word is `base >> 4` exactly as the register form reads it.
        for (bytes, segment, memory_segment, absolute) in [
            // mov ds:[260h],es -- a displacement-only operand is stored as an
            // absolute address, so the model does not double it into a base.
            ("8c066002", "es", "ds", Some(0x260)),
            // mov ss:[bx],ss -- the reg field selects SS, the prefix SS
            ("368c17", "ss", "ss", None),
            // mov [bx],es -- the default segment of a BX address is DS
            ("8c07", "es", "ds", None),
            // mov [bp+0],es -- a BP address defaults to SS
            ("8c4600", "es", "ss", None),
            // mov cs:[bx],es -- an explicit override wins over the default
            ("2e8c07", "es", "cs", None),
        ] {
            // The schema before this one keeps the memory destination opaque.
            assert_eq!(
                lift_segment_read(bytes).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
            let ir = lift_segment_write(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            let [
                Effect::Write {
                    destination: Location::Memory { address, bits: 16 },
                    value,
                    zero_extend_upper: false,
                },
            ] = ir.effects.as_slice()
            else {
                panic!("unexpected segment store {:?}", ir.effects);
            };
            assert_eq!(address.segment.as_deref(), Some(memory_segment), "{bytes}");
            assert_eq!(address.absolute, absolute, "{bytes}");
            assert_eq!(address.displacement, 0, "{bytes}");
            assert_eq!(address.base.is_some(), absolute.is_none(), "{bytes}");
            let Value::Binary {
                op: BinaryOp::ShiftRight,
                left,
                right,
                bits: 64,
            } = value
            else {
                panic!("unexpected selector value {value:?} for {bytes}");
            };
            assert!(
                matches!(left.as_ref(), Value::Read { location }
                if location.as_ref() == &Location::SegmentBase {
                    segment: segment.to_owned()
                }),
                "unexpected selector read {left:?} for {bytes}"
            );
            assert!(
                matches!(right.as_ref(), Value::Constant { value: 4, bits: 64 }),
                "unexpected selector shift {right:?} for {bytes}"
            );
            for seed in 0..64 {
                let base = initial_segment(seed, segment);
                assert_eq!(
                    Machine::new(seed)
                        .value(value)
                        .unwrap()
                        .map(|value| value & 0xffff),
                    Some((base >> 4) & 0xffff),
                    "{bytes}, seed {seed}"
                );
            }
        }
        // FS/GS and the wide forms stay opaque.
        for bytes in ["8ce0", "8ce8", "668c07"] {
            assert_eq!(
                lift_segment_write(bytes).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
        }
    }

    #[test]
    fn far_returns_pop_the_offset_and_the_selector() {
        // ia.sinc:4608 `:RETF { pop22(IP); pop22(CS); EIP = segment(CS,IP);
        // return [EIP]; }`: the frame is the offset at SS:SP and the selector
        // at SS:SP+2, and execution continues at segment(CS,IP).
        let ir = lift_far_return("cb");
        assert_eq!(ir.status, LiftStatus::Exact);
        let [
            Effect::Write {
                destination: Location::SegmentBase { segment },
                value,
                zero_extend_upper: false,
            },
            Effect::Write {
                destination: Location::Register { slice },
                ..
            },
            Effect::RegisterReturn { target },
        ] = ir.effects.as_slice()
        else {
            panic!("unexpected retf effects {:?}", ir.effects);
        };
        assert_eq!(segment, "cs");
        // The new CS base is the popped selector shifted left four.
        let Value::Binary { op, left, .. } = value else {
            panic!("unexpected base value {value:?}");
        };
        assert_eq!(*op, BinaryOp::ShiftLeft);
        let Value::Read { location } = left.as_ref() else {
            panic!("unexpected base operand {left:?}");
        };
        let Location::Memory { address, bits: 16 } = location.as_ref() else {
            panic!("unexpected base location {location:?}");
        };
        assert_eq!(
            (address.segment.as_deref(), address.displacement),
            (Some("ss"), 2)
        );
        // SP steps over both words.
        assert_eq!((slice.root.as_str(), slice.bits), ("esp", 16));
        let Effect::Write { value, .. } = &ir.effects[1] else {
            unreachable!()
        };
        let Value::Binary { op, right, .. } = value else {
            panic!("unexpected stack adjustment {value:?}");
        };
        assert_eq!(*op, BinaryOp::Add);
        assert_eq!(**right, Value::Constant { value: 4, bits: 16 });
        // The target is segment(CS,IP) with the selector this return popped.
        let Value::Binary {
            op: BinaryOp::Add,
            left,
            right,
            bits: 32,
        } = target
        else {
            panic!("unexpected target {target:?}");
        };
        assert!(matches!(
            left.as_ref(),
            Value::Binary {
                op: BinaryOp::ShiftLeft,
                ..
            }
        ));
        assert!(matches!(
            right.as_ref(),
            Value::Extend {
                bits: 32,
                signed: false,
                ..
            }
        ));

        // ia.sinc:4629 `:RETF imm16 { pop22(IP); EIP=zext(IP); pop22(CS);
        // SP=SP+imm16; return [EIP]; }` drops the segment from the target.
        let ir = lift_far_return("ca0400");
        assert_eq!(ir.status, LiftStatus::Exact);
        let [
            Effect::Write { .. },
            Effect::Write { .. },
            Effect::RegisterReturn { target },
        ] = ir.effects.as_slice()
        else {
            panic!("unexpected retf imm16 effects {:?}", ir.effects);
        };
        assert!(matches!(
            target,
            Value::Extend {
                bits: 32,
                signed: false,
                ..
            }
        ));
        let Effect::Write { value, .. } = &ir.effects[1] else {
            unreachable!()
        };
        assert!(matches!(
            value,
            Value::Binary {
                op: BinaryOp::Add,
                right,
                ..
            } if **right == Value::Constant { value: 8, bits: 16 }
        ));
        // `0x66` and `0x67` change the popped widths, so both stay opaque.
        for bytes in ["66cb", "67cb", "66ca0400", "67ca0400"] {
            assert_eq!(lift_far_return(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
        // The schema before this one keeps the far returns opaque.
        assert_eq!(lift_flags("cb").status, LiftStatus::Opaque);
        assert_eq!(lift_flags("ca0400").status, LiftStatus::Opaque);
    }

    #[test]
    fn pushf_and_popf_exchange_the_flag_word_through_the_stack() {
        // ia.sinc:4446 `:PUSHF { packflags(flags); push22(flags); }`: the word
        // goes to SS:SP-2 and SP drops by two.
        let push = lift_flags("9c");
        assert_eq!(push.status, LiftStatus::Exact);
        let [
            Effect::X86PushFlags { address },
            Effect::Write {
                destination: Location::Register { slice },
                ..
            },
        ] = push.effects.as_slice()
        else {
            panic!("unexpected pushf effects {:?}", push.effects);
        };
        assert_eq!(
            (
                address.segment.as_deref(),
                address.displacement,
                address.address_bits
            ),
            (Some("ss"), -2, 16)
        );
        assert_eq!((slice.root.as_str(), slice.bits), ("esp", 16));
        // ia.sinc:4357 `:POPF { pop22(flags); unpackflags(flags); }` reads
        // SS:SP before the pointer rises.
        let pop = lift_flags("9d");
        assert_eq!(pop.status, LiftStatus::Exact);
        let [
            Effect::X86PopFlags { address },
            Effect::Write {
                destination: Location::Register { slice },
                ..
            },
        ] = pop.effects.as_slice()
        else {
            panic!("unexpected popf effects {:?}", pop.effects);
        };
        assert_eq!(
            (
                address.segment.as_deref(),
                address.displacement,
                address.address_bits
            ),
            (Some("ss"), 0, 16)
        );
        assert_eq!((slice.root.as_str(), slice.bits), ("esp", 16));
        // The flag word is a 16-bit form; `pushfd`/`popfd` and the 32-bit
        // stack address size stay opaque.
        for bytes in ["669c", "669d", "679c", "679d"] {
            assert_eq!(lift_flags(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
        // The schema before this one keeps both forms opaque.
        assert_eq!(lift_string("9c").status, LiftStatus::Opaque);
        assert_eq!(lift_string("9d").status, LiftStatus::Opaque);
    }

    #[test]
    fn the_interrupt_and_carry_writes_name_their_own_flag() {
        // ia.sinc:3002 `:CLI { IF = 0; }` and `:4908` `:STI { IF = 1; }`.
        assert_eq!(
            lift_flags("fa").effects.as_slice(),
            [Effect::X86FlagUpdate {
                flag: crate::ir::X86Flag::Interrupt,
                update: X86BitUpdate::Reset,
            }]
        );
        assert_eq!(
            lift_flags("fb").effects.as_slice(),
            [Effect::X86FlagUpdate {
                flag: crate::ir::X86Flag::Interrupt,
                update: X86BitUpdate::Set,
            }]
        );
        // ia.sinc:2996 `:CLC`, `:4902` `:STC` and `:3015` `:CMC`.
        for (bytes, update) in [
            ("f8", X86BitUpdate::Reset),
            ("f9", X86BitUpdate::Set),
            ("f5", X86BitUpdate::Complement),
        ] {
            assert_eq!(
                lift_flags(bytes).effects.as_slice(),
                [Effect::X86FlagUpdate {
                    flag: crate::ir::X86Flag::Carry,
                    update,
                }],
                "{bytes}"
            );
        }
    }

    #[test]
    fn the_direction_flag_writes_are_lifted_with_the_string_instructions() {
        // ia.sinc:2997 `:CLD { DF = 0; }` and :4903 `:STD { DF = 1; }`.
        assert_eq!(
            lift_string("fc").effects.as_slice(),
            [Effect::X86FlagUpdate {
                flag: crate::ir::X86Flag::Direction,
                update: X86BitUpdate::Reset,
            }]
        );
        assert_eq!(
            lift_string("fd").effects.as_slice(),
            [Effect::X86FlagUpdate {
                flag: crate::ir::X86Flag::Direction,
                update: X86BitUpdate::Set,
            }]
        );
        // IF has no IR variable, so CLI/STI stay opaque.
        assert_eq!(lift_string("fa").status, LiftStatus::Opaque);
        assert_eq!(lift_string("fb").status, LiftStatus::Opaque);
    }

    #[test]
    fn counter_branches_test_cx_and_decrement_it_separately() {
        // ia.sinc:3762 `if (CX==0) goto rel8` and :3921 `CX = CX -1;
        // if (CX!=0) goto rel8`. LOOPZ/LOOPNZ also compare ZF.
        assert_eq!(
            lift_interrupt("e302").status,
            LiftStatus::Opaque,
            "the interrupt schema predates counter branches"
        );
        let ir = lift_count_branch("e302");
        assert_eq!(ir.status, LiftStatus::Exact);
        let [
            Effect::X86CountBranch {
                target,
                counter,
                decrement: false,
                zero_flag: None,
            },
        ] = ir.effects.as_slice()
        else {
            panic!("unexpected JCXZ effects {:?}", ir.effects);
        };
        assert_eq!(*target, record("e302").address.wrapping_add(4));
        assert_eq!(
            (counter.root.as_str(), counter.low_bit, counter.bits),
            ("ecx", 0, 16)
        );

        for (bytes, zero_flag) in [("e2fe", None), ("e1fe", Some(true)), ("e0fe", Some(false))] {
            let payload = record(bytes);
            let ir = lift_with_count_branch(&payload);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            let [
                Effect::Write {
                    destination: Location::Register { slice },
                    value:
                        Value::Binary {
                            op: BinaryOp::Subtract,
                            right,
                            bits: 16,
                            ..
                        },
                    ..
                },
                Effect::X86CountBranch {
                    target,
                    counter,
                    decrement: true,
                    zero_flag: flag,
                },
            ] = ir.effects.as_slice()
            else {
                panic!("unexpected LOOP effects {:?}", ir.effects);
            };
            assert_eq!((slice.root.as_str(), slice.bits), ("ecx", 16), "{bytes}");
            assert!(matches!(
                right.as_ref(),
                Value::Constant { value: 1, bits: 16 }
            ));
            // rel8 = -2 branches back to the instruction itself.
            assert_eq!(*target, payload.address);
            assert_eq!(counter.root.as_str(), "ecx", "{bytes}");
            assert_eq!(*flag, zero_flag, "{bytes}");
        }
        // A flag-based Jcc keeps its pre-existing conditional-branch shape.
        let ir = lift_count_branch("7402");
        assert_eq!(ir.status, LiftStatus::Exact);
        assert!(matches!(
            ir.effects.as_slice(),
            [Effect::Branch {
                condition: Some(_),
                ..
            }]
        ));
    }

    #[test]
    fn interrupts_push_the_return_frame_and_call_through_the_vector_table() {
        // ia.sinc:3703: the return offset and CS are pushed, then the far
        // pointer at 0:4*imm8 is called indirectly.
        let payload = record("cd21");
        assert_eq!(
            lift_shift("cd21").status,
            LiftStatus::Opaque,
            "the shift schema predates interrupts"
        );
        let ir = lift_with_interrupt(&payload);
        assert_eq!(ir.status, LiftStatus::Partial);
        let [
            Effect::Write {
                destination:
                    Location::Memory {
                        address: return_slot,
                        bits: 16,
                    },
                value:
                    Value::Constant {
                        value: return_ip,
                        bits: 16,
                    },
                ..
            },
            Effect::Write {
                destination:
                    Location::Memory {
                        address: segment_slot,
                        bits: 16,
                    },
                value:
                    Value::Binary {
                        op: BinaryOp::ShiftRight,
                        left: selector,
                        right: selector_shift,
                        bits: 64,
                    },
                ..
            },
            Effect::Write {
                destination: Location::Register { slice: stack },
                value:
                    Value::Binary {
                        op: BinaryOp::Subtract,
                        right: adjustment,
                        bits: 16,
                        ..
                    },
                ..
            },
            Effect::Call {
                target: ControlTarget::Indirect { value },
            },
            Effect::Opaque { reason },
        ] = ir.effects.as_slice()
        else {
            panic!("unexpected interrupt effects {:?}", ir.effects);
        };
        // The return offset is the next instruction's low 16 bits, as for a
        // near call; the selector is the tracked CS base shifted back.
        assert_eq!(
            *return_ip,
            (payload.address + u64::from(payload.size)) & 0xffff
        );
        assert_eq!(
            (return_slot.segment.as_deref(), return_slot.displacement),
            (Some("ss"), -2)
        );
        assert_eq!(
            (segment_slot.segment.as_deref(), segment_slot.displacement),
            (Some("ss"), -4)
        );
        assert!(matches!(selector.as_ref(), Value::Read { location }
            if matches!(location.as_ref(), Location::SegmentBase { segment } if segment == "cs")));
        assert!(matches!(
            selector_shift.as_ref(),
            Value::Constant { value: 4, bits: 64 }
        ));
        assert_eq!((stack.root.as_str(), stack.bits), ("esp", 16));
        assert!(matches!(
            adjustment.as_ref(),
            Value::Constant { value: 4, bits: 16 }
        ));
        let Value::Read { location } = value else {
            panic!("unexpected interrupt target {value:?}");
        };
        let Location::Memory { address, bits: 32 } = location.as_ref() else {
            panic!("unexpected interrupt target {location:?}");
        };
        // int 21h: the vector entry is the 32-bit far pointer at 0:84h.
        assert_eq!(address.segment.as_deref(), Some("0"));
        assert_eq!(
            (address.absolute, address.displacement, address.address_bits),
            (Some(0x84), 0, 16)
        );
        assert_eq!(reason, "interrupt handler effects are not modeled");
        // This schema lifts only `INT imm8`; INT1, INT3 and INTO stay opaque
        // until schema 98 (INTO stays opaque there too).
        for bytes in ["f1", "cc", "ce"] {
            assert_eq!(lift_interrupt(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
    }

    #[test]
    fn shifts_use_the_shared_x86_shift_rule() {
        // ia.sinc SHL/SHR/SAR: CF takes the last bit shifted out and the
        // other flags follow the result through the shared FlagRule.
        assert_eq!(
            lift_cs_memory("c1e304").status,
            LiftStatus::Opaque,
            "the CS-memory schema predates shifts"
        );
        for (bytes, op) in [
            ("c1e304", BinaryOp::X86ShiftLeft),
            ("c1eb04", BinaryOp::X86ShiftRight),
            ("c1fb04", BinaryOp::X86ShiftArithmeticRight),
        ] {
            let ir = lift_shift(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            let [
                Effect::Write {
                    destination: Location::Register { slice },
                    value:
                        Value::Binary {
                            op: lowered,
                            left,
                            right,
                            bits: 16,
                        },
                    ..
                },
                Effect::Flags {
                    op: rule_op,
                    rule: FlagRule::X86Shift,
                    left: rule_left,
                    right: rule_right,
                    bits: 16,
                },
            ] = ir.effects.as_slice()
            else {
                panic!("unexpected shift effects {:?}", ir.effects);
            };
            assert_eq!(slice.root.as_str(), "ebx", "{bytes}");
            assert_eq!((*lowered, op), (op, *lowered));
            assert!(matches!(left.as_ref(), Value::Read { location }
                if matches!(location.as_ref(), Location::Register { slice }
                    if slice.root.as_str() == "ebx" && slice.bits == 16)));
            assert!(matches!(
                right.as_ref(),
                Value::Constant { value: 4, bits: 8 }
            ));
            assert_eq!(rule_op, lowered);
            assert_eq!(rule_left, left.as_ref());
            assert_eq!(rule_right, right.as_ref());
        }
        // A count of CL has no static value, so it still carries the rule.
        let ir = lift_shift("d3e0");
        assert_eq!(ir.status, LiftStatus::Exact);
        // A zero immediate count suppresses a memory write, which stays
        // opaque, and a wide shift is not modeled.
        assert_eq!(lift_shift("c12000").status, LiftStatus::Opaque);
        assert_eq!(lift_shift("66c1e304").status, LiftStatus::Opaque);
    }

    #[test]
    fn cs_relative_memory_addresses_through_the_tracked_code_segment() {
        // ia.sinc:1132 names the CS base `currentCS`; this IR reads the same
        // base back as a `SegmentBase` variable, so `mov ax,cs:[si]` lowers.
        assert_eq!(
            lift_enter("2e8b04").status,
            LiftStatus::Opaque,
            "the ENTER schema predates CS-relative memory"
        );
        for (bytes, bits) in [("2e8b04", 16), ("2e8904", 16), ("2ea29300", 8)] {
            let ir = lift_cs_memory(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            let memory_segments: Vec<_> = ir
                .effects
                .iter()
                .flat_map(|effect| match effect {
                    Effect::Write {
                        destination: Location::Memory { address, bits },
                        value,
                        ..
                    } => vec![(address.segment.clone(), *bits, Some(value))],
                    Effect::Write {
                        destination: Location::Register { .. },
                        value,
                        ..
                    } => match value {
                        Value::Read { location } => match location.as_ref() {
                            Location::Memory { address, bits } => {
                                vec![(address.segment.clone(), *bits, None)]
                            }
                            _ => vec![],
                        },
                        _ => vec![],
                    },
                    _ => vec![],
                })
                .collect();
            assert_eq!(
                memory_segments
                    .iter()
                    .map(|(segment, ..)| segment.as_deref())
                    .collect::<Vec<_>>(),
                [Some("cs")],
                "{bytes}"
            );
            assert_eq!(memory_segments[0].1, bits, "{bytes}");
        }
        // A CS write still changes instruction fetch, so it stays opaque.
        // FS/GS-relative operands lift like any other explicit segment; that
        // predates this schema and is unchanged here.
        for bytes in ["8ec8"] {
            assert_eq!(lift_cs_memory(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
    }

    #[test]
    fn enter_pushes_the_frame_pointer_and_allocates_the_frame() {
        // ia.sinc:3363: push BP; BP = SP; SP = SP - imm16.
        assert_eq!(
            lift_push_all("c8080000").status,
            LiftStatus::Opaque,
            "the PUSHA schema predates ENTER"
        );
        let ir = lift_enter("c8080000");
        assert_eq!(ir.status, LiftStatus::Exact);
        let [
            Effect::Write {
                destination: Location::Memory { address, bits: 16 },
                value: Value::Read { location: saved },
                ..
            },
            Effect::Write {
                destination:
                    Location::Register {
                        slice: frame_register,
                    },
                value:
                    Value::Binary {
                        op: BinaryOp::Subtract,
                        left: frame_left,
                        right: frame_right,
                        bits: 16,
                    },
                ..
            },
            Effect::Write {
                destination:
                    Location::Register {
                        slice: stack_register,
                    },
                value:
                    Value::Binary {
                        op: BinaryOp::Subtract,
                        left: stack_left,
                        right: stack_right,
                        bits: 16,
                    },
                ..
            },
        ] = ir.effects.as_slice()
        else {
            panic!("unexpected ENTER effects {:?}", ir.effects);
        };
        // push22(BP) stores BP two below the entry SP.
        assert_eq!(
            (address.segment.as_deref(), address.displacement),
            (Some("ss"), -2)
        );
        assert!(matches!(saved.as_ref(), Location::Register { slice }
                if slice.root.as_str() == "ebp" && slice.bits == 16));
        // BP becomes the new frame base, two below the entry SP.
        assert_eq!(
            (frame_register.root.as_str(), frame_register.bits),
            ("ebp", 16)
        );
        assert!(matches!(
            frame_right.as_ref(),
            Value::Constant { value: 2, bits: 16 }
        ));
        assert!(matches!(frame_left.as_ref(), Value::Read { location }
            if matches!(location.as_ref(), Location::Register { slice }
                if slice.root.as_str() == "esp" && slice.bits == 16)));
        // SP is the frame base less the allocation.
        assert_eq!(
            (stack_register.root.as_str(), stack_register.bits),
            ("esp", 16)
        );
        assert!(matches!(
            stack_right.as_ref(),
            Value::Constant { value: 8, bits: 16 }
        ));
        assert_eq!(
            stack_left.as_ref(),
            &Value::Binary {
                op: BinaryOp::Subtract,
                left: Box::new(Value::Read {
                    location: Box::new(Location::Register {
                        slice: RegisterSlice {
                            root: "esp".into(),
                            low_bit: 0,
                            bits: 16,
                        },
                    }),
                }),
                right: Box::new(Value::Constant { value: 2, bits: 16 }),
                bits: 16,
            }
        );
        // Nested frames copy words, so the schemas before this one leave them
        // opaque; the newest schema lifts them below.
        assert_eq!(lift_enter("c8080001").status, LiftStatus::Opaque);
        assert_eq!(lift_enter_frames("c8080001").status, LiftStatus::Exact);
    }

    #[test]
    fn nested_enter_copies_the_caller_frame_chain_down_the_stack() {
        // ia.sinc:3447 `:ENTER imm16,enterFrames { push22(BP); frameTemp=SP;
        // SPt=SP; BPt=BP; ii=enterFrames-1; <loop> BPt=BPt-2; *:2 SPt=*:2 BPt;
        // … SP=SP-2*(enterFrames-1); BP=BP-2*(enterFrames-1);
        // push22(frameTemp); BP=frameTemp; SP=SP-imm16; }`.
        let words = |ir: &InstructionIr| {
            ir.effects
                .iter()
                .filter_map(|effect| {
                    let Effect::Write {
                        destination: Location::Memory { address, .. },
                        value,
                        ..
                    } = effect
                    else {
                        return None;
                    };
                    let source = match value {
                        Value::Read { location } => match location.as_ref() {
                            Location::Register { slice } => slice.root.to_string(),
                            Location::Memory { address, .. } => address.displacement.to_string(),
                            other => format!("{other:?}"),
                        },
                        Value::Binary { .. } => "sp-2".to_owned(),
                        other => format!("{other:?}"),
                    };
                    Some((address.displacement, source))
                })
                .collect::<Vec<_>>()
        };
        // ENTER 8, 0 stays the flat form; the schema before this one already
        // lifted it.
        assert_eq!(lift_enter("c8080000").status, LiftStatus::Exact);
        // ENTER 8, 1: `push22(frameTemp)` only, two slots below the saved BP.
        let ir = lift_enter_frames("c8080001");
        assert_eq!(ir.status, LiftStatus::Exact);
        assert_eq!(
            words(&ir),
            [(-2, "ebp".to_owned()), (-4, "sp-2".to_owned()),]
        );
        // ENTER 8, 2 copies one word from the caller's chain to SS:SP-4, then
        // pushes the frame word at SS:SP-6.
        let ir = lift_enter_frames("c8080002");
        assert_eq!(ir.status, LiftStatus::Exact);
        assert_eq!(
            words(&ir),
            [
                (-2, "ebp".to_owned()),
                (-4, "-2".to_owned()),
                (-6, "sp-2".to_owned()),
            ]
        );
        let Effect::Write {
            destination: Location::Memory { address, .. },
            value,
            ..
        } = &ir.effects[1]
        else {
            panic!("unexpected copy {:?}", ir.effects[1]);
        };
        // The copy reads `SS:BP-2` (`ia.sinc`'s `BPt = BPt - 2`).
        let Value::Read { location } = value else {
            panic!("unexpected copy value {value:?}");
        };
        let Location::Memory {
            address: source, ..
        } = location.as_ref()
        else {
            panic!("unexpected copy source {location:?}");
        };
        assert_eq!(source.displacement, -2);
        assert_eq!(
            source
                .base
                .as_ref()
                .map(|slice| (slice.root.as_str(), slice.bits)),
            Some(("ebp", 16))
        );
        assert_eq!(address.displacement, -4);
        // BP keeps the post-push SP and SP drops by the saved BP, the copied
        // word, the frame word and the allocation: `SP - 2 - 2 - 2 - 8`.
        let Effect::Write {
            destination: Location::Register { slice },
            value,
            ..
        } = ir.effects.last().unwrap()
        else {
            panic!("unexpected last effect {:?}", ir.effects.last());
        };
        assert_eq!((slice.root.as_str(), slice.bits), ("esp", 16));
        assert!(
            matches!(value, Value::Binary { op: BinaryOp::Subtract, right, .. }
            if matches!(right.as_ref(), Value::Constant { value: 14, bits: 16 }))
        );

        // ia.sinc's `low5=0x00`/`low5=0x01` selectors test five bits, so 0x20
        // takes the flat rule and 0x21 the one-level rule; every other value
        // copies `enterFrames - 1` words from the whole byte.
        assert_eq!(lift_enter_frames("c8080020").status, LiftStatus::Exact);
        assert_eq!(words(&lift_enter_frames("c8080020")).len(), 1);
        assert_eq!(words(&lift_enter_frames("c8080021")).len(), 2);
        let ir = lift_enter_frames("c8080003");
        assert_eq!(words(&ir).len(), 4);
        assert_eq!(
            words(&ir).iter().map(|(slot, _)| *slot).collect::<Vec<_>>(),
            [-2, -4, -6, -8]
        );
        // The previous schema keeps every nested form opaque.
        for bytes in ["c8080001", "c8080002", "c8080020"] {
            assert_eq!(lift_ah_flags(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
    }

    #[test]
    fn enter_frames_overlap_is_opaque_from_schema_102() {
        // `ia.sinc:3406` (`low5=0x00`) has a single store. Schema 102
        // keeps that schema 101 lift exactly.
        for bytes in ["c8080000", "c8080020"] {
            let ir = lift_enter_overlap(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            assert_eq!(ir.effects, lift_enter_frames(bytes).effects, "{bytes}");
        }
        // Specialized constructors omit opsize: a 66 prefix still uses the
        // 16-bit BP/SP pushes, including high-bit low5 aliases.
        for (prefixed, plain) in [("66c8080000", "c8080000"), ("66c8080020", "c8080020")] {
            let new = lift_enter_overlap(prefixed);
            assert_eq!(new.status, LiftStatus::Exact, "{prefixed}");
            assert_eq!(new.effects, lift_enter_overlap(plain).effects, "{prefixed}");
            assert_eq!(lift_string_segment(prefixed).status, LiftStatus::Opaque);
        }
        for bytes in [
            "66c8080002",
            "67c8080000",
            "67c8080001",
            "67c8080002",
            "6667c8080021",
        ] {
            assert_eq!(
                lift_enter_overlap(bytes).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
        }
        // The `low5` dispatch is independent of the high bits: 0x20 is flat
        // and 0x21 one-level (two stores), while 0x22 is generic copying.
        assert_eq!(lift_enter_overlap("c8080020").effects.len(), 3);
        for bytes in ["c8080001", "c8080021", "66c8080001", "66c8080021"] {
            let new = lift_enter_overlap(bytes);
            assert_eq!(new.status, LiftStatus::Opaque, "{bytes}");
            assert!(matches!(new.effects.as_slice(), [Effect::Opaque { reason }]
                if reason.contains("two writes")));
        }
        assert_eq!(lift_string_segment("c8080021").effects.len(), 4);
        // A segment prefix does not select a source for the two forms that
        // read no caller frame, so it is accepted there.
        for bytes in [
            "26c8080000",
            "2ec8080000",
            "36c8080000",
            "3ec8080000",
            "64c8080000",
            "65c8080000",
        ] {
            assert_eq!(
                lift_enter_overlap(bytes).status,
                LiftStatus::Exact,
                "{bytes}"
            );
        }
        // The generic `ia.sinc:3447` rule stages `*BPt` reads and `*SPt`
        // writes sequentially, so an entry `BP` in `SP..=SP+2*(n-1)` makes a
        // read observe an earlier write. The distance is dynamic; the
        // pre-instruction-read IR cannot represent it.
        for bytes in ["c8080002", "c8080003", "c8080022", "c80800ff", "c80801ff"] {
            let ir = lift_enter_overlap(bytes);
            assert_eq!(ir.status, LiftStatus::Opaque, "{bytes}");
            assert!(
                matches!(
                    ir.effects.as_slice(),
                    [Effect::Opaque { reason }] if reason.contains("overlap")
                ),
                "{bytes}: {:?}",
                ir.effects
            );
        }
        // The frozen schema 101 lift is what it was: generic copies read the
        // chain through `SS` (Ghidra's `seg16` is `DS` by default), and a
        // `0x67` address size was accepted as the 16-bit stack form.
        let old = lift_enter_frames("c8080002");
        assert_eq!(old.status, LiftStatus::Exact);
        let Effect::Write {
            value: Value::Read { location },
            ..
        } = &old.effects[1]
        else {
            panic!("unexpected old copy {:?}", old.effects[1]);
        };
        let Location::Memory { address, .. } = location.as_ref() else {
            panic!("unexpected old source {location:?}");
        };
        assert_eq!(address.segment.as_deref(), Some("ss"));
        assert_eq!(lift_enter_frames("67c8080000").status, LiftStatus::Exact);
        assert_eq!(lift_enter_overlap("67c8080000").status, LiftStatus::Opaque);
        // Any segment override on the generic form is opaque as well: the
        // source is `seg16`, but the sequential overlap still cannot be
        // represented. Only generic 0x66 forms constrain opsize=1.
        for bytes in [
            "26c8080002",
            "2ec8080002",
            "36c8080002",
            "3ec8080002",
            "64c8080002",
            "65c8080002",
            "66c8080002",
        ] {
            assert_eq!(
                lift_enter_overlap(bytes).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
        }
        // The schema 101 generic lift is still exact for old artifacts.
        assert_eq!(lift_enter_frames("c8080022").status, LiftStatus::Exact);
    }

    #[test]
    fn consolidated_cs_sources_preserve_frozen_replay() {
        // ia.sinc ADD Reg16,rm16 and MOV Sreg,m16 both read Mem16 through
        // seg16, including CS. Only the new consolidated stage enables this.
        for bytes in [
            "2e031e4026",
            "2e220626b8",
            "2e3a0629b8",
            "2e3b3e1ab8",
            "2e3226f160",
            "2e3206f160",
            "2e8e1e5789",
            "2e8e16861b",
        ] {
            assert_eq!(
                lift_enter_overlap(bytes).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
            let current = lift_enter_grouped(bytes);
            assert_eq!(current.status, LiftStatus::Exact, "{bytes}");
            let serialized = serde_json::to_string(&current.effects).unwrap();
            assert!(serialized.contains("cs"), "missing CS input: {serialized}");
        }
    }

    #[test]
    fn enter_grouped_lifts_every_word_address_form_as_one_effect() {
        // `ia.sinc:3406` flat: no frame word, no copies.
        for bytes in ["c8341200", "c8341220"] {
            let ir = lift_enter_grouped(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            assert_eq!(
                ir.effects,
                vec![Effect::X86EnterFrame {
                    allocation: 0x1234,
                    frames: if bytes.ends_with("00") { 0 } else { 0x20 },
                    source_segment: None,
                }],
                "{bytes}"
            );
        }
        // `ia.sinc:3412` one-level: the frame word, still no copies. The
        // low five bits select the form, so 0x21 too.
        for (bytes, frames) in [("c8341201", 1), ("c8341221", 0x21)] {
            let ir = lift_enter_grouped(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            assert_eq!(
                ir.effects,
                vec![Effect::X86EnterFrame {
                    allocation: 0x1234,
                    frames,
                    source_segment: None,
                }],
                "{bytes}"
            );
        }
        // `ia.sinc:3447` generic: `frames - 1` copies and the frame word.
        for (bytes, frames) in [
            ("c8341202", 2),
            ("c8341203", 3),
            ("c83412ff", 0xff),
            ("c8341222", 0x22),
        ] {
            let ir = lift_enter_grouped(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            assert_eq!(
                ir.effects,
                vec![Effect::X86EnterFrame {
                    allocation: 0x1234,
                    frames,
                    source_segment: None,
                }],
                "{bytes}"
            );
        }
        // The copy's `seg16` source: DS is the default, CS/SS/ES override it.
        for (bytes, segment) in [
            ("2ec8341202", Some("cs")),
            ("36c8341203", Some("ss")),
            ("26c8341202", Some("es")),
            ("3ec8341202", None),
        ] {
            let ir = lift_enter_grouped(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            assert!(matches!(
                ir.effects.as_slice(),
                [Effect::X86EnterFrame { source_segment, .. }]
                    if source_segment.as_deref() == segment
            ));
        }
        // The specialized flat/one-level constructors constrain address size,
        // not operand size: 66 keeps the word form. The generic 66 form is
        // not the modeled rule, and 67 selects the 32-bit stack constructors.
        for (prefixed, plain) in [
            ("66c8341200", "c8341200"),
            ("66c8341201", "c8341201"),
            ("66c8341220", "c8341220"),
            ("66c8341221", "c8341221"),
        ] {
            let new = lift_enter_grouped(prefixed);
            assert_eq!(new.status, LiftStatus::Exact, "{prefixed}");
            assert_eq!(new.effects, lift_enter_grouped(plain).effects, "{prefixed}");
        }
        for bytes in [
            "66c8341202",
            "67c8341200",
            "67c8341201",
            "67c8341202",
            "6667c8341221",
            "64c8341202",
            "65c8341202",
        ] {
            assert_eq!(
                lift_enter_grouped(bytes).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
        }
        // The frozen schema 102 lift keeps one-level and generic forms opaque.
        assert_eq!(lift_enter_overlap("c8341201").status, LiftStatus::Opaque);
        assert_eq!(lift_enter_overlap("c8341202").status, LiftStatus::Opaque);
    }

    #[test]
    fn push_all_saves_eight_words_and_pop_all_skips_the_saved_stack_pointer() {
        // ia.sinc:4441: PUSHA pushes AX CX DX BX, the entry SP, BP SI DI.
        assert_eq!(
            lift_with_call(&record("60")).status,
            LiftStatus::Opaque,
            "the call schema predates PUSHA"
        );
        let ir = lift_push_all("60");
        assert_eq!(ir.status, LiftStatus::Exact);
        let stores: Vec<_> = ir
            .effects
            .iter()
            .filter_map(|effect| {
                let Effect::Write {
                    destination: Location::Memory { address, bits: 16 },
                    value,
                    ..
                } = effect
                else {
                    return None;
                };
                let Value::Read { location } = value else {
                    return None;
                };
                let Location::Register { slice } = location.as_ref() else {
                    return None;
                };
                Some((
                    address.displacement,
                    slice.root.as_str().to_owned(),
                    slice.bits,
                ))
            })
            .collect();
        assert_eq!(
            stores,
            [
                (-2, "eax".to_owned(), 16),
                (-4, "ecx".to_owned(), 16),
                (-6, "edx".to_owned(), 16),
                (-8, "ebx".to_owned(), 16),
                (-10, "esp".to_owned(), 16),
                (-12, "ebp".to_owned(), 16),
                (-14, "esi".to_owned(), 16),
                (-16, "edi".to_owned(), 16),
            ]
        );
        assert!(matches!(
            ir.effects.last(),
            Some(Effect::Write { destination: Location::Register { slice },
                value: Value::Binary { op: BinaryOp::Subtract, right, .. }, .. })
                if slice.root.as_str() == "esp" && slice.bits == 16
                    && matches!(right.as_ref(), Value::Constant { value: 16, bits: 16 })
        ));

        // ia.sinc:4353: POPA pops DI SI BP, discards the SP slot, then BX DX
        // CX AX, and SP rises past all eight words.
        let ir = lift_push_all("61");
        assert_eq!(ir.status, LiftStatus::Exact);
        let loads: Vec<_> = ir
            .effects
            .iter()
            .filter_map(|effect| {
                let Effect::Write {
                    destination: Location::Register { slice },
                    value,
                    ..
                } = effect
                else {
                    return None;
                };
                let Value::Read { location } = value else {
                    return None;
                };
                let Location::Memory { address, .. } = location.as_ref() else {
                    return None;
                };
                Some((
                    address.displacement,
                    slice.root.as_str().to_owned(),
                    slice.bits,
                ))
            })
            .collect();
        assert_eq!(
            loads,
            [
                (0, "edi".to_owned(), 16),
                (2, "esi".to_owned(), 16),
                (4, "ebp".to_owned(), 16),
                (8, "ebx".to_owned(), 16),
                (10, "edx".to_owned(), 16),
                (12, "ecx".to_owned(), 16),
                (14, "eax".to_owned(), 16),
            ]
        );
        assert!(matches!(
            ir.effects.last(),
            Some(Effect::Write { destination: Location::Register { slice },
                value: Value::Binary { op: BinaryOp::Add, right, .. }, .. })
                if slice.root.as_str() == "esp" && slice.bits == 16
                    && matches!(right.as_ref(), Value::Constant { value: 16, bits: 16 })
        ));
    }

    #[test]
    fn segment_loads_from_memory_shift_the_loaded_word_into_a_base() {
        use crate::decompile::eval::{Machine, initial_register, initial_segment};
        // ia.sinc:4019 `MOV Sreg,m16`. The 26h prefix selects the memory
        // segment, not the destination; the BP form is SS by ia.sinc:1119.
        for (bytes, destination, source_segment) in [
            ("8e1e3412", "ds", "ds"),
            ("268e1e0000", "ds", "es"),
            ("8e4600", "es", "ss"),
            // A disp16 absolute source is five bytes; a truncated vector
            // decodes short and stays opaque, which is what made the first
            // version of this case look like a gap.
            ("368e060000", "es", "ss"),
        ] {
            // The stack schema predates this form and keeps it opaque.
            assert_eq!(
                lift_segment_stack(bytes).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
            let ir = lift_segment_memory(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            let [
                Effect::Write {
                    destination: target,
                    value,
                    zero_extend_upper: false,
                },
            ] = ir.effects.as_slice()
            else {
                panic!("unexpected segment load {:?}", ir.effects);
            };
            assert_eq!(
                target,
                &Location::SegmentBase {
                    segment: destination.to_owned()
                },
                "{bytes}"
            );
            let Value::Binary {
                op: BinaryOp::ShiftLeft,
                left,
                bits: 32,
                ..
            } = value
            else {
                panic!("unexpected segment value {value:?}");
            };
            let Value::Read { location } = left.as_ref() else {
                panic!("unexpected segment source {left:?}");
            };
            let Location::Memory { address, bits: 16 } = location.as_ref() else {
                panic!("unexpected segment source {location:?}");
            };
            assert_eq!(address.segment.as_deref(), Some(source_segment), "{bytes}");
            assert_eq!(address.address_bits, 16, "{bytes}");
            // The word is the selector; evaluate the loaded address the way
            // the machine does, then shift it into a base.
            for seed in 0..32 {
                let machine = Machine::new(seed);
                let mut linear = initial_segment(seed, source_segment)
                    + address.displacement as u128
                    + u128::from(address.absolute.unwrap_or(0));
                if let Some(base) = address.base.as_ref() {
                    linear += initial_register(seed, &base.root) & 0xffff;
                }
                let word = machine.load((linear & 0xffff_ffff) as u64, 16).unwrap_or(0);
                assert_eq!(
                    machine.value(value).unwrap().map(|value| value & 0xffff),
                    Some((word << 4) & 0xffff),
                    "{bytes}, seed {seed}"
                );
            }
        }
        // A dword source and the non-real-mode FS/GS stay opaque, and so does
        // a CS-relative source: `operand_location` has no CS arm, because the
        // CS base is Ghidra's currentCS, which this IR does not track.
        for bytes in ["668e1e3412", "8ee0", "8ee8", "2e8e1e0000"] {
            assert_eq!(
                lift_segment_memory(bytes).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
        }
    }

    #[test]
    fn unsupported_segment_moves_stay_opaque() {
        // 8e /r: CS (a CS write changes instruction fetch), the non-real-mode
        // FS/GS, a memory source, a 32-bit operand size and a lock prefix.
        for bytes in ["8ec8", "8ee0", "8ee8", "8e1e0000", "668ed8", "f08ed8"] {
            assert_eq!(lift_segment(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
    }

    #[test]
    fn near_returns_follow_ghidra_targets_and_stack_cleanup() {
        use crate::decompile::eval::{Machine, initial_register, initial_segment};
        for bytes in ["c3", "c20400", "c2ffff"] {
            assert_eq!(lift_with_leave(&record(bytes)).status, LiftStatus::Opaque);
            let ir = lift_with_return(&record(bytes));
            assert_eq!(ir.status, LiftStatus::Exact);
            let [
                Effect::Write {
                    destination: Location::Register { slice },
                    value: pointer,
                    zero_extend_upper: false,
                },
                Effect::RegisterReturn { target },
            ] = ir.effects.as_slice()
            else {
                panic!("unexpected return: {:?}", ir.effects);
            };
            assert_eq!((slice.root.as_str(), slice.bits), ("esp", 16));
            let extra = match bytes {
                "c20400" => 4,
                "c2ffff" => 65535,
                _ => 0,
            };
            for seed in 0..32 {
                let machine = Machine::new(seed);
                let sp = initial_register(seed, "esp") & 0xffff;
                let slot = (initial_segment(seed, "ss") + sp) & 0xffff_ffff;
                let ip = machine.load(slot as u64, 16).unwrap();
                let expected = if bytes == "c3" {
                    (initial_segment(seed, "cs") + ip) & 0xffff_ffff
                } else {
                    ip
                };
                assert_eq!(
                    machine.value(target).unwrap(),
                    Some(expected),
                    "{bytes}, seed {seed}"
                );
                assert_eq!(
                    machine.value(pointer).unwrap(),
                    Some((sp + 2 + extra) & 0xffff)
                );
            }
        }
        for bytes in [
            "cb", "ca0400", "cf", "66c3", "67c3", "f3c3", "66c20400", "67c20400",
        ] {
            assert_eq!(
                lift_with_return(&record(bytes)).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
        }
    }
    #[test]
    fn targets_follow_ghidra_and_calls_remain_partial() {
        assert!(matches!(
            &lift("e9e0ff").effects[..],
            [Effect::Branch {
                target: ControlTarget::Direct { address: 0x1ffe3 },
                ..
            }]
        ));
        assert!(matches!(
            &lift("ebe0").effects[..],
            [Effect::Branch {
                target: ControlTarget::Direct { address: 0xffe2 },
                ..
            }]
        ));
        assert_eq!(lift("e81000").status, LiftStatus::Partial);
        assert_eq!(lift("ea34120510").status, LiftStatus::Partial);
        assert_eq!(lift("7401").status, LiftStatus::Exact);
    }
    #[test]
    fn exchange_and_sign_extension_are_versioned_and_keep_source_bytes() {
        for bytes in ["93", "87d8", "86c4", "98", "99", "6691"] {
            let rec = record(bytes);
            assert_eq!(lift_record(&rec).status, LiftStatus::Opaque, "{bytes}");
            assert_eq!(
                lift_with_stack(&rec, true).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
            assert_eq!(lift_arith(bytes).status, LiftStatus::Opaque, "{bytes}");
            let ir = lift_exchange(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            // Source provenance: the lift keeps the record's own bytes, size
            // and address.
            assert_eq!(ir.bytes, bytes, "{bytes}");
            assert_eq!(ir.size, rec.size, "{bytes}");
            assert_eq!(ir.address, rec.address, "{bytes}");
            for effect in &ir.effects {
                if let Effect::Write {
                    zero_extend_upper, ..
                } = effect
                {
                    assert!(!zero_extend_upper, "{bytes}");
                }
            }
        }
        // lockable.sinc builds alwaysLock even without an explicit prefix.
        // The earlier two-write expectation omitted those userops.
        for bytes in ["87063412", "871e3412", "86063412", "f087063412"] {
            assert_eq!(lift_exchange(bytes).status, LiftStatus::Opaque, "{bytes}");
            assert_eq!(
                lift_enter_grouped(bytes).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
        }
        // Instructions outside the slice keep their earlier treatment.
        for bytes in ["d1e0", "f7e3", "c3", "cd21"] {
            assert_eq!(lift_exchange(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
    }
    #[test]
    fn memory_exchange_is_one_always_locked_transaction_from_schema_104() {
        // Disp16 forms in both operand orders (the encoding is shared), the
        // byte form, the explicit F0 prefix and a CS override. Ghidra builds
        // alwaysLock for F0 and for the unprefixed epsilon case alike.
        for (bytes, root, low_bit, bits, segment, displacement) in [
            ("87063412", "eax", 0, 16, "ds", 0x1234),
            ("870e8422", "ecx", 0, 16, "ds", 0x2284),
            ("871e3412", "ebx", 0, 16, "ds", 0x1234),
            ("86063412", "eax", 0, 8, "ds", 0x1234),
            ("86263412", "eax", 8, 8, "ds", 0x1234),
            ("f087063412", "eax", 0, 16, "ds", 0x1234),
            ("2e87062720", "eax", 0, 16, "cs", 0x2027),
        ] {
            // Schema 103 keeps the memory form opaque for replay.
            assert_eq!(
                lift_with_enter_grouped(&record(bytes)).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
            let ir = lift_memory_exchange(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            let [
                Effect::X86Exchange {
                    address,
                    register,
                    bits: width,
                },
            ] = ir.effects.as_slice()
            else {
                panic!("unexpected memory exchange {bytes}: {:?}", ir.effects);
            };
            assert_eq!(
                (register.root.as_str(), register.low_bit, register.bits),
                (root, low_bit, bits as u8),
                "{bytes}"
            );
            assert_eq!(*width, bits, "{bytes}");
            assert_eq!(address.segment.as_deref(), Some(segment), "{bytes}");
            assert_eq!(address.address_bits, 16, "{bytes}");
            assert_eq!(address.displacement, 0, "{bytes}");
            assert_eq!(address.absolute, Some(displacement), "{bytes}");
        }
        // A register-only XCHG still uses the schema 64 two-write/byte-swap
        // forms, even when the newer stage is selected.
        assert_eq!(lift_memory_exchange("87d8").status, LiftStatus::Exact);
        assert_eq!(lift_memory_exchange("87c0").effects, vec![Effect::Nop]);
        assert_eq!(lift_memory_exchange("86c4").effects.len(), 1);
        // The F0 prefix on a register form stays opaque. Ghidra's F2/F3
        // forms also invoke XACQUIRE/XRELEASE (ia.sinc:1571-1572); these
        // additional userops are not this locked-exchange effect.
        for bytes in [
            "f091",
            "f287063412",
            "f387063412",
            "6687063412",
            "6787063412",
        ] {
            assert_eq!(
                lift_memory_exchange(bytes).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
        }
    }

    #[test]
    fn exchange_swaps_pre_instruction_register_values() {
        use crate::decompile::eval::{Machine, initial_register};
        let ir = lift_exchange("87d8");
        assert_eq!(ir.effects.len(), 2);
        for seed in 0..32 {
            let machine = Machine::new(seed);
            let ax = initial_register(seed, "eax") & 0xffff;
            let bx = initial_register(seed, "ebx") & 0xffff;
            let mut seen = 0;
            for effect in &ir.effects {
                let Effect::Write {
                    destination: Location::Register { slice },
                    value,
                    zero_extend_upper: false,
                } = effect
                else {
                    panic!("unexpected exchange effect: {effect:?}");
                };
                match (slice.root.as_str(), slice.bits) {
                    ("eax", 16) => {
                        assert_eq!(machine.value(value).unwrap(), Some(bx), "seed {seed}");
                        seen |= 1;
                    }
                    ("ebx", 16) => {
                        assert_eq!(machine.value(value).unwrap(), Some(ax), "seed {seed}");
                        seen |= 2;
                    }
                    other => panic!("unexpected exchange destination {other:?}"),
                }
            }
            assert_eq!(seen, 3, "seed {seed}");
        }
        // XCHG AX,AX in its ModRM encoding changes nothing.
        assert_eq!(lift_exchange("87c0").effects, vec![Effect::Nop]);
    }
    #[test]
    fn byte_exchange_of_one_root_publishes_a_single_sixteen_bit_write() {
        use crate::decompile::eval::{Machine, initial_register};
        let ir = lift_exchange("86c4");
        let [
            Effect::Write {
                destination: Location::Register { slice },
                value,
                zero_extend_upper: false,
            },
        ] = ir.effects.as_slice()
        else {
            panic!("unexpected AL/AH exchange: {:?}", ir.effects);
        };
        assert_eq!(
            (slice.root.as_str(), slice.low_bit, slice.bits),
            ("eax", 0, 16)
        );
        assert!(matches!(
            value,
            Value::ByteSwap {
                bits: 16,
                lane_bits: 16,
                ..
            }
        ));
        for seed in 0..32 {
            let machine = Machine::new(seed);
            let ax = initial_register(seed, "eax") & 0xffff;
            let swapped = ((ax & 0xff) << 8) | (ax >> 8);
            assert_eq!(machine.value(value).unwrap(), Some(swapped), "seed {seed}");
        }
    }
    #[test]
    fn accumulator_sign_extension_matches_cbw_and_cwd() {
        use crate::decompile::eval::{Machine, initial_register};
        let cbw = lift_exchange("98");
        let [
            Effect::Write {
                destination: Location::Register { slice },
                value,
                zero_extend_upper: false,
            },
        ] = cbw.effects.as_slice()
        else {
            panic!("unexpected CBW effects: {:?}", cbw.effects);
        };
        assert_eq!(
            (slice.root.as_str(), slice.low_bit, slice.bits),
            ("eax", 0, 16)
        );
        assert!(matches!(
            value,
            Value::Extend {
                bits: 16,
                signed: true,
                ..
            }
        ));
        for seed in 0..32 {
            let machine = Machine::new(seed);
            let al = initial_register(seed, "eax") & 0xff;
            let expected = u128::from((al as u8 as i8 as i16) as u16);
            assert_eq!(machine.value(value).unwrap(), Some(expected), "seed {seed}");
        }

        let cwd = lift_exchange("99");
        let [
            Effect::Write {
                destination: Location::Register { slice },
                value,
                zero_extend_upper: false,
            },
        ] = cwd.effects.as_slice()
        else {
            panic!("unexpected CWD effects: {:?}", cwd.effects);
        };
        assert_eq!(
            (slice.root.as_str(), slice.low_bit, slice.bits),
            ("edx", 0, 16)
        );
        assert!(matches!(
            value,
            Value::Binary {
                op: BinaryOp::ShiftArithmeticRight,
                right,
                bits: 16,
                ..
            } if **right == Value::Constant { value: 15, bits: 16 }
        ));
        for seed in 0..32 {
            let machine = Machine::new(seed);
            let ax = initial_register(seed, "eax") & 0xffff;
            let expected = if ax & 0x8000 != 0 { 0xffff } else { 0 };
            assert_eq!(machine.value(value).unwrap(), Some(expected), "seed {seed}");
        }
        // The sign-extension forms change no flags.
        assert!(
            cbw.effects
                .iter()
                .chain(&cwd.effects)
                .all(|effect| !matches!(effect, Effect::Flags { .. }))
        );
    }

    /// IR schema 94: `ia.sinc:4645`/`:4660` (ROL/ROR) and `:4468`/`:4526`
    /// (RCL/RCR), through the shared rotate flag rule and the carry ring.
    #[test]
    fn rotates_use_the_shared_rule_and_the_carry_ring() {
        use crate::decompile::eval::{Machine, flags, initial_flags, initial_register};
        use crate::ir::FlagRule;
        // The schema before this one keeps every form opaque.
        for bytes in ["d1c0", "d3c0", "d1d0", "d7"] {
            assert_eq!(
                lift_enter_frames(bytes).status,
                LiftStatus::Opaque,
                "schema 93 predates {bytes}"
            );
        }
        for (bytes, op, bits) in [
            ("d1c0", BinaryOp::RotateLeft, 16u16), // rol ax, 1
            ("d0c8", BinaryOp::RotateRight, 8u16), // ror al, 1
        ] {
            let ir = lift_rotate(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            let [
                Effect::Write {
                    destination: Location::Register { slice },
                    value:
                        Value::Binary {
                            op: lowered,
                            left,
                            right,
                            bits: width,
                        },
                    zero_extend_upper: false,
                },
                Effect::Flags {
                    op: rule_op,
                    rule: FlagRule::X86Rotate,
                    left: rule_left,
                    right: rule_right,
                    bits: rule_bits,
                },
            ] = ir.effects.as_slice()
            else {
                panic!("unexpected rotate effects for {bytes}: {:?}", ir.effects);
            };
            assert_eq!(
                (slice.root.as_str(), u16::from(slice.bits)),
                ("eax", bits),
                "{bytes}"
            );
            assert_eq!((*lowered, *width), (op, bits), "{bytes}");
            assert_eq!((*rule_op, *rule_bits), (op, bits), "{bytes}");
            assert!(
                matches!(left.as_ref(), Value::Read { location }
                    if matches!(location.as_ref(), Location::Register { slice }
                        if slice.root.as_str() == "eax" && u16::from(slice.bits) == bits)),
                "{bytes}: {left:?}"
            );
            assert!(matches!(
                right.as_ref(),
                Value::Constant { value: 1, bits: 8 }
            ));
            assert_eq!(rule_left, left.as_ref());
            assert_eq!(rule_right, right.as_ref());
        }

        // `rolflags`/`rorflags` (`ia.sinc:2192`/`:2197`) at a count of one: CF
        // is the bit that wrapped and OF is the change of the most
        // significant bit. SF, ZF, AF and PF are preserved.
        let ir = lift_rotate("d1c0");
        let Effect::Flags {
            ref left,
            ref right,
            ..
        } = ir.effects[1]
        else {
            panic!("unexpected rol flags: {:?}", ir.effects);
        };
        for seed in 0..64 {
            let ax = initial_register(seed, "eax") & 0xffff;
            let result = ((ax << 1) | (ax >> 15)) & 0xffff;
            let previous = initial_flags(seed);
            let machine = Machine::new(seed);
            let evaluated = flags(
                FlagRule::X86Rotate,
                BinaryOp::RotateLeft,
                machine.value(left).unwrap(),
                machine.value(right).unwrap(),
                16,
                Some(&previous),
            )
            .unwrap();
            let carry = result & 1 == 1;
            assert_eq!(evaluated.cf, Some(carry), "seed {seed}");
            assert_eq!(
                evaluated.of,
                Some((result >> 15 & 1 == 1) != carry),
                "seed {seed}"
            );
            assert_eq!(
                (evaluated.sf, evaluated.zf, evaluated.af, evaluated.pf),
                (previous.sf, previous.zf, previous.af, previous.pf),
                "seed {seed}"
            );
        }

        // RCL/RCR name the `CF:dest` ring, whose width is the operand width
        // plus the carry bit.
        for (bytes, expected_left, bits) in [
            ("d1d0", true, 16u16), // rcl ax, 1
            ("d0d8", false, 8u16), // rcr al, 1
        ] {
            let ir = lift_rotate(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            let [
                Effect::X86RotateCarry {
                    destination: Location::Register { slice },
                    count: Value::Constant { value: 1, bits: 8 },
                    left,
                    bits: width,
                    semantics: crate::ir::X86RotateCarrySemantics::Masked,
                },
            ] = ir.effects.as_slice()
            else {
                panic!(
                    "unexpected carry rotate effects for {bytes}: {:?}",
                    ir.effects
                );
            };
            assert_eq!(
                (slice.root.as_str(), u16::from(slice.bits), *left, *width),
                ("eax", bits, expected_left, bits),
                "{bytes}"
            );
        }

        // Ghidra preserves OF at multi-bit counts; the shared rule instead
        // undefines it. Unknown CL counts and multi-bit immediates cannot
        // honestly be Exact with that rule.
        for bytes in ["d3c0", "d3c8", "d2c0", "c1c002", "c1d012", "d3d0"] {
            assert_eq!(lift_rotate(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
        // A memory destination with a known zero count would suppress the
        // write, so it stays opaque; a nonzero constant count lowers. A
        // count in CL could be zero at run time and this IR has no
        // conditional write, so the memory form stays opaque there too.
        assert_eq!(
            lift_rotate("c10700").status,
            LiftStatus::Opaque,
            "rol word ptr [bx], 0"
        );
        assert_eq!(lift_rotate("c10701").status, LiftStatus::Exact);
        assert_eq!(lift_rotate("d307").status, LiftStatus::Opaque);
        // Only the 8- and 16-bit forms are real-mode rotates.
        assert_eq!(lift_rotate("66d1c0").status, LiftStatus::Opaque);
    }

    /// IR schema 95: `ia.sinc:4646`, `:4647`, `:4661` and `:4662` lift a
    /// multi-bit ROL/ROR exactly. `rolflags`/`rorflags` (`ia.sinc:2192`,
    /// `:2197`) keep OF unless the masked count is one, where the shared
    /// rotate rule already states it.
    #[test]
    fn multi_bit_rotates_keep_overflow_like_ghidra() {
        use crate::decompile::eval::{Machine, flags, initial_flags, initial_register};
        use crate::ir::FlagRule;
        // Schema 94 keeps every form with a count above one opaque.
        for bytes in ["d3c0", "d3c8", "d2c0", "c1c002", "c1c812", "c0c002"] {
            assert_eq!(lift_rotate(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
        for (bytes, op, bits, constant) in [
            ("d3c0", BinaryOp::RotateLeft, 16u16, None), // rol ax, cl
            ("d3c8", BinaryOp::RotateRight, 16u16, None), // ror ax, cl
            ("d2c0", BinaryOp::RotateLeft, 8u16, None),  // rol al, cl
            ("c1c002", BinaryOp::RotateLeft, 16u16, Some(2u64)), // rol ax, 2
            ("c1c812", BinaryOp::RotateRight, 16u16, Some(0x12)), // ror ax, 18
            ("c0c002", BinaryOp::RotateLeft, 8u16, Some(2)), // rol al, 2
        ] {
            let ir = lift_rotate_multi(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            let [
                Effect::Write {
                    destination: Location::Register { .. },
                    value: Value::Binary { op: lowered, .. },
                    ..
                },
                Effect::Flags {
                    op: rule_op,
                    rule: FlagRule::X86RotatePreserveOf,
                    right,
                    bits: rule_bits,
                    ..
                },
            ] = ir.effects.as_slice()
            else {
                panic!(
                    "unexpected multi-bit rotate effects for {bytes}: {:?}",
                    ir.effects
                );
            };
            assert_eq!((*lowered, *rule_op, *rule_bits), (op, op, bits), "{bytes}");
            if let Some(value) = constant {
                assert_eq!(*right, Value::Constant { value, bits: 8 }, "{bytes}");
            } else {
                assert!(
                    matches!(right, Value::Read { location }
                        if matches!(location.as_ref(), Location::Register { slice }
                            if slice.root.as_str() == "ecx" && slice.low_bit == 0
                                && u16::from(slice.bits) == 8)),
                    "{bytes}: {right:?}"
                );
            }
            let Effect::Flags {
                ref left,
                ref right,
                ..
            } = ir.effects[1]
            else {
                panic!("unexpected rotate flags: {:?}", ir.effects);
            };
            for seed in 0..64 {
                let machine = Machine::new(seed);
                let value = initial_register(seed, "eax") & if bits == 8 { 0xff } else { 0xffff };
                let count = machine.value(right).unwrap().unwrap();
                let masked = count & 31;
                let width = u128::from(bits);
                let amount = count % width;
                let result = if amount == 0 {
                    value
                } else if op == BinaryOp::RotateLeft {
                    ((value << amount) | (value >> (width - amount)))
                        & if bits == 8 { 0xff } else { 0xffff }
                } else {
                    ((value >> amount) | (value << (width - amount)))
                        & if bits == 8 { 0xff } else { 0xffff }
                };
                let previous = initial_flags(seed);
                let evaluated = flags(
                    FlagRule::X86RotatePreserveOf,
                    op,
                    machine.value(left).unwrap(),
                    machine.value(right).unwrap(),
                    bits,
                    Some(&previous),
                )
                .unwrap();
                let carry = result & 1 == 1;
                let msb = result >> (bits - 1) & 1 == 1;
                let (cf, of) = match op {
                    BinaryOp::RotateLeft => (carry, msb != carry),
                    BinaryOp::RotateRight => (msb, msb != (result >> (bits - 2) & 1 == 1)),
                    other => panic!("unexpected rotate {other:?}"),
                };
                let expected_cf = if masked == 0 { previous.cf } else { Some(cf) };
                let expected_of = match masked {
                    0 => previous.of,
                    1 => Some(of),
                    _ => previous.of,
                };
                assert_eq!(evaluated.cf, expected_cf, "{bytes} seed {seed}");
                assert_eq!(evaluated.of, expected_of, "{bytes} seed {seed}");
                assert_eq!(
                    (evaluated.sf, evaluated.zf, evaluated.af, evaluated.pf),
                    (previous.sf, previous.zf, previous.af, previous.pf),
                    "{bytes} seed {seed}"
                );
            }
        }
        // A register write always occurs, so a constant nonzero count is exact.
        assert_eq!(lift_rotate_multi("c10702").status, LiftStatus::Exact);
        // CL may be zero at run time and this IR has no conditional write.
        assert_eq!(lift_rotate_multi("d307").status, LiftStatus::Opaque);
        // Only the 8- and 16-bit forms are real-mode rotates.
        assert_eq!(lift_rotate_multi("66d1c0").status, LiftStatus::Opaque);
        assert_eq!(lift_rotate_multi("66d3c0").status, LiftStatus::Opaque);
        // RCL/RCR keep their schema 94 count limit.
        assert_eq!(lift_rotate_multi("d3d0").status, LiftStatus::Opaque);
    }

    #[test]
    fn carry_rotate_semantics_keep_legacy_json_byte_replay() {
        use crate::ir::X86RotateCarrySemantics;
        let old = lift_rotate("d1d0");
        let effect = &old.effects[0];
        assert!(matches!(
            effect,
            Effect::X86RotateCarry {
                semantics: X86RotateCarrySemantics::Masked,
                ..
            }
        ));
        let bytes = serde_json::to_vec(effect).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("semantics"));
        let replay: Effect = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(&replay, effect);
        assert_eq!(serde_json::to_vec(&replay).unwrap(), bytes);

        let current = lift_rotate_carry_multi("d1d0");
        let bytes = serde_json::to_vec(&current.effects[0]).unwrap();
        assert!(String::from_utf8_lossy(&bytes).contains("\"semantics\":\"ghidra\""));
        let replay: Effect = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(replay, current.effects[0]);
        assert_eq!(serde_json::to_vec(&replay).unwrap(), bytes);
    }

    /// IR schema 99: `ia.sinc:4455`/`:4468`/`:4514`/`:4526` lift every
    /// `RCL`/`RCR` count, reducing the ring count modulo 9 or 17 and preserving
    /// OF unless the reduced count is one. Schema 98 keeps them opaque.
    #[test]
    fn multi_bit_carry_rotates_reduce_modulo_the_ring_like_ghidra() {
        use crate::ir::X86RotateCarrySemantics;
        // Schema 95 still rejects every count above one and every CL count.
        for bytes in ["d3d0", "c1d002", "d3d8", "c0d009", "c1d012"] {
            assert_eq!(
                lift_rotate_multi(bytes).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
        }
        for (bytes, left, bits, count) in [
            ("d3d0", true, 16u16, None),         // rcl ax, cl
            ("d2d0", true, 8u16, None),          // rcl al, cl
            ("d3d8", false, 16u16, None),        // rcr ax, cl
            ("c1d002", true, 16u16, Some(2u64)), // rcl ax, 2
            ("c0d009", true, 8u16, Some(9)),     // rcl al, 9 (reduced 0)
            ("c1d012", true, 16u16, Some(0x12)), // rcl ax, 18 (reduced 1)
            ("c0d812", false, 8u16, Some(0x12)), // rcr al, 18 (reduced 0)
            ("c1d000", true, 16u16, Some(0)),    // rcl ax, 0
        ] {
            let ir = lift_rotate_carry_multi(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            let [
                Effect::X86RotateCarry {
                    destination: Location::Register { slice },
                    count: value,
                    left: direction,
                    bits: width,
                    semantics,
                },
            ] = ir.effects.as_slice()
            else {
                panic!(
                    "unexpected carry-rotate effects for {bytes}: {:?}",
                    ir.effects
                );
            };
            assert_eq!(
                (
                    slice.root.as_str(),
                    u16::from(slice.bits),
                    *direction,
                    *width
                ),
                ("eax", bits, left, bits),
                "{bytes}"
            );
            assert_eq!(*semantics, X86RotateCarrySemantics::Ghidra, "{bytes}");
            match (count, value) {
                (
                    Some(value),
                    Value::Constant {
                        value: got,
                        bits: 8,
                    },
                ) => {
                    assert_eq!(*got, value, "{bytes}");
                }
                (None, Value::Read { location }) => assert!(
                    matches!(location.as_ref(), Location::Register { slice }
                        if slice.root.as_str() == "ecx" && slice.low_bit == 0
                            && u16::from(slice.bits) == 8),
                    "{bytes}: {value:?}"
                ),
                _ => panic!("unexpected count for {bytes}: {value:?}"),
            }
        }
        // A memory destination whose reduced count may be zero stays opaque.
        assert_eq!(
            lift_rotate_carry_multi("c01709").status,
            LiftStatus::Opaque,
            "rcl word ptr [bx], 9"
        );
        assert_eq!(
            lift_rotate_carry_multi("d317").status,
            LiftStatus::Opaque,
            "rcl word ptr [bx], cl"
        );
        assert_eq!(lift_rotate_carry_multi("c01702").status, LiftStatus::Exact);
        // The 0x66 form is still not a real-mode rotate.
        assert_eq!(lift_rotate_carry_multi("66d1d0").status, LiftStatus::Opaque);
    }

    /// IR schema 94: `ia.sinc:5235`, one byte from `seg16:(BX + zext(AL))`
    /// into `AL`.
    #[test]
    fn translate_reads_one_byte_at_bx_plus_al_in_the_default_segment() {
        assert_eq!(lift_enter_frames("d7").status, LiftStatus::Opaque);
        let ir = lift_rotate("d7");
        assert_eq!(ir.status, LiftStatus::Exact);
        let [
            Effect::Write {
                destination: Location::Register { slice },
                value: Value::Read { location },
                zero_extend_upper: false,
            },
        ] = ir.effects.as_slice()
        else {
            panic!("unexpected XLAT effects: {:?}", ir.effects);
        };
        assert_eq!(
            (slice.root.as_str(), slice.low_bit, slice.bits),
            ("eax", 0, 8),
            "AL"
        );
        let Location::Memory { address, bits } = location.as_ref() else {
            panic!("unexpected XLAT source: {location:?}");
        };
        assert_eq!(*bits, 8);
        assert_eq!(address.segment.as_deref(), Some("ds"));
        assert_eq!(
            (
                address
                    .base
                    .as_ref()
                    .map(|slice| (slice.root.as_str(), slice.bits)),
                address
                    .index
                    .as_ref()
                    .map(|slice| (slice.root.as_str(), slice.bits)),
            ),
            (Some(("ebx", 16)), Some(("eax", 8))),
            "BX plus the byte accumulator"
        );
        assert!(!address.index_signed, "zext(AL), not sext");
        assert_eq!((address.scale, address.displacement), (1, 0));
        assert_eq!((address.address_bits, address.linear_bits), (16, Some(32)));
        assert!(address.absolute.is_none());

        // An explicit override wins, as in every other Mem16 operand.
        for (bytes, segment) in [
            ("3ed7", "ds"),
            ("26d7", "es"),
            ("36d7", "ss"),
            ("2ed7", "cs"),
        ] {
            let ir = lift_rotate(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            let Effect::Write {
                value: Value::Read { location },
                ..
            } = &ir.effects[0]
            else {
                panic!("unexpected XLAT effects for {bytes}: {:?}", ir.effects);
            };
            let Location::Memory { address, .. } = location.as_ref() else {
                panic!("unexpected XLAT source for {bytes}: {location:?}");
            };
            assert_eq!(address.segment.as_deref(), Some(segment), "{bytes}");
        }
        // The quoted rule is `addrsize=0`; the 32-bit form is not modeled.
        assert_eq!(lift_rotate("67d7").status, LiftStatus::Opaque);
    }

    /// IR schema 96: the six decimal-adjust rules of `ia.sinc` lift exactly;
    /// schema 95 keeps every one of them opaque.
    #[test]
    fn decimal_adjust_forms_are_opaque_before_schema_96() {
        use crate::ir::X86DecimalOp;
        for (bytes, op, immediate) in [
            ("27", X86DecimalOp::Daa, None),
            ("2f", X86DecimalOp::Das, None),
            ("37", X86DecimalOp::Aaa, None),
            ("3f", X86DecimalOp::Aas, None),
            ("d40a", X86DecimalOp::Aam, Some(0x0a)),
            ("d40b", X86DecimalOp::Aam, Some(0x0b)),
            ("d50a", X86DecimalOp::Aad, Some(0x0a)),
            ("d50b", X86DecimalOp::Aad, Some(0x0b)),
        ] {
            assert_eq!(
                lift_rotate_multi(bytes).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
            let ir = lift_decimal_adjust(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            assert_eq!(
                ir.effects,
                [Effect::X86DecimalAdjust { op, immediate }],
                "{bytes}"
            );
        }
        // The `ia.sinc` rules name neither an operand-size nor an
        // address-size condition, so the `0x66`/`0x67` forms keep the same
        // accumulator semantics. A segment override is equally harmless.
        for bytes in ["6627", "672f", "2e37", "3ed40a"] {
            assert_eq!(
                lift_decimal_adjust(bytes).status,
                LiftStatus::Exact,
                "{bytes}"
            );
        }
        // Ghidra's AAM divides by the byte; no divide exception is modeled.
        assert_eq!(lift_decimal_adjust("d400").status, LiftStatus::Opaque);
        // AAD zero is defined (AL stays unchanged, AH is cleared).
        assert_eq!(lift_decimal_adjust("d500").status, LiftStatus::Exact);
        // A lock or repeat prefix is not part of the quoted rules.
        for bytes in ["f027", "f3d40a"] {
            assert_eq!(
                lift_decimal_adjust(bytes).status,
                LiftStatus::Opaque,
                "{bytes}"
            );
        }
    }

    /// IR schema 97: `IRET` pops IP, CS and flags and returns to the bare
    /// offset; schemas 96 and earlier keep it opaque.
    #[test]
    fn iret_pops_three_words_and_returns_to_the_offset() {
        let ir = lift_iret_jump("cf");
        assert_eq!(ir.status, LiftStatus::Exact);
        let [
            Effect::Write {
                destination: Location::SegmentBase { segment },
                value: base,
                zero_extend_upper: false,
            },
            Effect::Write {
                destination: Location::Register { slice: raw_flags },
                value: raw_word,
                zero_extend_upper: false,
            },
            Effect::Write {
                destination: Location::Register { slice },
                value: stack,
                zero_extend_upper: false,
            },
            Effect::RegisterReturn { target },
        ] = ir.effects.as_slice()
        else {
            panic!("unexpected iret effects {:?}", ir.effects);
        };
        assert_eq!(segment, "cs");
        let Value::Binary {
            op: BinaryOp::ShiftLeft,
            left,
            ..
        } = base
        else {
            panic!("unexpected iret base {base:?}");
        };
        let Value::Read { location } = left.as_ref() else {
            panic!("unexpected iret base read {left:?}");
        };
        let Location::Memory { address, bits: 16 } = location.as_ref() else {
            panic!("unexpected iret base location {location:?}");
        };
        assert_eq!(
            (address.segment.as_deref(), address.displacement),
            (Some("ss"), 2)
        );
        // ia.sinc pops the raw flags register without unpacking split flags.
        assert_eq!((raw_flags.root.as_str(), raw_flags.bits), ("flags", 16));
        assert_eq!(*raw_word, read(stack_slot(4)));
        assert_eq!((slice.root.as_str(), slice.bits), ("esp", 16));
        let Value::Binary { op, right, .. } = stack else {
            panic!("unexpected iret stack adjustment {stack:?}");
        };
        assert_eq!(*op, BinaryOp::Add);
        assert_eq!(**right, Value::Constant { value: 6, bits: 16 });
        // `EIP = zext(IP)`, not `segment(CS,IP)`.
        let Value::Extend {
            value,
            bits: 32,
            signed: false,
        } = target
        else {
            panic!("unexpected iret target {target:?}");
        };
        let Value::Read { location } = value.as_ref() else {
            panic!("unexpected iret target read {value:?}");
        };
        let Location::Memory { address, bits: 16 } = location.as_ref() else {
            panic!("unexpected iret target location {location:?}");
        };
        assert_eq!(
            (address.segment.as_deref(), address.displacement),
            (Some("ss"), 0)
        );

        // Ghidra's rule is `addrsize=0 & opsize=0 & byte=0xcf`; prefixed and
        // wide forms stay opaque, and so does the previous schema.
        for bytes in ["66cf", "67cf", "f3cf"] {
            assert_eq!(lift_iret_jump(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
        assert_eq!(lift_decimal_adjust("cf").status, LiftStatus::Opaque);
    }

    /// IR schema 97: the real-mode `JMP rm16` and `JMPF Mem` forms.
    #[test]
    fn indirect_jumps_branch_through_the_real_mode_target() {
        let ir = lift_iret_jump("ffe0");
        assert_eq!(ir.status, LiftStatus::Exact);
        let [
            Effect::Branch {
                target: ControlTarget::Indirect { value },
                condition: None,
            },
        ] = ir.effects.as_slice()
        else {
            panic!("unexpected near jmp effects {:?}", ir.effects);
        };
        let Value::Binary {
            op: BinaryOp::Add,
            left,
            right,
            bits: 32,
        } = value
        else {
            panic!("unexpected near jmp target {value:?}");
        };
        let Value::Address { address, bits: 32 } = left.as_ref() else {
            panic!("unexpected near jmp base {left:?}");
        };
        assert_eq!(address.segment.as_deref(), Some("cs"));
        assert!(matches!(
            right.as_ref(),
            Value::Extend {
                bits: 32,
                signed: false,
                ..
            }
        ));

        // A memory target is the word at the effective address, still wrapped
        // in the current CS base.
        let ir = lift_iret_jump("ff263412");
        assert_eq!(ir.status, LiftStatus::Exact);
        let [
            Effect::Branch {
                target: ControlTarget::Indirect { value },
                condition: None,
            },
        ] = ir.effects.as_slice()
        else {
            panic!("unexpected memory jmp effects {:?}", ir.effects);
        };
        let Value::Binary { right, .. } = value else {
            panic!("unexpected memory jmp target {value:?}");
        };
        let Value::Extend { value, .. } = right.as_ref() else {
            panic!("unexpected memory jmp offset {right:?}");
        };
        let Value::Read { location } = value.as_ref() else {
            panic!("unexpected memory jmp read {value:?}");
        };
        let Location::Memory { address, bits: 16 } = location.as_ref() else {
            panic!("unexpected memory jmp location {location:?}");
        };
        assert_eq!(
            (address.segment.as_deref(), address.absolute),
            (Some("ds"), Some(0x1234))
        );

        // `JMPF Mem`: the offset at the pointer, the selector at +2, and the
        // loaded selector becomes CS.
        let ir = lift_iret_jump("ff2e3412");
        assert_eq!(ir.status, LiftStatus::Exact);
        let [
            Effect::Write {
                destination: Location::SegmentBase { segment },
                value: base,
                zero_extend_upper: false,
            },
            Effect::Branch {
                target: ControlTarget::Indirect { value },
                condition: None,
            },
        ] = ir.effects.as_slice()
        else {
            panic!("unexpected far jmp effects {:?}", ir.effects);
        };
        assert_eq!(segment, "cs");
        let instruction = iced_x86::Decoder::with_ip(
            16,
            &[0xff, 0x2e, 0x34, 0x12],
            0x10000,
            iced_x86::DecoderOptions::NONE,
        )
        .decode();
        let pointer = read(operand_location(&instruction, 0, true).unwrap());
        for seed in 0..32 {
            let machine = crate::decompile::eval::Machine::new(seed);
            let packed = machine.value(&pointer).unwrap().unwrap();
            let expected_base = ((packed >> 16) & 0xffff) << 4;
            assert_eq!(machine.value(base).unwrap(), Some(expected_base));
            assert_eq!(
                machine.value(value).unwrap(),
                Some(expected_base + (packed & 0xffff))
            );
        }
        // A far pointer at FFFF is a contiguous linear dword read, not two
        // segmented word reads whose second effective offset wraps to 0001.
        let boundary = lift_iret_jump("ff2effff");
        let Effect::Branch {
            target: ControlTarget::Indirect { value: target },
            ..
        } = &boundary.effects[1]
        else {
            panic!("missing boundary branch")
        };
        let instruction = iced_x86::Decoder::with_ip(
            16,
            &[0xff, 0x2e, 0xff, 0xff],
            0x10000,
            iced_x86::DecoderOptions::NONE,
        )
        .decode();
        let pointer = read(operand_location(&instruction, 0, true).unwrap());
        for seed in 0..32 {
            let machine = crate::decompile::eval::Machine::new(seed);
            let packed = machine.value(&pointer).unwrap().unwrap();
            assert_eq!(
                machine.value(target).unwrap(),
                Some((((packed >> 16) & 0xffff) << 4) + (packed & 0xffff))
            );
        }

        // A displacement byte that happens to be 0x67 is not a prefix.
        assert_eq!(lift_iret_jump("ff266700").status, LiftStatus::Exact);
        // The `opsize=1` pointer and `addrsize=1` forms are outside the rule.
        for bytes in ["67ffe0", "66ffe0", "67ff263412", "66ff2e3412", "67ff2e3412"] {
            assert_eq!(lift_iret_jump(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
        assert_eq!(lift_decimal_adjust("ffe0").status, LiftStatus::Opaque);
        assert_eq!(lift_decimal_adjust("ff2e3412").status, LiftStatus::Opaque);
    }

    /// IR schema 98: `ia.sinc:5165` `:WAIT { }` and `:3589` `:HLT { goto
    /// inst_start; }`; schema 97 keeps both opaque.
    #[test]
    fn wait_and_halt_are_exact_system_forms() {
        for bytes in ["9b", "f4"] {
            assert_eq!(lift_iret_jump(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
        let wait = lift_system("9b");
        assert_eq!(wait.status, LiftStatus::Exact);
        assert_eq!(wait.effects, [Effect::Nop]);
        let halt = lift_system("f4");
        assert_eq!(halt.status, LiftStatus::Exact);
        assert_eq!(
            halt.effects,
            [Effect::Branch {
                target: ControlTarget::Direct {
                    address: record("f4").address
                },
                condition: None,
            }]
        );
        // Neither quoted rule names an operand-size or address-size
        // condition, so the `0x66`/`0x67` forms keep the same body.
        for bytes in ["669b", "679b", "66f4", "67f4"] {
            assert_eq!(lift_system(bytes).status, LiftStatus::Exact, "{bytes}");
        }
        // A lock or repeat prefix is not part of the quoted rules.
        for bytes in ["f09b", "f0f4", "f39b", "f3f4"] {
            assert_eq!(lift_system(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
    }

    /// The swi userop in ia.sinc:3701/3702 must not be guessed as an IVT load.
    #[test]
    fn unresolved_swi_forms_do_not_invent_vector_loads() {
        for bytes in ["cc", "f1"] {
            assert_eq!(lift_iret_jump(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
        // No IVT address or stack frame is stated by the swi userop.
        // This is a Ghidra-derived expectation, not architectural guessing.
        for bytes in ["cc", "f1"] {
            let ir = lift_system(bytes);
            assert_eq!(ir.status, LiftStatus::Opaque, "{bytes}");
            assert!(matches!(ir.effects.as_slice(), [Effect::Opaque { .. }]));
        }
        // An operand- or address-size prefix leaves the fixed vector alone,
        // as it does for `INT imm8`.
        for bytes in ["66cc", "67f1"] {
            assert_eq!(lift_system(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
        // `ia.sinc:3704` `:INTO` calls vector 4 only when OF=1; a conditional
        // call is not representable in a linear effect list.
        for bytes in ["ce", "66ce"] {
            assert_eq!(lift_system(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
    }

    /// IR schema 100: `ia.sinc:3781` `:JMPF ptr1616 { goto ptr1616; }` with
    /// the real-mode `ptr1616` constructor (`:1520`), `CS = j16` and
    /// `reloc = j16*0x10 + imm16`. Schema 99 keeps the branch-only form.
    #[test]
    fn direct_far_jumps_publish_the_ptr1616_cs_state() {
        // `jmp 1005h:1234h` is ea 34 12 05 10.
        let ir = lift_far_pointer("ea34120510");
        assert_eq!(ir.status, LiftStatus::Exact);
        let [
            Effect::Write {
                destination: Location::SegmentBase { segment },
                value: base,
                zero_extend_upper: false,
            },
            Effect::Branch {
                target: ControlTarget::Direct { address },
                condition: None,
            },
        ] = ir.effects.as_slice()
        else {
            panic!("unexpected direct far jump {:?}", ir.effects);
        };
        assert_eq!(segment, "cs");
        assert_eq!(*address, crate::x86_16::segmented(0x1005, 0x1234));
        let machine = crate::decompile::eval::Machine::new(0);
        assert_eq!(machine.value(base).unwrap(), Some(0x10050));

        // Schema 99 publishes only the target and an opaque CS update.
        let old = lift_rotate_carry_multi("ea34120510");
        assert_eq!(old.status, LiftStatus::Partial);
        assert!(matches!(
            old.effects.as_slice(),
            [
                Effect::Branch {
                    target: ControlTarget::Direct { address },
                    condition: None,
                },
                Effect::Opaque { .. },
            ] if *address == crate::x86_16::segmented(0x1005, 0x1234)
        ));
        // A `0x66` operand-size override is `ptr1632` (`:3782`) and stays
        // opaque in schema 100.
        assert_eq!(lift_far_pointer("66ea34120510").status, LiftStatus::Opaque);
    }

    /// IR schema 100: `CALLF Mem` and `LDS`/`LES`/`LSS` read `farptr:4` as one
    /// contiguous flat dword. At effective offset `FFFF` the selector is not
    /// the word at offset `0001` of the same segment.
    #[test]
    fn contiguous_far_pointer_reads_cross_the_ffff_boundary() {
        use crate::decompile::eval::Machine;

        // `call dword ptr ds:[FFFFh]` is ff 1e ff ff.
        let call = lift_far_pointer("ff1effff");
        assert_eq!(call.status, LiftStatus::Partial);
        let [
            Effect::Write {
                destination: low_frame,
                ..
            },
            Effect::Write {
                destination: high_frame,
                ..
            },
            Effect::Write {
                destination: Location::Register { .. },
                ..
            },
            Effect::Write {
                destination: Location::SegmentBase { segment },
                value: call_base,
                ..
            },
            Effect::Call {
                target: ControlTarget::Indirect { value: call_target },
            },
            Effect::Opaque { .. },
        ] = call.effects.as_slice()
        else {
            panic!("unexpected contiguous far call {:?}", call.effects);
        };
        assert_eq!(segment, "cs");
        assert!(matches!(
            (low_frame, high_frame),
            (
                Location::Memory { address: low, bits: 16 },
                Location::Memory { address: high, bits: 16 },
            ) if (low.segment.as_deref(), low.displacement) == (Some("ss"), -2)
                && (high.segment.as_deref(), high.displacement) == (Some("ss"), -4)
        ));
        let call_pointer = pointer_under_base(call_base);
        let Location::Memory {
            address: call_address,
            bits: 32,
        } = (match call_pointer {
            Value::Read { location } => location.as_ref(),
            other => panic!("unexpected far pointer {other:?}"),
        })
        else {
            panic!("unexpected far pointer location");
        };
        assert_eq!(
            (call_address.segment.as_deref(), call_address.absolute),
            (Some("ds"), Some(0xffff))
        );
        for seed in 0..32 {
            let machine = Machine::new(seed);
            let packed = machine.value(call_pointer).unwrap().unwrap();
            let expected_base = ((packed >> 16) & 0xffff) << 4;
            assert_eq!(machine.value(call_base).unwrap(), Some(expected_base));
            assert_eq!(
                machine.value(call_target).unwrap(),
                Some(expected_base + (packed & 0xffff)),
                "seed {seed}"
            );
        }

        // Schema 99 still records the selector read at raw effective offset
        // 10001h, which a 16-bit address masks back to 0001h. Schema 100
        // instead reads the second half of the dword at FFFFh.
        let old = lift_rotate_carry_multi("ff1effff");
        let Effect::Write {
            destination: Location::SegmentBase { .. },
            value: old_base,
            ..
        } = &old.effects[3]
        else {
            panic!("unexpected schema-89 far call {:?}", old.effects);
        };
        let Value::Binary {
            op: BinaryOp::ShiftLeft,
            left: old_selector,
            ..
        } = old_base
        else {
            panic!("unexpected schema-89 selector base {old_base:?}");
        };
        let Value::Read { location } = old_selector.as_ref() else {
            panic!("unexpected schema-89 selector {old_selector:?}");
        };
        let Location::Memory { address, bits: 16 } = location.as_ref() else {
            panic!("unexpected schema-89 selector location {location:?}");
        };
        assert_eq!(
            (address.segment.as_deref(), address.absolute),
            (Some("ds"), Some(0x10001))
        );

        // `lds ax,[FFFFh]` c5 06 ff ff; `les` c4 06 ff ff; `lss` 0f b2 06 ff ff.
        for (bytes, segment) in [("c506ffff", "ds"), ("c406ffff", "es"), ("0fb206ffff", "ss")] {
            let ir = lift_far_pointer(bytes);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            let [
                Effect::Write {
                    destination: Location::SegmentBase { segment: written },
                    value: base,
                    ..
                },
                Effect::Write {
                    destination: Location::Register { slice },
                    value: loaded,
                    ..
                },
            ] = ir.effects.as_slice()
            else {
                panic!("unexpected far load {bytes}: {:?}", ir.effects);
            };
            assert_eq!(written, segment, "{bytes}");
            assert_eq!((slice.root.as_str(), slice.bits), ("eax", 16), "{bytes}");
            let pointer = pointer_under_base(base);
            let Location::Memory { address, bits: 32 } = (match pointer {
                Value::Read { location } => location.as_ref(),
                other => panic!("unexpected far load pointer {other:?}"),
            }) else {
                panic!("unexpected far load pointer location");
            };
            assert_eq!(
                (address.segment.as_deref(), address.absolute),
                (Some("ds"), Some(0xffff)),
                "{bytes}"
            );
            // Both results come from this one read, so the pre-instruction
            // bytes name the selector and the offset even at the boundary.
            for seed in 0..16 {
                let machine = Machine::new(seed);
                let packed = machine.value(pointer).unwrap().unwrap();
                assert_eq!(
                    machine.value(base).unwrap(),
                    Some(((packed >> 16) & 0xffff) << 4),
                    "{bytes} seed {seed}"
                );
                assert_eq!(
                    machine.value(loaded).unwrap(),
                    Some(packed & 0xffff),
                    "{bytes} seed {seed}"
                );
            }
        }

        // Schema 99 keeps the two offset-added word reads for replay: the
        // selector read records 10001h and masks back to 0001h rather than
        // reading inside FFFFh's dword.
        let old_load = lift_rotate_carry_multi("c506ffff");
        let Effect::Write {
            destination: Location::SegmentBase {
                segment: old_segment,
            },
            value: old_base,
            ..
        } = &old_load.effects[0]
        else {
            panic!("unexpected schema-90 far load {:?}", old_load.effects);
        };
        assert_eq!(old_segment, "ds");
        let Value::Binary {
            op: BinaryOp::ShiftLeft,
            left: old_selector,
            ..
        } = old_base
        else {
            panic!("unexpected schema-90 selector base {old_base:?}");
        };
        let Value::Read { location } = old_selector.as_ref() else {
            panic!("unexpected schema-90 selector {old_selector:?}");
        };
        let Location::Memory { address, bits: 16 } = location.as_ref() else {
            panic!("unexpected schema-90 selector location {location:?}");
        };
        assert_eq!(
            (address.segment.as_deref(), address.absolute),
            (Some("ds"), Some(0x10001))
        );
    }
}
