//! 16-bit x86 rules for MS-DOS images.
//!
//! Every rule here is read from Ghidra's `x86:LE:16:Real Mode` language in
//! `Ghidra/Processors/x86/data/languages/`:
//!
//! * `ia.sinc:1150-1152` — the three relative-branch forms. `rel8` and `rel32`
//!   add their displacement to `inst_next` without masking, while `rel16`
//!   keeps the high half of `inst_next` and masks the sum to 16 bits, so a
//!   `rel16` branch never leaves the 64 KiB window the next instruction is in.
//! * `x86-16-real.pspec` — `segmentop` is `res = (zext(base) << 4) +
//!   zext(inner)`, which is the flat offset `SegmentedAddressSpace` stores
//!   (`REALMODE_MAXOFFSET = 0x10FFEF`).
//!
//! iced decodes 16-bit code, but it reports a near-branch target as an offset
//! inside the current window rather than as an address, so the rules above are
//! applied here instead of being taken from the decoder.

use iced_x86::{Code, Decoder, DecoderOptions, Instruction, OpKind, Register};

/// Decodes one instruction in 16-bit real mode, including the one 8086 form
/// iced rejects.
///
/// iced marks `MOV CS,r/m16` invalid because the form is unusable from the
/// 286 on. Ghidra's `ia.sinc:4017-4018` accepts it: `Sreg` is attached to
/// `[ES CS SS DS FS GS _ _]` at `ia.sinc:694`, so both the memory and register
/// patterns cover CS. To match that local Ghidra rule, the decoder retries the
/// same bytes with the segment field changed to DS and publishes CS as the
/// destination register. Ghidra's `POP CS` (`0x0F`) is not in `ia.sinc` and
/// stays undecoded; see `docs/dos-8086-decode-coverage.md`.
pub(crate) fn decode(bytes: &[u8], ip: u64) -> Instruction {
    let mut decoder = Decoder::with_ip(16, bytes, ip, DecoderOptions::NONE);
    let instruction = decoder.decode();
    if instruction.is_invalid() {
        if let Some(instruction) = decode_mov_cs(bytes, ip) {
            return instruction;
        }
    }
    instruction
}

fn decode_mov_cs(bytes: &[u8], ip: u64) -> Option<Instruction> {
    let opcode = bytes
        .iter()
        .take(15)
        .position(|&byte| !is_legacy_prefix(byte))?;
    // Opcode plus ModRM must both fit the architectural decoder limit.
    // The input may contain the entire remaining block, not just one insn.
    if opcode + 1 >= 15 {
        return None;
    }
    if bytes.get(opcode) != Some(&0x8e) {
        return None;
    }
    let modrm = *bytes.get(opcode + 1)?;
    // `MOV Sreg,r/m16` is `0x8E /r`; segment field 1 names CS.
    if (modrm >> 3) & 7 != 1 {
        return None;
    }
    let mut patched = [0_u8; 15];
    let length = bytes.len().min(patched.len());
    patched[..length].copy_from_slice(&bytes[..length]);
    // Retry with DS (field 3), which iced accepts for the same addressing
    // form, then name CS as the destination.
    patched[opcode + 1] = (modrm & !0b0011_1000) | (3 << 3);
    let mut decoder = Decoder::with_ip(16, &patched[..length], ip, DecoderOptions::NONE);
    let mut instruction = decoder.decode();
    if instruction.is_invalid() || instruction.code() != Code::Mov_Sreg_rm16 {
        return None;
    }
    instruction.set_op0_register(Register::CS);
    Some(instruction)
}

fn is_legacy_prefix(byte: u8) -> bool {
    matches!(
        byte,
        0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0x66 | 0x67 | 0xf0 | 0xf2 | 0xf3
    )
}

/// Whether `INT imm8` is a DOS service call that returns to the next
/// instruction. `INT 20h` terminates the program, and `INT3`, `INT1` and
/// `INTO` are breakpoint or conditional forms, not service vectors.
pub(crate) fn is_dos_service_interrupt(instruction: &Instruction) -> bool {
    instruction.code() == Code::Int_imm8 && instruction.immediate8() != 0x20
}

/// The address a direct branch targets, in the flat form `linear(segment,
/// offset)` the image uses.
///
/// Unlike the 32- and 64-bit forms this also answers for a far branch, because
/// MS-DOS code reaches most of its callees through one.
pub(crate) fn direct_target(instruction: &Instruction) -> Option<u64> {
    let next = instruction.next_ip();
    match instruction.op0_kind() {
        OpKind::NearBranch16 => {
            let target = instruction.near_branch_target();
            if takes_rel8(instruction) {
                // rel8: `reloc = inst_next + simm8`, unmasked. The decoder
                // reports the low 16 bits of that sum, so the displacement is
                // recovered from it before it is added.
                let displacement = (target as u16).wrapping_sub(next as u16) as i16;
                Some(next.wrapping_add_signed(i64::from(displacement)))
            } else {
                // rel16: `reloc = ((inst_next >> 16) << 16) | ((inst_next +
                // simm16) & 0xFFFF)`.
                Some((next & !0xffff) | (target & 0xffff))
            }
        }
        // rel32: `reloc = inst_next + simm32`, which the decoder already
        // reports as a full address.
        OpKind::NearBranch32 => Some(instruction.near_branch_target()),
        // A far pointer is a segment and an offset.
        OpKind::FarBranch16 => Some(segmented(
            instruction.far_branch_selector(),
            u64::from(instruction.far_branch16()),
        )),
        OpKind::FarBranch32 => Some(segmented(
            instruction.far_branch_selector(),
            u64::from(instruction.far_branch32()),
        )),
        _ => None,
    }
}

/// `segmentop` of `x86-16-real.pspec`: `res = (zext(base) << 4) + zext(inner)`.
/// With a 16-bit offset this is [`crate::dos::linear`].
pub(crate) fn segmented(segment: u16, offset: u64) -> u64 {
    (u64::from(segment) << 4).wrapping_add(offset)
}

/// Whether a 16-bit relative branch carries a one-byte displacement, the form
/// `ia.sinc` calls `rel8`.
///
/// iced reports the opcode byte of every branch: `0x70..=0x7F` (Jcc),
/// `0xE0..=0xE3` (LOOPNE, LOOPE, LOOP, JCXZ) and `0xEB` (JMP) take one byte.
/// `0xE8`, `0xE9` and the two-byte `0F 8x` forms, which iced reports as
/// `0x80..=0x8F`, take two.
fn takes_rel8(instruction: &Instruction) -> bool {
    matches!(
        instruction.code().op_code().op_code(),
        0x70..=0x7F | 0xE0..=0xE3 | 0xEB
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::{Decoder, DecoderOptions, Formatter};

    fn decode(bytes: &[u8], ip: u64) -> Instruction {
        Decoder::with_ip(16, bytes, ip, DecoderOptions::NONE).decode()
    }

    #[test]
    fn mov_cs_fallback_rejects_overlong_and_truncated_encodings() {
        for prefixes in 0..=20 {
            let mut bytes = vec![0x2e; prefixes];
            bytes.extend([0x8e, 0x0e, 0x34, 0x12, 0x90]);
            let instruction = super::decode(&bytes, 0x1000);
            if prefixes + 4 <= 15 {
                assert!(!instruction.is_invalid());
                assert_eq!(instruction.len(), prefixes + 4);
                assert_eq!(instruction.op0_register(), Register::CS);
            } else {
                assert!(instruction.is_invalid(), "{prefixes} prefixes");
            }
        }
        for bytes in [&[0x8e][..], &[0x8e, 0x0e], &[0x8e, 0x0e, 0x34]] {
            assert!(super::decode(bytes, 0x1000).is_invalid());
        }
    }

    #[test]
    fn rel8_adds_its_displacement_to_the_next_instruction() {
        // `jmp short -2` at 0x10014 ends at 0x10016 and targets 0x10014.
        let instruction = decode(&[0xEB, 0xFE], 0x10014);
        assert_eq!(direct_target(&instruction), Some(0x10014));
        // A conditional jump uses the same form.
        let instruction = decode(&[0x74, 0x10], 0x10014);
        assert_eq!(direct_target(&instruction), Some(0x10026));
        // And so do the loop forms.
        let instruction = decode(&[0xE2, 0x10], 0x10014);
        assert_eq!(direct_target(&instruction), Some(0x10026));
    }

    #[test]
    fn rel8_leaves_the_window_without_masking() {
        // `inst_next + simm8` is not masked: a jump back 32 bytes from the
        // start of a block lands below the block, not in the next window.
        let instruction = decode(&[0xEB, 0xE0], 0x10000);
        assert_eq!(instruction.next_ip(), 0x10002);
        assert_eq!(direct_target(&instruction), Some(0xffe2));
    }

    #[test]
    fn rel16_stays_in_the_window_of_the_next_instruction() {
        // `((inst_next >> 16) << 16) | ((inst_next + simm16) & 0xFFFF)`: the
        // displacement of the case above keeps the high half of `inst_next`.
        let instruction = decode(&[0xE9, 0xE0, 0xFF], 0x10000);
        assert_eq!(instruction.next_ip(), 0x10003);
        assert_eq!(direct_target(&instruction), Some(0x1ffe3));
        // A call uses the same form.
        let instruction = decode(&[0xE8, 0x10, 0x00], 0x10000);
        assert_eq!(direct_target(&instruction), Some(0x10013));
        // And so does a near conditional jump (`0F 84`).
        let instruction = decode(&[0x0F, 0x84, 0x10, 0x00], 0x10000);
        assert_eq!(direct_target(&instruction), Some(0x10014));
    }

    #[test]
    fn rel32_is_the_full_address() {
        let instruction = decode(&[0x66, 0xE9, 0xF0, 0xFF, 0xFF, 0xFF], 0x10014);
        assert_eq!(instruction.op0_kind(), OpKind::NearBranch32);
        assert_eq!(direct_target(&instruction), Some(0x1000a));
    }

    #[test]
    fn a_far_branch_targets_its_segment_shifted_by_four() {
        // `jmp 0x1005:0x1234`
        let instruction = decode(&[0xEA, 0x34, 0x12, 0x05, 0x10], 0x10014);
        assert_eq!(direct_target(&instruction), Some(0x10050 + 0x1234));
        // `call 0x1005:0x1234`
        let instruction = decode(&[0x9A, 0x34, 0x12, 0x05, 0x10], 0x10014);
        assert_eq!(direct_target(&instruction), Some(0x10050 + 0x1234));
        // A 32-bit offset adds to the same base.
        assert_eq!(segmented(0x1005, 0x1234_5678), 0x10050 + 0x1234_5678);
    }

    #[test]
    fn anything_but_a_direct_branch_has_no_target() {
        // `call ax` is indirect, `retf` returns, `int 21h` traps.
        for bytes in [vec![0xFF, 0xD0], vec![0xCB], vec![0xCD, 0x21]] {
            assert_eq!(direct_target(&decode(&bytes, 0x10014)), None);
        }
    }

    #[test]
    fn mov_to_cs_is_a_real_mode_form_iced_rejects() {
        // ia.sinc:4017-4018 accept `MOV Sreg,r/m16` for every attached Sreg,
        // CS included. iced rejects both encodings from the 286 on.
        for (bytes, text) in [
            (&[0x8e, 0xc8][..], "mov cs,ax"),
            (&[0x8e, 0x08][..], "mov cs,[bx+si]"),
            (&[0x2e, 0x8e, 0x08][..], "mov cs,cs:[bx+si]"),
        ] {
            assert!(
                Decoder::with_ip(16, bytes, 0x10014, DecoderOptions::NONE)
                    .decode()
                    .is_invalid()
            );
            let instruction = super::decode(bytes, 0x10014);
            assert_eq!(instruction.code(), Code::Mov_Sreg_rm16);
            assert_eq!(instruction.op0_register(), Register::CS);
            assert_eq!(instruction.len(), bytes.len());
            let mut text_out = String::new();
            iced_x86::MasmFormatter::new().format(&instruction, &mut text_out);
            assert_eq!(text_out, text);
        }
        // Unattached segment fields stay invalid; field 5 is GS, not CS.
        for bytes in [
            &[0x8e, 0xf0][..],
            &[0x8e, 0xf8][..],
            &[0x8c, 0xf0][..],
            &[0x8c, 0xf8][..],
        ] {
            assert!(super::decode(bytes, 0x10014).is_invalid());
        }
        assert_eq!(
            super::decode(&[0x8e, 0xe8], 0x10014).op0_register(),
            Register::GS
        );
    }

    #[test]
    fn only_int_imm8_outside_int20_is_a_returning_dos_service() {
        // ia.sinc:3703 `INT imm8` calls through the IVT and returns; `:3704`
        // INTO is conditional, and `:3701`/`:3702` INT1/INT3 are their own
        // forms. DOS's `INT 20h` terminates the program.
        assert!(is_dos_service_interrupt(&decode(&[0xcd, 0x21], 0)));
        // A segment override is allowed and ignored by the 8086.
        let prefixed = Decoder::with_ip(16, &[0x2e, 0xcd, 0x21], 0, DecoderOptions::NONE).decode();
        assert_eq!(prefixed.len(), 3);
        assert!(is_dos_service_interrupt(&prefixed));
        assert!(!is_dos_service_interrupt(&decode(&[0xcd, 0x20], 0)));
        assert!(!is_dos_service_interrupt(&decode(&[0xcc], 0)));
        assert!(!is_dos_service_interrupt(&decode(&[0xf1], 0)));
        assert!(!is_dos_service_interrupt(&decode(&[0xce], 0)));
    }
}
