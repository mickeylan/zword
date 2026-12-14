//! The DOS 8086 decode coverage matrix.
//!
//! Ghidra's `x86:LE:16:Real Mode` language takes its instruction patterns from
//! `ia.sinc`, so every expectation here cites that file (line numbers from the
//! local Ghidra checkout) rather than an external opcode table. The matrix
//! separates three things that are easy to confuse:
//!
//! * decode coverage: a 256-byte opcode smoke test plus explicit ModRM
//!   group validity expectations (the Ghidra language also accepts later CPUs);
//! * display coverage: MASM text and operand shapes grouped by instruction
//!   family, not an exhaustive Cartesian product of every prefix and operand;
//! * control coverage: the flow class and direct target of every control
//!   transfer.
//!
//! Semantic lift (`crate::ir`) is separate. An instruction may decode and
//! display correctly while its lift is `Opaque`; that is not a decode gap.
//! The known decode gap is Ghidra's own: `0x0F` (`POP CS`) has no single-byte
//! pattern in `ia.sinc` and stays invalid.

use iced_x86::{Code, FlowControl, Formatter, MasmFormatter, Mnemonic, OpKind, Register};

use crate::analysis::{DecodedInstruction, InstructionDecoder, InstructionSet};

const IP: u64 = 0x1000;

fn decode(bytes: &[u8]) -> iced_x86::Instruction {
    match InstructionDecoder::new(InstructionSet::X86_16, bytes, IP).decode() {
        DecodedInstruction::X86_16(instruction) => instruction,
        _ => panic!("16-bit decoder returned another instruction set"),
    }
}

fn text(instruction: &iced_x86::Instruction) -> String {
    let mut text = String::new();
    MasmFormatter::new().format(instruction, &mut text);
    text
}

struct Form {
    bytes: Vec<u8>,
    text: String,
    flow: FlowControl,
}

fn form(bytes: &[u8], text: impl Into<String>, flow: FlowControl) -> Form {
    Form {
        bytes: bytes.to_vec(),
        text: text.into(),
        flow,
    }
}

/// Checks every form, reporting all mismatches at once.
fn check_forms(forms: Vec<Form>) {
    let mut errors = Vec::new();
    for form in forms {
        let instruction = decode(&form.bytes);
        if instruction.is_invalid() {
            errors.push(format!("{:02x?}: invalid", form.bytes));
            continue;
        }
        if instruction.len() != form.bytes.len() {
            errors.push(format!(
                "{:02x?}: length {} != {}",
                form.bytes,
                instruction.len(),
                form.bytes.len()
            ));
            continue;
        }
        if instruction.flow_control() != form.flow {
            errors.push(format!(
                "{:02x?}: flow {:?} != {:?}",
                form.bytes,
                instruction.flow_control(),
                form.flow
            ));
        }
        let actual = text(&instruction);
        if actual != form.text {
            errors.push(format!(
                "{:02x?}: text {actual:?} != {:?}",
                form.bytes, form.text
            ));
        }
    }
    assert!(errors.is_empty(), "\n{}", errors.join("\n"));
}

#[test]
fn ghidra_language_one_byte_map_smoke_test() {
    // ia.sinc defines the one-byte map; 0x0F is the two-byte escape, not a
    // standalone instruction. Every other byte decodes when the following
    // bytes complete the form.
    let mut errors = Vec::new();
    for opcode in 0..=0xff_u8 {
        let bytes = [opcode, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77];
        let instruction = decode(&bytes);
        if instruction.is_invalid() {
            errors.push(format!("{opcode:02x}: invalid"));
        }
        if instruction.len() == 0 || instruction.len() > bytes.len() {
            errors.push(format!("{opcode:02x}: length {}", instruction.len()));
        }
    }
    assert!(errors.is_empty(), "\n{}", errors.join("\n"));
}

#[test]
fn alu_families_cover_all_ten_base_forms() {
    // ia.sinc:2501-2590 (ADC/ADD), and the same ten patterns for OR/ADC/SBB/
    // AND/SUB/XOR/CMP: accumulator immediate, rm/reg both directions, the
    // 0x80/0x81/0x82/0x83 groups, and the memory forms.
    let mut forms = Vec::new();
    for (base, name) in [
        (0x00_u8, "add"),
        (0x08, "or"),
        (0x10, "adc"),
        (0x18, "sbb"),
        (0x20, "and"),
        (0x28, "sub"),
        (0x30, "xor"),
        (0x38, "cmp"),
    ] {
        let reg = (base >> 3) & 7;
        for (opcode, operands) in [
            (base, "[bx+si],cl"),
            (base + 1, "[bx+si],cx"),
            (base + 2, "cl,[bx+si]"),
            (base + 3, "cx,[bx+si]"),
        ] {
            forms.push(form(
                &[opcode, 0x08],
                format!("{name} {operands}"),
                FlowControl::Next,
            ));
        }
        forms.push(form(
            &[base, 0xc8],
            format!("{name} al,cl"),
            FlowControl::Next,
        ));
        forms.push(form(
            &[base + 1, 0xc8],
            format!("{name} ax,cx"),
            FlowControl::Next,
        ));
        forms.push(form(
            &[base + 2, 0xc8],
            format!("{name} cl,al"),
            FlowControl::Next,
        ));
        forms.push(form(
            &[base + 3, 0xc8],
            format!("{name} cx,ax"),
            FlowControl::Next,
        ));
        forms.push(form(
            &[base + 4, 0x11],
            format!("{name} al,11h"),
            FlowControl::Next,
        ));
        forms.push(form(
            &[base + 5, 0x11, 0x22],
            format!("{name} ax,2211h"),
            FlowControl::Next,
        ));
        forms.push(form(
            &[0x80, 0xc0 | (reg << 3), 0x11],
            format!("{name} al,11h"),
            FlowControl::Next,
        ));
        forms.push(form(
            &[0x81, 0xc0 | (reg << 3), 0x11, 0x22],
            format!("{name} ax,2211h"),
            FlowControl::Next,
        ));
        forms.push(form(
            &[0x82, 0xc0 | (reg << 3), 0x11],
            format!("{name} al,11h"),
            FlowControl::Next,
        ));
        forms.push(form(
            &[0x83, 0xc0 | (reg << 3), 0x11],
            format!("{name} ax,11h"),
            FlowControl::Next,
        ));
        forms.push(form(
            &[0x80, reg << 3, 0x11],
            format!("{name} byte ptr [bx+si],11h"),
            FlowControl::Next,
        ));
        forms.push(form(
            &[0x81, reg << 3, 0x11, 0x22],
            format!("{name} word ptr [bx+si],2211h"),
            FlowControl::Next,
        ));
    }
    check_forms(forms);
}

#[test]
fn move_forms_cover_register_memory_moffs_and_segments() {
    // ia.sinc:4000-4025 and :4318 (MOV), plus the segment-register moves at
    // :4011-4018. `8e c8`/`8e 08` are the 8086-only `MOV CS,r/m16` forms.
    let forms = vec![
        form(&[0x88, 0xc8], "mov al,cl", FlowControl::Next),
        form(&[0x89, 0xc8], "mov ax,cx", FlowControl::Next),
        form(&[0x8a, 0xc8], "mov cl,al", FlowControl::Next),
        form(&[0x8b, 0xc8], "mov cx,ax", FlowControl::Next),
        form(&[0x8c, 0x00], "mov [bx+si],es", FlowControl::Next),
        form(&[0x8c, 0xc8], "mov ax,cs", FlowControl::Next),
        form(&[0x8c, 0xd8], "mov ax,ds", FlowControl::Next),
        form(&[0x8e, 0x00], "mov es,[bx+si]", FlowControl::Next),
        form(&[0x8e, 0x08], "mov cs,[bx+si]", FlowControl::Next),
        form(&[0x8e, 0xc8], "mov cs,ax", FlowControl::Next),
        form(&[0x8e, 0xd8], "mov ds,ax", FlowControl::Next),
        form(&[0xa0, 0x34, 0x12], "mov al,ds:[1234h]", FlowControl::Next),
        form(&[0xa1, 0x34, 0x12], "mov ax,ds:[1234h]", FlowControl::Next),
        form(&[0xa2, 0x34, 0x12], "mov ds:[1234h],al", FlowControl::Next),
        form(&[0xa3, 0x34, 0x12], "mov ds:[1234h],ax", FlowControl::Next),
        form(&[0xb0, 0x11], "mov al,11h", FlowControl::Next),
        form(&[0xb4, 0x11], "mov ah,11h", FlowControl::Next),
        form(&[0xb8, 0x11, 0x22], "mov ax,2211h", FlowControl::Next),
        form(&[0xbf, 0x11, 0x22], "mov di,2211h", FlowControl::Next),
        form(
            &[0xc6, 0x00, 0x11],
            "mov byte ptr [bx+si],11h",
            FlowControl::Next,
        ),
        form(
            &[0xc7, 0x00, 0x11, 0x22],
            "mov word ptr [bx+si],2211h",
            FlowControl::Next,
        ),
        form(&[0xc6, 0xc0, 0x11], "mov al,11h", FlowControl::Next),
        form(&[0xc7, 0xc0, 0x11, 0x22], "mov ax,2211h", FlowControl::Next),
    ];
    check_forms(forms);
}

#[test]
fn stack_forms_cover_registers_segments_and_memory() {
    // ia.sinc:4318 (POP rm16), :4327-4341 (POP register/segment), :4420-4446
    // (PUSH), and :3874/4451 (PUSHF/POPF).
    let forms = vec![
        form(&[0x06], "push es", FlowControl::Next),
        form(&[0x0e], "push cs", FlowControl::Next),
        form(&[0x16], "push ss", FlowControl::Next),
        form(&[0x1e], "push ds", FlowControl::Next),
        form(&[0x50], "push ax", FlowControl::Next),
        form(&[0x57], "push di", FlowControl::Next),
        form(&[0x58], "pop ax", FlowControl::Next),
        form(&[0x5f], "pop di", FlowControl::Next),
        form(&[0x07], "pop es", FlowControl::Next),
        form(&[0x17], "pop ss", FlowControl::Next),
        form(&[0x1f], "pop ds", FlowControl::Next),
        form(&[0x8f, 0xc0], "pop ax", FlowControl::Next),
        form(&[0x8f, 0x00], "pop word ptr [bx+si]", FlowControl::Next),
        form(&[0xff, 0xf0], "push ax", FlowControl::Next),
        form(&[0xff, 0x30], "push word ptr [bx+si]", FlowControl::Next),
        form(&[0x9c], "pushf", FlowControl::Next),
        form(&[0x9d], "popf", FlowControl::Next),
    ];
    check_forms(forms);
}

#[test]
fn control_forms_cover_flow_and_display() {
    // ia.sinc:2913-2969 (calls), :3762-3784 (jumps), :3701-3704 (interrupts),
    // and :3728 (IRET).
    let mut forms = vec![
        form(&[0xe8, 0x34, 0x12], "call 2237h", FlowControl::Call),
        form(
            &[0xe9, 0x34, 0x12],
            "jmp near ptr 2237h",
            FlowControl::UnconditionalBranch,
        ),
        form(
            &[0xeb, 0x32],
            "jmp short 1034h",
            FlowControl::UnconditionalBranch,
        ),
        form(
            &[0xe0, 0x32],
            "loopne 1034h",
            FlowControl::ConditionalBranch,
        ),
        form(&[0xe1, 0x32], "loope 1034h", FlowControl::ConditionalBranch),
        form(&[0xe2, 0x32], "loop 1034h", FlowControl::ConditionalBranch),
        form(&[0xe3, 0x32], "jcxz 1034h", FlowControl::ConditionalBranch),
        form(
            &[0x9a, 0x78, 0x56, 0x34, 0x12],
            "call far ptr 1234h:5678h",
            FlowControl::Call,
        ),
        form(
            &[0xea, 0x78, 0x56, 0x34, 0x12],
            "jmp far ptr 1234h:5678h",
            FlowControl::UnconditionalBranch,
        ),
        form(&[0xff, 0xd0], "call ax", FlowControl::IndirectCall),
        form(
            &[0xff, 0x10],
            "call word ptr [bx+si]",
            FlowControl::IndirectCall,
        ),
        form(
            &[0xff, 0x18],
            "call dword ptr [bx+si]",
            FlowControl::IndirectCall,
        ),
        form(&[0xff, 0xe0], "jmp ax", FlowControl::IndirectBranch),
        form(
            &[0xff, 0x20],
            "jmp word ptr [bx+si]",
            FlowControl::IndirectBranch,
        ),
        form(
            &[0xff, 0x28],
            "jmp dword ptr [bx+si]",
            FlowControl::IndirectBranch,
        ),
        form(&[0xc3], "ret", FlowControl::Return),
        form(&[0xc2, 0x04, 0x00], "ret 4", FlowControl::Return),
        form(&[0xcb], "retf", FlowControl::Return),
        form(&[0xca, 0x04, 0x00], "retf 4", FlowControl::Return),
        form(&[0xcf], "iret", FlowControl::Return),
        form(&[0xcc], "int 3", FlowControl::Interrupt),
        form(&[0xcd, 0x21], "int 21h", FlowControl::Interrupt),
        form(&[0xce], "into", FlowControl::Interrupt),
        form(&[0xf1], "int1", FlowControl::Interrupt),
        form(&[0xf4], "hlt", FlowControl::Next),
        form(&[0x9b], "wait", FlowControl::Next),
    ];
    let names = [
        "jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja", "js", "jns", "jp", "jnp", "jl", "jge",
        "jle", "jg",
    ];
    for (index, name) in names.into_iter().enumerate() {
        forms.push(form(
            &[0x70 + index as u8, 0x32],
            format!("{name} short 1034h"),
            FlowControl::ConditionalBranch,
        ));
    }
    check_forms(forms);
}

#[test]
fn direct_targets_follow_the_ghidra_rel_rules() {
    // ia.sinc:1150-1152: rel8 adds unmasked, rel16 keeps the high half.
    for (bytes, expected) in [
        (&[0xeb, 0xfe][..], 0x1000_u64),
        (&[0x74, 0x10][..], 0x1012),
        (&[0xe2, 0x10][..], 0x1012),
        (&[0xe8, 0x10, 0x00][..], 0x1013),
        (&[0xe9, 0xe0, 0xff][..], 0x0fe3),
        (&[0x9a, 0x34, 0x12, 0x05, 0x10][..], 0x10050 + 0x1234),
        (&[0xea, 0x34, 0x12, 0x05, 0x10][..], 0x10050 + 0x1234),
    ] {
        let instruction = decode(bytes);
        assert_eq!(
            crate::x86_16::direct_target(&instruction),
            Some(expected),
            "{bytes:02x?}"
        );
    }
    // Indirect and returning forms have no target in the image.
    for bytes in [
        &[0xff, 0xd0][..],
        &[0xff, 0x20][..],
        &[0xc3][..],
        &[0xcb][..],
        &[0xcf][..],
        &[0xcd, 0x21][..],
    ] {
        assert_eq!(
            crate::x86_16::direct_target(&decode(bytes)),
            None,
            "{bytes:02x?}"
        );
    }
}

#[test]
fn shift_and_rotate_groups_cover_every_reg_field_and_count_form() {
    // ia.sinc:4468-4660: ROL/ROR/RCL/RCR at D0-D3, and SHL/SHR/SAL/SAR at
    // D0-D3. The 0xC0/0xC1 immediate-count forms are 186 additions.
    let mut forms = Vec::new();
    for (reg, name) in [
        (0, "rol"),
        (1, "ror"),
        (2, "rcl"),
        (3, "rcr"),
        (4, "shl"),
        (5, "shr"),
        (6, "sal"),
        (7, "sar"),
    ] {
        forms.push(form(
            &[0xd0, 0xc0 | (reg << 3)],
            format!("{name} al,1"),
            FlowControl::Next,
        ));
        forms.push(form(
            &[0xd1, 0xc0 | (reg << 3)],
            format!("{name} ax,1"),
            FlowControl::Next,
        ));
        forms.push(form(
            &[0xd2, 0xc0 | (reg << 3)],
            format!("{name} al,cl"),
            FlowControl::Next,
        ));
        forms.push(form(
            &[0xd3, 0xc0 | (reg << 3)],
            format!("{name} ax,cl"),
            FlowControl::Next,
        ));
        forms.push(form(
            &[0xd0, reg << 3],
            format!("{name} byte ptr [bx+si],1"),
            FlowControl::Next,
        ));
        forms.push(form(
            &[0xd1, reg << 3],
            format!("{name} word ptr [bx+si],1"),
            FlowControl::Next,
        ));
    }
    check_forms(forms);
}

#[test]
fn increment_decrement_and_misc_forms_cover_the_remaining_base_map() {
    // ia.sinc:3263-3273 (DEC/INC), :3686-3694 (INC/DEC), :5222-5238
    // (CBW/CWD/SALC/XLAT), :2495-2500 (decimal), and the flag writers.
    let mut forms = Vec::new();
    for (reg, name) in [
        (0, "ax"),
        (1, "cx"),
        (2, "dx"),
        (3, "bx"),
        (4, "sp"),
        (5, "bp"),
        (6, "si"),
        (7, "di"),
    ] {
        forms.push(form(
            &[0x40 + reg],
            format!("inc {name}"),
            FlowControl::Next,
        ));
        forms.push(form(
            &[0x48 + reg],
            format!("dec {name}"),
            FlowControl::Next,
        ));
    }
    forms.extend([
        form(&[0xfe, 0xc0], "inc al", FlowControl::Next),
        form(&[0xfe, 0xc8], "dec al", FlowControl::Next),
        form(&[0xfe, 0x00], "inc byte ptr [bx+si]", FlowControl::Next),
        form(&[0xfe, 0x08], "dec byte ptr [bx+si]", FlowControl::Next),
        form(&[0xff, 0xc0], "inc ax", FlowControl::Next),
        form(&[0xff, 0xc8], "dec ax", FlowControl::Next),
        form(&[0xff, 0x00], "inc word ptr [bx+si]", FlowControl::Next),
        form(&[0xff, 0x08], "dec word ptr [bx+si]", FlowControl::Next),
        form(&[0x90], "nop", FlowControl::Next),
        form(&[0x91], "xchg cx,ax", FlowControl::Next),
        form(&[0x97], "xchg di,ax", FlowControl::Next),
        form(&[0x98], "cbw", FlowControl::Next),
        form(&[0x99], "cwd", FlowControl::Next),
        form(&[0x9e], "sahf", FlowControl::Next),
        form(&[0x9f], "lahf", FlowControl::Next),
        form(&[0xd4, 0x0a], "aam", FlowControl::Next),
        form(&[0xd5, 0x0a], "aad", FlowControl::Next),
        form(&[0xd6], "salc", FlowControl::Next),
        form(&[0xd7], "xlatb", FlowControl::Next),
        form(&[0x27], "daa", FlowControl::Next),
        form(&[0x2f], "das", FlowControl::Next),
        form(&[0x37], "aaa", FlowControl::Next),
        form(&[0x3f], "aas", FlowControl::Next),
        form(&[0xf5], "cmc", FlowControl::Next),
        form(&[0xf8], "clc", FlowControl::Next),
        form(&[0xf9], "stc", FlowControl::Next),
        form(&[0xfa], "cli", FlowControl::Next),
        form(&[0xfb], "sti", FlowControl::Next),
        form(&[0xfc], "cld", FlowControl::Next),
        form(&[0xfd], "std", FlowControl::Next),
        form(&[0xe4, 0x21], "in al,21h", FlowControl::Next),
        form(&[0xe5, 0x21], "in ax,21h", FlowControl::Next),
        form(&[0xe6, 0x21], "out 21h,al", FlowControl::Next),
        form(&[0xe7, 0x21], "out 21h,ax", FlowControl::Next),
        form(&[0xec], "in al,dx", FlowControl::Next),
        form(&[0xed], "in ax,dx", FlowControl::Next),
        form(&[0xee], "out dx,al", FlowControl::Next),
        form(&[0xef], "out dx,ax", FlowControl::Next),
        form(&[0xa4], "movsb", FlowControl::Next),
        form(&[0xa5], "movsw", FlowControl::Next),
        form(&[0xa6], "cmpsb", FlowControl::Next),
        form(&[0xa7], "cmpsw", FlowControl::Next),
        form(&[0xaa], "stosb", FlowControl::Next),
        form(&[0xab], "stosw", FlowControl::Next),
        form(&[0xac], "lodsb", FlowControl::Next),
        form(&[0xad], "lodsw", FlowControl::Next),
        form(&[0xae], "scasb", FlowControl::Next),
        form(&[0xaf], "scasw", FlowControl::Next),
        form(&[0x84, 0xc8], "test al,cl", FlowControl::Next),
        form(&[0x85, 0xc8], "test ax,cx", FlowControl::Next),
        form(&[0xa8, 0x11], "test al,11h", FlowControl::Next),
        form(&[0xa9, 0x11, 0x22], "test ax,2211h", FlowControl::Next),
        form(&[0xf6, 0xc0, 0x11], "test al,11h", FlowControl::Next),
        form(
            &[0xf7, 0xc0, 0x11, 0x22],
            "test ax,2211h",
            FlowControl::Next,
        ),
        form(&[0x86, 0xc8], "xchg cl,al", FlowControl::Next),
        form(&[0x87, 0xc8], "xchg cx,ax", FlowControl::Next),
        form(&[0x8d, 0x00], "lea ax,[bx+si]", FlowControl::Next),
        form(&[0xc4, 0x00], "les ax,[bx+si]", FlowControl::Next),
        form(&[0xc5, 0x00], "lds ax,[bx+si]", FlowControl::Next),
    ]);
    check_forms(forms);
}

#[test]
fn modrm_groups_match_ghidra_reg_field_roles() {
    // Every reg field of every group opcode, in both the register and memory
    // addressing forms. `None` means ia.sinc has no constructor and iced must
    // reject it; `Some` is the expected mnemonic.
    let groups: &[(u8, [Option<&str>; 8])] = &[
        (
            0x80,
            [
                Some("add"),
                Some("or"),
                Some("adc"),
                Some("sbb"),
                Some("and"),
                Some("sub"),
                Some("xor"),
                Some("cmp"),
            ],
        ),
        (
            0x81,
            [
                Some("add"),
                Some("or"),
                Some("adc"),
                Some("sbb"),
                Some("and"),
                Some("sub"),
                Some("xor"),
                Some("cmp"),
            ],
        ),
        (
            0x82,
            [
                Some("add"),
                Some("or"),
                Some("adc"),
                Some("sbb"),
                Some("and"),
                Some("sub"),
                Some("xor"),
                Some("cmp"),
            ],
        ),
        (
            0x83,
            [
                Some("add"),
                Some("or"),
                Some("adc"),
                Some("sbb"),
                Some("and"),
                Some("sub"),
                Some("xor"),
                Some("cmp"),
            ],
        ),
        (
            0xc0,
            [
                Some("rol"),
                Some("ror"),
                Some("rcl"),
                Some("rcr"),
                Some("shl"),
                Some("shr"),
                Some("sal"),
                Some("sar"),
            ],
        ),
        (
            0xc1,
            [
                Some("rol"),
                Some("ror"),
                Some("rcl"),
                Some("rcr"),
                Some("shl"),
                Some("shr"),
                Some("sal"),
                Some("sar"),
            ],
        ),
        (
            0xd0,
            [
                Some("rol"),
                Some("ror"),
                Some("rcl"),
                Some("rcr"),
                Some("shl"),
                Some("shr"),
                Some("sal"),
                Some("sar"),
            ],
        ),
        (
            0xd1,
            [
                Some("rol"),
                Some("ror"),
                Some("rcl"),
                Some("rcr"),
                Some("shl"),
                Some("shr"),
                Some("sal"),
                Some("sar"),
            ],
        ),
        (
            0xd2,
            [
                Some("rol"),
                Some("ror"),
                Some("rcl"),
                Some("rcr"),
                Some("shl"),
                Some("shr"),
                Some("sal"),
                Some("sar"),
            ],
        ),
        (
            0xd3,
            [
                Some("rol"),
                Some("ror"),
                Some("rcl"),
                Some("rcr"),
                Some("shl"),
                Some("shr"),
                Some("sal"),
                Some("sar"),
            ],
        ),
        (
            0xf6,
            [
                Some("test"),
                Some("test"),
                Some("not"),
                Some("neg"),
                Some("mul"),
                Some("imul"),
                Some("div"),
                Some("idiv"),
            ],
        ),
        (
            0xf7,
            [
                Some("test"),
                Some("test"),
                Some("not"),
                Some("neg"),
                Some("mul"),
                Some("imul"),
                Some("div"),
                Some("idiv"),
            ],
        ),
        (
            0xfe,
            [Some("inc"), Some("dec"), None, None, None, None, None, None],
        ),
        (
            0xff,
            [
                Some("inc"),
                Some("dec"),
                Some("call"),
                Some("call"),
                Some("jmp"),
                Some("jmp"),
                Some("push"),
                None,
            ],
        ),
        (
            0x8f,
            [Some("pop"), None, None, None, None, None, None, None],
        ),
    ];
    let mut errors = Vec::new();
    for (opcode, roles) in groups {
        for (reg, role) in roles.iter().enumerate() {
            for mod3 in [false, true] {
                let modrm = if mod3 { 0xc0 } else { 0 } | (reg as u8) << 3;
                // Two immediate bytes complete every group form; unused bytes
                // are harmless because the decode length is checked.
                let bytes = [*opcode, modrm, 0x11, 0x22, 0x33, 0x44];
                let instruction = decode(&bytes);
                // FF /3 and /5 use Ghidra Mem, never register operands.
                let role = if *opcode == 0xff && mod3 && matches!(reg, 3 | 5) {
                    &None
                } else {
                    role
                };
                match role {
                    Some(mnemonic) => {
                        if instruction.is_invalid() {
                            errors.push(format!("{opcode:02x} /{reg} mod3={mod3}: invalid"));
                            continue;
                        }
                        let actual = format!("{:?}", instruction.mnemonic()).to_lowercase();
                        if actual != *mnemonic {
                            errors.push(format!(
                                "{opcode:02x} /{reg} mod3={mod3}: {actual} != {mnemonic}"
                            ));
                        }
                    }
                    None => {
                        if !instruction.is_invalid() {
                            errors.push(format!(
                                "{opcode:02x} /{reg} mod3={mod3}: expected invalid, got {:?}",
                                instruction.code()
                            ));
                        }
                    }
                }
            }
        }
    }
    // 8C/8E have one register-only role per segment field.
    for (opcode, roles) in [
        (
            0x8c_u8,
            [
                Some("mov"),
                Some("mov"),
                Some("mov"),
                Some("mov"),
                Some("mov"),
                Some("mov"),
                None,
                None,
            ],
        ),
        (
            0x8e,
            [
                Some("mov"),
                Some("mov"),
                Some("mov"),
                Some("mov"),
                Some("mov"),
                Some("mov"),
                None,
                None,
            ],
        ),
    ] {
        for (reg, role) in roles.iter().enumerate() {
            for mod3 in [false, true] {
                let modrm = if mod3 { 0xc0 } else { 0 } | (reg as u8) << 3;
                let instruction = decode(&[opcode, modrm, 0x11, 0x22]);
                match role {
                    Some(_) => {
                        if instruction.is_invalid() {
                            errors.push(format!("{opcode:02x} /{reg} mod3={mod3}: invalid"));
                        }
                    }
                    None => {
                        if !instruction.is_invalid() {
                            errors.push(format!(
                                "{opcode:02x} /{reg} mod3={mod3}: expected invalid, got {:?}",
                                instruction.code()
                            ));
                        }
                    }
                }
            }
        }
    }
    assert!(errors.is_empty(), "\n{}", errors.join("\n"));
}

#[test]
fn memory_operands_cover_every_sixteen_bit_addressing_mode() {
    // ia.sinc's `Mem16` constructors (:1119-1135): mod=00/01/10 with the eight
    // 16-bit base/index combinations, BP defaulting to SS and the others to DS.
    let cases: &[(u8, Register, Register, Register)] = &[
        (0x00, Register::BX, Register::SI, Register::DS),
        (0x01, Register::BX, Register::DI, Register::DS),
        (0x02, Register::BP, Register::SI, Register::SS),
        (0x03, Register::BP, Register::DI, Register::SS),
        (0x04, Register::SI, Register::None, Register::DS),
        (0x05, Register::DI, Register::None, Register::DS),
        (0x06, Register::BP, Register::None, Register::SS),
        (0x07, Register::BX, Register::None, Register::DS),
    ];
    let mut errors = Vec::new();
    for (modrm, base, index, segment) in cases {
        for (mod_bits, displacement, length) in [
            (0x00_u8, 0_u64, 2_usize),
            (0x40, 0x11, 3),
            (0x80, 0x2211, 4),
        ] {
            // mod00/rm6 is the direct disp16 exception, not [BP].
            if mod_bits == 0 && *modrm == 6 {
                continue;
            }
            let mut bytes = vec![0x8b, mod_bits | modrm];
            match mod_bits {
                0x40 => bytes.push(0x11),
                0x80 => bytes.extend([0x11, 0x22]),
                _ => {}
            }
            let instruction = decode(&bytes);
            if instruction.is_invalid() {
                errors.push(format!("{bytes:02x?}: invalid"));
                continue;
            }
            if instruction.len() != length {
                errors.push(format!("{bytes:02x?}: length {}", instruction.len()));
            }
            if instruction.memory_base() != *base
                || instruction.memory_index() != *index
                || instruction.memory_segment() != *segment
            {
                errors.push(format!(
                    "{bytes:02x?}: base {:?} index {:?} segment {:?}",
                    instruction.memory_base(),
                    instruction.memory_index(),
                    instruction.memory_segment()
                ));
            }
            if instruction.memory_displacement64() != displacement {
                errors.push(format!(
                    "{bytes:02x?}: displacement {:x}",
                    instruction.memory_displacement64()
                ));
            }
        }
    }
    let direct = decode(&[0x8b, 0x06, 0x11, 0x22]);
    assert_eq!(direct.len(), 4);
    assert_eq!(direct.memory_base(), Register::None);
    assert_eq!(direct.memory_index(), Register::None);
    assert_eq!(direct.memory_segment(), Register::DS);
    assert_eq!(direct.memory_displacement64(), 0x2211);
    assert!(errors.is_empty(), "\n{}", errors.join("\n"));
}

#[test]
fn prefixes_cover_segment_lock_and_repeat_forms() {
    // ia.sinc:1119-1125 (seg16), lockable.sinc (LOCK), and the rep/repe
    // macros on the string family. A segment prefix is accepted on a register
    // form and ignored; LOCK and REP remain visible as prefixes.
    let forms = vec![
        form(&[0x26, 0x8b, 0x07], "mov ax,es:[bx]", FlowControl::Next),
        form(&[0x2e, 0x8b, 0x07], "mov ax,cs:[bx]", FlowControl::Next),
        form(&[0x36, 0x8b, 0x07], "mov ax,ss:[bx]", FlowControl::Next),
        form(&[0x3e, 0x8b, 0x07], "mov ax,[bx]", FlowControl::Next),
        form(&[0x26, 0x8b, 0xc0], "mov ax,ax", FlowControl::Next),
        form(
            &[0xf0, 0x01, 0x00],
            "lock add [bx+si],ax",
            FlowControl::Next,
        ),
        form(&[0xf3, 0xa4], "rep movsb", FlowControl::Next),
        form(&[0xf3, 0xa5], "rep movsw", FlowControl::Next),
        form(&[0xf2, 0xa6], "repne cmpsb", FlowControl::Next),
        form(&[0xf2, 0xa7], "repne cmpsw", FlowControl::Next),
        form(&[0xf3, 0xaa], "rep stosb", FlowControl::Next),
        form(&[0xf3, 0xab], "rep stosw", FlowControl::Next),
        form(&[0xf3, 0xac], "rep lodsb", FlowControl::Next),
        form(&[0xf3, 0xad], "rep lodsw", FlowControl::Next),
        form(&[0xf3, 0xae], "repe scasb", FlowControl::Next),
        form(&[0xf3, 0xaf], "repe scasw", FlowControl::Next),
    ];
    check_forms(forms);
    // The decoded instruction keeps the prefix flags that discovery and lift
    // use, even where the MASM text omits them.
    assert!(decode(&[0xf0, 0x01, 0x00]).has_lock_prefix());
    assert!(decode(&[0xf3, 0xa4]).has_rep_prefix());
    assert!(decode(&[0xf2, 0xa6]).has_repne_prefix());
    assert!(decode(&[0x26, 0x8b, 0x07]).has_segment_prefix());
}

#[test]
fn coprocessor_escape_decodes_without_semantic_expansion() {
    // ia.sinc's ESC family (D8-DF) is decoded by iced as x87. The IR does not
    // expand x87 semantics; that is a lift boundary, not a decode gap.
    for opcode in 0xd8..=0xdf {
        for modrm in [0x00_u8, 0xc0] {
            let instruction = decode(&[opcode, modrm]);
            assert!(!instruction.is_invalid(), "{opcode:02x} {modrm:02x}");
            assert_ne!(instruction.mnemonic(), Mnemonic::INVALID);
            assert!(!text(&instruction).is_empty());
        }
    }
}

#[test]
fn extension_encodings_decode_but_are_outside_the_base_8086_matrix() {
    // 186+ additions that iced and Ghidra's 16-bit language accept. They are
    // listed so a future reader does not mistake them for base-8086 coverage.
    let bytes: &[&[u8]] = &[
        &[0x60],             // PUSHA
        &[0x61],             // POPA
        &[0x62, 0x00],       // BOUND
        &[0x63, 0x00],       // ARPL
        &[0x68, 0x11, 0x22], // PUSH imm16
        &[0x69, 0xc0, 0x11, 0x22],
        &[0x6a, 0x11], // PUSH imm8
        &[0x6b, 0xc0, 0x11],
        &[0x6c], // INSB
        &[0x6d],
        &[0x6e],
        &[0x6f],
        &[0xc0, 0xc0, 0x11], // ROL imm8
        &[0xc1, 0xc0, 0x11],
        &[0xc8, 0x00, 0x00, 0x00], // ENTER
        &[0xc9],                   // LEAVE
        &[0x66, 0xb8, 0x11, 0x22, 0x33, 0x44],
        &[0x67, 0x8b, 0x07],
    ];
    for bytes in bytes {
        assert!(!decode(bytes).is_invalid(), "{bytes:02x?}");
    }
}

#[test]
fn primary_binary_forms_cover_all_modrm_bytes_and_segment_overrides() {
    // ia.sinc rm8/rm16 + Reg8/Reg16 and Mem16: exercise the operand
    // encoding product independently of the representative text fixtures.
    let mut opcodes = Vec::new();
    for base in [0x00u8, 0x08, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38] {
        opcodes.extend(base..=base + 3);
    }
    opcodes.extend(0x84..=0x8b); // TEST, XCHG, MOV
    let mut checked = 0;
    for opcode in opcodes {
        for modrm in 0..=255u8 {
            let mode = modrm >> 6;
            let rm = modrm & 7;
            for segment in [
                None,
                Some((0x26, Register::ES)),
                Some((0x2e, Register::CS)),
                Some((0x36, Register::SS)),
                Some((0x3e, Register::DS)),
            ] {
                let mut bytes = Vec::new();
                if let Some((prefix, _)) = segment {
                    bytes.push(prefix);
                }
                bytes.extend([opcode, modrm]);
                match mode {
                    0 if rm == 6 => bytes.extend([0x34, 0x12]),
                    1 => bytes.push(0xff),
                    2 => bytes.extend([0xff, 0xff]),
                    _ => {}
                }
                let instruction = decode(&bytes);
                assert!(!instruction.is_invalid(), "{bytes:02x?}");
                assert_eq!(instruction.len(), bytes.len(), "{bytes:02x?}");
                assert_eq!(instruction.op_count(), 2);
                assert!(!text(&instruction).is_empty());
                if mode == 3 {
                    assert_eq!(instruction.op0_kind(), OpKind::Register);
                    assert_eq!(instruction.op1_kind(), OpKind::Register);
                } else {
                    assert!((0..2).any(|i| instruction.op_kind(i) == OpKind::Memory));
                    let default = if matches!(rm, 2 | 3) || (rm == 6 && mode != 0) {
                        Register::SS
                    } else {
                        Register::DS
                    };
                    assert_eq!(
                        instruction.memory_segment(),
                        segment.map_or(default, |(_, r)| r)
                    );
                    assert_eq!(instruction.memory_index_scale(), 1);
                    match mode {
                        0 if rm == 6 => {
                            assert_eq!(instruction.memory_base(), Register::None);
                            assert_eq!(instruction.memory_displacement64(), 0x1234);
                        }
                        1 | 2 => assert_eq!(instruction.memory_displacement64(), 0xffff),
                        _ => assert_eq!(instruction.memory_displacement64(), 0),
                    }
                }
                checked += 1;
            }
        }
    }
    assert_eq!(checked, 40 * 256 * 5);
}

#[test]
fn mov_cs_fallback_preserves_continuous_decoder_position() {
    for prefix in [None, Some(0x2e), Some(0x26)] {
        for encoding in [
            &[0x8e, 0xc8][..],
            &[0x8e, 0x0e, 0x34, 0x12],
            &[0x8e, 0x4e, 0x80],
            &[0x8e, 0x8e, 0x34, 0x12],
        ] {
            let mut bytes = Vec::new();
            bytes.extend(prefix);
            bytes.extend(encoding);
            let first_len = bytes.len();
            bytes.extend([0x90, 0xc3]);
            let mut decoder = InstructionDecoder::new(InstructionSet::X86_16, &bytes, IP);
            let first = decoder.decode();
            assert_eq!(first.len(), first_len, "{bytes:02x?}");
            if let DecodedInstruction::X86_16(i) = first {
                assert_eq!(i.op0_register(), Register::CS);
                assert_eq!(i.next_ip(), IP + first_len as u64);
            } else {
                panic!("wrong instruction set");
            }
            for (offset, mnemonic) in [(0, Mnemonic::Nop), (1, Mnemonic::Ret)] {
                let next = decoder.decode();
                assert_eq!(next.len(), 1);
                if let DecodedInstruction::X86_16(i) = next {
                    assert_eq!(i.ip(), IP + first_len as u64 + offset);
                    assert_eq!(i.mnemonic(), mnemonic, "{bytes:02x?}");
                } else {
                    panic!("wrong instruction set");
                }
            }
        }
    }
}

#[test]
fn ghidra_pop_cs_remains_a_documented_decoder_gap() {
    // ia.sinc has no single-byte pattern for 0x0F: the byte starts two-byte
    // instruction forms instead. A bare 0x0F therefore stays invalid in both
    // Ghidra and iced, and the matrix records it rather than inventing a form.
    assert!(decode(&[0x0f]).is_invalid());
    assert_eq!(decode(&[0x0f]).code(), Code::INVALID);
    // With a second byte it is the two-byte escape, not POP CS.
    assert!(!decode(&[0x0f, 0x0b]).is_invalid());
}

#[test]
fn dos_interrupt_classification_is_prefix_independent() {
    // The classification uses the decoded instruction, so a segment or other
    // legacy prefix before INT 21h cannot turn a returning DOS service into a
    // trap. INT 20h, INT3, INT1 and INTO keep their own classes.
    for bytes in [
        &[0xcd, 0x21][..],
        &[0x2e, 0xcd, 0x21][..],
        &[0x26, 0xcd, 0x21][..],
        &[0x36, 0xcd, 0x21][..],
        &[0x3e, 0xcd, 0x21][..],
    ] {
        let instruction = decode(bytes);
        assert!(crate::x86_16::is_dos_service_interrupt(&instruction));
        assert_eq!(instruction.flow_control(), FlowControl::Interrupt);
    }
    for bytes in [&[0xcd, 0x20][..], &[0xcc][..], &[0xf1][..], &[0xce][..]] {
        assert!(!crate::x86_16::is_dos_service_interrupt(&decode(bytes)));
    }
}
