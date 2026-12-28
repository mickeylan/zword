//! Semantics of the 68000-family lift, checked by evaluating the lifted
//! effects on concrete state: hand-written cases for each instruction
//! family, and `tests/fixtures/m68k/semantics.txt`, the results of the same
//! instructions on a 68040 model (qemu-m68k user mode; see
//! `tests/fixtures/m68k/README.md`).

use std::collections::HashMap;

use super::*;
use crate::ir::ControlTarget;

const CODE: u64 = 0x1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flow {
    Next,
    Jump(u64),
    Call(u64),
    Return(u64),
}

/// Concrete register and memory state. Every effect of one instruction
/// reads the state before the instruction; the writes land afterwards.
#[derive(Default, Clone)]
struct Machine {
    registers: HashMap<String, u64>,
    memory: HashMap<u64, u8>,
}

fn mask(bits: u16) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1 << bits) - 1
    }
}

fn signed(value: u64, bits: u16) -> i64 {
    let shift = 64 - u32::from(bits);
    ((value << shift) as i64) >> shift
}

fn bits_of(value: &Value) -> u16 {
    match value {
        Value::Read { location } => match location.as_ref() {
            Location::Register { slice } => u16::from(slice.bits),
            Location::Memory { bits, .. } => *bits,
            Location::SegmentBase { .. } => 16,
        },
        Value::Constant { bits, .. }
        | Value::Address { bits, .. }
        | Value::Extend { bits, .. }
        | Value::ByteSwap { bits, .. }
        | Value::Binary { bits, .. }
        | Value::Select { bits, .. } => *bits,
        Value::MipsDivide { .. } => 32,
        other => panic!("value form the 68000 lift does not use: {other:?}"),
    }
}

impl Machine {
    fn get(&self, root: &str) -> u32 {
        self.registers.get(root).copied().unwrap_or(0) as u32
    }

    fn set(&mut self, root: &str, value: u32) {
        self.registers.insert(root.to_owned(), u64::from(value));
    }

    fn ccr(&self) -> u8 {
        (0..5).fold(0, |ccr, bit| ccr | (self.get(CCR[bit]) as u8 & 1) << bit)
    }

    fn set_ccr(&mut self, ccr: u8) {
        for (bit, root) in CCR.iter().enumerate() {
            self.set(root, u32::from(ccr >> bit & 1));
        }
    }

    /// A big-endian long at `address`.
    fn long(&self, address: u64) -> u32 {
        (0..4).fold(0, |value, offset| {
            value << 8 | u32::from(self.memory.get(&(address + offset)).copied().unwrap_or(0))
        })
    }

    fn set_long(&mut self, address: u64, value: u32) {
        for (offset, byte) in value.to_be_bytes().into_iter().enumerate() {
            self.memory.insert(address + offset as u64, byte);
        }
    }

    fn slice(&self, slice: &RegisterSlice) -> u64 {
        (self
            .registers
            .get(slice.root.as_str())
            .copied()
            .unwrap_or(0)
            >> slice.low_bit)
            & mask(u16::from(slice.bits))
    }

    fn address(&self, address: &EffectiveAddress) -> u64 {
        if let Some(absolute) = address.absolute {
            let mut total = absolute;
            if let Some(index) = &address.index {
                total = total.wrapping_add(self.index(address, index));
            }
            return total.wrapping_add(address.displacement as u64) & 0xffff_ffff;
        }
        let mut total = address.displacement as u64;
        if let Some(base) = &address.base {
            total = total.wrapping_add(self.slice(base));
        }
        if let Some(index) = &address.index {
            total = total.wrapping_add(self.index(address, index));
        }
        total & 0xffff_ffff
    }

    fn index(&self, address: &EffectiveAddress, index: &RegisterSlice) -> u64 {
        let value = self.slice(index);
        let value = if address.index_signed {
            signed(value, u16::from(index.bits)) as u64
        } else {
            value
        };
        value.wrapping_mul(u64::from(address.scale))
    }

    fn value(&self, value: &Value) -> u64 {
        match value {
            Value::Read { location } => match location.as_ref() {
                Location::Register { slice } => self.slice(slice),
                // IR memory is little-endian.
                Location::Memory { address, bits } => {
                    let start = self.address(address);
                    (0..u64::from(*bits / 8)).fold(0, |value, offset| {
                        let byte = self.memory.get(&(start + offset)).copied().unwrap_or(0);
                        value | u64::from(byte) << (8 * offset)
                    })
                }
                Location::SegmentBase { .. } => 0,
            },
            Value::Constant { value, bits } => value & mask(*bits),
            Value::Address { address, bits } => self.address(address) & mask(*bits),
            Value::Extend {
                value,
                bits,
                signed: sign,
            } => {
                let from = bits_of(value);
                let inner = self.value(value);
                if *sign {
                    signed(inner, from) as u64 & mask(*bits)
                } else {
                    inner & mask(*bits)
                }
            }
            Value::ByteSwap {
                value,
                bits,
                lane_bits,
            } => {
                assert_eq!(bits, lane_bits);
                let inner = self.value(value);
                (0..u64::from(*bits / 8)).fold(0, |swapped, byte| {
                    swapped << 8 | (inner >> (8 * byte) & 0xff)
                })
            }
            Value::Binary {
                op,
                left,
                right,
                bits,
            } => {
                assert_eq!(bits_of(left), *bits, "{value:?}");
                assert_eq!(bits_of(right), *bits, "{value:?}");
                let (l, r) = (self.value(left), self.value(right));
                let width = u64::from(*bits);
                let result = match op {
                    BinaryOp::Add => l.wrapping_add(r),
                    BinaryOp::Subtract => l.wrapping_sub(r),
                    BinaryOp::Multiply => l.wrapping_mul(r),
                    BinaryOp::Xor => l ^ r,
                    BinaryOp::And => l & r,
                    BinaryOp::Or => l | r,
                    BinaryOp::ShiftLeft => {
                        if r >= width {
                            0
                        } else {
                            l << r
                        }
                    }
                    BinaryOp::ShiftRight => {
                        if r >= width {
                            0
                        } else {
                            l >> r
                        }
                    }
                    BinaryOp::ShiftArithmeticRight => (signed(l, *bits) >> r.min(width - 1)) as u64,
                    BinaryOp::RotateLeft | BinaryOp::RotateRight => {
                        assert!(r < width, "rotate count is kept below the width");
                        if r == 0 {
                            l
                        } else if *op == BinaryOp::RotateLeft {
                            l << r | l >> (width - r)
                        } else {
                            l >> r | l << (width - r)
                        }
                    }
                    other => panic!("operator the 68000 lift does not use: {other:?}"),
                };
                result & mask(*bits)
            }
            Value::Select {
                condition,
                when_true,
                when_false,
                bits,
            } => {
                let SelectCondition::Compare {
                    predicate,
                    operands,
                } = condition
                else {
                    panic!("condition form the 68000 lift does not use");
                };
                assert_eq!(bits_of(when_true), *bits);
                assert_eq!(bits_of(when_false), *bits);
                if self.compare(*predicate, &operands[0], &operands[1]) {
                    self.value(when_true)
                } else {
                    self.value(when_false)
                }
            }
            Value::MipsDivide {
                left,
                right,
                signed: sign,
                remainder,
            } => {
                let (l, r) = (self.value(left) as u32, self.value(right) as u32);
                assert_ne!(r, 0);
                let result = match (*sign, *remainder) {
                    (false, false) => l / r,
                    (false, true) => l % r,
                    (true, false) => (l as i32).wrapping_div(r as i32) as u32,
                    (true, true) => (l as i32).wrapping_rem(r as i32) as u32,
                };
                u64::from(result)
            }
            other => panic!("value form the 68000 lift does not use: {other:?}"),
        }
    }

    fn compare(&self, predicate: MipsPredicate, left: &Value, right: &Value) -> bool {
        let bits = bits_of(left);
        assert_eq!(bits, 32, "comparisons are made at 32 bits");
        assert_eq!(bits_of(right), 32);
        let (l, r) = (self.value(left), self.value(right));
        let (sl, sr) = (signed(l, bits), signed(r, bits));
        match predicate {
            MipsPredicate::Eq => l == r,
            MipsPredicate::Ne => l != r,
            MipsPredicate::Lt => sl < sr,
            MipsPredicate::Ge => sl >= sr,
            MipsPredicate::Le => sl <= sr,
            MipsPredicate::Gt => sl > sr,
            MipsPredicate::Ltu => l < r,
            MipsPredicate::Geu => l >= r,
        }
    }

    /// Run one instruction's effects. `Err` names an effect with no
    /// concrete meaning (an opaque one).
    fn step(&mut self, instruction: &InstructionIr) -> Result<Flow, String> {
        let before = self.clone();
        let mut flow = Flow::Next;
        let mut written = Vec::new();
        for effect in &instruction.effects {
            match effect {
                Effect::Nop => {}
                Effect::Write {
                    destination, value, ..
                } => {
                    let new = before.value(value);
                    match destination {
                        Location::Register { slice } => {
                            assert_eq!(bits_of(value), u16::from(slice.bits), "{effect:?}");
                            assert!(
                                !written.contains(&slice.root),
                                "{} written twice by one instruction",
                                slice.root.as_str()
                            );
                            written.push(slice.root.clone());
                            let old = self
                                .registers
                                .get(slice.root.as_str())
                                .copied()
                                .unwrap_or(0);
                            let field = mask(u16::from(slice.bits)) << slice.low_bit;
                            self.registers.insert(
                                slice.root.as_str().to_owned(),
                                old & !field | (new << slice.low_bit) & field,
                            );
                        }
                        Location::Memory { address, bits } => {
                            assert_eq!(bits_of(value), *bits, "{effect:?}");
                            let start = before.address(address);
                            for offset in 0..u64::from(*bits / 8) {
                                self.memory
                                    .insert(start + offset, (new >> (8 * offset)) as u8);
                            }
                        }
                        Location::SegmentBase { .. } => panic!("segment base store"),
                    }
                }
                Effect::StoreWords32 { address, values } => {
                    let start = before.address(address);
                    for (index, value) in values.iter().enumerate() {
                        assert_eq!(bits_of(value), 32);
                        let word = before.value(value);
                        for offset in 0..4 {
                            self.memory.insert(
                                start + 4 * index as u64 + offset,
                                (word >> (8 * offset)) as u8,
                            );
                        }
                    }
                }
                Effect::Branch {
                    target,
                    condition: None,
                } => {
                    flow = Flow::Jump(match target {
                        ControlTarget::Direct { address } => *address,
                        ControlTarget::Indirect { value } => before.value(value),
                    });
                }
                Effect::RiscvBranch {
                    target,
                    predicate,
                    left,
                    right,
                } => {
                    if before.compare(*predicate, left, right) {
                        flow = Flow::Jump(*target);
                    }
                }
                Effect::Call { target } => {
                    flow = Flow::Call(match target {
                        ControlTarget::Direct { address } => *address,
                        ControlTarget::Indirect { value } => before.value(value),
                    });
                }
                Effect::RegisterReturn { target } => flow = Flow::Return(before.value(target)),
                Effect::Opaque { reason } | Effect::BoundedOpaque { reason, .. } => {
                    return Err(reason.clone());
                }
                other => panic!("effect form the 68000 lift does not use: {other:?}"),
            }
        }
        Ok(flow)
    }
}

/// The lift of `code` as one block at [`CODE`].
fn lift(code: &[u8], cpu: Cpu) -> Vec<InstructionIr> {
    let mut instructions = Vec::new();
    let mut offset = 0;
    while offset < code.len() {
        let address = CODE + offset as u64;
        let decoded = crate::m68k::decode(address, &code[offset..], cpu)
            .unwrap_or_else(|| panic!("undecodable at {offset}: {code:02x?}"));
        let size = usize::from(decoded.len);
        instructions.push(InstructionRecord {
            address,
            size: size as u32,
            bytes: crate::analysis::RecordBytes::new(&code[offset..offset + size]),
            text: decoded.to_string(),
            flow: "next".into(),
            successors: smallvec::SmallVec::new(),
            thumb_it: None,
            jump_table: None,
            go_call: None,
            pe_import: None,
            xbe_kernel_import: None,
        });
        offset += size;
    }
    let block = Block {
        start: CODE,
        instructions,
        successors: smallvec::SmallVec::new(),
    };
    lift_block(&block, cpu, None)
}

fn hex(text: &str) -> Vec<u8> {
    let text: String = text.split_whitespace().collect();
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// Run `code` from its first byte until control reaches its end.
fn run(machine: &mut Machine, code: &str, cpu: Cpu) -> Result<Flow, String> {
    let code = hex(code);
    let lifted = lift(&code, cpu);
    let end = CODE + code.len() as u64;
    let mut pc = CODE;
    for _ in 0..200 {
        if pc == end {
            return Ok(Flow::Next);
        }
        let instruction = lifted
            .iter()
            .find(|instruction| instruction.address == pc)
            .unwrap_or_else(|| panic!("jump into the middle of an instruction: {pc:x}"));
        match machine.step(instruction)? {
            Flow::Next => pc += u64::from(instruction.size),
            Flow::Jump(target) if (CODE..=end).contains(&target) => pc = target,
            other => return Ok(other),
        }
    }
    panic!("snippet does not end");
}

fn machine(registers: &[(&str, u32)]) -> Machine {
    let mut machine = Machine::default();
    for (root, value) in registers {
        machine.set(root, *value);
    }
    machine
}

fn exact_from(mut machine: Machine, code: &str) -> Machine {
    let lifted = lift(&hex(code), Cpu::M68000);
    assert!(
        lifted
            .iter()
            .all(|instruction| instruction.status == LiftStatus::Exact),
        "{code}: {lifted:?}"
    );
    assert_eq!(
        run(&mut machine, code, Cpu::M68000),
        Ok(Flow::Next),
        "{code}"
    );
    machine
}

const X_FLAG: u8 = 0x10;
const N_FLAG: u8 = 8;
const Z_FLAG: u8 = 4;
const V_FLAG: u8 = 2;
const C_FLAG: u8 = 1;

#[test]
fn move_sets_n_and_z_clears_v_and_c_and_keeps_x() {
    // move.w d1,d0
    let mut start = machine(&[("m68k_d0", 0x1234_5678), ("m68k_d1", 0xffff_8000)]);
    start.set_ccr(X_FLAG | V_FLAG | C_FLAG | Z_FLAG);
    let after = exact_from(start, "3001");
    assert_eq!(after.get("m68k_d0"), 0x1234_8000, "the upper word is kept");
    assert_eq!(after.ccr(), X_FLAG | N_FLAG);
    // move.b #0,d0 ; moveq #-1,d1
    let after = exact_from(machine(&[("m68k_d0", 0x1234_5678)]), "103c0000 72ff");
    assert_eq!(after.get("m68k_d0"), 0x1234_5600);
    assert_eq!(after.get("m68k_d1"), 0xffff_ffff);
    assert_eq!(after.ccr(), N_FLAG);
}

#[test]
fn address_register_operations_extend_words_and_leave_the_flags() {
    // movea.w d0,a0 ; adda.w d1,a1 ; suba.w #1,a2 ; addq.w #1,a3 ; lea (4,a0),a4
    let mut start = machine(&[
        ("m68k_d0", 0x0000_8000),
        ("m68k_d1", 0x0000_ffff),
        ("m68k_a1", 0x0001_0000),
        ("m68k_a2", 0x0001_0000),
        ("m68k_a3", 0x0000_ffff),
    ]);
    start.set_ccr(0x1f);
    let after = exact_from(start, "3040 d2c1 94fc0001 524b 49e80004");
    assert_eq!(after.get("m68k_a0"), 0xffff_8000);
    assert_eq!(after.get("m68k_a1"), 0x0000_ffff);
    assert_eq!(after.get("m68k_a2"), 0x0000_ffff);
    assert_eq!(
        after.get("m68k_a3"),
        0x0001_0000,
        "addq.w adds to all 32 bits"
    );
    assert_eq!(after.get("m68k_a4"), 0xffff_8004);
    assert_eq!(after.ccr(), 0x1f);
    // cmpa.w d0,a0 compares the sign-extended word with all of a0.
    let start = machine(&[("m68k_d0", 0x8000), ("m68k_a0", 0xffff_8000)]);
    assert_eq!(exact_from(start, "b0c0").ccr(), Z_FLAG);
}

#[test]
fn memory_is_big_endian() {
    // move.l #$11223344,(a0) ; move.w (a0),d0 ; move.b (1,a0),d1
    let after = exact_from(
        machine(&[("m68k_a0", 0x2000)]),
        "20bc11223344 3010 12280001",
    );
    assert_eq!(
        [0x2000, 0x2001, 0x2002, 0x2003].map(|address| after.memory[&address]),
        [0x11, 0x22, 0x33, 0x44]
    );
    assert_eq!(after.get("m68k_d0"), 0x1122);
    assert_eq!(after.get("m68k_d1"), 0x22);
}

#[test]
fn predecrement_and_postincrement_apply_in_operand_order() {
    // move.l (a0)+,(a0)+ copies the first long over the second.
    let mut start = machine(&[("m68k_a0", 0x2000)]);
    start.set_long(0x2000, 0xaabb_ccdd);
    let after = exact_from(start, "20d8");
    assert_eq!(after.long(0x2004), 0xaabb_ccdd);
    assert_eq!(after.get("m68k_a0"), 0x2008);
    // move.w -(a0),-(a0)
    let mut start = machine(&[("m68k_a0", 0x2008)]);
    start.set_long(0x2004, 0x0000_1234);
    let after = exact_from(start, "3120");
    assert_eq!(after.long(0x2004), 0x1234_1234);
    assert_eq!(after.get("m68k_a0"), 0x2004);
    // A byte through the stack pointer moves it by two:
    // move.b d0,-(sp) ; move.b (sp)+,d1
    let after = exact_from(machine(&[("m68k_sp", 0x3000), ("m68k_d0", 0x5a)]), "1f00");
    assert_eq!(after.get("m68k_sp"), 0x2ffe);
    assert_eq!(after.memory[&0x2ffe], 0x5a);
    let after = exact_from(after, "121f");
    assert_eq!(after.get("m68k_sp"), 0x3000);
    assert_eq!(after.get("m68k_d1"), 0x5a);
    // ... and by one through any other address register: move.b d0,-(a1)
    let after = exact_from(machine(&[("m68k_a1", 0x3000)]), "1300");
    assert_eq!(after.get("m68k_a1"), 0x2fff);
    // movea.l (a0)+,a0 keeps the loaded value.
    let mut start = machine(&[("m68k_a0", 0x2000)]);
    start.set_long(0x2000, 0x0004_0000);
    assert_eq!(exact_from(start, "2058").get("m68k_a0"), 0x0004_0000);
}

#[test]
fn effective_addresses() {
    // lea (-2,a0,d1.w),a1 with a negative word index; lea ($10,pc),a2;
    // lea ($1234).w,a3 ; lea ($ffff8000).w sign-extends.
    let start = machine(&[("m68k_a0", 0x2000), ("m68k_d1", 0x1234_fffe)]);
    let after = exact_from(start, "43f010fe 45fa0010 47f81234 49f88000");
    assert_eq!(after.get("m68k_a1"), 0x2000 - 2 - 2);
    assert_eq!(after.get("m68k_a2"), CODE as u32 + 4 + 2 + 0x10);
    assert_eq!(after.get("m68k_a3"), 0x1234);
    assert_eq!(after.get("m68k_a4"), 0xffff_8000);
    // A long index: lea (0,a0,d1.l),a1
    let start = machine(&[("m68k_a0", 0x2000), ("m68k_d1", 0x0001_0000)]);
    assert_eq!(exact_from(start, "43f01800").get("m68k_a1"), 0x0001_2000);
    // pea (8,a0): the address, pushed.
    let after = exact_from(
        machine(&[("m68k_a0", 0x2000), ("m68k_sp", 0x3000)]),
        "48680008",
    );
    assert_eq!(after.get("m68k_sp"), 0x2ffc);
    assert_eq!(after.long(0x2ffc), 0x2008);
    // pea (4,sp) pushes the address formed before the push.
    let after = exact_from(machine(&[("m68k_sp", 0x3000)]), "486f0004");
    assert_eq!(after.long(0x2ffc), 0x3004);
}

#[test]
fn link_unlk_and_movem() {
    // link a6,#-8 ; movem.l d2-d3/a2,-(sp) ; movem.l (sp)+,d2-d3/a2 ; unlk a6
    let start = machine(&[
        ("m68k_sp", 0x3000),
        ("m68k_a6", 0xaaaa_0000),
        ("m68k_d2", 2),
        ("m68k_d3", 3),
        ("m68k_a2", 0xa2),
    ]);
    let after = exact_from(start.clone(), "4e56fff8");
    assert_eq!(after.long(0x2ffc), 0xaaaa_0000);
    assert_eq!(after.get("m68k_a6"), 0x2ffc);
    assert_eq!(after.get("m68k_sp"), 0x2ff4);
    let after = exact_from(after, "48e73020");
    assert_eq!(after.get("m68k_sp"), 0x2fe8);
    // The lowest address holds the first register of the list.
    assert_eq!(
        [after.long(0x2fe8), after.long(0x2fec), after.long(0x2ff0)],
        [2, 3, 0xa2]
    );
    let mut cleared = after;
    for root in ["m68k_d2", "m68k_d3", "m68k_a2"] {
        cleared.set(root, 0);
    }
    let after = exact_from(cleared, "4cdf040c 4e5e");
    assert_eq!(after.get("m68k_d2"), 2);
    assert_eq!(after.get("m68k_d3"), 3);
    assert_eq!(after.get("m68k_a2"), 0xa2);
    assert_eq!(after.get("m68k_a6"), 0xaaaa_0000);
    assert_eq!(after.get("m68k_sp"), 0x3000);
    // movem.w d0-d1,(a0): two words in order; an odd count is not modelled.
    let start = machine(&[
        ("m68k_a0", 0x2000),
        ("m68k_d0", 0x1111_abcd),
        ("m68k_d1", 0x1234),
    ]);
    assert_eq!(exact_from(start, "48900003").long(0x2000), 0xabcd_1234);
    let lifted = lift(&hex("48900007"), Cpu::M68000);
    assert!(matches!(
        lifted[0].effects[..],
        [Effect::BoundedOpaque { memory: true, .. }]
    ));
    // movem.w (a0),d0/a1 sign-extends each word into the whole register.
    let mut start = machine(&[("m68k_a0", 0x2000), ("m68k_d0", 0x1111_1111)]);
    start.set_long(0x2000, 0x8001_fffe);
    let after = exact_from(start, "4c900201");
    assert_eq!(after.get("m68k_d0"), 0xffff_8001);
    assert_eq!(after.get("m68k_a1"), 0xffff_fffe);
}

#[test]
fn movem_of_the_predecremented_register_differs_by_processor() {
    // movem.l a0,-(a0)
    for (cpu, stored) in [(Cpu::M68000, 0x2008), (Cpu::M68020, 0x2004)] {
        let mut state = machine(&[("m68k_a0", 0x2008)]);
        assert_eq!(run(&mut state, "48e00080", cpu), Ok(Flow::Next));
        assert_eq!(state.long(0x2004), stored);
        assert_eq!(state.get("m68k_a0"), 0x2004);
    }
}

#[test]
fn calls_returns_and_jumps() {
    // bsr.w and jsr are calls with no assumed convention: partial.
    for (code, target) in [
        ("61000010", CODE + 2 + 0x10),
        ("4eb900012344", 0x12344),
        ("4e90", 0x4000),
        ("4ea80008", 0x4008),
    ] {
        let lifted = lift(&hex(code), Cpu::M68000);
        assert_eq!(lifted[0].status, LiftStatus::Partial, "{code}");
        assert!(matches!(lifted[0].effects[..], [Effect::Call { .. }]));
        let mut state = machine(&[("m68k_a0", 0x4000)]);
        assert_eq!(run(&mut state, code, Cpu::M68000), Ok(Flow::Call(target)));
    }
    // rts pops the return address.
    let mut state = machine(&[("m68k_sp", 0x3000)]);
    state.set_long(0x3000, 0x0001_2346);
    assert_eq!(
        run(&mut state, "4e75", Cpu::M68000),
        Ok(Flow::Return(0x12346))
    );
    assert_eq!(state.get("m68k_sp"), 0x3004);
    // rtr pops the condition codes, then the return address.
    let mut state = machine(&[("m68k_sp", 0x3000)]);
    state.set_long(0x3000, 0xff15_0001);
    state.set_long(0x3004, 0x2346_0000);
    assert_eq!(
        run(&mut state, "4e77", Cpu::M68000),
        Ok(Flow::Return(0x12346))
    );
    assert_eq!(state.ccr(), 0x15);
    assert_eq!(state.get("m68k_sp"), 0x3006);
    // jmp (a0) and jmp (4,pc,d0.w) go where the operand's address is.
    let mut state = machine(&[("m68k_a0", 0x4000), ("m68k_d0", 6)]);
    assert_eq!(run(&mut state, "4ed0", Cpu::M68000), Ok(Flow::Jump(0x4000)));
    assert_eq!(
        run(&mut state, "4efb0004", Cpu::M68000),
        Ok(Flow::Jump(CODE + 2 + 4 + 6))
    );
    // bra.s
    assert_eq!(
        run(&mut state, "607e", Cpu::M68000),
        Ok(Flow::Jump(CODE + 0x80))
    );
}

#[test]
fn a_condition_after_a_comparison_reads_the_compared_values() {
    // cmp.w d1,d0 ; bgt.s: the branch compares the two words, signed.
    let lifted = lift(&hex("b041 6e10"), Cpu::M68000);
    let Effect::RiscvBranch {
        predicate,
        left,
        right,
        ..
    } = &lifted[1].effects[0]
    else {
        panic!("{:?}", lifted[1]);
    };
    assert_eq!(*predicate, MipsPredicate::Gt);
    let text = format!("{left:?} {right:?}");
    assert!(
        text.contains("m68k_d0") && text.contains("m68k_d1"),
        "{text}"
    );
    assert!(!text.contains("m68k_n"), "{text}");
    // A write to a compared register in between falls back to the flags:
    // cmp.w d1,d0 ; moveq #1,d1 would change the flags too, so use
    // cmp.w d1,d0 ; movea.l d2,a0 ; exg d1,d2 ; bgt.s
    let lifted = lift(&hex("b041 2042 c342 6e10"), Cpu::M68000);
    let text = format!("{:?}", lifted[3].effects);
    assert!(text.contains("m68k_n") && text.contains("m68k_v"), "{text}");
    // A comparison with memory is read from the flags as well.
    let lifted = lift(&hex("b050 6e10"), Cpu::M68000);
    let text = format!("{:?}", lifted[1].effects);
    assert!(text.contains("m68k_n"), "{text}");
}

#[test]
fn word_division_by_a_constant_is_partial() {
    // divu.w #10,d0 ; divs.w #-3,d1
    let lifted = lift(&hex("80fc000a 83fcfffd"), Cpu::M68000);
    assert!(
        lifted
            .iter()
            .all(|row| row.status == LiftStatus::Partial && defined_domain_partial(row)),
        "{lifted:?}"
    );
    let mut state = machine(&[("m68k_d0", 1234), ("m68k_d1", (-100_i32) as u32)]);
    state.set_ccr(0x1f);
    assert_eq!(
        run(&mut state, "80fc000a 83fcfffd", Cpu::M68000),
        Ok(Flow::Next)
    );
    assert_eq!(state.get("m68k_d0"), 4 << 16 | 123);
    // -100 / -3 = 33, remainder -1 (the sign of the dividend).
    assert_eq!(state.get("m68k_d1"), 0xffff_0021);
    assert_eq!(state.ccr(), X_FLAG);
}

#[test]
fn instructions_outside_the_model_are_named() {
    for (code, cpu, name, registers) in [
        // abcd d1,d0
        ("c101", Cpu::M68000, "abcd", vec!["m68k_d0"]),
        // movep.w (4,a0),d0
        ("01080004", Cpu::M68000, "movep", vec!["m68k_d0"]),
        // divu.w d1,d0: a divisor that may be zero
        ("80c1", Cpu::M68000, "divu", vec!["m68k_d0"]),
        // roxl.l d1,d0
        ("e3b0", Cpu::M68000, "roxl", vec!["m68k_d0"]),
        // chk.w d1,d0
        ("4181", Cpu::M68000, "chk", vec!["m68k_d0"]),
        // move.w sr,d0
        ("40c0", Cpu::M68000, "move", vec!["m68k_d0"]),
        // mulu.l d1,d0 ; bfextu d0{4:8},d1
        ("4c010000", Cpu::M68020, "mulu", vec!["m68k_d0"]),
        ("e9c01108", Cpu::M68020, "bfextu", vec!["m68k_d1"]),
        // nbcd -(a0)
        ("4820", Cpu::M68000, "nbcd", vec!["m68k_a0"]),
    ] {
        let lifted = lift(&hex(code), cpu);
        assert_eq!(lifted[0].status, LiftStatus::Opaque, "{name}");
        let [
            Effect::BoundedOpaque {
                reason,
                registers: written,
                ..
            },
        ] = &lifted[0].effects[..]
        else {
            panic!("{name}: {:?}", lifted[0].effects);
        };
        assert_eq!(reason, &format!("m68k {name} is not modelled"));
        for root in registers.iter().chain(&CCR) {
            assert!(
                written.iter().any(|name| name == root),
                "{name}: {written:?}"
            );
        }
        assert!(
            !written
                .iter()
                .any(|name| name == "m68k_d7" || name == "m68k_sp"),
            "{name}: {written:?}"
        );
    }
    // Exceptions and privileged control: everything is unknown afterwards.
    for (code, reason) in [
        (
            "4e41",
            "m68k trap: exception or privileged operation is not modelled",
        ),
        (
            "4e76",
            "m68k trapv: exception or privileged operation is not modelled",
        ),
        ("4e73", "m68k rte is not modelled"),
        (
            "4e722700",
            "m68k stop: exception or privileged operation is not modelled",
        ),
        (
            "4afc",
            "m68k illegal: exception or privileged operation is not modelled",
        ),
        (
            "a123",
            "m68k linea opcode: unimplemented-instruction exception",
        ),
        (
            "f123",
            "m68k linef opcode: unimplemented-instruction exception",
        ),
    ] {
        let lifted = lift(&hex(code), Cpu::M68000);
        assert_eq!(lifted[0].status, LiftStatus::Opaque);
        assert_eq!(
            lifted[0].effects,
            [Effect::Opaque {
                reason: reason.to_owned()
            }],
            "{code}"
        );
    }
}

#[test]
fn every_register_is_written_at_most_once_per_instruction() {
    // The evaluator asserts it; these are the instructions that write a
    // register an operand also adjusts.
    for code in [
        "2058",     // movea.l (a0)+,a0
        "d1d8",     // adda.l (a0)+,a0
        "4cd80100", // movem.l (a0)+,a0
        "4e50fff8", // link a0,#-8
        "4e58",     // unlk a0
        "2f0f",     // move.l sp,-(sp)
        "2e5f",     // movea.l (sp)+,sp
        "c188",     // exg d0,a0
        "5488",     // addq.l #2,a0
        "b108",     // cmpm.b (a0)+,(a0)+
        "d108",     // addx.b -(a0),-(a0)
    ] {
        let mut state = machine(&[("m68k_a0", 0x2008), ("m68k_sp", 0x3000)]);
        assert_eq!(run(&mut state, code, Cpu::M68000), Ok(Flow::Next), "{code}");
    }
    // asl.w (a0): V is set when the sign changes, C and X take the bit out.
    for (before, after, flags) in [
        (0x4000_0000, 0x8000_0000, N_FLAG | V_FLAG),
        (0xc000_0000, 0x8000_0000, N_FLAG | C_FLAG | X_FLAG),
        (0x8000_0000, 0x0000_0000, Z_FLAG | V_FLAG | C_FLAG | X_FLAG),
        (0x0001_0000, 0x0002_0000, 0),
    ] {
        let mut start = machine(&[("m68k_a0", 0x2000)]);
        start.set_long(0x2000, before);
        let done = exact_from(start, "e1d0");
        assert_eq!(
            (done.long(0x2000), done.ccr()),
            (after, flags),
            "{before:x}"
        );
    }
    // move.l sp,-(sp) stores the value before the decrement.
    let after = exact_from(machine(&[("m68k_sp", 0x3000)]), "2f0f");
    assert_eq!(after.long(0x2ffc), 0x3000);
}

/// The window the vectors' A0 and A1 point into.
const WINDOW: u64 = 0x2000;

fn mix(seed: u32, index: u32) -> u32 {
    let mut x = seed.wrapping_add(index.wrapping_mul(0x9e37_79b9));
    x ^= x >> 16;
    x = x.wrapping_mul(0x85eb_ca6b);
    x ^= x >> 13;
    x = x.wrapping_mul(0xc2b2_ae35);
    x ^ x >> 16
}

/// Every vector: the registers, condition codes and memory a real
/// processor model left must be what the lifted effects leave.
#[test]
fn lifted_effects_match_the_processor_vectors() {
    let vectors = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/m68k/semantics.txt"),
    )
    .unwrap();
    let mut checked = 0;
    let mut unmodelled = 0;
    let mut failures = Vec::new();
    for line in vectors.lines() {
        let (input, expected) = line.split_once(" > ").unwrap();
        let mut input = input.split(' ');
        let cpu = match input.next().unwrap() {
            "68000" => Cpu::M68000,
            _ => Cpu::M68020,
        };
        let code = input.next().unwrap();
        let number = |text: &str| u32::from_str_radix(text, 16).unwrap();
        let values: Vec<u32> = input.map(number).collect();
        let [d0, d1, d2, ccr, seed] = values[..] else {
            panic!("{line}");
        };
        let mut state = machine(&[
            ("m68k_d0", d0),
            ("m68k_d1", d1),
            ("m68k_d2", d2),
            ("m68k_a0", WINDOW as u32 + 16),
            ("m68k_a1", WINDOW as u32 + 32),
        ]);
        state.set_ccr(ccr as u8);
        for index in 0..12 {
            state.set_long(WINDOW + 4 * u64::from(index), mix(seed, index));
        }
        let lifted = lift(&hex(code), cpu);
        // The one family in the vectors the lift does not model: a rotate
        // through X by a register count (`roxl`/`roxr Dx,Dy`).
        if let [row] = &lifted[..]
            && let [Effect::BoundedOpaque { reason, .. }] = &row.effects[..]
        {
            // ... and a `movem.w` of an odd number of registers to memory.
            assert!(
                [
                    "m68k roxl is not modelled",
                    "m68k roxr is not modelled",
                    "m68k movem is not modelled"
                ]
                .contains(&reason.as_str()),
                "{line}: {reason}"
            );
            unmodelled += 1;
            continue;
        }
        assert!(
            lifted
                .iter()
                .all(|row| { row.status == LiftStatus::Exact || defined_domain_partial(row) }),
            "{line}: {lifted:?}"
        );
        assert_eq!(run(&mut state, code, cpu), Ok(Flow::Next), "{line}");
        let mut expected = expected.split(' ');
        let mut want: Vec<u32> = expected.by_ref().take(6).map(number).collect();
        let mut got = vec![
            state.get("m68k_d0"),
            state.get("m68k_d1"),
            state.get("m68k_d2"),
            u32::from(state.ccr()),
            state.get("m68k_a0").wrapping_sub(WINDOW as u32 + 16),
            state.get("m68k_a1").wrapping_sub(WINDOW as u32 + 32),
        ];
        let mut memory: Vec<u32> = (0..12).map(|index| mix(seed, index)).collect();
        for change in expected {
            let (index, value) = change.split_once(':').unwrap();
            memory[number(index) as usize] = number(value);
        }
        want.extend(memory);
        got.extend((0..12).map(|index| state.long(WINDOW + 4 * index)));
        if got != want {
            failures.push(format!("{line}\n   got {got:x?}\n  want {want:x?}"));
        }
        checked += 1;
    }
    assert!(
        failures.is_empty(),
        "{} of {checked} vectors differ:\n{}",
        failures.len(),
        failures[..failures.len().min(40)].join("\n")
    );
    assert_eq!((checked, unmodelled), (3734, 86));
}
