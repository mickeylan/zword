//! The jump table an indirect jump of a body reads, for the walk of `flow`.
//!
//! Only the sequences compilers emit for a `switch` are read: a bound
//! (`cmp index, n; ja default`), the table's address, a row scaled by its
//! size, and the jump, in one straight line before the jump. A register
//! loaded from a field or a global is a function's address, and the jump a
//! tail call. Anything else gives no answer, and the walk then gives up the
//! body: a missed target would hide what its code does with an argument.

use super::flow::{FIELD, general};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};

/// Rows of one table.
const ROWS: u64 = 1024;

/// Where a jump through a register or an indexed load goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Jump {
    Table(Table),
    /// Another function, whose address was loaded.
    Function,
}

/// The rows of a table: `rows` values of `size` bytes from `address` on.
/// Those of four bytes are signed and relative to `base`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Table {
    pub(super) address: u64,
    pub(super) base: u64,
    pub(super) size: u64,
    pub(super) rows: u64,
}

/// What the straight line knows of a register.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Value {
    /// The bounded index, times 1, 4 or 8.
    Index(u64),
    Address(u64),
    /// A row of four or eight bytes of the table at the address.
    Row(u64, u64),
    /// A row of four bytes of that table plus the base.
    Target(u64, u64),
    /// A whole word loaded from a field or a global.
    Word,
}

/// An operand of the bound: a register, or a load with one base register.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Operand {
    Register(usize),
    Memory(Register, Register, u64),
}

fn operand(ins: &Instruction, at: u32) -> Option<Operand> {
    match ins.op_kind(at) {
        OpKind::Register => Some(Operand::Register(general(ins.op_register(at))?)),
        OpKind::Memory if !ins.has_segment_prefix() => Some(Operand::Memory(
            ins.memory_base(),
            ins.memory_index(),
            ins.memory_displacement64(),
        )),
        _ => None,
    }
}

/// Where the jump at `jump` goes, from the instructions of `bytes` that
/// start at `start` and run straight to it.
pub(super) fn find(bytes: &[u8], start: u64, jump: u64) -> Option<Jump> {
    let mut decoder = Decoder::with_ip(64, bytes, start, DecoderOptions::NONE);
    let mut values = [None::<Value>; 16];
    let mut compared: Option<(Operand, u64)> = None;
    let mut bound: Option<(Operand, u64)> = None;
    let mut ins = Instruction::default();
    while decoder.can_decode() {
        decoder.decode_out(&mut ins);
        if ins.is_invalid() {
            return None;
        }
        let get = |values: &[Option<Value>; 16], reg: Register| values[general(reg)?];
        // The address of a row: its table, for rows of `size` bytes.
        let row = |values: &[Option<Value>; 16], size: u64| {
            let displacement = ins.memory_displacement64();
            let (base, index) = (ins.memory_base(), ins.memory_index());
            if ins.has_segment_prefix() {
                return None;
            }
            let scale = u64::from(ins.memory_index_scale());
            let address = |reg: Register| match get(values, reg) {
                Some(Value::Address(address)) => Some(address),
                None if reg == Register::None => Some(0),
                _ => None,
            };
            let indexed = |reg: Register, scale: u64| matches!(get(values, reg), Some(Value::Index(n)) if n * scale == size);
            if index != Register::None && indexed(index, scale) {
                Some(address(base)?.wrapping_add(displacement))
            } else if index != Register::None && scale == 1 && indexed(base, 1) {
                Some(address(index)?.wrapping_add(displacement))
            } else {
                None
            }
        };
        if ins.ip() == jump {
            if get(&values, ins.op0_register()) == Some(Value::Word) {
                return Some(Jump::Function);
            }
            let (_, rows) = bound?;
            let (address, base, size) = match ins.op0_kind() {
                OpKind::Register => match get(&values, ins.op0_register())? {
                    Value::Target(address, base) => (address, base, 4),
                    // An absolute row, loaded whole.
                    Value::Row(address, 8) => (address, 0, 8),
                    _ => return None,
                },
                OpKind::Memory => (row(&values, 8)?, 0, 8),
                _ => return None,
            };
            return (rows != 0 && rows <= ROWS).then_some(Jump::Table(Table {
                address,
                base,
                size,
                rows,
            }));
        }
        let (dst, src) = (ins.op0_register(), ins.op1_register());
        match ins.flow_control() {
            FlowControl::Next => {}
            FlowControl::ConditionalBranch => {
                let rows = compared.and_then(|(index, limit)| {
                    let rows = match ins.mnemonic() {
                        Mnemonic::Ja => limit.checked_add(1)?,
                        Mnemonic::Jae => limit,
                        _ => return None,
                    };
                    Some((index, rows))
                });
                if let Some((index, rows)) = rows {
                    bound = Some((index, rows));
                    for value in &mut values {
                        if matches!(value, Some(Value::Index(_))) {
                            *value = None;
                        }
                    }
                    if let Operand::Register(at) = index {
                        values[at] = Some(Value::Index(1));
                    }
                }
                continue;
            }
            // Nothing is known past a call or where the line starts again.
            _ => {
                values = [None; 16];
                (compared, bound) = (None, None);
                continue;
            }
        }
        let word = dst.is_gpr64() || dst.is_gpr32();
        let value = match ins.mnemonic() {
            Mnemonic::Cmp => {
                compared = immediate(&ins).and_then(|limit| Some((operand(&ins, 0)?, limit)));
                continue;
            }
            Mnemonic::Nop | Mnemonic::Endbr64 => continue,
            Mnemonic::Test => {
                compared = None;
                continue;
            }
            Mnemonic::Lea if dst.is_gpr64() => {
                if ins.is_ip_rel_memory_operand() {
                    Some(Value::Address(ins.ip_rel_memory_address()))
                } else if ins.memory_base() == Register::None && ins.memory_displacement64() == 0 {
                    match get(&values, ins.memory_index()) {
                        Some(Value::Index(1)) => {
                            Some(Value::Index(u64::from(ins.memory_index_scale())))
                        }
                        _ => None,
                    }
                } else {
                    None
                }
            }
            Mnemonic::Mov if word && src != Register::None => {
                get(&values, src).filter(|value| dst.is_gpr64() || *value == Value::Index(1))
            }
            Mnemonic::Mov if word && ins.op1_kind() == OpKind::Memory => {
                if bound.is_some_and(|(index, _)| Some(index) == operand(&ins, 1)) {
                    Some(Value::Index(1))
                } else {
                    let size = dst.size() as u64;
                    let row = row(&values, size).map(|table| Value::Row(table, size));
                    let field = ins.memory_index() == Register::None
                        && (ins.is_ip_rel_memory_operand()
                            || (ins.memory_displacement64() as i64).unsigned_abs() <= FIELD);
                    row.or((size == 8 && field).then_some(Value::Word))
                }
            }
            Mnemonic::Mov if word && ins.op1_kind() != OpKind::Memory => {
                Some(Value::Address(ins.immediate(1)))
            }
            Mnemonic::Movzx if word && src != Register::None => {
                get(&values, src).filter(|value| *value == Value::Index(1))
            }
            Mnemonic::Movsxd if dst.is_gpr64() && src != Register::None => {
                get(&values, src).filter(extended)
            }
            Mnemonic::Movsxd if dst.is_gpr64() => row(&values, 4).map(|table| Value::Row(table, 4)),
            Mnemonic::Cdqe => get(&values, Register::RAX).filter(extended),
            Mnemonic::Add if dst.is_gpr64() && src.is_gpr64() => {
                match (get(&values, dst), get(&values, src)) {
                    (Some(Value::Row(table, 4)), Some(Value::Address(base)))
                    | (Some(Value::Address(base)), Some(Value::Row(table, 4))) => {
                        Some(Value::Target(table, base))
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        // The bound is the comparison whose flags the branch reads.
        if !matches!(
            ins.mnemonic(),
            Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsxd | Mnemonic::Lea | Mnemonic::Cdqe
        ) {
            compared = None;
        }
        // A store may change the index.
        if ins.op0_kind() == OpKind::Memory {
            let reloaded = |bound: Option<(Operand, u64)>| {
                bound.filter(|(index, _)| matches!(index, Operand::Register(_)))
            };
            (compared, bound) = (reloaded(compared), reloaded(bound));
        }
        // A register the instruction names may change. One it writes
        // without naming it is never the index or a row of a switch.
        let written = if ins.mnemonic() == Mnemonic::Cdqe {
            Register::RAX
        } else {
            dst
        };
        if let Some(at) = general(written) {
            values[at] = value;
            // The bounded register no longer holds the index.
            if let Some((Operand::Register(index), _)) = compared
                && index == at
            {
                compared = None;
            }
        }
    }
    None
}

/// Whether a sign extension of 32 bits keeps what a value is.
fn extended(value: &Value) -> bool {
    matches!(value, Value::Index(1) | Value::Row(_, 4))
}

fn immediate(ins: &Instruction) -> Option<u64> {
    let bits = match ins.op1_kind() {
        OpKind::Immediate8 | OpKind::Immediate8to32 | OpKind::Immediate32 => 32,
        OpKind::Immediate8to64 | OpKind::Immediate32to64 => 64,
        _ => return None,
    };
    let value = ins.immediate(1);
    let value = if bits == 32 {
        u64::from(value as u32)
    } else {
        value
    };
    (value < ROWS).then_some(value)
}

impl Table {
    /// The target of each row, from the bytes of the table.
    pub(super) fn targets(self, bytes: &[u8]) -> impl Iterator<Item = u64> + '_ {
        bytes.chunks_exact(self.size as usize).map(move |row| {
            if let Ok(row) = <[u8; 4]>::try_from(row) {
                self.base
                    .wrapping_add_signed(i64::from(i32::from_le_bytes(row)))
            } else {
                u64::from_le_bytes(row.try_into().expect("eight bytes"))
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jump(parts: &[&[u8]]) -> Option<Jump> {
        let code = parts.concat();
        // The jump is the last instruction.
        let jump = 0x1000 + (code.len() - parts.last().unwrap().len()) as u64;
        find(&code, 0x1000, jump)
    }

    fn table(parts: &[&[u8]]) -> Option<Table> {
        match jump(parts)? {
            Jump::Table(table) => Some(table),
            Jump::Function => panic!("a tail call in {parts:x?}"),
        }
    }

    const BOUND: &[u8] = &[0x83, 0xff, 5, 0x77, 0x40]; // cmp edi,5; ja
    const JUMP: &[u8] = &[0xff, 0xe0]; // jmp rax

    #[test]
    fn the_sequences_of_a_switch_name_their_table() {
        // mov edi,edi; jmp [rdi*8+0x402000]
        let absolute = &[0xff, 0x24, 0xfd, 0, 0x20, 0x40, 0];
        assert_eq!(
            table(&[BOUND, &[0x89, 0xff], absolute]),
            Some(Table {
                address: 0x40_2000,
                base: 0,
                size: 8,
                rows: 6
            })
        );
        // mov rax,[rdi*8+0x402000]; jmp rax
        let load = &[0x48, 0x8b, 0x04, 0xfd, 0, 0x20, 0x40, 0];
        assert_eq!(
            table(&[BOUND, &[0x89, 0xff], load, JUMP]),
            Some(Table {
                address: 0x40_2000,
                base: 0,
                size: 8,
                rows: 6
            })
        );
        // Unoptimized: cmp dword [rbp-4],5; ja; mov eax,[rbp-4];
        // lea rdx,[rax*4]; lea rax,[rip+t]; mov eax,[rdx+rax]; cdqe;
        // lea rdx,[rip+t]; add rax,rdx; jmp rax
        let spilled: &[&[u8]] = &[
            &[0x83, 0x7d, 0xfc, 5, 0x77, 0x40],
            &[0x8b, 0x45, 0xfc],
            &[0x48, 0x8d, 0x14, 0x85, 0, 0, 0, 0],
            &[0x48, 0x8d, 0x05, 0xe8, 0x0f, 0, 0],
            &[0x8b, 0x04, 0x02, 0x48, 0x98],
            &[0x48, 0x8d, 0x15, 0xdc, 0x0f, 0, 0],
            &[0x48, 0x01, 0xd0],
            JUMP,
        ];
        assert_eq!(
            table(spilled),
            Some(Table {
                address: 0x2000,
                base: 0x2000,
                size: 4,
                rows: 6
            })
        );
        // A store in between may have changed the index.
        let mut stored = spilled.to_vec();
        stored.insert(1, &[0x89, 0x45, 0xfc]);
        assert_eq!(table(&stored), None);
        // Windows: lea rdx,[image]; mov ecx,[rdx+rdi*4+0x3000];
        // add rcx,rdx; jmp rcx
        assert_eq!(
            table(&[
                BOUND,
                &[0x89, 0xff, 0x48, 0x8d, 0x15, 0xf2, 0xef, 0xff, 0xff],
                &[0x8b, 0x8c, 0xba, 0, 0x30, 0, 0, 0x48, 0x01, 0xd1],
                &[0xff, 0xe1],
            ]),
            Some(Table {
                address: 0x3000,
                base: 0,
                size: 4,
                rows: 6
            })
        );
    }

    #[test]
    fn no_table_without_its_bound_or_after_a_change_of_the_index() {
        let absolute = &[0xff, 0x24, 0xfd, 0, 0x20, 0x40, 0];
        let extend: &[u8] = &[0x89, 0xff];
        for parts in [
            &[extend, absolute][..],
            &[BOUND, &[0xff, 0xc7], absolute],         // inc edi
            &[BOUND, &[0xe8, 0, 0, 0, 0], absolute],   // call
            &[&[0x83, 0xff, 5, 0x76, 0x40], absolute], // jbe
            &[&[0x83, 0xfe, 5, 0x77, 0x40], absolute], // cmp esi
            &[&[0x39, 0xf7, 0x77, 0x40], absolute],    // cmp edi,esi
            &[&[0x81, 0xff, 0, 0, 1, 0, 0x77, 0x40], absolute], // 65536 rows
            &[BOUND, &[0xff, 0x24, 0xbd, 0, 0x20, 0x40, 0]], // a scale of 4
            &[BOUND, JUMP],
        ] {
            assert_eq!(table(parts), None, "{parts:x?}");
        }
    }

    #[test]
    fn a_loaded_function_pointer_makes_the_jump_a_tail_call() {
        // mov rax,[rbx+0x18]; test rax,rax; je; mov rdi,rbp; jmp rax
        let load: &[u8] = &[0x48, 0x8b, 0x43, 0x18, 0x48, 0x85, 0xc0, 0x74, 0x10];
        assert_eq!(
            jump(&[load, &[0x48, 0x89, 0xef], JUMP]),
            Some(Jump::Function)
        );
        // mov rax,[rip+0x100]; jmp rax
        assert_eq!(
            jump(&[&[0x48, 0x8b, 0x05, 0, 1, 0, 0], JUMP]),
            Some(Jump::Function)
        );
        // After a call, an index, or a table's address in the operand the
        // register may hold anything.
        for parts in [
            &[load, &[0xe8, 0, 0, 0, 0], JUMP][..],
            &[&[0x48, 0x8b, 0x04, 0xcb], JUMP], // mov rax,[rbx+rcx*8]
            &[&[0x48, 0x8b, 0x80, 0, 0x20, 0x40, 0], JUMP], // mov rax,[rax+0x402000]
        ] {
            assert_eq!(jump(parts), None, "{parts:x?}");
        }
    }

    #[test]
    fn rows_are_relative_or_absolute() {
        let relative = Table {
            address: 0,
            base: 0x1000,
            size: 4,
            rows: 2,
        };
        let bytes = [0xf0, 0xff, 0xff, 0xff, 0x10, 0, 0, 0];
        assert_eq!(
            relative.targets(&bytes).collect::<Vec<_>>(),
            [0xff0, 0x1010]
        );
        let absolute = Table {
            base: 0,
            size: 8,
            rows: 1,
            ..relative
        };
        assert_eq!(
            absolute.targets(&bytes).collect::<Vec<_>>(),
            [0x10_ffff_fff0]
        );
    }
}
