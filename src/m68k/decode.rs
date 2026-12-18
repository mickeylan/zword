//! Motorola 68000-family instruction decoding, from the "M68000 Family
//! Programmer's Reference Manual" (M68000PRM/AD, sections 2, 4, 6 and 8).
//!
//! Two instruction sets: [`Cpu::M68000`], the MC68000/MC68008 base set, and
//! [`Cpu::M68020`], which adds the MC68010 and MC68020 integer instructions:
//! `move ccr,<ea>`, `movec`, `moves`, `rtd`, `bkpt`, 32-bit branch
//! displacements, `extb`, `link.l`, long multiply and divide, `chk.l`,
//! `chk2`/`cmp2`, `cas`/`cas2`, `pack`/`unpk`, `trapcc`, `callm`/`rtm`, the bit-field
//! instructions, scaled indexes, the full extension word (base and outer
//! displacements, memory indirection) and the wider addressing-mode sets of
//! `tst` and `cmpi`.
//!
//! Not decoded (the result is `None`, never a guess): the
//! coprocessor (line-F on the 68020: MC68881/68882 and MC68851) and every
//! reserved encoding. Line-A and (on the 68000) line-F words decode to the
//! explicit trap instructions `linea` and `linef`: each takes the
//! unimplemented-instruction exception.
//!
//! What the 68000 ignores is rejected rather than ignored where an
//! assembler never emits it: a brief extension word with bits 10-8 set (the
//! 68020's scale and full-format bit). The reserved high byte of a byte
//! immediate and of a static bit number, which processors ignore and some
//! assemblers fill with a sign extension, is accepted and dropped.
//!
//! Text is Motorola syntax in lower case: `move.l (a0)+,d0`,
//! `movem.l d0-d7/a0-a6,-(sp)`, `lea ($1234,pc),a0`, `bne.s $1234`,
//! `move.w #$2700,sr`, `($ff0000).l`, `([$10,a0,d1.w*4],$20)`. A7 prints as
//! `sp`; PC-relative operands and branch targets print the address they
//! name.
//!
//! This module is a pure function of the instruction words: it depends on
//! nothing else in the crate.

use std::fmt::{self, Display};

/// The instruction set to decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Cpu {
    M68000,
    M68020,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Size {
    Byte,
    Word,
    Long,
}

impl Size {
    pub(crate) fn bits(self) -> u16 {
        match self {
            Self::Byte => 8,
            Self::Word => 16,
            Self::Long => 32,
        }
    }

    pub(crate) fn bytes(self) -> u32 {
        u32::from(self.bits() / 8)
    }

    fn suffix(self) -> &'static str {
        match self {
            Self::Byte => ".b",
            Self::Word => ".w",
            Self::Long => ".l",
        }
    }
}

/// How control continues after an instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Flow {
    Next,
    /// `bra`, and `jmp` to an absolute or PC-relative address.
    Branch,
    /// `bcc`, `dbcc`: `target` or the next instruction.
    Conditional,
    /// `bsr`, and `jsr` to an absolute or PC-relative address.
    Call,
    /// `jmp` through a register or memory.
    IndirectBranch,
    /// `jsr` through a register or memory.
    IndirectCall,
    /// `rts`, `rte`, `rtr`, `rtd`.
    Return,
    /// `illegal`, `bkpt`, line-A and line-F: an exception is taken here.
    Trap,
}

/// An index register: D0-D7 are 0-7 and A0-A7 are 8-15.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Index {
    pub reg: u8,
    /// The whole register; otherwise its low word, sign-extended.
    pub long: bool,
    /// 1, 2, 4 or 8 (1 on the 68000).
    pub scale: u8,
}

/// The base of a full-format effective address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Base {
    None,
    An(u8),
    /// The address of the extension word.
    Pc(u32),
}

/// Memory indirection of a full-format effective address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Indirect {
    None,
    /// `([bd,An,Xn],od)`: the index is added before the fetch.
    Pre,
    /// `([bd,An],Xn,od)`: the index is added after the fetch.
    Post,
}

/// A 68020 full-format effective address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Full {
    pub base: Base,
    pub bd: i32,
    pub index: Option<Index>,
    pub indirect: Indirect,
    pub od: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ea {
    Dn(u8),
    An(u8),
    /// `(An)`
    Ind(u8),
    /// `(An)+`
    PostInc(u8),
    /// `-(An)`
    PreDec(u8),
    /// `(d16,An)`
    Disp(u8, i16),
    /// `(d8,An,Xn)`
    Index(u8, i8, Index),
    /// `(xxx).w`: the sign-extended address.
    AbsW(u32),
    /// `(xxx).l`
    AbsL(u32),
    /// `(d16,PC)`: the address named.
    PcDisp(u32),
    /// `(d8,PC,Xn)`: the address PC + d8 names, and the index.
    PcIndex(u32, Index),
    /// `#<data>`, reduced to the operand size.
    Imm(u32),
    Full(Full),
}

/// A bit-field offset or width: a constant or a data register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Field {
    Imm(u8),
    Dn(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    None,
    Ea(Ea),
    /// An immediate that is not an effective address: quick data, shift
    /// counts, trap vectors, displacements of `link`, `rtd` and `stop`.
    Imm(u32),
    /// Registers of `movem`: bit n is Dn for n < 8 and A(n - 8) otherwise.
    RegList(u16),
    /// A branch target.
    Target(u32),
    Ccr,
    Sr,
    Usp,
    /// A control register of `movec`, by its 12-bit code.
    Ctrl(u16),
    /// `{offset:width}` of the bit-field operand before it.
    BitField(Field, Field),
    /// `Dh:Dl`, `Dr:Dq`, `Dc1:Dc2`, `Du1:Du2` (data registers).
    Pair(u8, u8),
    /// `(Rn1):(Rn2)` of `cas2`; registers numbered as [`Index::reg`].
    IndirectPair(u8, u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Insn {
    pub mnemonic: &'static str,
    /// The operation size; for a branch, the displacement size.
    pub size: Option<Size>,
    /// The condition (0-15) of `bcc`, `dbcc`, `scc` and `trapcc`.
    pub cond: u8,
    pub ops: [Op; 3],
    /// Length in bytes.
    pub len: u8,
    pub flow: Flow,
    /// The destination of a direct transfer.
    pub target: Option<u32>,
}

impl Insn {
    pub(crate) fn operands(&self) -> &[Op] {
        let count = self.ops.iter().take_while(|op| **op != Op::None).count();
        &self.ops[..count]
    }
}

const CONDITIONS: [&str; 16] = [
    "t", "f", "hi", "ls", "cc", "cs", "ne", "eq", "vc", "vs", "pl", "mi", "ge", "lt", "gt", "le",
];
const BCC: [&str; 16] = [
    "bra", "bsr", "bhi", "bls", "bcc", "bcs", "bne", "beq", "bvc", "bvs", "bpl", "bmi", "bge",
    "blt", "bgt", "ble",
];
const SCC: [&str; 16] = [
    "st", "sf", "shi", "sls", "scc", "scs", "sne", "seq", "svc", "svs", "spl", "smi", "sge", "slt",
    "sgt", "sle",
];
const DBCC: [&str; 16] = [
    "dbt", "dbf", "dbhi", "dbls", "dbcc", "dbcs", "dbne", "dbeq", "dbvc", "dbvs", "dbpl", "dbmi",
    "dbge", "dblt", "dbgt", "dble",
];
const TRAPCC: [&str; 16] = [
    "trapt", "trapf", "traphi", "trapls", "trapcc", "trapcs", "trapne", "trapeq", "trapvc",
    "trapvs", "trappl", "trapmi", "trapge", "traplt", "trapgt", "traple",
];

/// The condition's name (`hi`, `ls`, ...).
pub(crate) fn condition_name(cond: u8) -> &'static str {
    CONDITIONS[usize::from(cond & 15)]
}

// Addressing-mode sets (M68000PRM table 2-4), one bit per mode.
const DN: u16 = 1;
const AN: u16 = 1 << 1;
const IND: u16 = 1 << 2;
const POSTINC: u16 = 1 << 3;
const PREDEC: u16 = 1 << 4;
const DISP: u16 = 1 << 5;
const INDEX: u16 = 1 << 6;
const ABSW: u16 = 1 << 7;
const ABSL: u16 = 1 << 8;
const PCDISP: u16 = 1 << 9;
const PCINDEX: u16 = 1 << 10;
const IMM: u16 = 1 << 11;
const ALL: u16 = 0xfff;
const DATA: u16 = ALL & !AN;
const CONTROL: u16 = IND | DISP | INDEX | ABSW | ABSL | PCDISP | PCINDEX;
const ALTERABLE: u16 = 0x1ff;
const DATA_ALT: u16 = ALTERABLE & !AN;
const MEM_ALT: u16 = DATA_ALT & !DN;
const CONTROL_ALT: u16 = CONTROL & ALTERABLE;

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
    address: u32,
    cpu: Cpu,
}

impl Reader<'_> {
    fn word(&mut self) -> Option<u16> {
        let bytes = self.bytes.get(self.position..self.position + 2)?;
        self.position += 2;
        Some(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn long(&mut self) -> Option<u32> {
        Some(u32::from(self.word()?) << 16 | u32::from(self.word()?))
    }

    fn is_020(&self) -> bool {
        self.cpu == Cpu::M68020
    }

    /// The address of the next extension word.
    fn here(&self) -> u32 {
        self.address.wrapping_add(self.position as u32)
    }

    fn immediate(&mut self, size: Size) -> Option<u32> {
        Some(match size {
            Size::Byte => u32::from(self.word()? & 0xff),
            Size::Word => u32::from(self.word()?),
            Size::Long => self.long()?,
        })
    }

    /// An indexed mode's extension words, on `base`.
    fn indexed(&mut self, base: Base) -> Option<Ea> {
        let here = self.here();
        let base = match base {
            Base::Pc(_) => Base::Pc(here),
            other => other,
        };
        let word = self.word()?;
        let index = Index {
            reg: (word >> 12) as u8,
            long: word & 0x0800 != 0,
            scale: 1 << ((word >> 9) & 3),
        };
        if !self.is_020() && word & 0x0700 != 0 {
            return None;
        }
        if word & 0x0100 == 0 {
            let displacement = word as u8 as i8;
            return Some(match base {
                Base::An(register) => Ea::Index(register, displacement, index),
                Base::Pc(pc) => Ea::PcIndex(pc.wrapping_add(displacement as i32 as u32), index),
                Base::None => return None,
            });
        }
        // Full format: BS (7), IS (6), BD size (5-4), 0 (3), I/IS (2-0).
        if word & 0x0008 != 0 {
            return None;
        }
        let base_suppressed = word & 0x0080 != 0;
        let index_suppressed = word & 0x0040 != 0;
        let bd = match (word >> 4) & 3 {
            1 => 0,
            2 => i32::from(self.word()? as i16),
            3 => self.long()? as i32,
            _ => return None,
        };
        let selection = word & 7;
        let (indirect, outer) = match (index_suppressed, selection) {
            (_, 0) => (Indirect::None, 0),
            (false, 1..=3) | (true, 1..=3) => (Indirect::Pre, selection),
            (false, 5..=7) => (Indirect::Post, selection - 4),
            _ => return None,
        };
        let od = match outer {
            2 => i32::from(self.word()? as i16),
            3 => self.long()? as i32,
            _ => 0,
        };
        Some(Ea::Full(Full {
            base: if base_suppressed { Base::None } else { base },
            bd,
            index: (!index_suppressed).then_some(index),
            indirect,
            od,
        }))
    }

    /// The effective address `mode`/`register` when `allowed` holds its mode.
    fn ea(&mut self, mode: u16, register: u16, size: Option<Size>, allowed: u16) -> Option<Ea> {
        let r = (register & 7) as u8;
        let (kind, ea) = match mode & 7 {
            0 => (DN, Ea::Dn(r)),
            1 => (AN, Ea::An(r)),
            2 => (IND, Ea::Ind(r)),
            3 => (POSTINC, Ea::PostInc(r)),
            4 => (PREDEC, Ea::PreDec(r)),
            5 => {
                if allowed & DISP == 0 {
                    return None;
                }
                (DISP, Ea::Disp(r, self.word()? as i16))
            }
            6 => {
                if allowed & INDEX == 0 {
                    return None;
                }
                (INDEX, self.indexed(Base::An(r))?)
            }
            _ => match r {
                0 if allowed & ABSW != 0 => (ABSW, Ea::AbsW(self.word()? as i16 as i32 as u32)),
                1 if allowed & ABSL != 0 => (ABSL, Ea::AbsL(self.long()?)),
                2 if allowed & PCDISP != 0 => {
                    let here = self.here();
                    let displacement = self.word()? as i16;
                    (
                        PCDISP,
                        Ea::PcDisp(here.wrapping_add(displacement as i32 as u32)),
                    )
                }
                3 if allowed & PCINDEX != 0 => (PCINDEX, self.indexed(Base::Pc(0))?),
                4 if allowed & IMM != 0 => (IMM, Ea::Imm(self.immediate(size?)?)),
                _ => return None,
            },
        };
        (allowed & kind != 0).then_some(ea)
    }
}

fn size_of(bits: u16) -> Option<Size> {
    match bits & 3 {
        0 => Some(Size::Byte),
        1 => Some(Size::Word),
        2 => Some(Size::Long),
        _ => None,
    }
}

/// `movem`'s predecrement mask (bit 0 is A7, bit 15 is D0) in the normal
/// order.
fn reversed(mask: u16) -> u16 {
    mask.reverse_bits()
}

struct Built {
    mnemonic: &'static str,
    size: Option<Size>,
    cond: u8,
    ops: [Op; 3],
    flow: Flow,
    target: Option<u32>,
}

fn op0(mnemonic: &'static str) -> Built {
    Built {
        mnemonic,
        size: None,
        cond: 0,
        ops: [Op::None; 3],
        flow: Flow::Next,
        target: None,
    }
}

fn op1(mnemonic: &'static str, size: Option<Size>, a: Op) -> Built {
    Built {
        size,
        ops: [a, Op::None, Op::None],
        ..op0(mnemonic)
    }
}

fn op2(mnemonic: &'static str, size: Option<Size>, a: Op, b: Op) -> Built {
    Built {
        size,
        ops: [a, b, Op::None],
        ..op0(mnemonic)
    }
}

fn op3(mnemonic: &'static str, size: Option<Size>, a: Op, b: Op, c: Op) -> Built {
    Built {
        size,
        ops: [a, b, c],
        ..op0(mnemonic)
    }
}

fn dn(register: u16) -> Op {
    Op::Ea(Ea::Dn((register & 7) as u8))
}

fn an(register: u16) -> Op {
    Op::Ea(Ea::An((register & 7) as u8))
}

/// Decode the instruction at `address` from big-endian `bytes`. `None` for
/// an encoding the instruction set does not define, one this module does
/// not decode, or missing extension words.
pub(crate) fn decode(bytes: &[u8], address: u32, cpu: Cpu) -> Option<Insn> {
    let mut reader = Reader {
        bytes,
        position: 0,
        address,
        cpu,
    };
    let opcode = reader.word()?;
    let built = match opcode >> 12 {
        0x0 => line0(&mut reader, opcode),
        0x1..=0x3 => line_move(&mut reader, opcode),
        0x4 => line4(&mut reader, opcode),
        0x5 => line5(&mut reader, opcode),
        0x6 => line6(&mut reader, opcode),
        0x7 => (opcode & 0x0100 == 0).then(|| {
            op2(
                "moveq",
                None,
                Op::Imm(opcode as u8 as i8 as i32 as u32),
                dn(opcode >> 9),
            )
        }),
        0x8 | 0xc => line_logic(&mut reader, opcode),
        0x9 | 0xd => line_add(&mut reader, opcode),
        0xb => line_compare(&mut reader, opcode),
        0xe => line_shift(&mut reader, opcode),
        0xa => Some(Built {
            flow: Flow::Trap,
            ..op1("linea", None, Op::Imm(u32::from(opcode)))
        }),
        _ => (cpu == Cpu::M68000).then(|| Built {
            flow: Flow::Trap,
            ..op1("linef", None, Op::Imm(u32::from(opcode)))
        }),
    }?;
    Some(Insn {
        mnemonic: built.mnemonic,
        size: built.size,
        cond: built.cond,
        ops: built.ops,
        len: u8::try_from(reader.position).ok()?,
        flow: built.flow,
        target: built.target,
    })
}

/// Line 0: immediate operations, bit operations, `movep`, and the 68010 and
/// 68020 `moves`, `chk2`/`cmp2`, `cas`/`cas2`.
fn line0(r: &mut Reader<'_>, opcode: u16) -> Option<Built> {
    let mode = (opcode >> 3) & 7;
    let register = opcode & 7;
    if opcode & 0x0100 != 0 {
        // Dynamic bit operations and movep.
        let data = dn(opcode >> 9);
        let operation = (opcode >> 6) & 3;
        if mode == 1 {
            let size = if operation & 1 == 0 {
                Size::Word
            } else {
                Size::Long
            };
            let memory = Op::Ea(Ea::Disp(register as u8, r.word()? as i16));
            return Some(if operation & 2 == 0 {
                op2("movep", Some(size), memory, data)
            } else {
                op2("movep", Some(size), data, memory)
            });
        }
        let (mnemonic, allowed) = match operation {
            0 => ("btst", DATA),
            1 => ("bchg", DATA_ALT),
            2 => ("bclr", DATA_ALT),
            _ => ("bset", DATA_ALT),
        };
        let ea = r.ea(mode, register, Some(Size::Byte), allowed)?;
        return Some(op2(mnemonic, None, data, Op::Ea(ea)));
    }
    let group = (opcode >> 9) & 7;
    let size_bits = (opcode >> 6) & 3;
    if group == 4 {
        // Static bit operations.
        let (mnemonic, allowed) = match size_bits {
            0 => ("btst", DATA & !IMM),
            1 => ("bchg", DATA_ALT),
            2 => ("bclr", DATA_ALT),
            _ => ("bset", DATA_ALT),
        };
        let bit = u32::from(r.word()? & 0xff);
        let ea = r.ea(mode, register, None, allowed)?;
        return Some(op2(mnemonic, None, Op::Imm(bit), Op::Ea(ea)));
    }
    if size_bits == 3 {
        return line0_68020(r, opcode);
    }
    let size = size_of(size_bits)?;
    if group == 7 {
        // moves (68010).
        if !r.is_020() {
            return None;
        }
        let word = r.word()?;
        if word & 0x07ff != 0 {
            return None;
        }
        let general = if word & 0x8000 != 0 {
            an(word >> 12)
        } else {
            dn(word >> 12)
        };
        let ea = Op::Ea(r.ea(mode, register, Some(size), MEM_ALT)?);
        return Some(if word & 0x0800 != 0 {
            op2("moves", Some(size), general, ea)
        } else {
            op2("moves", Some(size), ea, general)
        });
    }
    let mnemonic = ["ori", "andi", "subi", "addi", "", "eori", "cmpi"][usize::from(group)];
    if mode == 7 && register == 4 {
        // To CCR (byte) or SR (word): ori, andi, eori only.
        if !matches!(group, 0 | 1 | 5) {
            return None;
        }
        let (target, size) = match size {
            Size::Byte => (Op::Ccr, Size::Byte),
            Size::Word => (Op::Sr, Size::Word),
            Size::Long => return None,
        };
        let value = r.immediate(size)?;
        return Some(op2(mnemonic, Some(size), Op::Ea(Ea::Imm(value)), target));
    }
    let value = r.immediate(size)?;
    let allowed = if group == 6 && r.is_020() {
        DATA_ALT | PCDISP | PCINDEX
    } else {
        DATA_ALT
    };
    let ea = r.ea(mode, register, Some(size), allowed)?;
    Some(op2(
        mnemonic,
        Some(size),
        Op::Ea(Ea::Imm(value)),
        Op::Ea(ea),
    ))
}

/// Line 0 with size bits 11: `chk2`/`cmp2` and `cas`/`cas2` (68020).
fn line0_68020(r: &mut Reader<'_>, opcode: u16) -> Option<Built> {
    if !r.is_020() {
        return None;
    }
    let mode = (opcode >> 3) & 7;
    let register = opcode & 7;
    let group = (opcode >> 9) & 7;
    match group {
        0..=2 => {
            let size = size_of(group)?;
            let word = r.word()?;
            if word & 0x07ff != 0 {
                return None;
            }
            let general = if word & 0x8000 != 0 {
                an(word >> 12)
            } else {
                dn(word >> 12)
            };
            let ea = r.ea(mode, register, Some(size), CONTROL)?;
            let mnemonic = if word & 0x0800 != 0 { "chk2" } else { "cmp2" };
            Some(op2(mnemonic, Some(size), Op::Ea(ea), general))
        }
        // Module call and return (68020 only).
        3 if mode <= 1 => Some(Built {
            flow: Flow::Return,
            ..op1(
                "rtm",
                None,
                if mode == 0 {
                    dn(register)
                } else {
                    an(register)
                },
            )
        }),
        3 => {
            let count = u32::from(r.word()? & 0xff);
            let ea = r.ea(mode, register, None, CONTROL)?;
            Some(op2("callm", None, Op::Imm(count), Op::Ea(ea)))
        }
        5..=7 => {
            let size = size_of(group - 5)?;
            if mode == 7 && register == 4 {
                // cas2: word and long only.
                if size == Size::Byte {
                    return None;
                }
                let first = r.word()?;
                let second = r.word()?;
                if (first | second) & 0x0e38 != 0 {
                    return None;
                }
                let field = |word: u16, shift: u16| ((word >> shift) & 7) as u8;
                return Some(op3(
                    "cas2",
                    Some(size),
                    Op::Pair(field(first, 0), field(second, 0)),
                    Op::Pair(field(first, 6), field(second, 6)),
                    Op::IndirectPair((first >> 12) as u8, (second >> 12) as u8),
                ));
            }
            let word = r.word()?;
            if word & 0xfe38 != 0 {
                return None;
            }
            let ea = r.ea(mode, register, Some(size), MEM_ALT)?;
            Some(op3("cas", Some(size), dn(word), dn(word >> 6), Op::Ea(ea)))
        }
        _ => None,
    }
}

/// Lines 1 to 3: `move` and `movea`.
fn line_move(r: &mut Reader<'_>, opcode: u16) -> Option<Built> {
    let size = match opcode >> 12 {
        1 => Size::Byte,
        3 => Size::Word,
        _ => Size::Long,
    };
    let source_allowed = if size == Size::Byte { DATA } else { ALL };
    let source = r.ea(opcode >> 3, opcode, Some(size), source_allowed)?;
    let destination_mode = (opcode >> 6) & 7;
    if destination_mode == 1 {
        if size == Size::Byte {
            return None;
        }
        return Some(op2("movea", Some(size), Op::Ea(source), an(opcode >> 9)));
    }
    let destination = r.ea(destination_mode, opcode >> 9, Some(size), DATA_ALT)?;
    Some(op2("move", Some(size), Op::Ea(source), Op::Ea(destination)))
}

/// Line 4: miscellaneous.
fn line4(r: &mut Reader<'_>, opcode: u16) -> Option<Built> {
    let mode = (opcode >> 3) & 7;
    let register = opcode & 7;
    let size_bits = (opcode >> 6) & 3;
    if opcode & 0x0100 != 0 {
        let data = dn(opcode >> 9);
        return match (opcode >> 6) & 7 {
            6 => {
                let ea = r.ea(mode, register, Some(Size::Word), DATA)?;
                Some(op2("chk", Some(Size::Word), Op::Ea(ea), data))
            }
            4 if r.is_020() => {
                let ea = r.ea(mode, register, Some(Size::Long), DATA)?;
                Some(op2("chk", Some(Size::Long), Op::Ea(ea), data))
            }
            7 if mode == 0 => {
                // extb.l (68020).
                (r.is_020() && opcode & 0x0e00 == 0x0800)
                    .then(|| op1("extb", Some(Size::Long), dn(register)))
            }
            7 => {
                let ea = r.ea(mode, register, None, CONTROL)?;
                Some(op2("lea", None, Op::Ea(ea), an(opcode >> 9)))
            }
            _ => None,
        };
    }
    match (opcode >> 9) & 7 {
        0..=3 => {
            let group = (opcode >> 9) & 3;
            if let Some(size) = size_of(size_bits) {
                let mnemonic = ["negx", "clr", "neg", "not"][usize::from(group)];
                let ea = r.ea(mode, register, Some(size), DATA_ALT)?;
                return Some(op1(mnemonic, Some(size), Op::Ea(ea)));
            }
            match group {
                0 => {
                    let ea = r.ea(mode, register, None, DATA_ALT)?;
                    Some(op2("move", Some(Size::Word), Op::Sr, Op::Ea(ea)))
                }
                1 => {
                    if !r.is_020() {
                        return None;
                    }
                    let ea = r.ea(mode, register, None, DATA_ALT)?;
                    Some(op2("move", Some(Size::Word), Op::Ccr, Op::Ea(ea)))
                }
                2 => {
                    let ea = r.ea(mode, register, Some(Size::Word), DATA)?;
                    Some(op2("move", Some(Size::Word), Op::Ea(ea), Op::Ccr))
                }
                _ => {
                    let ea = r.ea(mode, register, Some(Size::Word), DATA)?;
                    Some(op2("move", Some(Size::Word), Op::Ea(ea), Op::Sr))
                }
            }
        }
        4 => match size_bits {
            0 if mode == 1 => {
                if !r.is_020() {
                    return None;
                }
                let displacement = r.long()?;
                Some(op2(
                    "link",
                    Some(Size::Long),
                    an(register),
                    Op::Imm(displacement),
                ))
            }
            0 => {
                let ea = r.ea(mode, register, None, DATA_ALT)?;
                Some(op1("nbcd", None, Op::Ea(ea)))
            }
            1 if mode == 0 => Some(op1("swap", None, dn(register))),
            1 if mode == 1 => r.is_020().then(|| Built {
                flow: Flow::Trap,
                ..op1("bkpt", None, Op::Imm(u32::from(register)))
            }),
            1 => {
                let ea = r.ea(mode, register, None, CONTROL)?;
                Some(op1("pea", None, Op::Ea(ea)))
            }
            _ => {
                let size = if size_bits == 2 {
                    Size::Word
                } else {
                    Size::Long
                };
                if mode == 0 {
                    return Some(op1("ext", Some(size), dn(register)));
                }
                let mask = r.word()?;
                let mask = if mode == 4 { reversed(mask) } else { mask };
                let ea = r.ea(mode, register, None, CONTROL_ALT | PREDEC)?;
                Some(op2("movem", Some(size), Op::RegList(mask), Op::Ea(ea)))
            }
        },
        5 => {
            if let Some(size) = size_of(size_bits) {
                let allowed = match (r.is_020(), size) {
                    (false, _) => DATA_ALT,
                    (true, Size::Byte) => DATA,
                    (true, _) => ALL,
                };
                let ea = r.ea(mode, register, Some(size), allowed)?;
                return Some(op1("tst", Some(size), Op::Ea(ea)));
            }
            if opcode == 0x4afc {
                return Some(Built {
                    flow: Flow::Trap,
                    ..op0("illegal")
                });
            }
            let ea = r.ea(mode, register, None, DATA_ALT)?;
            Some(op1("tas", None, Op::Ea(ea)))
        }
        6 => match size_bits {
            0 | 1 => {
                if !r.is_020() {
                    return None;
                }
                let word = r.word()?;
                if word & 0x83f8 != 0 {
                    return None;
                }
                let signed = word & 0x0800 != 0;
                let wide = word & 0x0400 != 0;
                let low = ((word >> 12) & 7) as u8;
                let high = (word & 7) as u8;
                let ea = Op::Ea(r.ea(mode, register, Some(Size::Long), DATA)?);
                let size = Some(Size::Long);
                Some(if size_bits == 0 {
                    let mnemonic = if signed { "muls" } else { "mulu" };
                    if wide {
                        op2(mnemonic, size, ea, Op::Pair(high, low))
                    } else {
                        op2(mnemonic, size, ea, dn(u16::from(low)))
                    }
                } else if wide {
                    let mnemonic = if signed { "divs" } else { "divu" };
                    op2(mnemonic, size, ea, Op::Pair(high, low))
                } else if high == low {
                    let mnemonic = if signed { "divs" } else { "divu" };
                    op2(mnemonic, size, ea, dn(u16::from(low)))
                } else {
                    let mnemonic = if signed { "divsl" } else { "divul" };
                    op2(mnemonic, size, ea, Op::Pair(high, low))
                })
            }
            _ => {
                let size = if size_bits == 2 {
                    Size::Word
                } else {
                    Size::Long
                };
                let mask = r.word()?;
                let ea = r.ea(mode, register, None, CONTROL | POSTINC)?;
                Some(op2("movem", Some(size), Op::Ea(ea), Op::RegList(mask)))
            }
        },
        _ => match size_bits {
            0 => None,
            1 => line4_e40(r, opcode),
            _ => {
                let ea = r.ea(mode, register, None, CONTROL)?;
                let target = match ea {
                    Ea::AbsW(address) | Ea::AbsL(address) | Ea::PcDisp(address) => Some(address),
                    _ => None,
                };
                let call = size_bits == 2;
                let flow = match (call, target.is_some()) {
                    (true, true) => Flow::Call,
                    (true, false) => Flow::IndirectCall,
                    (false, true) => Flow::Branch,
                    (false, false) => Flow::IndirectBranch,
                };
                Some(Built {
                    flow,
                    target,
                    ..op1(if call { "jsr" } else { "jmp" }, None, Op::Ea(ea))
                })
            }
        },
    }
}

/// 0x4e40 to 0x4e7f.
fn line4_e40(r: &mut Reader<'_>, opcode: u16) -> Option<Built> {
    let register = opcode & 7;
    let returns = |mnemonic| Built {
        flow: Flow::Return,
        ..op0(mnemonic)
    };
    Some(match (opcode >> 3) & 7 {
        0 | 1 => op1("trap", None, Op::Imm(u32::from(opcode & 15))),
        2 => {
            let displacement = r.word()? as i16 as i32 as u32;
            op2(
                "link",
                Some(Size::Word),
                an(register),
                Op::Imm(displacement),
            )
        }
        3 => op1("unlk", None, an(register)),
        4 => op2("move", Some(Size::Long), an(register), Op::Usp),
        5 => op2("move", Some(Size::Long), Op::Usp, an(register)),
        6 => match register {
            0 => op0("reset"),
            1 => op0("nop"),
            2 => op1("stop", None, Op::Imm(u32::from(r.word()?))),
            3 => returns("rte"),
            4 => {
                if !r.is_020() {
                    return None;
                }
                Built {
                    flow: Flow::Return,
                    ..op1("rtd", None, Op::Imm(r.word()? as i16 as i32 as u32))
                }
            }
            5 => returns("rts"),
            6 => op0("trapv"),
            _ => returns("rtr"),
        },
        _ => {
            if !r.is_020() || !matches!(register, 2 | 3) {
                return None;
            }
            let word = r.word()?;
            let code = word & 0x0fff;
            // SFC, DFC, CACR, USP, VBR, CAAR, MSP, ISP (68010 and 68020).
            if !matches!(code, 0x000..=0x002 | 0x800..=0x804) {
                return None;
            }
            let general = if word & 0x8000 != 0 {
                an(word >> 12)
            } else {
                dn(word >> 12)
            };
            if register == 2 {
                op2("movec", None, Op::Ctrl(code), general)
            } else {
                op2("movec", None, general, Op::Ctrl(code))
            }
        }
    })
}

/// Line 5: `addq`, `subq`, `scc`, `dbcc`, `trapcc`.
fn line5(r: &mut Reader<'_>, opcode: u16) -> Option<Built> {
    let mode = (opcode >> 3) & 7;
    let register = opcode & 7;
    let Some(size) = size_of(opcode >> 6) else {
        let cond = ((opcode >> 8) & 15) as u8;
        if mode == 1 {
            let here = r.here();
            let displacement = r.word()? as i16;
            let target = here.wrapping_add(displacement as i32 as u32);
            return Some(Built {
                cond,
                flow: Flow::Conditional,
                target: Some(target),
                ..op2(
                    DBCC[usize::from(cond)],
                    None,
                    dn(register),
                    Op::Target(target),
                )
            });
        }
        if mode == 7 && register >= 2 {
            if !r.is_020() {
                return None;
            }
            let mnemonic = TRAPCC[usize::from(cond)];
            let built = match register {
                2 => op1(mnemonic, Some(Size::Word), Op::Imm(u32::from(r.word()?))),
                3 => op1(mnemonic, Some(Size::Long), Op::Imm(r.long()?)),
                4 => op0(mnemonic),
                _ => return None,
            };
            return Some(Built { cond, ..built });
        }
        let ea = r.ea(mode, register, None, DATA_ALT)?;
        return Some(Built {
            cond,
            ..op1(SCC[usize::from(cond)], None, Op::Ea(ea))
        });
    };
    let allowed = if size == Size::Byte {
        DATA_ALT
    } else {
        ALTERABLE
    };
    let ea = r.ea(mode, register, Some(size), allowed)?;
    let quick = match (opcode >> 9) & 7 {
        0 => 8,
        n => u32::from(n),
    };
    let mnemonic = if opcode & 0x0100 == 0 { "addq" } else { "subq" };
    Some(op2(mnemonic, Some(size), Op::Imm(quick), Op::Ea(ea)))
}

/// Line 6: `bra`, `bsr`, `bcc`.
fn line6(r: &mut Reader<'_>, opcode: u16) -> Option<Built> {
    let cond = ((opcode >> 8) & 15) as u8;
    let base = r.here();
    let (size, displacement) = match opcode as u8 {
        0 => (Size::Word, i32::from(r.word()? as i16)),
        0xff if r.is_020() => (Size::Long, r.long()? as i32),
        byte => (Size::Byte, i32::from(byte as i8)),
    };
    let target = base.wrapping_add(displacement as u32);
    let flow = match cond {
        0 => Flow::Branch,
        1 => Flow::Call,
        _ => Flow::Conditional,
    };
    Some(Built {
        cond,
        flow,
        target: Some(target),
        ..op1(BCC[usize::from(cond)], Some(size), Op::Target(target))
    })
}

/// Lines 8 and C: `or`/`and`, `divu`/`divs`/`mulu`/`muls` (word), `sbcd`/
/// `abcd`, `exg`, `pack`/`unpk`.
fn line_logic(r: &mut Reader<'_>, opcode: u16) -> Option<Built> {
    let and = opcode & 0x4000 != 0;
    let mode = (opcode >> 3) & 7;
    let register = opcode & 7;
    let data = dn(opcode >> 9);
    let operation = (opcode >> 6) & 7;
    if operation & 3 == 3 {
        let mnemonic = match (and, operation == 7) {
            (false, false) => "divu",
            (false, true) => "divs",
            (true, false) => "mulu",
            (true, true) => "muls",
        };
        let ea = r.ea(mode, register, Some(Size::Word), DATA)?;
        return Some(op2(mnemonic, Some(Size::Word), Op::Ea(ea), data));
    }
    let size = size_of(operation)?;
    if operation & 4 == 0 {
        let ea = r.ea(mode, register, Some(size), DATA)?;
        return Some(op2(
            if and { "and" } else { "or" },
            Some(size),
            Op::Ea(ea),
            data,
        ));
    }
    if mode <= 1 {
        let other = opcode >> 9;
        let pair = |mnemonic| {
            if mode == 0 {
                op2(mnemonic, None, dn(register), dn(other))
            } else {
                op2(
                    mnemonic,
                    None,
                    Op::Ea(Ea::PreDec(register as u8)),
                    Op::Ea(Ea::PreDec((other & 7) as u8)),
                )
            }
        };
        return match (and, size) {
            (true, Size::Byte) => Some(pair("abcd")),
            (false, Size::Byte) => Some(pair("sbcd")),
            (true, Size::Word) if mode == 0 => Some(op2("exg", None, dn(other), dn(register))),
            (true, Size::Word) => Some(op2("exg", None, an(other), an(register))),
            (true, Size::Long) if mode == 1 => Some(op2("exg", None, dn(other), an(register))),
            (true, Size::Long) => None,
            (false, _) => {
                if !r.is_020() {
                    return None;
                }
                let adjustment = Op::Imm(u32::from(r.word()?));
                let built = pair(if size == Size::Word { "pack" } else { "unpk" });
                Some(Built {
                    ops: [built.ops[0], built.ops[1], adjustment],
                    ..built
                })
            }
        };
    }
    let ea = r.ea(mode, register, Some(size), MEM_ALT)?;
    Some(op2(
        if and { "and" } else { "or" },
        Some(size),
        data,
        Op::Ea(ea),
    ))
}

/// Lines 9 and D: `sub`/`add`, `suba`/`adda`, `subx`/`addx`.
fn line_add(r: &mut Reader<'_>, opcode: u16) -> Option<Built> {
    let add = opcode & 0x4000 != 0;
    let mode = (opcode >> 3) & 7;
    let register = opcode & 7;
    let operation = (opcode >> 6) & 7;
    if operation & 3 == 3 {
        let size = if operation == 3 {
            Size::Word
        } else {
            Size::Long
        };
        let ea = r.ea(mode, register, Some(size), ALL)?;
        return Some(op2(
            if add { "adda" } else { "suba" },
            Some(size),
            Op::Ea(ea),
            an(opcode >> 9),
        ));
    }
    let size = size_of(operation)?;
    let data = dn(opcode >> 9);
    let mnemonic = if add { "add" } else { "sub" };
    if operation & 4 == 0 {
        let allowed = if size == Size::Byte { DATA } else { ALL };
        let ea = r.ea(mode, register, Some(size), allowed)?;
        return Some(op2(mnemonic, Some(size), Op::Ea(ea), data));
    }
    if mode <= 1 {
        let mnemonic = if add { "addx" } else { "subx" };
        return Some(if mode == 0 {
            op2(mnemonic, Some(size), dn(register), data)
        } else {
            op2(
                mnemonic,
                Some(size),
                Op::Ea(Ea::PreDec(register as u8)),
                Op::Ea(Ea::PreDec(((opcode >> 9) & 7) as u8)),
            )
        });
    }
    let ea = r.ea(mode, register, Some(size), MEM_ALT)?;
    Some(op2(mnemonic, Some(size), data, Op::Ea(ea)))
}

/// Line B: `cmp`, `cmpa`, `eor`, `cmpm`.
fn line_compare(r: &mut Reader<'_>, opcode: u16) -> Option<Built> {
    let mode = (opcode >> 3) & 7;
    let register = opcode & 7;
    let operation = (opcode >> 6) & 7;
    if operation & 3 == 3 {
        let size = if operation == 3 {
            Size::Word
        } else {
            Size::Long
        };
        let ea = r.ea(mode, register, Some(size), ALL)?;
        return Some(op2("cmpa", Some(size), Op::Ea(ea), an(opcode >> 9)));
    }
    let size = size_of(operation)?;
    let data = dn(opcode >> 9);
    if operation & 4 == 0 {
        let allowed = if size == Size::Byte { DATA } else { ALL };
        let ea = r.ea(mode, register, Some(size), allowed)?;
        return Some(op2("cmp", Some(size), Op::Ea(ea), data));
    }
    if mode == 1 {
        return Some(op2(
            "cmpm",
            Some(size),
            Op::Ea(Ea::PostInc(register as u8)),
            Op::Ea(Ea::PostInc(((opcode >> 9) & 7) as u8)),
        ));
    }
    let ea = r.ea(mode, register, Some(size), DATA_ALT)?;
    Some(op2("eor", Some(size), data, Op::Ea(ea)))
}

/// Line E: shifts, rotates and the 68020 bit fields.
fn line_shift(r: &mut Reader<'_>, opcode: u16) -> Option<Built> {
    const NAMES: [[&str; 2]; 4] = [
        ["asr", "asl"],
        ["lsr", "lsl"],
        ["roxr", "roxl"],
        ["ror", "rol"],
    ];
    let mode = (opcode >> 3) & 7;
    let register = opcode & 7;
    let left = usize::from((opcode >> 8) & 1);
    let Some(size) = size_of(opcode >> 6) else {
        if opcode & 0x0800 == 0 {
            let kind = usize::from((opcode >> 9) & 3);
            let ea = r.ea(mode, register, None, MEM_ALT)?;
            return Some(op1(NAMES[kind][left], Some(Size::Word), Op::Ea(ea)));
        }
        return bit_field(r, opcode);
    };
    let kind = usize::from((opcode >> 3) & 3);
    let count = (opcode >> 9) & 7;
    let count = if opcode & 0x0020 != 0 {
        dn(count)
    } else {
        Op::Imm(if count == 0 { 8 } else { u32::from(count) })
    };
    Some(op2(NAMES[kind][left], Some(size), count, dn(register)))
}

fn bit_field(r: &mut Reader<'_>, opcode: u16) -> Option<Built> {
    if !r.is_020() {
        return None;
    }
    let operation = (opcode >> 8) & 7;
    let word = r.word()?;
    if word & 0x8000 != 0 {
        return None;
    }
    let offset = if word & 0x0800 != 0 {
        if word & 0x0600 != 0 {
            return None;
        }
        Field::Dn(((word >> 6) & 7) as u8)
    } else {
        Field::Imm(((word >> 6) & 31) as u8)
    };
    let width = if word & 0x0020 != 0 {
        if word & 0x0018 != 0 {
            return None;
        }
        Field::Dn((word & 7) as u8)
    } else {
        Field::Imm(match word & 31 {
            0 => 32,
            n => n as u8,
        })
    };
    let field = Op::BitField(offset, width);
    let data = dn(word >> 12);
    let (mnemonic, allowed) = match operation {
        0 => ("bftst", DN | CONTROL),
        1 => ("bfextu", DN | CONTROL),
        2 => ("bfchg", DN | CONTROL_ALT),
        3 => ("bfexts", DN | CONTROL),
        4 => ("bfclr", DN | CONTROL_ALT),
        5 => ("bfffo", DN | CONTROL),
        6 => ("bfset", DN | CONTROL_ALT),
        _ => ("bfins", DN | CONTROL_ALT),
    };
    let ea = Op::Ea(r.ea(opcode >> 3, opcode, None, allowed)?);
    Some(match operation {
        0 | 2 | 4 | 6 => {
            if word & 0x7000 != 0 {
                return None;
            }
            op2(mnemonic, None, ea, field)
        }
        7 => op3(mnemonic, None, data, ea, field),
        _ => op3(mnemonic, None, ea, field, data),
    })
}

struct Hex(u32);

impl fmt::Display for Hex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "${:x}", self.0)
    }
}

struct Signed(i32);

impl fmt::Display for Signed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 < 0 {
            write!(f, "-${:x}", self.0.unsigned_abs())
        } else {
            write!(f, "${:x}", self.0)
        }
    }
}

struct AddressRegister(u8);

impl fmt::Display for AddressRegister {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 & 7 {
            7 => f.write_str("sp"),
            n => write!(f, "a{n}"),
        }
    }
}

/// A register numbered as [`Index::reg`].
struct General(u8);

impl fmt::Display for General {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 & 8 == 0 {
            write!(f, "d{}", self.0 & 7)
        } else {
            AddressRegister(self.0).fmt(f)
        }
    }
}

impl fmt::Display for Index {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{}",
            General(self.reg),
            if self.long { 'l' } else { 'w' }
        )?;
        if self.scale != 1 {
            write!(f, "*{}", self.scale)?;
        }
        Ok(())
    }
}

impl fmt::Display for Full {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The parts inside the brackets (or the parentheses, with no
        // memory indirection), then those after them.
        let mut first = true;
        let mut separator = |f: &mut fmt::Formatter<'_>| {
            if first {
                first = false;
                Ok(())
            } else {
                f.write_str(",")
            }
        };
        f.write_str(if self.indirect == Indirect::None {
            "("
        } else {
            "(["
        })?;
        match self.base {
            Base::Pc(pc) => {
                separator(f)?;
                write!(f, "{},pc", Hex(pc.wrapping_add(self.bd as u32)))?;
            }
            Base::An(register) => {
                if self.bd != 0 {
                    separator(f)?;
                    Signed(self.bd).fmt(f)?;
                }
                separator(f)?;
                AddressRegister(register).fmt(f)?;
            }
            Base::None => {
                separator(f)?;
                Hex(self.bd as u32).fmt(f)?;
            }
        }
        if let Some(index) = self.index.filter(|_| self.indirect != Indirect::Post) {
            separator(f)?;
            index.fmt(f)?;
        }
        if self.indirect == Indirect::None {
            return f.write_str(")");
        }
        f.write_str("]")?;
        if let Some(index) = self.index.filter(|_| self.indirect == Indirect::Post) {
            write!(f, ",{index}")?;
        }
        if self.od != 0 {
            write!(f, ",{}", Signed(self.od))?;
        }
        f.write_str(")")
    }
}

impl fmt::Display for Ea {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Dn(n) => write!(f, "d{n}"),
            Self::An(n) => AddressRegister(n).fmt(f),
            Self::Ind(n) => write!(f, "({})", AddressRegister(n)),
            Self::PostInc(n) => write!(f, "({})+", AddressRegister(n)),
            Self::PreDec(n) => write!(f, "-({})", AddressRegister(n)),
            Self::Disp(n, d) => write!(f, "({},{})", Signed(i32::from(d)), AddressRegister(n)),
            Self::Index(n, 0, index) => write!(f, "({},{index})", AddressRegister(n)),
            Self::Index(n, d, index) => {
                write!(
                    f,
                    "({},{},{index})",
                    Signed(i32::from(d)),
                    AddressRegister(n)
                )
            }
            Self::AbsW(address) => write!(f, "({}).w", Hex(address)),
            Self::AbsL(address) => write!(f, "({}).l", Hex(address)),
            Self::PcDisp(address) => write!(f, "({},pc)", Hex(address)),
            Self::PcIndex(address, index) => write!(f, "({},pc,{index})", Hex(address)),
            Self::Imm(value) => write!(f, "#{}", Hex(value)),
            Self::Full(full) => full.fmt(f),
        }
    }
}

impl fmt::Display for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Imm(n) => write!(f, "{n}"),
            Self::Dn(n) => write!(f, "d{n}"),
        }
    }
}

fn register_list(mask: u16, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    if mask == 0 {
        return f.write_str("#$0");
    }
    let mut first = true;
    for group in 0..2_u8 {
        let bits = (mask >> (8 * group)) as u8;
        let mut n = 0_u8;
        while n < 8 {
            if bits >> n & 1 == 0 {
                n += 1;
                continue;
            }
            let start = n;
            while n < 7 && bits >> (n + 1) & 1 == 1 {
                n += 1;
            }
            if !first {
                f.write_str("/")?;
            }
            first = false;
            General(group * 8 + start).fmt(f)?;
            if n > start {
                write!(f, "-{}", General(group * 8 + n))?;
            }
            n += 1;
        }
    }
    Ok(())
}

/// The name of a `movec` control register.
fn control_name(code: u16) -> &'static str {
    match code {
        0x000 => "sfc",
        0x001 => "dfc",
        0x002 => "cacr",
        0x800 => "usp",
        0x801 => "vbr",
        0x802 => "caar",
        0x803 => "msp",
        _ => "isp",
    }
}

impl fmt::Display for Op {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::None => Ok(()),
            Self::Ea(ea) => ea.fmt(f),
            Self::Imm(value) => write!(f, "#{}", Hex(value)),
            Self::RegList(mask) => register_list(mask, f),
            Self::Target(address) => Hex(address).fmt(f),
            Self::Ccr => f.write_str("ccr"),
            Self::Sr => f.write_str("sr"),
            Self::Usp => f.write_str("usp"),
            Self::Ctrl(code) => f.write_str(control_name(code)),
            Self::BitField(offset, width) => write!(f, "{{{offset}:{width}}}"),
            Self::Pair(a, b) => write!(f, "d{a}:d{b}"),
            Self::IndirectPair(a, b) => write!(f, "({}):({})", General(a), General(b)),
        }
    }
}

impl fmt::Display for Insn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.mnemonic)?;
        match self.size {
            Some(Size::Byte) if self.target.is_some() && self.mnemonic.starts_with('b') => {
                f.write_str(".s")?;
            }
            Some(size) => f.write_str(size.suffix())?,
            None => {}
        }
        // `link` and `rtd` displacements and `moveq` data are signed.
        let signed = matches!(self.mnemonic, "link" | "rtd" | "moveq");
        for (index, op) in self.operands().iter().enumerate() {
            match op {
                Op::BitField(..) => {}
                _ if index == 0 => f.write_str(" ")?,
                _ => f.write_str(",")?,
            }
            match op {
                Op::Imm(value) if signed => write!(f, "#{}", Signed(*value as i32))?,
                Op::Imm(value) if matches!(self.mnemonic, "linea" | "linef") => {
                    Hex(*value).fmt(f)?;
                }
                other => other.fmt(f)?,
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(cpu: Cpu, bytes: &[u8]) -> Option<String> {
        let instruction = decode(bytes, 0x1000, cpu)?;
        assert!(usize::from(instruction.len) <= bytes.len());
        Some(format!("{instruction} ;{}", instruction.len))
    }

    fn m68000(bytes: &[u8]) -> Option<String> {
        text(Cpu::M68000, bytes)
    }

    fn m68020(bytes: &[u8]) -> Option<String> {
        text(Cpu::M68020, bytes)
    }

    #[track_caller]
    fn both(bytes: &[u8], expected: &str) {
        assert_eq!(m68000(bytes).as_deref(), Some(expected));
        assert_eq!(m68020(bytes).as_deref(), Some(expected));
    }

    #[test]
    fn moves_and_addressing_modes() {
        both(&[0x20, 0x18], "move.l (a0)+,d0 ;2");
        both(&[0x1f, 0x00], "move.b d0,-(sp) ;2");
        both(&[0x30, 0x3c, 0x12, 0x34], "move.w #$1234,d0 ;4");
        both(&[0x10, 0x3c, 0xff, 0x80], "move.b #$80,d0 ;4");
        both(&[0x21, 0xc0, 0xff, 0x00], "move.l d0,($ffffff00).w ;4");
        both(
            &[0x23, 0xfc, 0x12, 0x34, 0x56, 0x78, 0x00, 0xff, 0x00, 0x00],
            "move.l #$12345678,($ff0000).l ;10",
        );
        both(&[0x32, 0x28, 0xff, 0xfc], "move.w (-$4,a0),d1 ;4");
        both(&[0x34, 0x30, 0x10, 0x04], "move.w ($4,a0,d1.w),d2 ;4");
        both(&[0x34, 0x30, 0x98, 0x00], "move.w (a0,a1.l),d2 ;4");
        both(&[0x30, 0x3a, 0x00, 0x10], "move.w ($1012,pc),d0 ;4");
        both(&[0x30, 0x3b, 0x00, 0xfe], "move.w ($1000,pc,d0.w),d0 ;4");
        both(&[0x20, 0x40], "movea.l d0,a0 ;2");
        both(&[0x7e, 0xff], "moveq #-$1,d7 ;2");
        // A byte move from an address register, and movea.b, do not exist.
        assert_eq!(m68000(&[0x10, 0x08]), None);
        assert_eq!(m68000(&[0x10, 0x40]), None);
        // A destination cannot be PC-relative or immediate.
        assert_eq!(m68000(&[0x35, 0xc0, 0x00, 0x00]), None);
        assert_eq!(m68000(&[0x39, 0xc0, 0x00, 0x00]), None);
        // moveq with bit 8 set.
        assert_eq!(m68020(&[0x71, 0x00]), None);
    }

    #[test]
    fn register_lists_and_frames() {
        both(&[0x48, 0xe7, 0xff, 0xfe], "movem.l d0-d7/a0-a6,-(sp) ;4");
        both(&[0x4c, 0xdf, 0x7f, 0xff], "movem.l (sp)+,d0-d7/a0-a6 ;4");
        both(&[0x48, 0xa7, 0x80, 0x82], "movem.w d0/a0/a6,-(sp) ;4");
        both(&[0x4c, 0x90, 0x05, 0x05], "movem.w (a0),d0/d2/a0/a2 ;4");
        // (An)+ is not a destination of movem; -(An) is not a source.
        assert_eq!(m68000(&[0x48, 0xd8, 0x00, 0x01]), None);
        assert_eq!(m68000(&[0x4c, 0xe0, 0x00, 0x01]), None);
        both(&[0x4e, 0x56, 0xff, 0xf0], "link.w a6,#-$10 ;4");
        both(&[0x4e, 0x5e], "unlk a6 ;2");
        both(&[0x48, 0x78, 0x00, 0x04], "pea ($4).w ;4");
        both(&[0x41, 0xfa, 0xff, 0xfe], "lea ($1000,pc),a0 ;4");
        both(&[0x01, 0x08, 0x00, 0x04], "movep.w ($4,a0),d0 ;4");
        both(&[0x03, 0xc9, 0x00, 0x04], "movep.l d1,($4,a1) ;4");
        assert_eq!(
            m68020(&[0x48, 0x0e, 0xff, 0xff, 0xff, 0x00]).as_deref(),
            Some("link.l a6,#-$100 ;6")
        );
        assert_eq!(m68000(&[0x48, 0x0e, 0xff, 0xff, 0xff, 0x00]), None);
    }

    #[test]
    fn control_flow() {
        let branch = decode(&[0x66, 0xfe], 0x1000, Cpu::M68000).unwrap();
        assert_eq!(branch.to_string(), "bne.s $1000");
        assert_eq!(
            (branch.flow, branch.target),
            (Flow::Conditional, Some(0x1000))
        );
        both(&[0x60, 0x00, 0x01, 0x00], "bra.w $1102 ;4");
        both(&[0x61, 0x02], "bsr.s $1004 ;2");
        both(&[0x51, 0xc8, 0xff, 0xfc], "dbf d0,$ffe ;4");
        both(&[0x4e, 0x75], "rts ;2");
        both(&[0x4e, 0x73], "rte ;2");
        both(&[0x4e, 0x77], "rtr ;2");
        both(&[0x4e, 0xb9, 0x00, 0x01, 0x23, 0x44], "jsr ($12344).l ;6");
        both(&[0x4e, 0xf8, 0x02, 0x00], "jmp ($200).w ;4");
        both(&[0x4e, 0xd0], "jmp (a0) ;2");
        let call = decode(&[0x4e, 0xba, 0x00, 0x0e], 0x1000, Cpu::M68000).unwrap();
        assert_eq!((call.flow, call.target), (Flow::Call, Some(0x1010)));
        let table = decode(&[0x4e, 0xfb, 0x00, 0x02], 0x1000, Cpu::M68000).unwrap();
        assert_eq!(table.to_string(), "jmp ($1004,pc,d0.w)");
        assert_eq!((table.flow, table.target), (Flow::IndirectBranch, None));
        // A byte displacement of -1 is the 68020's long form.
        assert_eq!(m68000(&[0x60, 0xff]).as_deref(), Some("bra.s $1001 ;2"));
        assert_eq!(
            m68020(&[0x60, 0xff, 0x00, 0x01, 0x00, 0x00]).as_deref(),
            Some("bra.l $11002 ;6")
        );
        both(&[0x4e, 0x41], "trap #$1 ;2");
        both(&[0x4e, 0x76], "trapv ;2");
        both(&[0x4a, 0xfc], "illegal ;2");
        both(&[0x4e, 0x72, 0x27, 0x00], "stop #$2700 ;4");
        both(&[0x41, 0xbc, 0x00, 0x10], "chk.w #$10,d0 ;4");
        both(&[0xa0, 0x00], "linea $a000 ;2");
        assert_eq!(m68000(&[0xf2, 0x00]).as_deref(), Some("linef $f200 ;2"));
        assert_eq!(m68020(&[0xf2, 0x00, 0x00, 0x00]), None);
        assert_eq!(
            decode(&[0xa0, 0x00], 0, Cpu::M68000).map(|i| i.flow),
            Some(Flow::Trap)
        );
        // jsr and jmp take control modes only.
        assert_eq!(m68000(&[0x4e, 0x98]), None);
        assert_eq!(m68000(&[0x4e, 0xc0]), None);
    }

    #[test]
    fn arithmetic_logic_and_bits() {
        both(&[0xd0, 0x41], "add.w d1,d0 ;2");
        both(&[0xd1, 0x50], "add.w d0,(a0) ;2");
        both(&[0xd1, 0xc8], "adda.l a0,a0 ;2");
        both(&[0xd1, 0x41], "addx.w d1,d0 ;2");
        both(&[0x93, 0x08], "subx.b -(a0),-(a1) ;2");
        both(&[0x52, 0x88], "addq.l #$1,a0 ;2");
        both(&[0x51, 0x40], "subq.w #$8,d0 ;2");
        both(&[0xb0, 0x7c, 0x00, 0x0a], "cmp.w #$a,d0 ;4");
        both(&[0x0c, 0x40, 0x00, 0x0a], "cmpi.w #$a,d0 ;4");
        both(&[0xb1, 0x0a], "cmpm.b (a2)+,(a0)+ ;2");
        both(&[0xb1, 0x80], "eor.l d0,d0 ;2");
        both(&[0x02, 0x7c, 0xf8, 0xff], "andi.w #$f8ff,sr ;4");
        both(&[0x00, 0x3c, 0x00, 0x10], "ori.b #$10,ccr ;4");
        both(&[0x44, 0xc0], "move.w d0,ccr ;2");
        both(&[0x40, 0xc0], "move.w sr,d0 ;2");
        both(&[0x4e, 0x60], "move.l a0,usp ;2");
        both(&[0xc1, 0x41], "exg d0,d1 ;2");
        both(&[0xc1, 0x49], "exg a0,a1 ;2");
        both(&[0xc1, 0x89], "exg d0,a1 ;2");
        both(&[0xc1, 0x00], "abcd d0,d0 ;2");
        both(&[0x81, 0x09], "sbcd -(a1),-(a0) ;2");
        both(&[0x48, 0x10], "nbcd (a0) ;2");
        both(&[0xc0, 0xc1], "mulu.w d1,d0 ;2");
        both(&[0x81, 0xfc, 0x00, 0x0a], "divs.w #$a,d0 ;4");
        both(&[0x48, 0x40], "swap d0 ;2");
        both(&[0x48, 0x80], "ext.w d0 ;2");
        both(&[0x48, 0xc0], "ext.l d0 ;2");
        both(&[0x08, 0x00, 0x00, 0x1f], "btst #$1f,d0 ;4");
        both(&[0x01, 0x10], "btst d0,(a0) ;2");
        both(&[0x01, 0x3c, 0x00, 0x55], "btst d0,#$55 ;4");
        both(&[0x08, 0xd0, 0x00, 0x07], "bset #$7,(a0) ;4");
        both(&[0xe5, 0x48], "lsl.w #$2,d0 ;2");
        both(&[0xe0, 0x80], "asr.l #$8,d0 ;2");
        both(&[0xe3, 0x38], "rol.b d1,d0 ;2");
        both(&[0xe4, 0xd0], "roxr.w (a0) ;2");
        both(&[0x50, 0xc0], "st d0 ;2");
        both(&[0x4a, 0xd0], "tas (a0) ;2");
        // Byte operations on address registers, immediate destinations.
        assert_eq!(m68000(&[0xd0, 0x08]), None);
        assert_eq!(m68000(&[0x50, 0x08]), None);
        assert_eq!(m68000(&[0x06, 0x3c, 0x00, 0x00, 0x00, 0x00]), None);
        assert_eq!(m68000(&[0x08, 0x3c, 0x00, 0x00, 0x00, 0x00]), None);
        // exg has no opmode 10000.
        assert_eq!(m68000(&[0xc1, 0x80]), None);
        // An extension word with a scale is not 68000 code.
        assert_eq!(m68000(&[0x34, 0x30, 0x14, 0x04]), None);
    }

    #[test]
    fn m68020_additions() {
        let d = |bytes: &[u8], expected: &str| {
            assert_eq!(m68020(bytes).as_deref(), Some(expected));
            assert_eq!(m68000(bytes), None, "{expected} is not 68000 code");
        };
        d(&[0x34, 0x30, 0x14, 0x04], "move.w ($4,a0,d1.w*4),d2 ;4");
        d(
            &[0x20, 0x30, 0x15, 0x22, 0x00, 0x10, 0x00, 0x20],
            "move.l ([$10,a0,d1.w*4],$20),d0 ;8",
        );
        d(
            &[0x20, 0x30, 0x15, 0x26, 0x00, 0x10, 0x00, 0x20],
            "move.l ([$10,a0],d1.w*4,$20),d0 ;8",
        );
        d(
            &[0x20, 0x30, 0x01, 0x70, 0x00, 0x01, 0x00, 0x00],
            "move.l ($10000,a0),d0 ;8",
        );
        d(
            &[0x20, 0x3b, 0x01, 0x61, 0x00, 0x10],
            "move.l ([$1012,pc]),d0 ;6",
        );
        d(&[0x49, 0xc0], "extb.l d0 ;2");
        d(&[0x4c, 0x01, 0x08, 0x00], "muls.l d1,d0 ;4");
        d(&[0x4c, 0x01, 0x04, 0x01], "mulu.l d1,d1:d0 ;4");
        d(&[0x4c, 0x41, 0x08, 0x02], "divsl.l d1,d2:d0 ;4");
        d(&[0x4c, 0x41, 0x04, 0x02], "divu.l d1,d2:d0 ;4");
        d(&[0x4c, 0x41, 0x00, 0x00], "divu.l d1,d0 ;4");
        d(&[0xe9, 0xc0, 0x11, 0x08], "bfextu d0{4:8},d1 ;4");
        d(&[0xef, 0xd0, 0x18, 0x22], "bfins d1,(a0){d0:d2} ;4");
        d(&[0xe8, 0xc0, 0x00, 0x00], "bftst d0{0:32} ;4");
        d(&[0x4e, 0x74, 0x00, 0x08], "rtd #$8 ;4");
        d(&[0x4e, 0x7a, 0x08, 0x01], "movec vbr,d0 ;4");
        d(&[0x42, 0xc0], "move.w ccr,d0 ;2");
        d(&[0x48, 0x48], "bkpt #$0 ;2");
        d(&[0x51, 0xfc], "trapf ;2");
        d(&[0x4a, 0x48], "tst.w a0 ;2");
        d(&[0x0e, 0x10, 0x08, 0x00], "moves.b d0,(a0) ;4");
        d(&[0x0a, 0xd0, 0x00, 0x41], "cas.b d1,d1,(a0) ;4");
        d(&[0x00, 0xd0, 0x08, 0x00], "chk2.b (a0),d0 ;4");
        d(&[0x81, 0x41, 0x00, 0x30], "pack d1,d0,#$30 ;4");
        // Reserved full-format selections.
        assert_eq!(m68020(&[0x20, 0x30, 0x01, 0x04]), None);
        assert_eq!(m68020(&[0x20, 0x30, 0x01, 0x18]), None);
        assert_eq!(m68020(&[0x20, 0x30, 0x01, 0x54]), None);
    }

    #[test]
    fn truncated_words_do_not_decode() {
        assert_eq!(m68000(&[0x4e]), None);
        assert_eq!(m68000(&[0x30, 0x3c, 0x12]), None);
        assert_eq!(
            m68000(&[0x23, 0xfc, 0x12, 0x34, 0x56, 0x78, 0x00, 0xff]),
            None
        );
    }
}

/// Vectors checked against GNU objdump 2.42 (see
/// `tests/fixtures/m68k/README.md`).
#[cfg(test)]
mod vectors {
    use super::*;

    fn fixture(name: &str) -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/m68k")
            .join(name);
        std::fs::read_to_string(path).unwrap()
    }

    fn cpu(name: &str) -> Cpu {
        match name {
            "68000" => Cpu::M68000,
            "68020" => Cpu::M68020,
            other => panic!("{other}"),
        }
    }

    /// Each line is a processor, the bytes of one instruction and its
    /// text at address 0x1000: the mnemonic, operands and length objdump
    /// gave for the same bytes.
    #[test]
    fn text_and_length_of_each_checked_instruction() {
        let mut checked = 0;
        for line in fixture("decode.txt").lines() {
            let mut fields = line.splitn(3, ' ');
            let cpu = cpu(fields.next().unwrap());
            let hex = fields.next().unwrap();
            let text = fields.next().unwrap();
            let bytes: Vec<u8> = (0..hex.len() / 2)
                .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
                .collect();
            let decoded = decode(&bytes, 0x1000, cpu).unwrap_or_else(|| panic!("{line}"));
            assert_eq!(decoded.to_string(), text, "{line}");
            assert_eq!(usize::from(decoded.len), bytes.len(), "{line}");
            // One byte less is a truncated instruction, never a shorter one.
            assert!(
                decode(&bytes[..bytes.len() - 1], 0x1000, cpu).is_none(),
                "{line}"
            );
            checked += 1;
        }
        assert!(checked > 1000, "{checked}");
    }

    /// Every first word, followed by eleven copies of one extension word:
    /// whether it decodes, and to how many words.
    #[test]
    fn acceptance_and_length_of_every_first_word() {
        let mut tables = 0;
        for line in fixture("opcode-map.txt").lines() {
            let mut fields = line.split(' ');
            let cpu = cpu(fields.next().unwrap());
            let pattern = u16::from_str_radix(fields.next().unwrap(), 16).unwrap();
            let mut opcode = 0_u32;
            for run in fields {
                let (words, count) = run.split_once('*').unwrap();
                let (words, count): (u8, u32) = (words.parse().unwrap(), count.parse().unwrap());
                for _ in 0..count {
                    let mut bytes = [0_u8; 24];
                    bytes[..2].copy_from_slice(&(opcode as u16).to_be_bytes());
                    for chunk in bytes[2..].chunks_mut(2) {
                        chunk.copy_from_slice(&pattern.to_be_bytes());
                    }
                    let decoded = decode(&bytes, 0x1000, cpu).map_or(0, |i| i.len / 2);
                    assert_eq!(decoded, words, "{cpu:?} {opcode:04x} {pattern:04x}");
                    opcode += 1;
                }
            }
            assert_eq!(opcode, 0x1_0000);
            tables += 1;
        }
        assert_eq!(tables, 4);
    }
}
