use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

use crate::ir::{
    ARM32_CONTROL_IR_SCHEMA_VERSION, Aarch64Condition, Arm32Condition, BinaryOp, ControlTarget,
    Effect, EffectiveAddress, EffectiveAddressParts, IrBlock, Location, MIPS_O32_IR_SCHEMA_VERSION,
    RegisterSlice, Value,
};
use crate::ssa::{DefinitionId, DefinitionOrigin, EffectBindings, FunctionSsa, SsaBlock, Variable};

const MAX_DEPTH: usize = 64;
const MAX_FACTS: usize = 131_072;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StackRegister {
    Rsp,
    Sp,
    Esp,
    /// Real-mode `SS:SP`: the 16-bit slice of the `esp` root that ia.sinc's
    /// `x86-16-real.pspec` addresses with a word operand.
    Esp16,
    ArmR13,
    MipsR29,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StackAccessKind {
    Read,
    Write,
}

/// An inferred address for an explicit memory effect, relative to SP at entry.
/// This does not refine or partition the IR memory state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackAccess {
    pub kind: StackAccessKind,
    pub width_bits: u16,
    pub entry_register: StackRegister,
    pub displacement: i64,
    pub base_definition: DefinitionId,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Address {
    register: StackRegister,
    displacement: i64,
}

impl Address {
    fn add(self, displacement: i64) -> Self {
        let displacement = self.displacement.wrapping_add(displacement);
        Self {
            displacement: match self.register {
                StackRegister::Esp | StackRegister::ArmR13 | StackRegister::MipsR29 => {
                    i64::from(displacement as i32)
                }
                // A real-mode effective offset is 16-bit and wraps there.
                StackRegister::Esp16 => i64::from(displacement as i16),
                StackRegister::Rsp | StackRegister::Sp => displacement,
            },
            ..self
        }
    }
}

pub(super) struct Resolver<'a> {
    blocks: &'a BTreeMap<u64, &'a IrBlock>,
    ssa_blocks: &'a BTreeMap<u64, &'a SsaBlock>,
    ssa: &'a FunctionSsa,
    schema_version: u32,
    facts: HashMap<DefinitionId, Option<Address>>,
}

impl<'a> Resolver<'a> {
    pub fn new(
        blocks: &'a BTreeMap<u64, &'a IrBlock>,
        ssa_blocks: &'a BTreeMap<u64, &'a SsaBlock>,
        ssa: &'a FunctionSsa,
        schema_version: u32,
    ) -> Self {
        Self {
            blocks,
            ssa_blocks,
            ssa,
            schema_version,
            facts: HashMap::new(),
        }
    }

    pub fn accesses(&mut self, effect: &Effect, binding: &EffectBindings) -> Vec<StackAccess> {
        use StackAccessKind::{Read, Write};
        let mut accesses = Vec::new();
        match effect {
            Effect::Write {
                destination, value, ..
            } => {
                self.observe_value(value, binding, &mut accesses);
                if let Location::Memory { address, bits } = destination {
                    self.observe(address, binding, *bits, Write, 1, &mut accesses);
                }
            }
            Effect::StorePair {
                address,
                element_bits,
                first,
                second,
            } => {
                self.observe_value(first, binding, &mut accesses);
                self.observe_value(second, binding, &mut accesses);
                self.observe(address, binding, *element_bits, Write, 2, &mut accesses);
            }
            Effect::StoreMemoryLanes {
                address,
                register_bits,
                values,
                ..
            } => {
                for value in values {
                    self.observe_value(value, binding, &mut accesses);
                }
                let registers = u16::try_from(values.len()).unwrap_or(0);
                self.observe(
                    address,
                    binding,
                    *register_bits,
                    Write,
                    registers,
                    &mut accesses,
                );
            }
            Effect::StoreWords32 { address, values } => {
                for value in values {
                    self.observe_value(value, binding, &mut accesses);
                }
                let count = u16::try_from(values.len()).unwrap_or(0);
                self.observe(address, binding, 32, Write, count, &mut accesses);
            }
            Effect::DiscardLoad { address, bits } => {
                self.observe(address, binding, *bits, Read, 1, &mut accesses);
            }
            // `push22`/`pop22` of the flag word move through `SS:SP` exactly
            // as a `PUSH`/`POP` of a register does.
            Effect::X86PushFlags { address } => {
                self.observe(address, binding, 16, Write, 1, &mut accesses);
            }
            Effect::X86PopFlags { address } => {
                self.observe(address, binding, 16, Read, 1, &mut accesses);
            }
            // A memory `XCHG` both reads and writes its Mem16 operand, so a
            // BP-based exchange contributes both stack accesses.
            Effect::X86Exchange { address, bits, .. } => {
                self.observe(address, binding, *bits, Read, 1, &mut accesses);
                self.observe(address, binding, *bits, Write, 1, &mut accesses);
            }
            // `ia.sinc:3406`/`:3412`/`:3447`: the BP push, the frame-word
            // push and every copy destination are SS stack writes; a copy
            // source is a read through its segment.
            Effect::X86EnterFrame {
                frames,
                source_segment,
                ..
            } => {
                let (copies, pushes_frame_word) = crate::ir::x86_enter_shape(*frames);
                let sp = RegisterSlice {
                    root: "esp".into(),
                    low_bit: 0,
                    bits: 16,
                };
                let bp = RegisterSlice {
                    root: "ebp".into(),
                    low_bit: 0,
                    bits: 16,
                };
                let address = |segment: &str, base: RegisterSlice, displacement: i64| {
                    EffectiveAddress::from(EffectiveAddressParts {
                        segment: Some(segment.to_owned()),
                        linear_bits: Some(32),
                        base: Some(base),
                        index: None,
                        index_signed: false,
                        scale: 1,
                        displacement,
                        address_bits: 16,
                        absolute: None,
                    })
                };
                self.observe(
                    &address("ss", sp.clone(), -2),
                    binding,
                    16,
                    Write,
                    1,
                    &mut accesses,
                );
                let source_segment = source_segment.as_deref().unwrap_or("ds");
                for copy in 1..=i64::from(copies) {
                    self.observe(
                        &address(source_segment, bp.clone(), -2 * copy),
                        binding,
                        16,
                        Read,
                        1,
                        &mut accesses,
                    );
                    self.observe(
                        &address("ss", sp.clone(), -(2 + 2 * copy)),
                        binding,
                        16,
                        Write,
                        1,
                        &mut accesses,
                    );
                }
                if pushes_frame_word {
                    self.observe(
                        &address(
                            "ss",
                            sp,
                            -(4 + 2 * i64::from(crate::ir::x86_enter_frame_words(*frames))),
                        ),
                        binding,
                        16,
                        Write,
                        1,
                        &mut accesses,
                    );
                }
            }
            Effect::Flags { left, right, .. } | Effect::Arm32GuardedFlags { left, right, .. } => {
                self.observe_value(left, binding, &mut accesses);
                self.observe_value(right, binding, &mut accesses);
            }
            Effect::X86Divide {
                divisor: source, ..
            }
            | Effect::X86WideMultiply {
                multiplier: source, ..
            }
            | Effect::X86WideMultiplySlices {
                multiplier: source, ..
            }
            | Effect::X86DivideSlices {
                divisor: source, ..
            }
            | Effect::X86BitCount { source, .. }
            | Effect::X86Float { source, .. } => {
                self.observe_value(source, binding, &mut accesses);
            }
            Effect::X86BitTest {
                target: Location::Memory { address, bits },
                update,
                ..
            } => {
                self.observe(address, binding, *bits, Read, 1, &mut accesses);
                if update.is_some() {
                    self.observe(address, binding, *bits, Write, 1, &mut accesses);
                }
            }
            Effect::Aarch64Branch {
                condition:
                    Aarch64Condition::Zero { value, .. } | Aarch64Condition::Bit { value, .. },
                ..
            }
            | Effect::Arm32Branch {
                condition: Arm32Condition::Zero { value, .. },
                ..
            }
            | Effect::Arm32Return { target: value }
            | Effect::RegisterReturn { target: value } => {
                self.observe_value(value, binding, &mut accesses)
            }
            Effect::MipsReturn { target } if self.schema_version >= MIPS_O32_IR_SCHEMA_VERSION => {
                self.observe_value(target, binding, &mut accesses);
            }
            Effect::MipsBranch { left, right, .. }
                if self.schema_version >= MIPS_O32_IR_SCHEMA_VERSION =>
            {
                self.observe_value(left, binding, &mut accesses);
                self.observe_value(right, binding, &mut accesses);
            }
            Effect::RiscvBranch { left, right, .. } => {
                self.observe_value(left, binding, &mut accesses);
                self.observe_value(right, binding, &mut accesses);
            }
            Effect::Branch {
                target: ControlTarget::Indirect { value },
                ..
            }
            | Effect::Call {
                target: ControlTarget::Indirect { value },
            }
            | Effect::AbiCall {
                target: ControlTarget::Indirect { value },
                ..
            } => {
                self.observe_value(value, binding, &mut accesses);
            }
            _ => {}
        }
        accesses
    }

    fn observe_value(
        &mut self,
        value: &Value,
        binding: &EffectBindings,
        accesses: &mut Vec<StackAccess>,
    ) {
        match value {
            Value::Read { location } => {
                if let Location::Memory { address, bits } = location.as_ref() {
                    self.observe(address, binding, *bits, StackAccessKind::Read, 1, accesses);
                }
            }
            Value::ReadMemoryLanes { address, bits, .. } => {
                self.observe(address, binding, *bits, StackAccessKind::Read, 1, accesses);
            }
            Value::Extend { value, .. }
            | Value::ByteSwap { value, .. }
            | Value::CountLeadingZeros { value, .. }
            | Value::RepeatLane { value, .. }
            | Value::PackedShiftLeft { value, .. } => self.observe_value(value, binding, accesses),
            Value::Binary { left, right, .. }
            | Value::MultiplyHigh { left, right, .. }
            | Value::MipsDivide { left, right, .. }
            | Value::PackedBinary { left, right, .. }
            | Value::Arm32Add8Ge { left, right }
            | Value::Select {
                when_true: left,
                when_false: right,
                ..
            } => {
                self.observe_value(left, binding, accesses);
                self.observe_value(right, binding, accesses);
            }
            Value::Arm32Select8 { left, right, ge } => {
                self.observe_value(left, binding, accesses);
                self.observe_value(right, binding, accesses);
                self.observe_value(ge, binding, accesses);
            }
            Value::Aarch64Intrinsic { operands, .. } => {
                for operand in operands {
                    self.observe_value(operand, binding, accesses);
                }
            }
            Value::Constant { .. } | Value::Address { .. } | Value::Aarch64Aes { .. } => {}
        }
    }

    fn observe(
        &mut self,
        source: &EffectiveAddress,
        binding: &EffectBindings,
        width_bits: u16,
        kind: StackAccessKind,
        elements: u16,
        accesses: &mut Vec<StackAccess>,
    ) {
        if width_bits == 0 || !width_bits.is_multiple_of(8) {
            return;
        }
        let Some(base_definition) = self.base(source, binding) else {
            return;
        };
        let Some(base) = self.resolve(base_definition, 0) else {
            return;
        };
        let address = base.add(source.displacement);
        for index in 0..elements {
            accesses.push(StackAccess {
                kind,
                width_bits,
                entry_register: address.register,
                displacement: address
                    .add(i64::from(index) * i64::from(width_bits / 8))
                    .displacement,
                base_definition,
            });
        }
    }

    fn base(&self, source: &EffectiveAddress, binding: &EffectBindings) -> Option<DefinitionId> {
        // Real mode: ia.sinc:1119-1135 gives a BP-based Mem16 the SS segment,
        // and `push`/`pop`/`ret` address SS:SP directly. A copy of SP in BP
        // keeps the frame fixed, so both resolve through the definition chain.
        // Any other segment is an ordinary memory access, not a stack one.
        let real_mode = self.schema_version >= crate::ir::X86_16_SEGMENT_IR_SCHEMA_VERSION
            && source.address_bits == 16
            && source.segment.as_deref() == Some("ss");
        if !(matches!(source.address_bits, 32 | 64) || real_mode)
            || source.absolute.is_some()
            || (source.segment.is_some() && !real_mode)
            || source.index.is_some()
        {
            return None;
        }
        let base = source.base.as_ref()?;
        if base.bits != source.address_bits {
            return None;
        }
        self.register_definition(base, binding)
    }

    fn register_definition(
        &self,
        slice: &RegisterSlice,
        binding: &EffectBindings,
    ) -> Option<DefinitionId> {
        // Real mode names a 16-bit slice of a 32-bit register root.
        let real_mode = self.schema_version >= crate::ir::X86_16_SEGMENT_IR_SCHEMA_VERSION
            && slice.low_bit == 0
            && slice.bits == 16
            && slice.root_bits() == 32;
        if (slice.low_bit != 0 || slice.bits != slice.root_bits()) && !real_mode {
            return None;
        }
        binding.reads.iter().copied().find(|id| {
            self.ssa.definitions.get(*id as usize).is_some_and(|definition| {
                matches!(&definition.variable, Variable::Register { root } if *root == slice.root)
            })
        })
    }

    fn resolve(&mut self, id: DefinitionId, depth: usize) -> Option<Address> {
        if let Some(cached) = self.facts.get(&id) {
            return *cached;
        }
        if depth >= MAX_DEPTH || self.facts.len() >= MAX_FACTS {
            return None;
        }
        // Until proved, a cycle contributes no address fact.
        self.facts.insert(id, None);
        let result = self.derive(id, depth + 1);
        self.facts.insert(id, result);
        result
    }

    fn derive(&mut self, id: DefinitionId, depth: usize) -> Option<Address> {
        let definition = self.ssa.definitions.get(id as usize)?;
        let Variable::Register { root } = &definition.variable else {
            return None;
        };
        match &definition.origin {
            DefinitionOrigin::LiveIn => {
                let register = match root.as_str() {
                    "rsp" => StackRegister::Rsp,
                    "sp" => StackRegister::Sp,
                    // Schema 69 is the real-mode one; there `esp` is the
                    // 16-bit SP of x86-16.cspec's stack pointer.
                    "esp" if self.schema_version >= crate::ir::X86_16_SEGMENT_IR_SCHEMA_VERSION => {
                        StackRegister::Esp16
                    }
                    "esp" => StackRegister::Esp,
                    "arm_r13" if self.schema_version >= ARM32_CONTROL_IR_SCHEMA_VERSION => {
                        StackRegister::ArmR13
                    }
                    "mips_r29" if self.schema_version >= MIPS_O32_IR_SCHEMA_VERSION => {
                        StackRegister::MipsR29
                    }
                    _ => return None,
                };
                Some(Address {
                    register,
                    displacement: 0,
                })
            }
            DefinitionOrigin::Phi { inputs, .. } => {
                let mut common = None;
                for input in inputs {
                    if input.definition == id {
                        continue;
                    }
                    let address = self.resolve(input.definition, depth)?;
                    if common.is_some_and(|known| known != address) {
                        return None;
                    }
                    common = Some(address);
                }
                common
            }
            DefinitionOrigin::Effect {
                block,
                instruction,
                effect_index,
            } => {
                let instructions = &self.blocks.get(block)?.instructions;
                let position = instructions
                    .binary_search_by_key(instruction, |row| row.address)
                    .ok()?;
                let source = instructions.get(position)?;
                let ssa_instruction = self.ssa_blocks.get(block)?.instructions.get(position)?;
                if ssa_instruction.address != *instruction {
                    return None;
                }
                let binding = ssa_instruction.effects.get(*effect_index)?;
                let source_effect = source.effects.get(*effect_index)?;
                if let Effect::X86EnterFrame {
                    allocation, frames, ..
                } = source_effect
                {
                    if !binding.writes.contains(&id) {
                        return None;
                    }
                    let (_, pushes_frame_word) = crate::ir::x86_enter_shape(*frames);
                    let frame_words = crate::ir::x86_enter_frame_words(*frames);
                    let (slice, displacement) = match root.as_str() {
                        "esp" => (
                            RegisterSlice {
                                root: "esp".into(),
                                low_bit: 0,
                                bits: 16,
                            },
                            2 + i64::from(frame_words) * 2
                                + i64::from(pushes_frame_word) * 2
                                + i64::from(*allocation),
                        ),
                        "ebp" => (
                            RegisterSlice {
                                root: "ebp".into(),
                                low_bit: 0,
                                bits: 16,
                            },
                            2,
                        ),
                        _ => return None,
                    };
                    let entry = self.register_definition(&slice, binding)?;
                    let address = self.resolve(entry, depth)?;
                    return Some(address.add(-displacement));
                }
                if binding.effect_index != *effect_index || binding.writes.as_slice() != [id] {
                    return None;
                }
                let Effect::Write {
                    destination: Location::Register { slice },
                    value,
                    zero_extend_upper: false,
                } = source.effects.get(*effect_index)?
                else {
                    return None;
                };
                let real_mode = self.schema_version >= crate::ir::X86_16_SEGMENT_IR_SCHEMA_VERSION
                    && slice.bits == 16
                    && slice.low_bit == 0
                    && slice.root_bits() == 32;
                if (!matches!(slice.bits, 32 | 64)
                    || slice.bits != slice.root_bits()
                    || slice.low_bit != 0)
                    && !real_mode
                    || slice.root != *root
                {
                    return None;
                }
                self.value_address(value, binding, depth, slice.bits)
            }
            DefinitionOrigin::Unknown { .. } => None,
        }
    }

    fn value_address(
        &mut self,
        value: &Value,
        binding: &EffectBindings,
        depth: usize,
        width: u8,
    ) -> Option<Address> {
        if depth >= MAX_DEPTH {
            return None;
        }
        match value {
            Value::Read { location } => {
                let Location::Register { slice } = location.as_ref() else {
                    return None;
                };
                if slice.bits != width {
                    return None;
                }
                let id = self.register_definition(slice, binding)?;
                self.resolve(id, depth)
            }
            Value::Address { address, bits }
                if *bits == u16::from(width) && address.address_bits == width =>
            {
                let id = self.base(address, binding)?;
                Some(self.resolve(id, depth)?.add(address.displacement))
            }
            Value::Binary {
                op: BinaryOp::Add,
                left,
                right,
                bits,
            } if *bits == u16::from(width) => {
                let (base, displacement) = if let Some(value) = constant(right) {
                    (left, value)
                } else {
                    (right, constant(left)?)
                };
                Some(
                    self.value_address(base, binding, depth + 1, width)?
                        .add(displacement),
                )
            }
            Value::Binary {
                op: BinaryOp::Subtract,
                left,
                right,
                bits,
            } if *bits == u16::from(width) => {
                let displacement = constant(right)?.wrapping_neg();
                Some(
                    self.value_address(left, binding, depth + 1, width)?
                        .add(displacement),
                )
            }
            Value::Binary {
                op: BinaryOp::Or | BinaryOp::Xor,
                left,
                right,
                bits,
            } if *bits == u16::from(width) => {
                if constant(left) == Some(0) {
                    self.value_address(right, binding, depth + 1, width)
                } else if constant(right) == Some(0) {
                    self.value_address(left, binding, depth + 1, width)
                } else {
                    None
                }
            }
            _ => None,
        }
    }
}

fn constant(value: &Value) -> Option<i64> {
    match value {
        Value::Constant { value, bits: 64 } => Some(*value as i64),
        Value::Constant { value, bits } if (1..64).contains(bits) => {
            Some((value & ((1u64 << bits) - 1)) as i64)
        }
        _ => None,
    }
}
