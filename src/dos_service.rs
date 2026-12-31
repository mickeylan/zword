//! What an MS-DOS `INT 21h` service does to the path that issued it.
//!
//! `Ghidra/Processors/x86/data/languages/ia.sinc:3703` decodes `INT imm8` as
//! a `swi` userop and a `call [intloc]`. The userop's implementation is not
//! defined there; this is not an explicit IVT/stack model and does not prove
//! any particular DOS handler effects. Nothing in Ghidra's
//! x86 language definitions gives an `AH` value a meaning, so the facts this
//! module encodes are not from Ghidra. They are from Ralf Brown's Interrupt
//! List, release 61 (16jul00), and each one is cited where it is used.
//!
//! Two facts are worth knowing about a `DOS` call:
//!
//! * Normal DOS `AH = 00h`, `31h` and `4Ch` do not fall through to the next
//!   instruction. Termination-vector callbacks and modified/self-parent PSPs
//!   are not resolved by this straight-line model.
//! * `AH = 25h` installs a handler. Its `DS:DX` argument is the one place a
//!   real-mode DOS program names code that nothing else in the image points
//!   at, so the bytes it addresses are worth decoding.
//!
//! Other services retain a *possible* fall-through; this is not proof that
//! their handlers return. It is the conservative reading, and it is what
//! this analysis assumed before it read `AH` at all: claiming "no return"
//! where the service is merely unnamed would drop reachable code silently.
//!
//! The facts a service reads are register values, so they are only known as
//! far as a path has set them. Within a block that is a straight-line walk
//! from its start; across blocks it is the meet of every predecessor, which
//! [`function_entry_facts`] computes from a reachable graph and
//! [`entry_facts_from`] from the edges a discovery pass recorded. A join
//! keeps only what every path proves. See [`Arguments`].

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use iced_x86::{
    Code, Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic,
    OpAccess, OpKind, Register,
};

/// `INT 20h`: `TERMINATE PROGRAM`, the original DOS termination call.
///
/// RBIL `INT 20` (release 61, `interrup.1/int20.htm`) documents it as
/// "Terminate Program" with "Return: never", and `INT 21/AH=00h` as the same
/// call reached through the dispatcher.
const INT20: u8 = 0x20;
/// `INT 21h`: the DOS function dispatcher.
const DOS_VECTOR: u8 = 0x21;
/// `INT 21/AH=00h`: `TERMINATE PROGRAM`; transfers through INT 22h.
/// RBIL: https://www.ctyme.com/intr/rb-2551.htm (CS must select the PSP).
const AH_TERMINATE: u8 = 0x00;
/// `INT 21/AH=25h`: `SET INTERRUPT VECTOR`; `AL` = vector, `DS:DX` = handler.
/// HelpPC corroboration: https://stanislavs.org/helppc/int_21-25.html
const AH_SET_INTERRUPT_VECTOR: u8 = 0x25;
/// `INT 21/AH=35h`: `GET INTERRUPT VECTOR`; `AL` = vector, `ES:BX` = handler.
/// Its documented outputs are `ES:BX`. Combined with the DOS register
/// preservation convention, this keeps DS for the normal DOS dispatcher;
/// it is not a proof about arbitrary replacement INT 21h handlers.
/// RBIL release 61: https://fd.lod.bz/rbil/interrup/dos_kernel/2135.html
/// Register convention: Randall Hyde, Art of Assembly, 13.3.1:
/// https://www.plantation-productions.com/Webster/www.artofasm.com/DOS/ch13/CH13-4.html
/// Registers not returning a specific value are preserved (AX is not relied on).
const AH_GET_INTERRUPT_VECTOR: u8 = 0x35;
/// `INT 21/AH=30h`: `GET DOS VERSION`; returns `AL/AH/BX/CX` and does not
/// name `DS` or `ES` as outputs, so both keep their caller values under the
/// same DOS register convention. RBIL release 61:
/// https://fd.lod.bz/rbil/interrup/dos_kernel/2130.html
const AH_GET_VERSION: u8 = 0x30;
/// `INT 21/AH=4Ah`: `RESIZE MEMORY BLOCK`; reads `ES:BX` and returns only
/// `CF/AX/BX`, so neither `DS` nor `ES` is an output. RBIL release 61:
/// https://fd.lod.bz/rbil/interrup/dos_kernel/214a.html
const AH_RESIZE_MEMORY: u8 = 0x4a;
/// `INT 21/AH=31h`: `TERMINATE AND STAY RESIDENT`; "Return: never".
/// RBIL: https://www.ctyme.com/intr/rb-2723.htm
const AH_TERMINATE_RESIDENT: u8 = 0x31;
/// `INT 21/AH=4Ch`: `TERMINATE WITH RETURN CODE`; "never returns".
/// RBIL: https://www.ctyme.com/intr/rb-2974.htm
const AH_TERMINATE_WITH_CODE: u8 = 0x4c;

/// What an `INT` does to the path that issued it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    /// The instruction is not a DOS interrupt.
    NotDos,
    /// An `INT` with a conservatively retained possible fall-through. This
    /// does not prove that an unnamed service or handler returns.
    Returns,
    /// `INT 21h` whose `AH` this path does not know. Treated as returning;
    /// no service is named, so nothing here is proved about it.
    Unresolved,
    /// `INT 20h`: `TERMINATE PROGRAM`.
    TerminateInt20,
    /// `INT 21/AH=00h`: `TERMINATE PROGRAM`.
    Terminate,
    /// `INT 21/AH=31h`: `TERMINATE AND STAY RESIDENT`.
    TerminateResident,
    /// `INT 21/AH=4Ch`: `TERMINATE WITH RETURN CODE`.
    TerminateWithCode,
    /// `INT 21/AH=25h`: `SET INTERRUPT VECTOR`. `vector` is `AL` and
    /// `handler_offset` is `DX`, each when the path proves it.
    SetInterruptVector {
        vector: Option<u8>,
        handler_offset: Option<u16>,
    },
    /// `INT 21/AH=35h`: `GET INTERRUPT VECTOR`. `vector` is `AL` when the
    /// path proves it. The handler is returned in `ES:BX`; this is a lookup,
    /// not a registration.
    GetInterruptVector { vector: Option<u8> },
    /// `INT 21/AH=30h`: `GET DOS VERSION`.
    GetVersion,
    /// `INT 21/AH=4Ah`: `RESIZE MEMORY BLOCK`.
    ResizeMemory,
}

impl Service {
    /// Whether the service never returns to the instruction after the `INT`.
    pub fn terminates(self) -> bool {
        matches!(
            self,
            Self::TerminateInt20
                | Self::Terminate
                | Self::TerminateResident
                | Self::TerminateWithCode
        )
    }

    /// Whether the service installs an interrupt handler.
    pub fn installs_handler(self) -> bool {
        matches!(self, Self::SetInterruptVector { .. })
    }

    /// Whether the service leaves the caller's `DS` base unchanged.
    ///
    /// Only a service whose documented return surface names no `DS` value is
    /// listed. `AH=35h` returns `ES:BX` (RBIL release 61, INT 21/AH=35h), so
    /// it does not write `DS`; an unnamed or unresolved service keeps no such
    /// proof.
    pub fn preserves_ds(self) -> bool {
        matches!(
            self,
            Self::GetInterruptVector { .. } | Self::GetVersion | Self::ResizeMemory
        )
    }

    /// Whether the service leaves the caller's `ES` base unchanged.
    ///
    /// `AH=35h` returns `ES:BX`, so it is excluded; `AH=30h` and `AH=4Ah`
    /// name no `ES` output in their documented return surfaces.
    pub fn preserves_es(self) -> bool {
        matches!(self, Self::GetVersion | Self::ResizeMemory)
    }
}

/// The `AX` and `DX` values a DOS service reads, as far as one straight-line
/// path from a block start has established them.
///
/// A value is dropped by anything that could change it: a write the
/// instruction info attributes to the register, or any transfer of control,
/// because the code it transfers to is not part of this path. That is why a
/// registration reached as a branch target, or after a call, resolves to
/// nothing rather than to a value guessed from further away.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Arguments {
    /// The whole of `AX`, when no half has been set on its own.
    ax: Option<u16>,
    /// `AH`, when it was set as a byte.
    ah: Option<u8>,
    /// `AL`, when it was set as a byte.
    al: Option<u8>,
    /// `DX`.
    dx: Option<u16>,
    /// Linear base represented by the current `CS`, supplied by the caller.
    cs_base: Option<u64>,
    /// Linear base proven to be selected by `DS`.
    ds_base: Option<u64>,
    /// Linear base proven to be selected by `SS`.
    ss_base: Option<u64>,
    /// `DI` when set by a literal move, such as the relocated selector a
    /// startup path moves into `SS` with `mov ss, di`.
    di: Option<u16>,
    /// Segment-base identity copied into `AX` (currently only from `CS`).
    ax_segment: Option<u64>,
    /// The preceding instruction was `push cs`; only an immediate `pop ds`
    /// may consume this proof.
    pushed_cs: bool,
    /// The preceding instruction was `push ss`; only an immediate `pop ds`
    /// may consume this proof.
    pushed_ss: bool,
}

impl Arguments {
    /// Starts a path with a caller-proven linear base for `CS`.
    ///
    /// `DS` deliberately remains unknown: in an MZ program it need not equal
    /// `CS`. A COM entry caller that knows both selectors may use
    /// [`Self::with_segment_bases`] instead.
    pub fn with_cs_base(cs_base: Option<u64>) -> Self {
        Self {
            cs_base,
            ..Self::default()
        }
    }

    /// Starts a path with independently proven `CS` and `DS` linear bases.
    pub fn with_segment_bases(cs_base: Option<u64>, ds_base: Option<u64>) -> Self {
        Self {
            cs_base,
            ds_base,
            ..Self::default()
        }
    }

    /// The linear base selected by `DS`, when established on this path.
    pub fn handler_base(&self) -> Option<u64> {
        self.ds_base
    }

    /// The service number, `AX`'s high byte.
    pub fn ah(&self) -> Option<u8> {
        self.ah.or_else(|| self.ax.map(|word| (word >> 8) as u8))
    }

    /// `AL`, the vector number a `SET INTERRUPT VECTOR` installs.
    pub fn al(&self) -> Option<u8> {
        self.al.or_else(|| self.ax.map(|word| word as u8))
    }

    /// `DX`, the offset of the handler a `SET INTERRUPT VECTOR` installs.
    pub fn dx(&self) -> Option<u16> {
        self.dx
    }

    /// Whether anything at all is known: a value, or a proven segment base.
    pub fn is_known(&self) -> bool {
        self.ax.is_some()
            || self.ah.is_some()
            || self.al.is_some()
            || self.dx.is_some()
            || self.cs_base.is_some()
            || self.ds_base.is_some()
            || self.ss_base.is_some()
            || self.di.is_some()
            || self.ax_segment.is_some()
    }

    /// What both paths agree on. A value one path sets and the other does not
    /// is not a fact at the join, and neither is a value the two set
    /// differently: this is the meet of the two, not either one.
    pub fn meet(&self, other: &Self) -> Self {
        if self == other && !self.pushed_cs && !self.pushed_ss {
            return *self;
        }
        Self {
            ax: agree(self.ax, other.ax),
            ah: agree(self.ah(), other.ah()),
            al: agree(self.al(), other.al()),
            dx: agree(self.dx, other.dx),
            cs_base: agree(self.cs_base, other.cs_base),
            ds_base: agree(self.ds_base, other.ds_base),
            ss_base: agree(self.ss_base, other.ss_base),
            di: agree(self.di, other.di),
            ax_segment: agree(self.ax_segment, other.ax_segment),
            // A stack proof does not survive a join, even when both paths
            // push: the two pushes may be different instructions.
            pushed_cs: false,
            pushed_ss: false,
        }
    }

    /// Forgets every value: the path ended, or the state is not a fact.
    pub fn clear(&mut self) {
        let cs_base = self.cs_base;
        *self = Self::with_cs_base(cs_base);
    }

    /// Applies one instruction to a straight-line path's state.
    ///
    /// Anything that transfers control ends what this path knows: the code it
    /// reaches is not described by the bytes this path decoded.
    pub fn step(&mut self, instruction: &Instruction, info: &mut InstructionInfoFactory) {
        if instruction.flow_control() != FlowControl::Next {
            self.clear();
            return;
        }
        self.step_across(instruction, info);
    }

    /// Applies one instruction to the facts its successors may read.
    ///
    /// A branch writes no register, so a `jmp` or a `jcc` keeps the values a
    /// later block reads. A call, a return and a trap do not: the code they
    /// transfer to decides those registers, and it is not this path.
    /// [`Self::step`] is this rule with every transfer of control dropped.
    pub fn step_across(&mut self, instruction: &Instruction, info: &mut InstructionInfoFactory) {
        self.step_across_with_callee(instruction, info, false);
    }

    /// As [`Self::step_across`], but a direct call whose callee is proven not
    /// to write `DS`, or a returning DOS service whose documented return
    /// surface names no `DS` value, keeps the `DS` base.
    ///
    /// The transfer is still a transfer: a call may return values in `AX`
    /// and `DX`, and an interrupt may change them, so only `DS` survives. A
    /// near `call` itself writes no other register this model tracks.
    /// `preserves_ds` must come from the callee's own complete CFG
    /// (`function_preserves_ds`) or from a cited service contract, not from a
    /// scan of nearby bytes; a false proof would attach a handler root to the
    /// wrong segment.
    pub fn step_across_with_callee(
        &mut self,
        instruction: &Instruction,
        info: &mut InstructionInfoFactory,
        preserves_ds: bool,
    ) {
        if instruction.is_invalid() {
            self.clear();
            return;
        }
        if matches!(
            instruction.flow_control(),
            FlowControl::Call | FlowControl::Interrupt
        ) && preserves_ds
        {
            let ds_base = self.ds_base;
            self.clear();
            self.ds_base = ds_base;
            return;
        }
        if matches!(
            instruction.flow_control(),
            FlowControl::Call
                | FlowControl::IndirectCall
                | FlowControl::Return
                | FlowControl::Interrupt
                | FlowControl::Exception
                | FlowControl::XbeginXabortXend
        ) {
            self.clear();
            return;
        }
        let old_ah = self.ah();
        let old_al = self.al();
        let old_ax_segment = self.ax_segment;
        let old_di = self.di;
        let old_ax = self.ax.or_else(|| Some((u16::from(self.ah()?) << 8) | u16::from(self.al()?)));
        let pops_ds = instruction.mnemonic() == Mnemonic::Pop
            && instruction.op0_kind() == OpKind::Register
            && instruction.op0_register() == Register::DS;
        let pop_ds_after_push_cs = self.pushed_cs && pops_ds;
        let pop_ds_after_push_ss = self.pushed_ss && pops_ds;
        self.pushed_cs = false;
        self.pushed_ss = false;
        for used in info.info(instruction).used_registers() {
            if writes(used.access()) {
                self.kill(used.register());
            }
        }
        // Few instructions are named, and each is the assembler's own way of
        // writing a constant operand: `mov dx, offset handler`,
        // `mov ax, 251Bh`, `mov ah, 4Ch`, and the `xor reg, reg` idiom.
        match instruction.code() {
            Code::Mov_r16_imm16 if instruction.op0_kind() == OpKind::Register => {
                let value = instruction.immediate16();
                match instruction.op0_register() {
                    Register::AX => {
                        self.ax = Some(value);
                        self.ah = None;
                        self.al = None;
                    }
                    Register::DX => self.dx = Some(value),
                    Register::DI => self.di = Some(value),
                    _ => {}
                }
            }
            Code::Mov_r8_imm8 if instruction.op0_kind() == OpKind::Register => {
                let value = instruction.immediate8();
                match instruction.op0_register() {
                    Register::AH => {
                        self.ah = Some(value);
                        self.al = old_al;
                        self.ax = None;
                    }
                    Register::AL => {
                        self.al = Some(value);
                        self.ah = old_ah;
                        self.ax = None;
                    }
                    _ => {}
                }
            }
            _ if instruction.mnemonic() == Mnemonic::Mov
                && instruction.op0_kind() == OpKind::Register
                && instruction.op1_kind() == OpKind::Register
                && instruction.op0_register() == Register::AX
                && instruction.op1_register() == Register::CS =>
            {
                self.ax_segment = self.cs_base;
            }
            _ if instruction.mnemonic() == Mnemonic::Mov
                && instruction.op0_kind() == OpKind::Register
                && instruction.op1_kind() == OpKind::Register
                && instruction.op0_register() == Register::DS
                && instruction.op1_register() == Register::AX =>
            {
                self.ds_base = old_ax_segment.or_else(|| old_ax.map(|selector| u64::from(selector) << 4));
            }
            _ if instruction.mnemonic() == Mnemonic::Mov
                && instruction.op0_kind() == OpKind::Register
                && instruction.op1_kind() == OpKind::Register
                && instruction.op0_register() == Register::SS
                && instruction.op1_register() == Register::DI =>
            {
                self.ss_base = old_di.map(|selector| u64::from(selector) << 4);
            }
            _ if pop_ds_after_push_cs => self.ds_base = self.cs_base,
            _ if pop_ds_after_push_ss => self.ds_base = self.ss_base,
            _ if instruction.mnemonic() == Mnemonic::Push
                && instruction.op0_kind() == OpKind::Register
                && instruction.op0_register() == Register::CS =>
            {
                self.pushed_cs = true;
            }
            _ if instruction.mnemonic() == Mnemonic::Push
                && instruction.op0_kind() == OpKind::Register
                && instruction.op0_register() == Register::SS =>
            {
                self.pushed_ss = true;
            }
            _ if zeroes_itself(instruction) => match instruction.op0_register() {
                Register::AX => {
                    self.ax = Some(0);
                    self.ah = None;
                    self.al = None;
                }
                Register::AH => {
                    self.ah = Some(0);
                    self.ax = None;
                }
                Register::AL => {
                    self.al = Some(0);
                    self.ax = None;
                }
                Register::DX => self.dx = Some(0),
                _ => {}
            },
            _ => {}
        }
    }

    /// Drops whatever `register` could hold.
    fn kill(&mut self, register: Register) {
        match register {
            Register::AX | Register::EAX | Register::RAX => {
                self.ax = None;
                self.ah = None;
                self.al = None;
                self.ax_segment = None;
            }
            Register::AH => {
                self.al = self.al();
                self.ah = None;
                self.ax = None;
                self.ax_segment = None;
            }
            Register::AL => {
                self.ah = self.ah();
                self.al = None;
                self.ax = None;
                self.ax_segment = None;
            }
            Register::DS => {
                self.ds_base = None;
            }
            Register::SS => {
                self.ss_base = None;
            }
            Register::CS => {
                self.cs_base = None;
            }
            Register::DI | Register::EDI | Register::RDI => {
                self.di = None;
            }
            // A half of `DX` changes `DX`.
            Register::DX | Register::EDX | Register::RDX | Register::DH | Register::DL => {
                self.dx = None;
            }
            _ => {}
        }
    }
}

/// What both paths hold of `value`: only the same value on both.
fn agree<T: PartialEq>(left: Option<T>, right: Option<T>) -> Option<T> {
    match (left, right) {
        (Some(left), Some(right)) if left == right => Some(left),
        _ => None,
    }
}

/// Register facts at the start of a block, proven by every path that reaches
/// it. An address absent from the map is one nothing proves: a function
/// entry, a callback root, or a block whose predecessors disagree.
pub type EntryFacts = BTreeMap<u64, Arguments>;

/// The facts at `address` among `blocks` of one DOS function: the meet of
/// every predecessor's state, with the loader's entry state at `entry`.
///
/// This is the block-level join the straight-line model does not have. It
/// is derived from the reachable graph the caller already decoded, so a
/// block no edge reaches keeps no facts, and a block whose predecessors
/// disagree keeps only what they agree on.
pub(crate) fn function_entry_facts(
    image: &crate::image::Image,
    entry: u64,
    blocks: &[crate::analysis::Block],
) -> EntryFacts {
    let mut facts = EntryFacts::new();
    let Some(entry_block) = blocks.iter().position(|block| block.start == entry) else {
        return facts;
    };
    let mut index = BTreeMap::new();
    for (position, block) in blocks.iter().enumerate() {
        index.insert(block.start, position);
    }
    let mut predecessors = vec![Vec::new(); blocks.len()];
    for (position, block) in blocks.iter().enumerate() {
        for successor in &block.successors {
            if let Some(&target) = index.get(successor) {
                predecessors[target].push(position);
            }
        }
    }
    let seed = entry_state(image, entry);
    // No block has been evaluated yet. Pre-seeding entries would make the
    // first visit compare equal and skip computing the entry block's exit.
    let mut entries: Vec<Option<Arguments>> = vec![None; blocks.len()];
    let mut exits: Vec<Option<Arguments>> = vec![None; blocks.len()];
    let mut queue = std::collections::VecDeque::from([entry_block]);
    let mut info = InstructionInfoFactory::new();
    // Facts only ever get weaker at a join, so the walk settles. The bound
    // stops a pathological graph; stopping early would leave a block with
    // facts its predecessors do not all prove, so it clears them instead.
    let mut visits = 0usize;
    let bound = blocks.len().saturating_mul(4).saturating_add(8);
    let mut settled = true;
    'walk: while let Some(position) = queue.pop_front() {
        visits += 1;
        if visits > bound {
            settled = false;
            break 'walk;
        }
        let mut state = if position == entry_block {
            Some(seed)
        } else {
            None
        };
        for &predecessor in &predecessors[position] {
            let Some(exit) = exits[predecessor] else {
                state = None;
                break;
            };
            state = Some(match state {
                Some(current) => current.meet(&exit),
                None => exit,
            });
        }
        if state == entries[position] {
            continue;
        }
        entries[position] = state;
        exits[position] = state.and_then(|state| block_exit(&mut info, &blocks[position], state));
        for successor in &blocks[position].successors {
            if let Some(&target) = index.get(successor) {
                queue.push_back(target);
            }
        }
    }
    if !settled {
        return EntryFacts::new();
    }
    for (position, block) in blocks.iter().enumerate() {
        if let Some(state) = entries[position]
            && state.is_known()
        {
            facts.insert(block.start, state);
        }
    }
    facts
}

/// The facts `block` leaves for its successors, from `state` at its start.
fn block_exit(
    info: &mut InstructionInfoFactory,
    block: &crate::analysis::Block,
    mut state: Arguments,
) -> Option<Arguments> {
    for record in &block.instructions {
        let bytes = record.bytes.as_slice();
        let mut decoder = Decoder::with_ip(16, bytes, record.address, DecoderOptions::NONE);
        let instruction = decoder.decode();
        if instruction.is_invalid() || instruction.len() != bytes.len() {
            return None;
        }
        state.step_across(&instruction, info);
    }
    Some(state)
}

/// Whether the direct call target at `entry` provably returns without
/// writing `DS`.
///
/// This is the bounded interprocedural fact a registration needs when the
/// program saves and restores nothing around a helper call: a near call
/// writes no `DS` itself, but the callee could. Only a callee whose own
/// reachable graph is complete, warning-free and has no call, interrupt or
/// exception is considered, because an unknown inner transfer could write
/// `DS` outside the decoded blocks. The graph comes from
/// [`crate::analysis::analyze_function`], so this reuses the same fixed point
/// as a function analysis; it does not scan bytes around the call.
///
/// `AX` and `DX` are not covered: a helper normally returns a value in `AX`,
/// and this proof says nothing about it. A callee that never returns is refused
/// (no `RET`), because the instruction after the call is then not reachable.
pub(crate) fn function_preserves_ds(image: &crate::image::Image, entry: u64) -> bool {
    const MAX_INSTRUCTIONS: usize = 2048;
    const MAX_BLOCKS: usize = 512;
    let Ok(graph) = crate::analysis::analyze_function(
        image,
        entry,
        crate::analysis::Limits {
            max_instructions: MAX_INSTRUCTIONS,
            max_blocks: MAX_BLOCKS,
        },
    ) else {
        return false;
    };
    if graph.status != crate::analysis::AnalysisStatus::Complete || !graph.warnings.is_empty() {
        return false;
    }
    let mut info = InstructionInfoFactory::new();
    let mut saw_return = false;
    for block in &graph.blocks {
        for record in &block.instructions {
            let bytes = record.bytes.as_slice();
            let mut decoder = Decoder::with_ip(16, bytes, record.address, DecoderOptions::NONE);
            let instruction = decoder.decode();
            if instruction.is_invalid() || instruction.len() != bytes.len() {
                return false;
            }
            match instruction.flow_control() {
                FlowControl::Call
                | FlowControl::IndirectCall
                | FlowControl::Interrupt
                | FlowControl::Exception => return false,
                FlowControl::Return => saw_return = true,
                _ => {}
            }
            for used in info.info(&instruction).used_registers() {
                if writes(used.access()) && used.register() == Register::DS {
                    return false;
                }
            }
        }
    }
    saw_return
}

/// The register state the loader gives the function at `entry`.
///
/// A COM image starts with `CS = DS = PSP`, but only at its image entry: a
/// function the program enters later has whatever `DS` its caller set. An
/// MZ image's `CS` is the entry's segment, and its `DS` is the PSP segment,
/// which is not this function's code segment, so it stays unknown.
fn entry_state(image: &crate::image::Image, entry: u64) -> Arguments {
    let cs = segment_base(image, entry);
    let ds = (image.info.format == crate::dos::com::FORMAT
        && image.native_entry() == Some(entry))
    .then_some(cs)
    .flatten();
    Arguments::with_segment_bases(cs, ds)
}

/// The linear base of the executable segment holding `address`.
fn segment_base(image: &crate::image::Image, address: u64) -> Option<u64> {
    if image.info.format == crate::dos::com::FORMAT {
        return Some(crate::dos::com::PSP_START_ADDRESS);
    }
    image
        .info
        .segments
        .iter()
        .find(|segment| {
            segment.executable
                && segment.address <= address
                && address - segment.address < segment.memory_size
        })
        .map(|segment| segment.address)
}

/// The facts a traversal recorded for the addresses it queued.
///
/// `None` marks an address reached by a path whose registers this dataflow
/// does not describe: a call target is entered with an ABI, not with the
/// caller's `AX`, `DX` or `DS`. An address is a fact only when every
/// recorded path agrees, so a poisoned address keeps none.
pub(crate) fn entry_facts_from(incoming: &[(u64, Option<Arguments>)]) -> EntryFacts {
    let mut facts = EntryFacts::new();
    let mut poisoned = std::collections::BTreeSet::new();
    for &(address, state) in incoming {
        let Some(state) = state else {
            poisoned.insert(address);
            facts.remove(&address);
            continue;
        };
        if poisoned.contains(&address) {
            continue;
        }
        match facts.remove(&address) {
            Some(known) => {
                facts.insert(address, known.meet(&state));
            }
            None => {
                facts.insert(address, state);
            }
        }
    }
    facts.retain(|_, state| state.is_known());
    facts
}

thread_local! {
    /// The block-start facts of the DOS function being analysed on this
    /// thread. Set only for the second pass of `analysis::analyze_function`.
    static ENTRY: RefCell<Option<Rc<EntryFacts>>> = const { RefCell::new(None) };
}

/// Restores the previous facts when dropped.
pub(crate) struct EntryFactsGuard(Option<Rc<EntryFacts>>);

impl Drop for EntryFactsGuard {
    fn drop(&mut self) {
        let previous = self.0.take();
        ENTRY.with(|entry| *entry.borrow_mut() = previous);
    }
}

/// Makes `facts` the block-start facts of the DOS function analysed on this
/// thread until the guard drops.
pub(crate) fn enter_entry_facts(facts: &EntryFacts) -> EntryFactsGuard {
    EntryFactsGuard(ENTRY.with(|entry| {
        std::mem::replace(&mut *entry.borrow_mut(), Some(Rc::new(facts.clone())))
    }))
}

/// The facts a block at `address` starts with, when the caller proved them.
pub(crate) fn entry_facts_at(address: u64) -> Option<Arguments> {
    ENTRY.with(|entry| {
        entry
            .borrow()
            .as_ref()
            .and_then(|facts| facts.get(&address).copied())
    })
}

/// Whether an access can leave a new value in the register.
fn writes(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

/// Whether this is `xor reg, reg` or `sub reg, reg`, which always leaves zero.
fn zeroes_itself(instruction: &Instruction) -> bool {
    matches!(instruction.mnemonic(), Mnemonic::Xor | Mnemonic::Sub)
        && instruction.op0_kind() == OpKind::Register
        && instruction.op1_kind() == OpKind::Register
        && instruction.op0_register() == instruction.op1_register()
}

/// Classifies one instruction against the facts `arguments` holds about the
/// path that reached it.
pub fn classify(instruction: &Instruction, arguments: &Arguments) -> Service {
    if instruction.code() != Code::Int_imm8 {
        return Service::NotDos;
    }
    // `INT 20h` is the one DOS termination that is not a dispatcher call.
    if instruction.immediate8() == INT20 {
        return Service::TerminateInt20;
    }
    // The legacy vector-level rule retains possible fall-through for every
    // `INT imm8` but `20h`; this does not prove an arbitrary handler returns.
    // `INT3`, `INT1` and `INTO` are separate encodings, not service calls here.
    if !crate::x86_16::is_dos_service_interrupt(instruction) {
        return Service::NotDos;
    }
    // The service number is DOS's, and only the dispatcher has one.
    if instruction.immediate8() != DOS_VECTOR {
        return Service::Returns;
    }
    let Some(ah) = arguments.ah() else {
        return Service::Unresolved;
    };
    match ah {
        AH_TERMINATE => Service::Terminate,
        AH_SET_INTERRUPT_VECTOR => Service::SetInterruptVector {
            vector: arguments.al(),
            handler_offset: arguments.dx(),
        },
        AH_GET_INTERRUPT_VECTOR => Service::GetInterruptVector {
            vector: arguments.al(),
        },
        AH_GET_VERSION => Service::GetVersion,
        AH_RESIZE_MEMORY => Service::ResizeMemory,
        AH_TERMINATE_RESIDENT => Service::TerminateResident,
        AH_TERMINATE_WITH_CODE => Service::TerminateWithCode,
        _ => Service::Returns,
    }
}

/// The loader's entry code-segment base. Only the path starting at the
/// image entry may use this as a proven CS value. It is never evidence of
/// DS: callback resolution must use `Arguments::handler_base` instead.
pub fn code_base(image: &crate::image::Image) -> Option<u64> {
    if image.info.format == crate::dos::com::FORMAT {
        return Some(crate::dos::com::PSP_START_ADDRESS);
    }
    if image.info.format != crate::dos::FORMAT {
        return None;
    }
    let entry = image.native_entry()?;
    image
        .info
        .segments
        .iter()
        .find(|segment| {
            segment.executable
                && segment.address <= entry
                && entry - segment.address < segment.memory_size
        })
        .map(|segment| segment.address)
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::{Decoder, DecoderOptions};

    /// Classifies the last instruction of `bytes`, after every instruction
    /// before it has been applied to the state.
    fn classify_bytes(bytes: &[u8]) -> Service {
        let mut decoder = Decoder::with_ip(16, bytes, 0x100, DecoderOptions::NONE);
        let mut info = InstructionInfoFactory::new();
        let mut arguments = Arguments::default();
        let mut service = Service::NotDos;
        while decoder.can_decode() {
            let instruction = decoder.decode();
            service = classify(&instruction, &arguments);
            arguments.step(&instruction, &mut info);
        }
        service
    }

    /// The state after `bytes`.
    fn arguments_after(bytes: &[u8]) -> Arguments {
        let mut decoder = Decoder::with_ip(16, bytes, 0x100, DecoderOptions::NONE);
        let mut info = InstructionInfoFactory::new();
        let mut arguments = Arguments::default();
        while decoder.can_decode() {
            let instruction = decoder.decode();
            arguments.step(&instruction, &mut info);
        }
        arguments
    }

    #[test]
    fn a_word_move_sets_the_service_number_and_the_vector() {
        // `mov ax, 251Bh`: AH = 25h, AL = 1Bh.
        let arguments = arguments_after(&[0xb8, 0x1b, 0x25]);
        assert_eq!(arguments.ah(), Some(0x25));
        assert_eq!(arguments.al(), Some(0x1b));
    }

    #[test]
    fn byte_moves_set_one_half_and_drop_the_word() {
        // `mov ah, 4Ch`, then `mov al, 7`: AH survives AL's write.
        let arguments = arguments_after(&[0xb4, 0x4c, 0xb0, 0x07]);
        assert_eq!(arguments.ah(), Some(0x4c));
        assert_eq!(arguments.al(), Some(0x07));
        // A later word move replaces both halves.
        let arguments = arguments_after(&[0xb4, 0x4c, 0xb8, 0x24, 0x09]);
        assert_eq!(arguments.ah(), Some(0x09));
        assert_eq!(arguments.al(), Some(0x24));
    }

    #[test]
    fn mov_dx_imm16_is_the_handler_offset() {
        let arguments = arguments_after(&[0xba, 0x50, 0x01]);
        assert_eq!(arguments.dx(), Some(0x0150));
    }

    #[test]
    fn any_other_write_drops_the_value() {
        // `add ax, 1` is not a constant any more.
        let arguments = arguments_after(&[0xb8, 0x1b, 0x25, 0x05, 0x01, 0x00]);
        assert_eq!(arguments.ah(), None);
        assert_eq!(arguments.al(), None);
        // `pop dx`.
        let arguments = arguments_after(&[0xba, 0x50, 0x01, 0x5a]);
        assert_eq!(arguments.dx(), None);
        // `mul bl` writes AX implicitly.
        let arguments = arguments_after(&[0xb8, 0x1b, 0x25, 0xf6, 0xe3]);
        assert_eq!(arguments.ah(), None);
    }

    #[test]
    fn xor_and_sub_with_the_same_register_leave_zero() {
        let arguments = arguments_after(&[0x31, 0xc0]);
        assert_eq!((arguments.ah(), arguments.al()), (Some(0), Some(0)));
        let arguments = arguments_after(&[0xb8, 0x1b, 0x25, 0x29, 0xc0]);
        assert_eq!((arguments.ah(), arguments.al()), (Some(0), Some(0)));
        let arguments = arguments_after(&[0xb4, 0x4c, 0x32, 0xe4]);
        assert_eq!(arguments.ah(), Some(0));
        let arguments = arguments_after(&[0xba, 0x50, 0x01, 0x31, 0xd2]);
        assert_eq!(arguments.dx(), Some(0));
    }

    #[test]
    fn a_transfer_of_control_ends_what_the_path_knows() {
        // `call +0` returns to the next byte, but not on a path this
        // analysis describes: the callee is elsewhere in the image.
        let arguments = arguments_after(&[0xb8, 0x1b, 0x25, 0xe8, 0x00, 0x00]);
        assert_eq!(arguments.ah(), None);
        assert_eq!(arguments.al(), None);
        // `jmp +0` and `int 21h` do the same.
        assert_eq!(arguments_after(&[0xba, 0x50, 0x01, 0xeb, 0x00]).dx(), None);
        assert_eq!(arguments_after(&[0xb8, 0x1b, 0x25, 0xcd, 0x21]).ah(), None);
    }

    #[test]
    fn int20_terminates_and_is_not_a_dispatcher_call() {
        assert_eq!(classify_bytes(&[0xcd, 0x20]), Service::TerminateInt20);
        assert!(Service::TerminateInt20.terminates());
    }

    #[test]
    fn the_dispatched_terminations_never_return() {
        for (ah, service) in [
            (0x00, Service::Terminate),
            (0x31, Service::TerminateResident),
            (0x4c, Service::TerminateWithCode),
        ] {
            let bytes = [0xb4, ah, 0xcd, 0x21];
            assert_eq!(classify_bytes(&bytes), service, "AH={ah:02X}h");
            assert!(service.terminates(), "AH={ah:02X}h");
        }
    }

    #[test]
    fn a_named_service_that_returns_still_returns() {
        // `INT 21/AH=09h` prints a `$`-terminated string and returns.
        assert_eq!(classify_bytes(&[0xb4, 0x09, 0xcd, 0x21]), Service::Returns);
        // `INT 21/AH=35h` reads a vector; it installs nothing and its
        // documented return surface (`ES:BX`) leaves DS alone.
        let service = classify_bytes(&[0xb4, 0x35, 0xcd, 0x21]);
        assert_eq!(
            service,
            Service::GetInterruptVector { vector: None }
        );
        assert!(!service.installs_handler());
        assert!(service.preserves_ds());
        assert_eq!(
            classify_bytes(&[0xb0, 0x1b, 0xb4, 0x35, 0xcd, 0x21]),
            Service::GetInterruptVector { vector: Some(0x1b) }
        );
        assert!(!Service::Returns.preserves_ds());
    }

    #[test]
    fn get_version_and_resize_name_their_preserved_segments() {
        let version = classify_bytes(&[0xb4, 0x30, 0xcd, 0x21]);
        assert_eq!(version, Service::GetVersion);
        assert!(version.preserves_ds());
        assert!(version.preserves_es());
        assert!(!version.terminates());

        let resize = classify_bytes(&[0xb4, 0x4a, 0xcd, 0x21]);
        assert_eq!(resize, Service::ResizeMemory);
        assert!(resize.preserves_ds());
        assert!(resize.preserves_es());
        assert!(!resize.terminates());

        // AH=35h returns ES:BX, so only DS is preserved.
        let vector = classify_bytes(&[0xb4, 0x35, 0xcd, 0x21]);
        assert!(vector.preserves_ds());
        assert!(!vector.preserves_es());
    }

    #[test]
    fn an_unknown_ah_is_unresolved_and_returns() {
        assert_eq!(classify_bytes(&[0xcd, 0x21]), Service::Unresolved);
        assert!(!Service::Unresolved.terminates());
        // Reached across a call, AH is no longer known.
        assert_eq!(
            classify_bytes(&[0xb4, 0x4c, 0xe8, 0x00, 0x00, 0xcd, 0x21]),
            Service::Unresolved
        );
    }

    #[test]
    fn set_interrupt_vector_names_the_vector_and_the_handler() {
        // `mov ax, 251Bh`, `mov dx, 0150h`, `int 21h`.
        let service = classify_bytes(&[0xb8, 0x1b, 0x25, 0xba, 0x50, 0x01, 0xcd, 0x21]);
        assert_eq!(
            service,
            Service::SetInterruptVector {
                vector: Some(0x1b),
                handler_offset: Some(0x0150),
            }
        );
        assert!(service.installs_handler());
        assert!(!service.terminates());
        // `mov ah, 25h` / `mov al, 1Bh` say the same thing as the word move.
        let service = classify_bytes(&[0xb4, 0x25, 0xb0, 0x1b, 0xba, 0x50, 0x01, 0xcd, 0x21]);
        assert_eq!(
            service,
            Service::SetInterruptVector {
                vector: Some(0x1b),
                handler_offset: Some(0x0150),
            }
        );
        // Without DX the registration is still a registration.
        let service = classify_bytes(&[0xb8, 0x1b, 0x25, 0xcd, 0x21]);
        assert_eq!(
            service,
            Service::SetInterruptVector {
                vector: Some(0x1b),
                handler_offset: None,
            }
        );
    }

    #[test]
    fn byte_write_preserves_the_known_sibling_from_ax() {
        let arguments = arguments_after(&[0xb8, 0x1b, 0x25, 0xb0, 0x07]);
        assert_eq!((arguments.ah(), arguments.al()), (Some(0x25), Some(0x07)));
    }

    #[test]
    fn partial_writes_keep_unchanged_bytes_but_forget_changed_bytes() {
        for bytes in [
            &[0xb8, 0x00, 0x4c, 0xb0, 0x01][..], // mov al,1
            &[0xb8, 0x00, 0x4c, 0x30, 0xc0][..], // xor al,al
            &[0xb8, 0x00, 0x4c, 0x04, 0x01][..], // add al,1 (unknown AL)
        ] {
            assert_eq!(arguments_after(bytes).ah(), Some(0x4c));
        }
        assert_eq!(arguments_after(&[0xb8, 0x1b, 0x25, 0x30, 0xe4]).al(), Some(0x1b));
        assert_eq!(arguments_after(&[0xb8, 0x1b, 0x25, 0x04, 0x01]).al(), None);
    }

    #[test]
    fn literal_segment_and_unknown_segment_writes_are_distinct() {
        // mov ax,3456h; mov ds,ax -- actual DS, not a guessed code base.
        assert_eq!(arguments_after(&[0xb8, 0x56, 0x34, 0x8e, 0xd8]).handler_base(), Some(0x34560));
        // The next unknown mov ds,bx invalidates that proof.
        assert_eq!(arguments_after(&[0xb8, 0x56, 0x34, 0x8e, 0xd8, 0x8e, 0xdb]).handler_base(), None);
    }

    #[test]
    fn ds_is_unknown_until_proven_and_can_differ_from_cs() {
        assert_eq!(Arguments::with_cs_base(Some(0x2000)).handler_base(), None);
        assert_eq!(
            Arguments::with_segment_bases(Some(0x2000), Some(0x5000)).handler_base(),
            Some(0x5000)
        );
    }

    #[test]
    fn segment_setup_proves_ds_from_cs() {
        let mut decoder = Decoder::with_ip(
            16,
            &[0x0e, 0x1f, 0x8c, 0xc8, 0x8e, 0xd8], // push cs; pop ds; mov ax,cs; mov ds,ax
            0x100,
            DecoderOptions::NONE,
        );
        let mut info = InstructionInfoFactory::new();
        let mut arguments = Arguments::with_cs_base(Some(0x34560));
        arguments.step(&decoder.decode(), &mut info);
        arguments.step(&decoder.decode(), &mut info);
        assert_eq!(arguments.handler_base(), Some(0x34560));
        arguments.step(&decoder.decode(), &mut info);
        arguments.step(&decoder.decode(), &mut info);
        assert_eq!(arguments.handler_base(), Some(0x34560));
    }

    #[test]
    fn stack_restore_proves_ds_from_ss_set_by_di() {
        // mov di,1b7dh; mov ss,di; push ss; pop ds
        let bytes = [0xbf, 0x7d, 0x1b, 0x8e, 0xd7, 0x16, 0x1f];
        let mut decoder = Decoder::with_ip(16, &bytes, 0x100, DecoderOptions::NONE);
        let mut info = InstructionInfoFactory::new();
        let mut arguments = Arguments::with_cs_base(Some(0x10000));
        while decoder.can_decode() {
            arguments.step(&decoder.decode(), &mut info);
        }
        assert_eq!(arguments.handler_base(), Some(0x1b7d0));
    }

    #[test]
    fn intervening_stack_instruction_invalidates_push_cs_proof() {
        let mut decoder = Decoder::with_ip(
            16,
            &[0x0e, 0x50, 0x1f], // push cs; push ax; pop ds
            0x100,
            DecoderOptions::NONE,
        );
        let mut info = InstructionInfoFactory::new();
        let mut arguments = Arguments::with_cs_base(Some(0x34560));
        while decoder.can_decode() {
            arguments.step(&decoder.decode(), &mut info);
        }
        assert_eq!(arguments.handler_base(), None);
    }

    #[test]
    fn only_int_imm8_is_classified() {
        // `int3`, `int1`, `into` and `iret` are not service calls.
        for bytes in [&[0xcc][..], &[0xf1], &[0xce], &[0xcf]] {
            assert_eq!(classify_bytes(bytes), Service::NotDos, "{bytes:02x?}");
        }
        // A vector other than 21h returns from its handler.
        assert_eq!(classify_bytes(&[0xcd, 0x1b]), Service::Returns);
        assert_eq!(classify_bytes(&[0xcd, 0x08]), Service::Returns);
    }

    /// The state after `bytes`, with each instruction's effect applied as it
    /// holds at its successors: a branch keeps its registers.
    fn arguments_across(bytes: &[u8]) -> Arguments {
        let mut decoder = Decoder::with_ip(16, bytes, 0x100, DecoderOptions::NONE);
        let mut info = InstructionInfoFactory::new();
        let mut arguments = Arguments::default();
        while decoder.can_decode() {
            let instruction = decoder.decode();
            arguments.step_across(&instruction, &mut info);
        }
        arguments
    }

    #[test]
    fn only_cited_vector_lookup_contract_keeps_ds_across_a_service() {
        for (ah, expected) in [(0x35, Some(0x12340)), (0x25, None), (0x09, None), (0xff, None)] {
            let bytes = [0xb4, ah, 0xcd, 0x21];
            let mut decoder = Decoder::with_ip(16, &bytes, 0x100, DecoderOptions::NONE);
            let mut arguments = Arguments::with_segment_bases(Some(0), Some(0x12340));
            let mut info = InstructionInfoFactory::new();
            arguments.step_across(&decoder.decode(), &mut info);
            let interrupt = decoder.decode();
            let preserves = classify(&interrupt, &arguments).preserves_ds();
            arguments.step_across_with_callee(&interrupt, &mut info, preserves);
            assert_eq!(arguments.handler_base(), expected, "AH={ah:02x}");
            assert_eq!(arguments.ah(), None);
            assert_eq!(arguments.dx(), None);
        }
    }

    #[test]
    fn a_branch_keeps_the_values_a_successor_block_reads() {
        // `mov dx, 150h; jmp +0`: the jump writes nothing.
        assert_eq!(
            arguments_across(&[0xba, 0x50, 0x01, 0xeb, 0x00]).dx(),
            Some(0x0150)
        );
        // `mov ax, 251Bh; jz +0`: a conditional branch writes nothing either.
        let arguments = arguments_across(&[0xb8, 0x1b, 0x25, 0x74, 0x00]);
        assert_eq!(arguments.ah(), Some(0x25));
        // A call and a trap do: the code they reach decides the registers.
        assert_eq!(
            arguments_across(&[0xba, 0x50, 0x01, 0xe8, 0x00, 0x00]).dx(),
            None
        );
        assert_eq!(
            arguments_across(&[0xb8, 0x1b, 0x25, 0xcd, 0x21]).ah(),
            None
        );
    }

    #[test]
    fn the_meet_keeps_only_what_every_path_proves() {
        let both = arguments_after(&[0xb8, 0x1b, 0x25, 0xba, 0x50, 0x01]);
        assert_eq!(both.meet(&both), both);
        // One path sets DX, the other does not.
        let without_dx = arguments_after(&[0xb8, 0x1b, 0x25]);
        let meet = both.meet(&without_dx);
        assert_eq!(meet.dx(), None);
        assert_eq!(meet.ah(), Some(0x25));
        // Two paths set AX differently: neither value survives.
        let other = arguments_after(&[0xb8, 0x00, 0x4c]);
        assert_eq!(both.meet(&other).ah(), None);
        // A half that agrees with the other path's word stays.
        let halves = arguments_after(&[0xb4, 0x25, 0xb0, 0x1b]);
        assert_eq!(halves.meet(&both).ah(), Some(0x25));
        assert_eq!(halves.meet(&both).al(), Some(0x1b));
        // A stack proof never survives a join.
        let pushed = arguments_after(&[0x0e]);
        assert!(pushed.pushed_cs);
        assert!(!pushed.meet(&pushed).pushed_cs);
    }

    #[test]
    fn edges_meet_at_a_join_and_a_call_target_keeps_no_fact() {
        let one = arguments_after(&[0xb8, 0x1b, 0x25, 0xba, 0x50, 0x01]);
        let two = arguments_after(&[0xb8, 0x1b, 0x25, 0xba, 0x60, 0x01]);
        // 0x200: both paths agree on AH, differ on DX.
        let facts = entry_facts_from(&[(0x200, Some(one)), (0x200, Some(two))]);
        assert_eq!(facts[&0x200].ah(), Some(0x25));
        assert_eq!(facts[&0x200].dx(), None);
        // 0x300: one branch path and one call target. The call decides the
        // registers, so the branch fact is not one every path proves.
        let facts = entry_facts_from(&[(0x300, Some(one)), (0x300, None)]);
        assert!(!facts.contains_key(&0x300));
        // The poison is order-independent.
        let facts = entry_facts_from(&[(0x300, None), (0x300, Some(one))]);
        assert!(!facts.contains_key(&0x300));
        // An edge that proves nothing is not a fact.
        let facts = entry_facts_from(&[(0x400, Some(Arguments::default()))]);
        assert!(facts.is_empty());
    }
}
