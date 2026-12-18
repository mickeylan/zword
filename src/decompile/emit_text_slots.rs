//! The printing half of the slot-types layer (`PassSet::SLOT_TYPES`, bit
//! 111, and `PassSet::BYTE_ACCESS`, bit 112; the typing half is
//! `library_types::slots`).
//!
//! The variables, parameters and frame slots of one of the layer's groups
//! are declared one library pointer type whatever reads them, so every use
//! says what C does with it:
//!
//! - as an address, a call argument, a comparison with 0 or with another
//!   such pointer, or a value given to such a pointer, it prints as it is;
//! - plus an integer it is a step: bytes for a pointer to one-byte elements
//!   (`var_8 + 1`), whole elements for any other where the constant is a
//!   multiple of the element's size;
//! - anywhere else C reads an integer: `(uint64_t)var_8 + 0x10`.
//!
//! A value of another type given to such a pointer is converted to it,
//! `var_8 = (char *)sub_1400(v1);`, unless C converts it by itself: 0, a
//! string, or the result of a function whose prototype declares it. A
//! variable another layer declares a library pointer is only given such a
//! conversion where the text certainly reads an integer: a plain load
//! (`(char *)*(uint64_t*)(rdi + 8)`) or an integer variable.

use super::*;
use crate::decompile::library_types::CastPointer;

/// Nested byte steps read at most (`p + i + 1`).
const MAX_STEPS: usize = 4;

/// A step of a library pointer that prints as C pointer arithmetic.
#[derive(Debug, Clone, Copy)]
pub(super) struct LibraryStep {
    op: BinaryOp,
    base: ValueId,
    by: ValueId,
    /// The element's size, which divides a constant `by`.
    element: u64,
}

impl Printer<'_> {
    /// The library pointer `id` prints as, when the layer declares what it
    /// prints: a variable, a parameter or a reloaded frame slot.
    pub(super) fn library_pointer(&self, id: ValueId) -> Option<CastPointer> {
        if !self.slot_types || self.bits(id) != self.slot_pointer_bits {
            return None;
        }
        let types = self.types?;
        if let Some(var) = self.tree.var(id) {
            let pointer = types.var_cast_pointer(var)?;
            return (!self.shown_in_place(id, var)).then_some(pointer);
        }
        match self.function.value(id).op {
            Op::LiveIn(register) => types.param_cast_pointer(register),
            _ => self.library_load(id),
        }
    }

    /// Whether `id` prints as its own expression and not as its variable.
    fn shown_in_place(&self, id: ValueId, var: VarIx) -> bool {
        self.folded.iter().any(|&(folded, ..)| folded == var)
            || self
                .substitute
                .is_some_and(|returned| returned.var() == var)
            || self
                .condensed
                .fold
                .get(id as usize)
                .copied()
                .unwrap_or(false)
    }

    /// The library pointer the load `id` reads from a frame slot of the
    /// layer, or from the spill of a parameter of it.
    pub(super) fn library_load(&self, id: ValueId) -> Option<CastPointer> {
        if !self.slot_types || self.bits(id) != self.slot_pointer_bits {
            return None;
        }
        let value = self.function.value(id);
        let Op::Load { addr, .. } = value.op else {
            return None;
        };
        if let Some(&entry) = self.decls.forwarded.get(&id) {
            return match self.function.value(entry).op {
                Op::LiveIn(register) => self.types?.param_cast_pointer(register),
                _ => None,
            };
        }
        if self.decls.library_slots.is_empty() {
            return None;
        }
        let (index, _) = self.decls.named_access(addr, value.bits)?;
        Some(self.decls.library_slots.get(&index)?.pointer)
    }

    /// The field of a laid-out structure an access of `bits` at `address`
    /// prints as, and the pointer it is relative to. A pointer of the layer
    /// the text reads from memory it declares no type for is an integer,
    /// which has no fields.
    pub(super) fn library_field(&self, address: ValueId, bits: u16) -> Option<(ValueId, String)> {
        let types = self.types?;
        let (base, text) = types.field(address, bits)?;
        if types.prints_through_casts(base) && self.library_pointer(base).is_none() {
            let Op::CallResult { call, .. } = self.function.value(base).op else {
                return None;
            };
            if self.tree.var(base).is_none() || !self.declared_result(call) {
                return None;
            }
        }
        Some((base, text))
    }

    /// Whether `id` prints as a pointer, one of the layer's or not.
    fn prints_pointer(&self, id: ValueId) -> bool {
        self.pointer_expression(id)
            || self.library_step(id, false, 0).is_some()
            || self.types.is_some_and(|types| types.pointer_value(id))
    }

    /// `id` as a step of one of the layer's pointers. `own`: the operation
    /// of a value kept in a variable.
    fn library_step(&self, id: ValueId, own: bool, depth: usize) -> Option<LibraryStep> {
        if !self.slot_types || depth > MAX_STEPS || (!own && self.tree.var(id).is_some()) {
            return None;
        }
        let Op::Bin(op @ (BinaryOp::Add | BinaryOp::Subtract), a, b) = self.function.value(id).op
        else {
            return None;
        };
        let bytes = |base: ValueId| {
            self.library_pointer(base)
                .is_some_and(|pointer| pointer.element == Some(1))
                || self
                    .library_step(base, false, depth + 1)
                    .is_some_and(|step| step.element == 1)
        };
        let sides = [(a, b), (b, a)];
        let sides = if op == BinaryOp::Add {
            &sides[..]
        } else {
            &sides[..1]
        };
        for &(base, by) in sides {
            if bytes(base) {
                return (!self.prints_pointer(by)).then_some(LibraryStep {
                    op,
                    base,
                    by,
                    element: 1,
                });
            }
            if let Some(element) = self
                .library_pointer(base)
                .and_then(|pointer| pointer.element)
                && let Some(constant) = self.constant(by)
            {
                let all = mask(self.bits(id));
                let magnitude = constant.min(all.wrapping_sub(constant).wrapping_add(1) & all);
                return (element > 1 && magnitude % u128::from(element) == 0).then_some(
                    LibraryStep {
                        op,
                        base,
                        by,
                        element,
                    },
                );
            }
        }
        None
    }

    fn print_library_step(&mut self, line: &mut Line, id: ValueId, step: LibraryStep, min: u8) {
        if let Some(count) = self.constant(step.by) {
            self.pointer_add(
                line,
                id,
                step.op,
                step.base,
                step.by,
                count,
                step.element,
                min,
            );
            return;
        }
        let value = self.function.value(id);
        let parens = ADD < min;
        if parens {
            line.text.push('(');
        }
        self.pointer_ok = Some(step.base);
        self.operand(line, step.base, ADD);
        self.pointer_ok = None;
        line.text.push(' ');
        let symbol = if step.op == BinaryOp::Add { "+" } else { "-" };
        self.token(line, symbol, TokenKind::Operator, value.origin, value.basis);
        line.text.push(' ');
        self.operand(line, step.by, MULTIPLY);
        if parens {
            line.text.push(')');
        }
    }

    /// An operand the layer prints: a pointer converted where C reads an
    /// integer, or a step of one where C reads a pointer. False when `id`
    /// prints as it did.
    pub(super) fn library_operand(
        &mut self,
        line: &mut Line,
        id: ValueId,
        min: u8,
        pointer_ok: bool,
    ) -> bool {
        if pointer_ok {
            if let Some(step) = self.library_step(id, false, 0) {
                self.print_library_step(line, id, step, min);
                return true;
            }
            return self.tree.var(id).is_none() && self.library_choice(line, id, min);
        }
        if self.library_pointer(id).is_none() {
            return false;
        }
        self.cast(line, id, &type_name(self.bits(id)));
        self.pointer_ok = Some(id);
        self.operand(line, id, UNARY);
        true
    }

    /// The type of the layer's pointer `id` prints as.
    pub(super) fn library_spelling(&self, id: ValueId) -> Option<String> {
        self.library_pointer(id)?;
        let types = self.types?;
        if let Some(var) = self.tree.var(id) {
            return types.var_type(var).map(str::to_owned);
        }
        let value = self.function.value(id);
        let parameter = |register| types.param_type(register).map(str::to_owned);
        match value.op {
            Op::LiveIn(register) => parameter(register),
            Op::Load { addr, .. } => match self.decls.forwarded.get(&id) {
                Some(&entry) => match self.function.value(entry).op {
                    Op::LiveIn(register) => parameter(register),
                    _ => None,
                },
                None => {
                    let (index, _) = self.decls.named_access(addr, value.bits)?;
                    self.decls.named_types.get(&index).cloned()
                }
            },
            _ => None,
        }
    }

    /// A choice between two of the layer's pointers to elements of one size,
    /// or one of them and a constant, printed as a pointer:
    /// `s == 0 ? (const char *)"(none)" : s`. A constant other than 0 is
    /// converted, so that both arms have one type. False when `id` is none.
    fn library_choice(&mut self, line: &mut Line, id: ValueId, min: u8) -> bool {
        let value = self.function.value(id);
        let Op::Select { c, t, f } = value.op else {
            return false;
        };
        let constant = |arm: ValueId| {
            self.tree.var(arm).is_none() && matches!(self.function.value(arm).op, Op::Const(_))
        };
        let pointer = |arm: ValueId| self.library_pair(arm, arm);
        let converted = if self.library_pair(t, f) {
            None
        } else if constant(t) && pointer(f) {
            Some((t, f))
        } else if constant(f) && pointer(t) {
            Some((f, t))
        } else {
            return false;
        };
        let converted = converted
            .filter(|&(arm, _)| self.constant(arm) != Some(0))
            .and_then(|(arm, other)| Some((arm, self.library_spelling(other)?)));
        let parens = TERNARY < min;
        if parens {
            line.text.push('(');
        }
        self.operand(line, c, TERNARY + 1);
        line.text.push(' ');
        self.token(line, "?", TokenKind::Operator, value.origin, value.basis);
        for (arm, before) in [(t, " "), (f, " : ")] {
            line.text.push_str(before);
            if let Some((constant, spelling)) = &converted
                && *constant == arm
            {
                self.cast(line, arm, spelling);
                self.give(line, arm, Dest::Pointer, UNARY, false);
                continue;
            }
            self.pointer_ok = Some(arm);
            self.operand(line, arm, TERNARY + 1);
            self.pointer_ok = None;
        }
        if parens {
            line.text.push(')');
        }
        true
    }

    /// Whether both sides of a comparison print as the layer's pointers to
    /// elements of one size.
    pub(super) fn library_pair(&self, a: ValueId, b: ValueId) -> bool {
        let element = |id: ValueId| match self.library_step(id, false, 0) {
            Some(step) => Some(Some(step.element)),
            None => self.library_pointer(id).map(|pointer| pointer.element),
        };
        matches!((element(a), element(b)), (Some(a), Some(b)) if a == b)
    }

    /// Whether both are the layer's pointers to one-byte elements, whose
    /// difference C counts in bytes.
    pub(super) fn library_bytes(&self, a: ValueId, b: ValueId) -> bool {
        self.library_pair(a, b)
            && self
                .library_pointer(a)
                .is_some_and(|pointer| pointer.element == Some(1))
    }

    /// A value given to a pointer. False when the layer has nothing to say
    /// of it: the value prints as it did.
    pub(super) fn give_library_pointer(
        &mut self,
        line: &mut Line,
        id: ValueId,
        dest: Dest,
        min: u8,
        operation: bool,
    ) -> bool {
        if let Dest::VarPointer(var) = dest
            && let Some(types) = self.types
            && types.var_cast_pointer(var).is_none()
        {
            match types.var_type(var).map(str::to_owned) {
                Some(spelling)
                    if self.bits(id) == self.tree.vars[var as usize].bits
                        && self.reads_integer(id, operation) =>
                {
                    self.cast(line, id, &spelling);
                    if operation {
                        self.operation(line, id, UNARY);
                    } else {
                        self.operand(line, id, UNARY);
                    }
                }
                _ => self.give(line, id, Dest::Pointer, min, operation),
            }
            return true;
        }
        let spelling = match dest {
            Dest::SlotPointer(index) => self.decls.named_types.get(&index).cloned(),
            Dest::VarPointer(var) => self
                .types
                .and_then(|types| types.var_type(var).map(str::to_owned)),
            Dest::Pointer => None,
            _ => return false,
        };
        let pointer = if operation {
            self.library_load(id).is_some()
        } else {
            self.library_pointer(id).is_some()
        };
        if pointer {
            if operation {
                self.operation(line, id, min);
            } else {
                self.pointer_ok = Some(id);
                self.operand(line, id, min);
                self.pointer_ok = None;
            }
            return true;
        }
        if let Some(step) = self.library_step(id, operation, 0) {
            self.print_library_step(line, id, step, min);
            return true;
        }
        if (operation || self.tree.var(id).is_none()) && self.library_choice(line, id, min) {
            return true;
        }
        let Some(spelling) = spelling else {
            return false;
        };
        let value = self.function.value(id);
        let shown = self.tree.var(id).filter(|_| !operation);
        let converts =
            if shown.is_none() {
                match value.op {
                    Op::Const(constant) if constant.get() == 0 => true,
                    Op::Const(_) => self.calls.constants.get(id).is_some_and(|shown| {
                        without_integer_cast(&shown.text, value.bits).is_some()
                    }),
                    Op::Load { .. } => self.calls.constants.slot_value(id).is_some_and(|shown| {
                        without_integer_cast(&shown.text, value.bits).is_some()
                    }),
                    Op::Select { .. } => crate::decompile::inferred_types::string_choice(
                        self.calls,
                        self.function,
                        self.tree,
                        id,
                        operation,
                    )
                    .is_some(),
                    _ => false,
                }
            } else {
                // The variable may hold an integer on another path and be
                // declared one, whatever this value is.
                let pointer = shown.is_some_and(|var| {
                    self.shown_in_place(id, var)
                        || self.types.is_some_and(|types| types.var_pointer(var))
                });
                self.string_var(id)
                    || (pointer
                        && match value.op {
                            // A call printed in place of its variable.
                            Op::CallResult { call, .. } => self.declared_result(call),
                            _ => self.types.is_some_and(|types| types.pointer_value(id)),
                        })
            };
        if converts {
            self.give(line, id, Dest::Pointer, min, operation);
            return true;
        }
        self.cast(line, id, &spelling);
        if operation {
            self.operation(line, id, UNARY);
        } else {
            self.operand(line, id, UNARY);
        }
        true
    }

    /// Whether `id` certainly prints as an integer: a variable declared
    /// one, or a load of memory nothing declares a pointer.
    fn reads_integer(&self, id: ValueId, operation: bool) -> bool {
        use crate::decompile::inferred_types::Decl;
        let Some(types) = self.types else {
            return false;
        };
        if let Some(var) = self.tree.var(id).filter(|_| !operation) {
            return !self.shown_in_place(id, var)
                && !types.var_pointer(var)
                && match self.decls.var(var) {
                    Some(Decl::Uint(_) | Decl::Int32 | Decl::Int64) => true,
                    Some(_) => false,
                    None => self.tree.vars[var as usize].class == Class::Int,
                };
        }
        let value = self.function.value(id);
        let Op::Load { addr, .. } = value.op else {
            return false;
        };
        let pointee = match (self.tree.var(addr), &self.function.value(addr).op) {
            (Some(var), _) => types.var_type(var),
            (None, &Op::LiveIn(register)) => types.param_type(register),
            _ => None,
        };
        !pointee.is_some_and(|ty| ty.ends_with("**"))
            && !self.decls.pointer_loads.contains_key(&id)
            && !self.decls.forwarded.contains_key(&id)
            && self.calls.constants.slot_value(id).is_none()
            && !self
                .decls
                .named_access(addr, value.bits)
                .is_some_and(|(index, _)| {
                    self.decls.named_decls.contains_key(&index)
                        || self.decls.named_types.contains_key(&index)
                })
            && self.library_field(addr, value.bits).is_none()
            && self.pointer_field(addr, value.bits).is_none()
    }

    /// Whether the callee of the call value `call` has a prototype.
    fn declared_result(&self, call: ValueId) -> bool {
        self.calls.of_value(call).is_some_and(|call| {
            self.types
                .is_some_and(|types| types.prototyped_call(call.instruction))
        })
    }

    /// The conversion of a call's result to the layer's pointer type `var`
    /// is declared with, where no prototype declares the result.
    pub(super) fn cast_call_result(&mut self, line: &mut Line, result: ValueId, var: VarIx) {
        let Op::CallResult { call, .. } = self.function.value(result).op else {
            return;
        };
        let Some(types) = self.types else {
            return;
        };
        if types.var_cast_pointer(var).is_none() || self.declared_result(call) {
            return;
        }
        if let Some(spelling) = types.var_type(var).map(str::to_owned) {
            self.cast(line, result, &spelling);
        }
    }

    /// An access of one byte through a `uint8_t *` of the layer: `*p`,
    /// `p[2]`, `p[i]`. False when it is none.
    pub(super) fn octet_access(
        &mut self,
        line: &mut Line,
        id: ValueId,
        bits: u16,
        address: ValueId,
    ) -> bool {
        if bits != 8 {
            return false;
        }
        let octets = |this: &Self, id: ValueId| {
            this.library_pointer(id)
                .is_some_and(|pointer| pointer.octets)
        };
        let value = self.function.value(id);
        if octets(self, address) {
            self.token(line, "*", TokenKind::Operator, value.origin, value.basis);
            self.pointer_ok = Some(address);
            self.operand(line, address, UNARY);
            self.pointer_ok = None;
            return true;
        }
        let Some(step) = self.library_step(address, false, 0) else {
            return false;
        };
        let constant = self.constant(step.by);
        if !octets(self, step.base) || (step.op == BinaryOp::Subtract && constant.is_none()) {
            return false;
        }
        self.cite(line, address);
        self.pointer_ok = Some(step.base);
        self.operand(line, step.base, PRIMARY);
        self.pointer_ok = None;
        line.text.push('[');
        match constant {
            Some(constant) => {
                let all = mask(self.bits(address));
                let negative = (constant > all / 2) != (step.op == BinaryOp::Subtract);
                let magnitude = if constant > all / 2 {
                    all.wrapping_sub(constant).wrapping_add(1) & all
                } else {
                    constant
                };
                let shown = self.function.value(step.by);
                let sign = if negative { "-" } else { "" };
                let text = ShortText::formatted(format_args!("{sign}{}", literal(magnitude)));
                self.token(line, &text, TokenKind::Literal, shown.origin, shown.basis);
            }
            None => self.operand(line, step.by, TOP),
        }
        self.token(line, "]", TokenKind::Operator, value.origin, value.basis);
        true
    }
}
