//! ARM32 parameters used exclusively to read a consecutive run of unsigned bytes.

use super::{BinaryOp, Inferred, Op, Pass, Step, User, ValueId};

impl Pass<'_> {
    /// The caller has already checked that the header can declare this
    /// register. Every address must print as a dereference or subscript:
    /// the general pointer rule's integer conversions are for 64-bit words.
    pub(super) fn byte_run(&self, values: &[ValueId], inferred: &mut Inferred) -> bool {
        let Some(mask) = self.byte_run_mask(values) else {
            return false;
        };
        // At least two offsets, starting at zero, with no gaps.
        if mask.trailing_ones() < 2 || mask.trailing_ones() != mask.count_ones() {
            return false;
        }
        // Only commit steps after checking all uses of all entry values.
        for &base in values {
            for &user in self.printed.of(base) {
                if let User::Value(step) = user
                    && let Some(offset) = self.byte_offset(base, step)
                {
                    inferred
                        .steps
                        .insert(step, (base, Step::Elements(i64::from(offset))));
                }
            }
        }
        true
    }

    fn byte_offset(&self, base: ValueId, step: ValueId) -> Option<u32> {
        let value = self.function.value(step);
        let Op::Bin(BinaryOp::Add, a, b) = value.op else {
            return None;
        };
        if value.bits != 32 || self.tree.var(step).is_some() || (a == base) == (b == base) {
            return None;
        }
        let offset = u32::try_from(self.constant(if a == base { b } else { a })?).ok()?;
        (offset < u64::BITS).then_some(offset)
    }

    fn byte_run_mask(&self, values: &[ValueId]) -> Option<u64> {
        // Bound both the offset range and the work on repeated accesses.
        let mut remaining = 256usize.checked_sub(values.len())?;
        let mut readers = |id| {
            let uses = self.printed.of(id);
            remaining = remaining.checked_sub(uses.len())?;
            Some(uses)
        };
        let mut mask = 0u64;
        for &base in values {
            let value = self.function.value(base);
            if value.bits != 32
                || !matches!(value.op, Op::LiveIn(_))
                || self.tree.var(base).is_some()
            {
                return None;
            }
            for user in readers(base)? {
                let &User::Value(id) = user else {
                    return None;
                };
                let (address, offset, loads) = if let Some(offset) = self.byte_offset(base, id) {
                    (id, offset, readers(id)?)
                } else {
                    (base, 0, std::slice::from_ref(user))
                };
                if loads.is_empty() {
                    return None;
                }
                for &load in loads {
                    let User::Value(load) = load else {
                        return None;
                    };
                    let byte = self.function.value(load);
                    if byte.bits != 8
                        || !matches!(byte.op, Op::Load { addr, .. } if addr == address)
                    {
                        return None;
                    }
                    // LDRB zero-extends. LDRSB reads the same width but
                    // sign-extends it, so width alone is insufficient.
                    let extensions = readers(load)?;
                    if extensions.is_empty()
                        || !extensions.iter().all(|&user| {
                            let User::Value(id) = user else {
                                return false;
                            };
                            let ext = self.function.value(id);
                            ext.bits == 32
                                && matches!(ext.op, Op::Ext { signed: false, v } if v == load)
                        })
                    {
                        return None;
                    }
                    mask |= 1u64 << offset;
                }
            }
        }
        Some(mask)
    }
}
