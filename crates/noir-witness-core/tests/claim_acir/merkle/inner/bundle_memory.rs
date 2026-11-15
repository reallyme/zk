// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;

use acir::{
    circuit::{
        opcodes::{BlockId, BlockType, MemOpKind},
        Opcode,
    },
    native_types::Witness,
    AcirField, FieldElement as F,
};

use super::{Affine, Inference, Program, Values};

pub(in crate::merkle) struct Transition<'a> {
    pub(in crate::merkle) values: Values,
    pub(in crate::merkle) byte_symbols: &'a Values,
    pub(in crate::merkle) buffer: BlockId,
    pub(in crate::merkle) scratch: BlockId,
    pub(in crate::merkle) original_init: Option<&'a [Witness]>,
    pub(in crate::merkle) capacity: usize,
    pub(in crate::merkle) cursor: Witness,
    pub(in crate::merkle) min_cursor: usize,
    pub(in crate::merkle) max_cursor: usize,
    pub(in crate::merkle) next_cursor: (Witness, Affine),
    pub(in crate::merkle) appended: &'a [Affine],
}

pub(in crate::merkle) struct Evaluator<'a> {
    program: Program<'a>,
}

impl<'a> Evaluator<'a> {
    pub(in crate::merkle) fn new(trace: &'a [Opcode<F>]) -> Self {
        Self {
            program: Program::new(trace),
        }
    }

    pub(in crate::merkle) fn initial(
        &self,
        values: Values,
        byte_symbols: &Values,
        init: &[Witness],
        expected: &[Affine],
        output: (Witness, Affine),
    ) -> bool {
        let mut inference = Inference::new(&self.program, values, byte_symbols);
        self.program
            .opcodes
            .iter()
            .all(|opcode| inference.visit(opcode))
            && init.len() == expected.len()
            && init
                .iter()
                .zip(expected)
                .all(|(value, expected)| inference.values.get(value) == Some(expected))
            && inference.values.get(&output.0) == Some(&output.1)
    }

    pub(in crate::merkle) fn transition(&self, inputs: Transition<'_>) -> bool {
        let mut inference = Inference::new(&self.program, inputs.values, inputs.byte_symbols);
        let mut buffer = MemoryImage::default();
        let mut scratch = None;
        for opcode in self.program.opcodes {
            match opcode {
                Opcode::MemoryInit {
                    block_id,
                    init,
                    block_type: BlockType::Memory,
                } if *block_id == inputs.scratch && scratch.is_none() => {
                    // The first scratch block can reuse the original initializer
                    // directly. Otherwise each initializer witness must be the
                    // corresponding byte read from the preceding buffer.
                    let identical = matches!(inputs.original_init, Some(prior) if prior == init.as_slice())
                        || (init.len() == inputs.capacity
                            && init.iter().enumerate().all(|(offset, witness)| {
                                inference.values.get(witness) == Some(&Affine::bundle_byte(offset))
                            }));
                    if !identical {
                        return false;
                    }
                    scratch = Some(MemoryImage::default());
                }
                Opcode::MemoryOp { block_id, op } => {
                    let image = if *block_id == inputs.buffer {
                        &mut buffer
                    } else if *block_id == inputs.scratch {
                        let Some(image) = scratch.as_mut() else {
                            return false;
                        };
                        image
                    } else {
                        return false;
                    };
                    let Some(address) = inference.values.get(&op.index).and_then(|index| {
                        Address::read(index, inputs.cursor, inputs.max_cursor, inputs.capacity)
                    }) else {
                        return false;
                    };
                    match op.operation {
                        MemOpKind::Read => {
                            let Some(value) = image.read(address, inputs.min_cursor) else {
                                return false;
                            };
                            if inference
                                .values
                                .insert(op.value, value.clone())
                                .is_some_and(|known| known != value)
                            {
                                return false;
                            }
                        }
                        MemOpKind::Write => {
                            let Some(value) = inference.values.get(&op.value) else {
                                return false;
                            };
                            if !image.write(address, value, inputs.min_cursor) {
                                return false;
                            }
                        }
                    }
                }
                Opcode::MemoryInit { .. } => return false,
                _ if !inference.visit(opcode) => return false,
                _ => {}
            }
        }
        inference.values.get(&inputs.next_cursor.0) == Some(&inputs.next_cursor.1)
            && buffer.absolute.is_empty()
            && buffer.relative.len() == inputs.appended.len()
            && inputs
                .appended
                .iter()
                .enumerate()
                .all(|(offset, expected)| buffer.relative.get(&offset) == Some(expected))
    }
}

#[derive(Clone, Copy)]
enum Address {
    Absolute(usize),
    Relative(usize),
}

impl Address {
    fn read(index: &Affine, base: Witness, max_cursor: usize, capacity: usize) -> Option<Self> {
        if let Some(offset) = index.scalar() {
            let offset = usize::try_from(offset.try_to_u32()?).ok()?;
            return (offset < capacity).then_some(Self::Absolute(offset));
        }
        let offset = index.offset_from(base)?;
        (max_cursor.checked_add(offset)? < capacity).then_some(Self::Relative(offset))
    }
}

// Both addressing modes name the same original array. Absolute addresses
// below the minimum cursor are disjoint from relative addresses. Reject
// accesses if a prior effective write might alias from the other mode.
#[derive(Default)]
struct MemoryImage {
    absolute: BTreeMap<usize, Affine>,
    relative: BTreeMap<usize, Affine>,
}

impl MemoryImage {
    fn read(&self, address: Address, min_cursor: usize) -> Option<Affine> {
        match address {
            Address::Absolute(offset) if self.relative.is_empty() || offset < min_cursor => Some(
                self.absolute
                    .get(&offset)
                    .cloned()
                    .unwrap_or_else(|| Affine::bundle_byte(offset)),
            ),
            Address::Relative(offset)
                if self.absolute.keys().all(|offset| *offset < min_cursor) =>
            {
                Some(
                    self.relative
                        .get(&offset)
                        .cloned()
                        .unwrap_or_else(|| Affine::relative_bundle_byte(offset)),
                )
            }
            _ => None,
        }
    }

    fn write(&mut self, address: Address, value: &Affine, min_cursor: usize) -> bool {
        let (offset, original, edits) = match address {
            Address::Absolute(offset) if self.relative.is_empty() || offset < min_cursor => {
                (offset, Affine::bundle_byte(offset), &mut self.absolute)
            }
            Address::Relative(offset)
                if self.absolute.keys().all(|offset| *offset < min_cursor) =>
            {
                (
                    offset,
                    Affine::relative_bundle_byte(offset),
                    &mut self.relative,
                )
            }
            _ => return false,
        };
        if *value == original {
            edits.remove(&offset);
        } else {
            edits.insert(offset, value.clone());
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::{Address, Affine, MemoryImage, F};

    const MIN_CURSOR: usize = 4;
    const LAST_BEFORE_CURSOR: usize = 3;
    const FIRST_RELATIVE: usize = 0;

    #[test]
    fn edit_lookup_requires_disjoint_addresses_until_original_is_restored() {
        let mut image = MemoryImage::default();
        let absolute = Address::Absolute(LAST_BEFORE_CURSOR);
        let boundary = Address::Absolute(MIN_CURSOR);
        let relative = Address::Relative(FIRST_RELATIVE);
        let first = Affine::constant(F::from(5_u32));
        let second = Affine::constant(F::from(6_u32));

        assert!(image.write(absolute, &first, MIN_CURSOR));
        assert!(image.write(relative, &second, MIN_CURSOR));
        assert!(image.read(absolute, MIN_CURSOR) == Some(first.clone()));
        assert!(image.read(relative, MIN_CURSOR) == Some(second.clone()));
        assert!(image.read(boundary, MIN_CURSOR).is_none());
        assert!(!image.write(boundary, &first, MIN_CURSOR));

        let original_relative = Affine::relative_bundle_byte(FIRST_RELATIVE);
        assert!(image.write(relative, &original_relative, MIN_CURSOR));
        assert!(image.write(boundary, &first, MIN_CURSOR));
        assert!(image.read(relative, MIN_CURSOR).is_none());
        assert!(!image.write(relative, &second, MIN_CURSOR));

        let original_absolute = Affine::bundle_byte(MIN_CURSOR);
        assert!(image.write(boundary, &original_absolute, MIN_CURSOR));
        assert!(image.read(relative, MIN_CURSOR) == Some(original_relative));
        assert!(image.write(relative, &second, MIN_CURSOR));
    }
}
