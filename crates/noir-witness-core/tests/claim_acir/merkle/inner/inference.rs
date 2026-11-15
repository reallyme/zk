// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::{BTreeMap, HashMap};

use acir::{
    circuit::{
        opcodes::{BlackBoxFuncCall, BlockId, BlockType, MemOpKind},
        Opcode,
    },
    native_types::{Expression, Witness},
    AcirField, FieldElement as F,
};

use super::super::{
    affine::{bit_and, evaluate, reduce, solve_linear, Affine, Values},
    equations::RangeBounds,
};

pub(super) struct Inference<'a> {
    pub(super) values: Values,
    bytes: &'a Values,
    program: &'a Program<'a>,
    memory: HashMap<BlockId, Vec<Option<Affine>>>,
}

pub(super) struct Program<'a> {
    pub(super) opcodes: &'a [Opcode<F>],
    ranges: RangeBounds,
    products: BTreeMap<Witness, Vec<&'a Expression<F>>>,
}

impl<'a> Program<'a> {
    pub(super) fn new(opcodes: &'a [Opcode<F>]) -> Self {
        let mut products: BTreeMap<Witness, Vec<_>> = BTreeMap::new();
        for opcode in opcodes {
            if let Opcode::AssertZero(expr) = opcode {
                if let [(_, left, right)] = expr.mul_terms.as_slice() {
                    products.entry(*left).or_default().push(expr);
                    if right != left {
                        products.entry(*right).or_default().push(expr);
                    }
                }
            }
        }
        Self {
            opcodes,
            ranges: RangeBounds::from_opcodes(opcodes),
            products,
        }
    }
}

impl<'a> Inference<'a> {
    pub(super) fn new(program: &'a Program<'a>, values: Values, bytes: &'a Values) -> Self {
        Self {
            program,
            values,
            bytes,
            memory: HashMap::new(),
        }
    }

    pub(super) fn with_memory(mut self, block: BlockId, contents: &[Affine]) -> Self {
        self.memory
            .insert(block, contents.iter().cloned().map(Some).collect());
        self
    }

    pub(super) fn visit(&mut self, opcode: &Opcode<F>) -> bool {
        match opcode {
            Opcode::AssertZero(expr) => self.assert_zero(expr),
            Opcode::BlackBoxFuncCall(BlackBoxFuncCall::AND {
                lhs,
                rhs,
                num_bits,
                output,
            }) => {
                if let Some(value) = bit_and(*lhs, *rhs, *num_bits, &self.values, self.bytes) {
                    self.values.entry(*output).or_insert(value);
                }
            }
            Opcode::BlackBoxFuncCall(BlackBoxFuncCall::XOR {
                lhs,
                rhs,
                num_bits,
                output,
            }) if *num_bits == u8::BITS => {
                // Equal byte operands have zero XOR regardless of their value.
                if evaluate(*lhs, &self.values)
                    .is_some_and(|value| evaluate(*rhs, &self.values) == Some(value))
                {
                    self.values.entry(*output).or_default();
                }
            }
            Opcode::MemoryInit {
                block_id,
                init,
                block_type: BlockType::Memory,
            } => {
                let contents = init
                    .iter()
                    .map(|witness| self.values.get(witness).cloned())
                    .collect();
                if self.memory.insert(*block_id, contents).is_some() {
                    return false;
                }
            }
            Opcode::MemoryOp { block_id, op } => {
                let Some(index) = self
                    .values
                    .get(&op.index)
                    .and_then(Affine::scalar)
                    .and_then(|value| value.try_to_u32())
                    .and_then(|index| usize::try_from(index).ok())
                else {
                    // An unknown write could affect any subsequent read.
                    if op.operation == MemOpKind::Write {
                        return false;
                    }
                    return true;
                };
                let Some(cell) = self
                    .memory
                    .get_mut(block_id)
                    .and_then(|block| block.get_mut(index))
                else {
                    return false;
                };
                match op.operation {
                    MemOpKind::Read => {
                        if let Some(value) = cell {
                            self.values.entry(op.value).or_insert_with(|| value.clone());
                        }
                    }
                    MemOpKind::Write => *cell = self.values.get(&op.value).cloned(),
                }
            }
            _ => {}
        }
        true
    }

    fn assert_zero(&mut self, expr: &Expression<F>) {
        let Some((known, unknown)) = reduce(expr, &self.values) else {
            return;
        };
        match *unknown.as_slice() {
            [(witness, coefficient)] => {
                let value = solve_linear(coefficient, &known);
                self.values.insert(witness, value);
            }
            [(left, a), (right, b)] if !self.zero_indicator(&known, left, right) => {
                self.unsigned_division(&known, left, a, right, b);
                self.unsigned_division(&known, right, b, left, a);
            }
            _ => {}
        }
    }

    fn zero_indicator(&mut self, known: &Affine, left: Witness, right: Witness) -> bool {
        if known.scalar().is_none() {
            return false;
        }
        // A nonzero scalar times the indicator in the companion equation
        // forces the indicator to zero. The first equation then determines
        // the remaining term if it is needed.
        for candidate in [left, right] {
            if self
                .program
                .products
                .get(&candidate)
                .is_some_and(|equations| {
                    equations.iter().any(|expr| {
                        reduce(expr, &self.values).is_some_and(|(known, unknown)| {
                        known.scalar() == Some(F::zero())
                            && matches!(unknown.as_slice(), [(witness, _)] if *witness == candidate)
                    })
                    })
                })
            {
                self.values.insert(candidate, Affine::default());
                return true;
            }
        }
        false
    }

    fn unsigned_division(
        &mut self,
        known: &Affine,
        quotient: Witness,
        a: F,
        remainder: Witness,
        b: F,
    ) {
        if self.values.contains_key(&quotient) || !self.program.ranges.fits(quotient, u32::BITS) {
            return;
        }
        let radix = if b == F::one() {
            a
        } else if b == -F::one() {
            -a
        } else {
            a / b
        };
        let Some(integer_radix) = radix
            .try_into_u128()
            .filter(|radix| *radix > 1 && radix.is_power_of_two())
        else {
            return;
        };
        let shift = integer_radix.trailing_zeros();
        if shift > u64::BITS || !self.program.ranges.fits(remainder, shift) {
            return;
        }
        // The bounded left side fits in 96 bits even for a 64-bit radix.
        // A canonical unsigned numerator below 2^128 makes field equality
        // equivalent to integer equality in BN254.
        let numerator = solve_linear(b, known);
        let parts = if let Some(value) = numerator.scalar() {
            value.try_into_u128().map(|integer| {
                (
                    Affine::constant(F::from(integer / integer_radix)),
                    Affine::constant(F::from(integer % integer_radix)),
                )
            })
        } else if shift <= u32::BITS {
            numerator.split(shift, self.bytes)
        } else {
            None
        };
        if let Some((q, r)) = parts {
            self.values.insert(quotient, q);
            self.values.insert(remainder, r);
        }
    }
}
