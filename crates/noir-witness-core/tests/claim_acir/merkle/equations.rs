// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::{BTreeMap, BTreeSet};

use acir::{
    circuit::{
        opcodes::{BlackBoxFuncCall, FunctionInput},
        Opcode,
    },
    native_types::{Expression, Witness},
    AcirField, FieldElement as F,
};

use super::affine::Affine;

pub(super) const DIVISION_BOUND_BITS: u64 = 128;

#[derive(Clone, Copy)]
pub(super) struct Division {
    pub(super) quotient: Witness,
    pub(super) remainder: Witness,
}

pub(super) struct Equations<'a> {
    pub(super) assertions: Vec<&'a Expression<F>>,
    ranges: RangeBounds,
    pub(super) constants: BTreeMap<Witness, Affine>,
    equalities: BTreeSet<(Witness, Witness)>,
    divisions: BTreeMap<Witness, Vec<(u32, Division)>>,
}

impl<'a> Equations<'a> {
    pub(super) fn new(opcodes: &'a [Opcode<F>]) -> Self {
        let mut equations = Self {
            assertions: Vec::new(),
            ranges: RangeBounds::from_opcodes(opcodes),
            constants: BTreeMap::new(),
            equalities: BTreeSet::new(),
            divisions: BTreeMap::new(),
        };
        equations
            .assertions
            .extend(opcodes.iter().filter_map(|opcode| match opcode {
                Opcode::AssertZero(expression) => Some(expression),
                _ => None,
            }));
        for expression in &equations.assertions {
            if !expression.mul_terms.is_empty() {
                continue;
            }
            match expression.linear_combinations.as_slice() {
                [(coefficient, witness)] if !coefficient.is_zero() => {
                    let value = if *coefficient == F::one() {
                        -expression.q_c
                    } else if *coefficient == -F::one() {
                        expression.q_c
                    } else {
                        -expression.q_c / *coefficient
                    };
                    equations
                        .constants
                        .insert(*witness, Affine::constant(value));
                }
                [(a, x), (b, y)] if !a.is_zero() && *a == -*b && expression.q_c.is_zero() => {
                    equations.equalities.insert(pair(*x, *y));
                }
                terms if expression.q_c.is_zero() => {
                    for division in parse_divisions(terms, &equations.ranges) {
                        equations
                            .divisions
                            .entry(division.0)
                            .or_default()
                            .push((division.1, division.2));
                    }
                }
                _ => {}
            }
        }
        equations
    }

    pub(super) fn fits(&self, witness: Witness, bits: u32) -> bool {
        self.ranges.fits(witness, bits)
    }

    pub(super) fn equal(&self, left: Witness, right: Witness) -> bool {
        left == right || self.equalities.contains(&pair(left, right))
    }

    pub(super) fn divisions(
        &self,
        witness: Witness,
        shift: u32,
    ) -> impl Iterator<Item = Division> + '_ {
        self.divisions
            .get(&witness)
            .into_iter()
            .flatten()
            .filter_map(move |(n, d)| (*n == shift).then_some(*d))
    }

    pub(super) fn direction_bits(&self, index: Witness, bit: u32) -> BTreeSet<Witness> {
        // The input is at most 32 bits. The quotient and remainder bounds
        // keep 2^shift * q + r below the field modulus, so this is ordinary
        // unsigned division.
        let parity_inputs: Vec<_> = if bit == 0 {
            vec![index]
        } else {
            self.divisions(index, bit)
                .map(|division| division.quotient)
                .collect()
        };
        parity_inputs
            .into_iter()
            .flat_map(|input| self.divisions(input, 1).map(|division| division.remainder))
            .collect()
    }

    pub(super) fn direction_flags(&self, index: Witness, bit: u32) -> Vec<Witness> {
        let bits = self.direction_bits(index, bit);
        let mut flags = BTreeSet::new();
        for expression in &self.assertions {
            let ([(a, x, y)], [(b, flag)]) = (
                expression.mul_terms.as_slice(),
                expression.linear_combinations.as_slice(),
            ) else {
                continue;
            };
            if a.is_zero() || a != b || expression.q_c != -*b {
                continue;
            }
            // flag = 1 - bit * inverse, and bit * flag = 0.
            // For bit=0 the first equation fixes flag=1; for bit=1 the second fixes flag=0.
            let bit = if bits.contains(x) {
                *x
            } else if bits.contains(y) {
                *y
            } else {
                continue;
            };
            if self.assertions.iter().any(|candidate| {
                candidate.q_c.is_zero() && candidate.linear_combinations.is_empty()
                    && matches!(candidate.mul_terms.as_slice(), [(c,u,v)] if !c.is_zero() && pair(*u,*v) == pair(bit,*flag))
            }) {
                flags.insert(*flag);
            }
        }
        flags.into_iter().collect()
    }
}

fn parse_divisions(terms: &[(F, Witness)], ranges: &RangeBounds) -> Vec<(Witness, u32, Division)> {
    let [_, _, _] = terms else { return Vec::new() };
    let mut matches = Vec::new();
    for (coefficient, input) in terms {
        if coefficient.is_zero() {
            continue;
        }
        let Some((_, remainder)) = terms
            .iter()
            .find(|(c, w)| *w != *input && *c == -*coefficient)
        else {
            continue;
        };
        let Some((c, quotient)) = terms.iter().find(|(_, w)| *w != *input && *w != *remainder)
        else {
            continue;
        };

        // The pinned lowering may declare a wider quotient for repeated
        // shifts. A 64-bit quotient and up to 63 shift bits still fit
        // with room to spare in the checked field.
        let ratio = if *coefficient == F::one() {
            -*c
        } else if *coefficient == -F::one() {
            *c
        } else {
            -*c / *coefficient
        };
        let Some(radix) = ratio
            .try_to_u64()
            .filter(|radix| radix.is_power_of_two() && *radix > 1)
        else {
            continue;
        };
        let shift = radix.trailing_zeros();
        if ranges.fits(*remainder, shift) && ranges.fits(*quotient, u64::BITS) {
            matches.push((
                *input,
                shift,
                Division {
                    quotient: *quotient,
                    remainder: *remainder,
                },
            ));
        }
    }
    matches
}

fn pair(x: Witness, y: Witness) -> (Witness, Witness) {
    (x.min(y), x.max(y))
}

pub(super) struct RangeBounds(BTreeMap<Witness, u32>);

impl RangeBounds {
    pub(super) fn from_opcodes(opcodes: &[Opcode<F>]) -> Self {
        let mut ranges = BTreeMap::new();
        let mut record = |witness, bits| {
            let bound: &mut u32 = ranges.entry(witness).or_insert(bits);
            *bound = (*bound).min(bits);
        };
        for opcode in opcodes {
            match opcode {
                Opcode::BlackBoxFuncCall(BlackBoxFuncCall::RANGE {
                    input: FunctionInput::Witness(witness),
                    num_bits,
                }) => record(*witness, *num_bits),
                Opcode::BlackBoxFuncCall(BlackBoxFuncCall::XOR {
                    lhs,
                    rhs,
                    output,
                    num_bits,
                }) if *num_bits == u8::BITS => {
                    // The pinned Barretenberg gate range-checks the final
                    // chunks and constrains their recomposition to both
                    // original operands. Its byte XOR also fits in a byte.
                    for operand in [lhs, rhs] {
                        if let FunctionInput::Witness(witness) = operand {
                            record(*witness, u8::BITS);
                        }
                    }
                    record(*output, u8::BITS);
                }
                _ => {}
            }
        }
        Self(ranges)
    }

    pub(super) fn fits(&self, witness: Witness, bits: u32) -> bool {
        self.0.get(&witness).is_some_and(|bound| *bound <= bits)
    }
}
