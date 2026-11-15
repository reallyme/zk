// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;

use acir::{circuit::Opcode, native_types::Witness, AcirField, FieldElement as F};

use crate::merkle::equations::RangeBounds;

use super::{
    facts::{Constants, Premises},
    ClaimAcirError, ClaimMembershipInputs, Reason, DIGEST_BYTES, SLOT_COUNT,
};

const BYTE_RADIX: u32 = 1 << u8::BITS;

struct ByteComparison {
    left_ge_right: Vec<Witness>,
    right_ge_left: Vec<Witness>,
}

pub(super) struct Ordering {
    comparisons: Vec<Vec<ByteComparison>>,
    first_pair_end: usize,
}

impl Ordering {
    pub(super) fn read(
        opcodes: &[Opcode<F>],
        slots: &[ClaimMembershipInputs; SLOT_COUNT],
    ) -> Result<Self, ClaimAcirError> {
        let mut indexed = indexed_pairs(slots)?;
        let bounds = RangeBounds::from_opcodes(opcodes);
        let inverse = F::from(BYTE_RADIX).inverse();
        for (position, opcode) in opcodes.iter().enumerate() {
            let Opcode::AssertZero(expression) = opcode else {
                continue;
            };
            let [_, _, _, _] = expression.linear_combinations.as_slice() else {
                continue;
            };
            if !expression.mul_terms.is_empty() || expression.q_c.is_zero() {
                continue;
            }
            let scale = expression.q_c * inverse;
            let Some((_, quotient)) =
                expression
                    .linear_combinations
                    .iter()
                    .find(|(coefficient, quotient)| {
                        *coefficient == -expression.q_c && bounds.fits(*quotient, 1)
                    })
            else {
                continue;
            };
            for &(coefficient, lhs) in &expression.linear_combinations {
                if coefficient != scale || !bounds.fits(lhs, u8::BITS) {
                    continue;
                }
                for &(coefficient, rhs) in &expression.linear_combinations {
                    let Some(matches) = indexed.get_mut(&(lhs, rhs)) else {
                        continue;
                    };
                    if coefficient != -scale || !bounds.fits(rhs, u8::BITS) {
                        continue;
                    }
                    let has_remainder =
                        expression
                            .linear_combinations
                            .iter()
                            .any(|&(coefficient, witness)| {
                                witness != lhs
                                    && witness != rhs
                                    && witness != *quotient
                                    && coefficient == -scale
                                    && bounds.fits(witness, u8::BITS)
                            });
                    if has_remainder && lhs != *quotient && rhs != *quotient {
                        matches.push((*quotient, position));
                    }
                }
            }
        }
        let mut comparisons = Vec::new();
        let mut first_pair_end = 0;
        for (slot, pair) in (1..).zip(slots.windows(2)) {
            let [left, right] = pair else {
                return Err(ClaimAcirError(Reason::InvalidAbi));
            };
            let mut bytes = Vec::new();
            for position in 0..DIGEST_BYTES {
                let (lhs, rhs) = pair_witnesses(left.name_start, right.name_start, position)?;
                let left_ge_right = indexed
                    .remove(&(lhs, rhs))
                    .filter(|matches| !matches.is_empty());
                let right_ge_left = indexed
                    .remove(&(rhs, lhs))
                    .filter(|matches| !matches.is_empty());
                let (Some(left_ge_right), Some(right_ge_left)) = (left_ge_right, right_ge_left)
                else {
                    return Err(ClaimAcirError(Reason::MissingBundleNameComparison {
                        slot,
                        position,
                    }));
                };
                if slot == 1 {
                    for &(_, position) in left_ge_right.iter().chain(&right_ge_left) {
                        first_pair_end = first_pair_end.max(position);
                    }
                }
                bytes.push(ByteComparison {
                    left_ge_right: left_ge_right
                        .into_iter()
                        .map(|(quotient, _)| quotient)
                        .collect(),
                    right_ge_left: right_ge_left
                        .into_iter()
                        .map(|(quotient, _)| quotient)
                        .collect(),
                });
            }
            comparisons.push(bytes);
        }
        Ok(Self {
            comparisons,
            first_pair_end,
        })
    }

    pub(super) fn check(
        &self,
        premises: &Premises<'_>,
        facts: &Constants,
        count: u32,
    ) -> Result<(), ClaimAcirError> {
        for (slot, bytes) in (1..count).zip(&self.comparisons) {
            let mut prefix = Vec::new();
            for (equal_prefix, byte) in (0..DIGEST_BYTES).zip(bytes) {
                // If the first difference has left > right, these quotient
                // values follow from bounded division by 256. Later byte
                // comparisons remain unknown.
                let unordered = prefix.iter().copied().chain(byte.assignments(true, false));
                if !premises.contradicted_by(facts, unordered) {
                    return Err(ClaimAcirError(Reason::MissingBundleNameOrdering {
                        count,
                        slot,
                        equal_prefix,
                    }));
                }
                prefix.extend(byte.assignments(true, true));
            }
            if !premises.contradicted_by(facts, prefix) {
                return Err(ClaimAcirError(Reason::MissingBundleNameOrdering {
                    count,
                    slot,
                    equal_prefix: DIGEST_BYTES,
                }));
            }
        }
        Ok(())
    }

    pub(super) fn assertion_position(
        &self,
        opcodes: &[Opcode<F>],
        inactive: &Constants,
        active: &Constants,
    ) -> Option<usize> {
        let start = self.first_pair_end.checked_add(1)?;
        opcodes
            .iter()
            .enumerate()
            .skip(start)
            .find_map(|(position, opcode)| {
                let Opcode::AssertZero(expression) = opcode else {
                    return None;
                };
                let ([(c, left, right)], [(a, guard)]) = (
                    expression.mul_terms.as_slice(),
                    expression.linear_combinations.as_slice(),
                ) else {
                    return None;
                };
                (expression.q_c.is_zero()
                    && !c.is_zero()
                    && *a == -*c
                    && (guard == left || guard == right)
                    && inactive.get(guard).copied() == Some(F::zero())
                    && active.get(guard).copied() == Some(F::one()))
                .then_some(position)
            })
    }
}

impl ByteComparison {
    fn assignments(
        &self,
        left_ge_right: bool,
        right_ge_left: bool,
    ) -> impl Iterator<Item = (Witness, F)> + '_ {
        self.left_ge_right
            .iter()
            .map(move |&quotient| (quotient, F::from(left_ge_right)))
            .chain(
                self.right_ge_left
                    .iter()
                    .map(move |&quotient| (quotient, F::from(right_ge_left))),
            )
    }
}

type ComparisonIndex = BTreeMap<(Witness, Witness), Vec<(Witness, usize)>>;

fn indexed_pairs(
    slots: &[ClaimMembershipInputs; SLOT_COUNT],
) -> Result<ComparisonIndex, ClaimAcirError> {
    let mut indexed = BTreeMap::new();
    for pair in slots.windows(2) {
        let [left, right] = pair else {
            return Err(ClaimAcirError(Reason::InvalidAbi));
        };
        for offset in 0..DIGEST_BYTES {
            let (lhs, rhs) = pair_witnesses(left.name_start, right.name_start, offset)?;
            indexed.insert((lhs, rhs), Vec::new());
            indexed.insert((rhs, lhs), Vec::new());
        }
    }
    Ok(indexed)
}

fn pair_witnesses(
    left: u32,
    right: u32,
    offset: u32,
) -> Result<(Witness, Witness), ClaimAcirError> {
    let invalid = ClaimAcirError(Reason::InvalidAbi);
    Ok((
        Witness(left.checked_add(offset).ok_or(invalid)?),
        Witness(right.checked_add(offset).ok_or(invalid)?),
    ))
}
