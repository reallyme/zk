// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;

use acir::{
    circuit::{
        opcodes::{BlackBoxFuncCall, BlockType, MemOpKind},
        Opcode,
    },
    native_types::{Expression, Witness},
    AcirField, FieldElement as F,
};

use crate::{
    layout::{BUNDLE_SLOTS, CLAIM_VALUE_BYTES},
    merkle::{
        canonical, digest_range,
        equations::Equations,
        inner::bundle_hash::{self, Inputs},
        poseidon, sha, Digest,
    },
};

use super::{
    membership::{
        POSEIDON_BUNDLE_PERMUTATIONS, POSEIDON_PERMUTATIONS_PER_SLOT, SHA_BLOCKS_PER_SLOT,
        SHA_BUNDLE_BLOCKS,
    },
    transcript, ClaimAcirError, ClaimMembershipInputs, HashLane, Reason, SLOT_COUNT,
};

pub(super) const BUNDLE_HEADER_BYTES: u32 = 7 + 3 * 32 + 8 + 4;
pub(super) const ENTRY_HEADER_BYTES: u32 = 32 + 4;
const MIN_BYTES: u32 = BUNDLE_HEADER_BYTES + ENTRY_HEADER_BYTES + 1;
const MAX_BYTES: u32 =
    BUNDLE_HEADER_BYTES + BUNDLE_SLOTS * (ENTRY_HEADER_BYTES + CLAIM_VALUE_BYTES);
const U32_RADIX: u128 = 1_u128 << u32::BITS;
const SHA_LENGTH_OVERHEAD: u32 = 9;

pub(crate) struct BundleInputs<'a> {
    pub(crate) request: [u32; 3],
    pub(crate) expiry: Witness,
    pub(crate) count: Witness,
    pub(crate) published: u32,
    pub(crate) slots: &'a [ClaimMembershipInputs; SLOT_COUNT],
}

pub(crate) fn check(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    inputs: BundleInputs<'_>,
) -> Result<(), ClaimAcirError> {
    let output = digest_range(inputs.published)?;
    let invalid = ClaimAcirError(Reason::InvalidBundleHashTrace);
    let positions: Vec<_> = match lane {
        HashLane::Sha256 => sha::compression_positions(opcodes).collect(),
        HashLane::Poseidon2 => opcodes
            .iter()
            .enumerate()
            .filter_map(|(position, opcode)| {
                matches!(
                    opcode,
                    Opcode::BlackBoxFuncCall(BlackBoxFuncCall::Poseidon2Permutation { .. })
                )
                .then_some(position)
            })
            .collect(),
    };
    let (slot_hashes, bundle_hashes, offset) = match lane {
        HashLane::Sha256 => (SHA_BLOCKS_PER_SLOT, SHA_BUNDLE_BLOCKS, SHA_LENGTH_OVERHEAD),
        HashLane::Poseidon2 => (
            POSEIDON_PERMUTATIONS_PER_SLOT,
            POSEIDON_BUNDLE_PERMUTATIONS,
            0,
        ),
    };
    let first_slot = positions
        .len()
        .checked_sub(SLOT_COUNT.checked_mul(slot_hashes).ok_or(invalid)?)
        .ok_or(invalid)?;
    let last = *positions
        .get(first_slot.checked_sub(1).ok_or(invalid)?)
        .ok_or(invalid)?;
    let first = *positions
        .get(first_slot.checked_sub(bundle_hashes).ok_or(invalid)?)
        .ok_or(invalid)?;
    let start_of_slots = *positions.get(first_slot).ok_or(invalid)?;
    let before_hash = opcodes.get(..first).ok_or(invalid)?;
    let capacity = usize::try_from(MAX_BYTES).map_err(|_| invalid)?;
    let buffer = before_hash
        .iter()
        .find_map(|opcode| match opcode {
            Opcode::MemoryInit {
                block_type: BlockType::Memory,
                init,
                block_id,
            } if init.len() == capacity => Some(*block_id),
            _ => None,
        })
        .ok_or(invalid)?;
    let cut = before_hash
        .iter()
        .rposition(|opcode| {
            matches!(
                opcode, Opcode::MemoryOp { block_id, op }
                    if *block_id == buffer && op.operation == MemOpKind::Write
            )
        })
        .and_then(|last| last.checked_add(1))
        .ok_or(invalid)?;
    let equations = Equations::new(opcodes);
    let length = locate_length(opcodes.get(cut..first).ok_or(invalid)?, &equations, offset)?;
    transcript::check(
        opcodes,
        &equations,
        inputs,
        transcript::Cut {
            buffer,
            capacity,
            last_write: cut,
            length_end: cut
                .checked_add(length.position)
                .and_then(|position| position.checked_add(1))
                .ok_or(invalid)?,
            length: length.witness,
            length_offset: offset,
        },
    )?;

    let after_hash = opcodes.get(last..start_of_slots).ok_or(invalid)?;
    let last_binding = after_hash.iter().rposition(|opcode| {
        matches!(opcode, Opcode::AssertZero(expression) if expression.mul_terms.is_empty()
            && expression.q_c.is_zero() && matches!(expression.linear_combinations.as_slice(),
                [(a, x), (b, y)] if !a.is_zero() && *a == -*b && (output.contains(x) || output.contains(y))))
    }).ok_or(invalid)?;
    let end = last
        .checked_add(last_binding)
        .and_then(|position| position.checked_add(1))
        .ok_or(invalid)?;
    let region = opcodes.get(cut..end).ok_or(invalid)?;
    let field_output = match lane {
        HashLane::Sha256 => None,
        HashLane::Poseidon2 => Some(check_poseidon_encoding(region, &equations, &output)?),
    };
    let trace: Vec<_> = region
        .iter()
        .map(|opcode| match opcode {
            Opcode::AssertZero(expression) => Opcode::AssertZero(length.substitute(expression)),
            _ => opcode.clone(),
        })
        .collect();
    let hash_inputs = Inputs {
        buffer,
        output,
        field_output,
        capacity,
        length: length.witness,
        length_offset: offset,
        first_hash: first.checked_sub(cut).ok_or(invalid)?,
        allowed_lengths: MIN_BYTES..=MAX_BYTES,
    };
    bundle_hash::check(lane, &trace, &equations, hash_inputs.clone())?;
    check_binding_mutation(lane, region, trace, &equations, hash_inputs)
}

fn check_binding_mutation(
    lane: HashLane,
    region: &[Opcode<F>],
    mut trace: Vec<Opcode<F>>,
    equations: &Equations<'_>,
    inputs: Inputs,
) -> Result<(), ClaimAcirError> {
    let invalid = ClaimAcirError(Reason::InvalidMutation);
    let first = inputs.output.first().ok_or(invalid)?;
    let position = region
        .iter()
        .rposition(|opcode| {
            matches!(opcode, Opcode::AssertZero(expression) if expression.mul_terms.is_empty()
            && expression.q_c.is_zero() && matches!(expression.linear_combinations.as_slice(),
                [(a, x), (b, y)] if !a.is_zero() && *a == -*b && (x == first || y == first)))
        })
        .ok_or(invalid)?;
    match lane {
        HashLane::Sha256 => {
            *trace.get_mut(position).ok_or(invalid)? = Opcode::AssertZero(Expression::zero());
            assert_eq!(
                bundle_hash::check(
                    lane,
                    &trace,
                    equations,
                    Inputs {
                        allowed_lengths: MIN_BYTES..=MIN_BYTES,
                        ..inputs
                    }
                ),
                Err(ClaimAcirError(Reason::InvalidBundleHash {
                    length: MIN_BYTES
                }))
            );
        }
        HashLane::Poseidon2 => {
            let mut changed = region.to_vec();
            *changed.get_mut(position).ok_or(invalid)? = Opcode::AssertZero(Expression::zero());
            assert_eq!(
                check_poseidon_encoding(&changed, &Equations::new(&changed), &inputs.output),
                Err(ClaimAcirError(Reason::InvalidBundleHashTrace))
            );
        }
    }
    Ok(())
}

fn check_poseidon_encoding(
    region: &[Opcode<F>],
    equations: &Equations<'_>,
    published: &Digest,
) -> Result<Witness, ClaimAcirError> {
    let invalid = ClaimAcirError(Reason::InvalidBundleHashTrace);
    let candidates = poseidon::collect_stages(region, equations)?;
    let [stage] = candidates.as_slice() else {
        return Err(invalid);
    };
    if !stage
        .digest
        .iter()
        .zip(published)
        .all(|(digest, public)| equations.equal(*digest, *public))
    {
        return Err(invalid);
    }
    if !canonical::prove(region.get(stage.end..).ok_or(invalid)?, &stage.digest) {
        return Err(ClaimAcirError(Reason::InvalidDigestEncoding));
    }
    let Opcode::BlackBoxFuncCall(BlackBoxFuncCall::Poseidon2Permutation { outputs, .. }) = region
        .get(*stage.hashes.last().ok_or(invalid)?)
        .ok_or(invalid)?
    else {
        return Err(invalid);
    };
    outputs.first().copied().ok_or(invalid)
}

struct LengthForm {
    witness: Witness,
    position: usize,
    pivot: Witness,
    // The pivot equals this field expression in the other cursor terms
    // and the materialized length. Do not assume any cursor component.
    replacement: Expression<F>,
}

impl LengthForm {
    fn substitute(&self, expression: &Expression<F>) -> Expression<F> {
        if !expression
            .linear_combinations
            .iter()
            .any(|(_, witness)| *witness == self.pivot)
        {
            return expression.clone();
        }
        let mut terms = BTreeMap::<Witness, F>::new();
        let mut constant = expression.q_c;
        for &(coefficient, witness) in &expression.linear_combinations {
            if witness == self.pivot {
                constant += coefficient * self.replacement.q_c;
                for &(factor, term) in &self.replacement.linear_combinations {
                    *terms.entry(term).or_insert(F::zero()) += coefficient * factor;
                }
            } else {
                *terms.entry(witness).or_insert(F::zero()) += coefficient;
            }
        }
        Expression {
            mul_terms: expression.mul_terms.clone(),
            linear_combinations: terms
                .into_iter()
                .filter_map(|(witness, coefficient)| {
                    (!coefficient.is_zero()).then_some((coefficient, witness))
                })
                .collect(),
            q_c: constant,
        }
    }
}

fn locate_length(
    prefix: &[Opcode<F>],
    equations: &Equations<'_>,
    offset: u32,
) -> Result<LengthForm, ClaimAcirError> {
    let invalid = ClaimAcirError(Reason::InvalidBundleHashLength);
    let ceiling = -F::from(U32_RADIX + u128::from(MAX_BYTES));
    let radix = F::from(U32_RADIX);
    for opcode in prefix {
        let Opcode::AssertZero(expression) = opcode else {
            continue;
        };
        if !expression.mul_terms.is_empty()
            || expression.linear_combinations.len() != 5
            || expression.q_c.is_zero()
        {
            continue;
        }
        let scale = expression.q_c / ceiling;
        let Some((_, quotient)) = expression.linear_combinations.iter().find(|(a, witness)| {
            *a == scale * radix
                && equations
                    .constants
                    .get(witness)
                    .and_then(crate::merkle::affine::Affine::scalar)
                    == Some(F::one())
        }) else {
            continue;
        };
        for &(coefficient, remainder) in &expression.linear_combinations {
            if coefficient != scale || !equations.fits(remainder, u32::BITS) {
                continue;
            }
            let terms: Vec<_> = expression
                .linear_combinations
                .iter()
                .filter_map(|&(a, witness)| {
                    (witness != remainder && witness != *quotient).then_some((a / scale, witness))
                })
                .collect();
            if let Some(form) = length_alias(prefix, offset, &terms) {
                return Ok(form);
            }
        }
    }
    Err(invalid)
}

fn length_alias(prefix: &[Opcode<F>], offset: u32, terms: &[(F, Witness)]) -> Option<LengthForm> {
    let [_, _, (coefficient, pivot)] = terms else {
        return None;
    };
    if coefficient.is_zero() {
        return None;
    }
    prefix.iter().enumerate().find_map(|(position, opcode)| {
        let Opcode::AssertZero(expression) = opcode else {
            return None;
        };
        if !expression.mul_terms.is_empty() || expression.linear_combinations.len() != 4 {
            return None;
        }
        let (a, witness) = expression
            .linear_combinations
            .iter()
            .copied()
            .find(|(_, witness)| terms.iter().all(|(_, term)| term != witness))?;
        if a.is_zero()
            || expression.q_c != -a * F::from(offset)
            || !terms
                .iter()
                .all(|(c, term)| expression.linear_combinations.contains(&(-a * *c, *term)))
        {
            return None;
        }
        // From witness = L + offset, isolate any of the three cursor terms.
        let replacement = Expression {
            linear_combinations: terms
                .iter()
                .filter_map(|&(c, term)| (term != *pivot).then_some((-c / *coefficient, term)))
                .chain([(coefficient.inverse(), witness)])
                .collect(),
            q_c: -F::from(offset) / *coefficient,
            ..Expression::default()
        };
        Some(LengthForm {
            witness,
            position,
            pivot: *pivot,
            replacement,
        })
    })
}
