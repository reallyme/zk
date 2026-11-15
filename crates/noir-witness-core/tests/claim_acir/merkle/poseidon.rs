// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{
    circuit::{
        brillig::{BrilligInputs, BrilligOutputs},
        opcodes::{BlackBoxFuncCall, FunctionInput},
        Opcode,
    },
    native_types::Witness,
    AcirField, FieldElement as F,
};
use bn254_blackbox_solver::poseidon2_permutation;

use super::{
    affine::{evaluate, solve_single_unknown, Affine, Values},
    canonical,
    equations::Equations,
    ClaimAcirError, ClaimAcirErrorReason, Digest, InnerStage, Stage, DIGEST_LEN, HASH_COUNT,
};

pub(super) const RATE: usize = 3;
pub(super) const STATE_LEN: usize = 4;
const BYTE_RADIX: u32 = 256;
pub(super) const IV_SHIFT: u32 = 64;

pub(super) fn trace(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
) -> Result<(InnerStage, [Stage; HASH_COUNT]), ClaimAcirError> {
    let mut stages = collect_stages(opcodes, equations)?;
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidHashTrace);
    let start = stages.len().checked_sub(HASH_COUNT).ok_or(invalid)?;
    let inner_stage = stages
        .get(start.checked_sub(1).ok_or(invalid)?)
        .ok_or(invalid)?;
    let leaf_start = stages
        .get(start)
        .and_then(|stage| stage.hashes.first())
        .copied()
        .ok_or(invalid)?;
    if !canonical::prove(
        opcodes.get(inner_stage.end..leaf_start).ok_or(invalid)?,
        &inner_stage.digest,
    ) {
        return Err(ClaimAcirError(ClaimAcirErrorReason::InvalidDigestEncoding));
    }
    let inner = InnerStage {
        first_hash: *inner_stage.hashes.first().ok_or(invalid)?,
        leaf_start,
        digest: inner_stage.digest,
        field_output: inner_stage
            .hashes
            .last()
            .and_then(|position| match opcodes.get(*position) {
                Some(Opcode::BlackBoxFuncCall(BlackBoxFuncCall::Poseidon2Permutation {
                    outputs,
                    ..
                })) => outputs.first().copied(),
                _ => None,
            }),
    };
    let stages: [Stage; HASH_COUNT] = stages.split_off(start).try_into().map_err(|_| invalid)?;
    for (position, stage) in stages.iter().enumerate() {
        let end = stages
            .get(position.checked_add(1).ok_or(invalid)?)
            .and_then(|next| next.hashes.first())
            .copied()
            .unwrap_or(opcodes.len());
        let constraints = opcodes.get(stage.end..end).ok_or(invalid)?;
        if !canonical::prove(constraints, &stage.digest) {
            return Err(ClaimAcirError(ClaimAcirErrorReason::InvalidDigestEncoding));
        }
    }
    Ok((inner, stages))
}

pub(super) fn collect_stages(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
) -> Result<Vec<Stage>, ClaimAcirError> {
    let mut hashes = Vec::new();
    let mut stages: Vec<Stage> = Vec::new();
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidHashTrace);
    for (position, opcode) in opcodes.iter().enumerate() {
        match opcode {
            Opcode::BlackBoxFuncCall(BlackBoxFuncCall::Poseidon2Permutation { .. }) => {
                hashes.push(position)
            }
            Opcode::BrilligCall {
                inputs, outputs, ..
            } => {
                let (
                    [BrilligInputs::Single(value), BrilligInputs::Single(size), BrilligInputs::Single(radix)],
                    [BrilligOutputs::Array(limbs)],
                ) = (inputs.as_slice(), outputs.as_slice())
                else {
                    continue;
                };
                if size.to_const() != Some(&F::from(DIGEST_LEN))
                    || radix.to_const() != Some(&F::from(BYTE_RADIX))
                {
                    continue;
                }
                let ([], [(coefficient, result)]) = (
                    value.mul_terms.as_slice(),
                    value.linear_combinations.as_slice(),
                ) else {
                    continue;
                };
                if *coefficient != F::one() || !value.q_c.is_zero() {
                    continue;
                }
                let Some(Opcode::BlackBoxFuncCall(BlackBoxFuncCall::Poseidon2Permutation {
                    outputs,
                    ..
                })) = hashes.last().and_then(|index| opcodes.get(*index))
                else {
                    continue;
                };
                if outputs.first() != Some(result) {
                    continue;
                }

                let end = position.checked_add(1).ok_or(invalid)?;
                let mut digest: Digest = limbs.as_slice().try_into().map_err(|_| invalid)?;
                prove_recomposition(equations, *result, &digest)?;
                digest.reverse();
                stages.push(Stage {
                    end,
                    digest,
                    hashes: std::mem::take(&mut hashes),
                });
            }
            _ => {}
        }
    }
    Ok(stages)
}

fn prove_recomposition(
    equations: &Equations<'_>,
    result: Witness,
    limbs: &Digest,
) -> Result<(), ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidDigestEncoding);
    let distinct: std::collections::BTreeSet<_> = limbs.iter().copied().collect();
    if distinct.len() != DIGEST_LEN
        || distinct.contains(&result)
        || !limbs.iter().all(|witness| equations.fits(*witness, 8))
    {
        return Err(invalid);
    }
    let weights =
        std::iter::successors(Some(F::one()), |weight| Some(*weight * F::from(BYTE_RADIX)));
    let values: Values = limbs
        .iter()
        .map(|witness| (*witness, Affine::witness(*witness)))
        .collect();
    let mut expected = Affine::default();
    for (witness, weight) in limbs.iter().zip(weights) {
        expected.add_scaled(&Affine::witness(*witness), weight);
    }
    // All limbs enter with independent symbols. Check the entire equation so
    // an omitted, duplicated, or reordered digest byte cannot be accepted.
    if !equations.assertions.iter().any(|expression| {
        expression.mul_terms.is_empty()
            && expression.linear_combinations.len() == DIGEST_LEN + 1
            && solve_single_unknown(expression, &values) == Some((result, expected.clone()))
    }) {
        return Err(invalid);
    }
    Ok(())
}

pub(super) fn verify_hash(
    before: &[Opcode<F>],
    stage: &Stage,
    mut values: Values,
    preimage: &[Affine],
) -> bool {
    let Some((mut state, message)) = constant_prefix(preimage, stage.hashes.len()) else {
        return false;
    };
    let Some(start) = stage.end.checked_sub(before.len()) else {
        return false;
    };
    let mut consumed = 0;
    let mut cursor = start;
    for (chunk, &hash_position) in message.chunks(RATE).zip(&stage.hashes) {
        let Some(start_index) = cursor.checked_sub(start) else {
            return false;
        };
        let Some(end_index) = hash_position.checked_sub(start) else {
            return false;
        };
        let Some(segment) = before.get(start_index..end_index) else {
            return false;
        };
        for opcode in segment {
            if let Opcode::AssertZero(expression) = opcode {
                if let Some((witness, value)) = solve_single_unknown(expression, &values) {
                    values.entry(witness).or_insert(value);
                }
            }
        }
        for (slot, input) in state.iter_mut().zip(chunk) {
            slot.add_scaled(input, F::one());
        }
        let Some(Opcode::BlackBoxFuncCall(BlackBoxFuncCall::Poseidon2Permutation {
            inputs,
            outputs,
        })) = before.get(end_index)
        else {
            return false;
        };
        if !matches_inputs(inputs, &state, &values) || outputs.len() != STATE_LEN {
            return false;
        }
        if outputs
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != STATE_LEN
            || outputs.iter().any(|output| values.contains_key(output))
        {
            return false;
        }
        for (slot, &output) in state.iter_mut().zip(outputs) {
            *slot = Affine::witness(output);
            values.insert(output, slot.clone());
        }
        let Some(next_count) = usize::checked_add(consumed, 1) else {
            return false;
        };
        consumed = next_count;
        let Some(next) = hash_position.checked_add(1) else {
            return false;
        };
        cursor = next;
    }
    consumed == stage.hashes.len() && consumed == message.len().div_ceil(RATE)
}

fn constant_prefix(
    preimage: &[Affine],
    emitted_permutations: usize,
) -> Option<([Affine; STATE_LEN], &[Affine])> {
    let length = u64::try_from(preimage.len()).ok()?;
    let mut state = [F::zero(); STATE_LEN];
    state[RATE] = F::from(u128::from(length) << IV_SHIFT);
    let mut rest = preimage;
    // Account for the constant permutations absent from the compiled
    // trace. A rate block that becomes constant only after specializing
    // a branch may still have an emitted permutation to verify.
    let folded = preimage
        .len()
        .div_ceil(RATE)
        .checked_sub(emitted_permutations)?;
    for _ in 0..folded {
        let (chunk, next) = rest.split_first_chunk::<RATE>()?;
        let [Some(a), Some(b), Some(c)] = chunk.each_ref().map(Affine::scalar) else {
            return None;
        };
        for (slot, byte) in state.iter_mut().zip([a, b, c]) {
            *slot += byte;
        }
        state = poseidon2_permutation(&state).ok()?.try_into().ok()?;
        rest = next;
    }
    Some((state.map(Affine::constant), rest))
}

fn matches_inputs(inputs: &[FunctionInput<F>], expected: &[Affine], values: &Values) -> bool {
    inputs.len() == expected.len()
        && inputs
            .iter()
            .zip(expected)
            .all(|(input, expected)| evaluate(*input, values).as_ref() == Some(expected))
}
