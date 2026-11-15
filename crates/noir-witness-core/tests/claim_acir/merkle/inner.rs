// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{circuit::Opcode, native_types::Witness, AcirField, FieldElement as F};

use crate::layout::{ClaimMembershipInputs, BYTE_BITS, CLAIM_VALUE_BYTES, SALT_BYTES};

use super::{
    affine::{Affine, Values},
    equations::Equations,
    ClaimAcirError, ClaimAcirErrorReason, HashLane, InnerStage,
};

#[path = "inner/hashes.rs"]
mod hashes;
#[path = "inner/inference.rs"]
mod inference;
#[path = "inner/mutations.rs"]
pub(crate) mod mutations;
#[path = "inner/status_bit.rs"]
pub(crate) mod status_bit;
#[path = "inner/status_depth.rs"]
pub(crate) mod status_depth;
#[path = "inner/status_purpose.rs"]
pub(crate) mod status_purpose;
#[path = "inner/status_tree.rs"]
pub(crate) mod status_tree;
use inference::{Inference, Program};

const CLAIM_TAG: &[u8; 4] = b"CLM1";

#[path = "inner/bundle_hash.rs"]
pub(crate) mod bundle_hash;
#[path = "inner/bundle_memory.rs"]
pub(crate) mod bundle_memory;

pub(crate) fn prove(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    inputs: &ClaimMembershipInputs,
    stage: &InnerStage,
) -> Result<(), ClaimAcirError> {
    prove_lengths(lane, opcodes, inputs, stage, 1..=CLAIM_VALUE_BYTES)
}

fn prove_lengths(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    inputs: &ClaimMembershipInputs,
    stage: &InnerStage,
    lengths: impl Iterator<Item = u32>,
) -> Result<(), ClaimAcirError> {
    let prefix = opcodes
        .get(..stage.leaf_start)
        .ok_or(ClaimAcirError(ClaimAcirErrorReason::InvalidHashTrace))?;
    let salt = input_bytes(inputs.salt_start, SALT_BYTES)
        .ok_or(ClaimAcirError(ClaimAcirErrorReason::InvalidAbi))?;
    if locate_nonzero_salt_check(prefix, &Equations::new(opcodes).constants, &salt).is_none() {
        return Err(ClaimAcirError(ClaimAcirErrorReason::MissingNonzeroSalt));
    }
    prove_known_nonzero(lane, opcodes, inputs, stage, lengths)
}

pub(super) fn prove_known_nonzero(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    inputs: &ClaimMembershipInputs,
    stage: &InnerStage,
    lengths: impl Iterator<Item = u32>,
) -> Result<(), ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidAbi);
    let value = input_bytes(inputs.value_start, CLAIM_VALUE_BYTES).ok_or(invalid)?;
    let salt = input_bytes(inputs.salt_start, SALT_BYTES).ok_or(invalid)?;
    let equations = Equations::new(opcodes);
    if !salt.iter().all(|byte| equations.fits(*byte, BYTE_BITS)) {
        return Err(ClaimAcirError(ClaimAcirErrorReason::MissingByteRange));
    }

    let prefix = opcodes
        .get(..stage.leaf_start)
        .ok_or(ClaimAcirError(ClaimAcirErrorReason::InvalidHashTrace))?;
    let program = Program::new(prefix);
    // The preceding shape proof restricts length to this finite domain.
    // Value and salt bytes remain independent symbols in every case.
    for length in lengths {
        let length_usize = usize::try_from(length).map_err(|_| invalid)?;
        let (head, tail) = value.split_at_checked(length_usize).ok_or(invalid)?;
        let symbols: Values = head
            .iter()
            .chain(&salt)
            .map(|byte| (*byte, Affine::witness(*byte)))
            .collect();
        let mut values = equations.constants.clone();
        values.extend(symbols.clone());
        values.insert(inputs.value_length, Affine::constant(F::from(length)));
        values.extend(tail.iter().map(|byte| (*byte, Affine::default())));
        let preimage = CLAIM_TAG
            .iter()
            .copied()
            .chain(length.to_be_bytes())
            .map(|byte| Affine::constant(F::from(u32::from(byte))))
            .chain(head.iter().chain(&salt).copied().map(Affine::witness))
            .collect::<Vec<_>>();
        let inference = Inference::new(&program, values, &symbols);
        if !hashes::prove(lane, &program, inference, stage, &preimage) {
            return Err(ClaimAcirError(ClaimAcirErrorReason::InvalidClaimDigest {
                length,
            }));
        }
    }
    Ok(())
}

fn input_bytes(start: u32, count: u32) -> Option<Vec<Witness>> {
    Some((start..start.checked_add(count)?).map(Witness).collect())
}

pub(super) fn locate_nonzero_salt_check(
    opcodes: &[Opcode<F>],
    constants: &Values,
    salt: &[Witness],
) -> Option<usize> {
    zero_salt_contradiction(&Program::new(opcodes), constants, salt)
}

fn zero_salt_contradiction(
    program: &Program<'_>,
    constants: &Values,
    salt: &[Witness],
) -> Option<usize> {
    contradicts(
        program,
        constants,
        salt.iter().map(|byte| (*byte, Affine::default())),
    )
}

pub(super) fn locate_input_contradiction(
    opcodes: &[Opcode<F>],
    constants: &Values,
    assumptions: impl IntoIterator<Item = (Witness, Affine)>,
) -> Option<usize> {
    contradicts(&Program::new(opcodes), constants, assumptions)
}

fn contradicts(
    program: &Program<'_>,
    constants: &Values,
    assumptions: impl IntoIterator<Item = (Witness, Affine)>,
) -> Option<usize> {
    let mut values = constants.clone();
    values.extend(assumptions);
    let symbols = Values::new();
    let mut inference = Inference::new(program, values, &symbols);
    // These input checks precede hash memory initialization. Require an
    // emitted equation contradicted by the assumed forbidden input.
    for (position, opcode) in program.opcodes.iter().enumerate() {
        if matches!(opcode, Opcode::MemoryInit { .. }) {
            break;
        }
        if !inference.visit(opcode) {
            return None;
        }
        if let Opcode::AssertZero(expression) = opcode {
            let reduced = super::affine::reduce(expression, &inference.values);
            if reduced.is_some_and(|(known, unknown)| {
                unknown.is_empty() && known.scalar().is_some_and(|value| !value.is_zero())
            }) {
                return Some(position);
            }
        }
    }
    None
}
