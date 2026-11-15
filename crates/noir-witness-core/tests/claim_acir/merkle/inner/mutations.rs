// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{
    circuit::{opcodes::MemOpKind, Opcode},
    native_types::{Expression, Witness},
    FieldElement as F,
};

use super::{
    input_bytes, prove_lengths, zero_salt_contradiction, ClaimAcirError, ClaimAcirErrorReason,
    ClaimMembershipInputs, Equations, HashLane, InnerStage, Program, CLAIM_TAG, CLAIM_VALUE_BYTES,
    SALT_BYTES,
};

pub(crate) fn check(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    inputs: &ClaimMembershipInputs,
    stage: &InnerStage,
) -> Result<(), ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidMutation);

    fn change_preimage(
        opcodes: &mut [Opcode<F>],
        change: impl FnOnce(&mut [Witness]) -> Option<()>,
    ) -> Option<()> {
        let init = opcodes.iter_mut().find_map(|opcode| match opcode {
            Opcode::MemoryInit { init, .. } => Some(init),
            _ => None,
        })?;
        change(init)
    }

    let mut bad_length = opcodes.to_vec();
    change_preimage(&mut bad_length, |init| {
        init.get_mut(CLAIM_TAG.len()..)?
            .get_mut(..size_of::<u32>())?
            .reverse();
        Some(())
    })
    .ok_or(invalid)?;
    check_invalid(lane, &bad_length, inputs, stage, 1);

    let mut bad_prefix = opcodes.to_vec();
    change_preimage(&mut bad_prefix, |init| {
        let start = CLAIM_TAG.len().checked_add(size_of::<u32>())?;
        init.get_mut(start..)?.get_mut(..2)?.reverse();
        Some(())
    })
    .ok_or(invalid)?;
    check_invalid(lane, &bad_prefix, inputs, stage, 2);

    let mut bad_salt = opcodes.to_vec();
    let salt_write = bad_salt
        .iter_mut()
        .find_map(|opcode| match opcode {
            Opcode::MemoryOp { op, .. }
                if op.operation == MemOpKind::Write && op.value == Witness(inputs.salt_start) =>
            {
                Some(op)
            }
            _ => None,
        })
        .ok_or(invalid)?;
    salt_write.value = Witness(inputs.salt_start.checked_add(1).ok_or(invalid)?);
    check_invalid(lane, &bad_salt, inputs, stage, CLAIM_VALUE_BYTES);

    let mut zero_salt = opcodes.to_vec();
    let constants = Equations::new(opcodes).constants;
    let salt = input_bytes(inputs.salt_start, SALT_BYTES).ok_or(invalid)?;
    let prefix = opcodes.get(..stage.leaf_start).ok_or(invalid)?;
    let position =
        zero_salt_contradiction(&Program::new(prefix), &constants, &salt).ok_or(invalid)?;
    *zero_salt.get_mut(position).ok_or(invalid)? = Opcode::AssertZero(Expression::zero());
    assert_eq!(
        prove_lengths(lane, &zero_salt, inputs, stage, std::iter::once(1)),
        Err(ClaimAcirError(ClaimAcirErrorReason::MissingNonzeroSalt)),
        "{lane:?}",
    );

    Ok(())
}

fn check_invalid(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    inputs: &ClaimMembershipInputs,
    stage: &InnerStage,
    length: u32,
) {
    assert_eq!(
        prove_lengths(lane, opcodes, inputs, stage, std::iter::once(length)),
        Err(ClaimAcirError(ClaimAcirErrorReason::InvalidClaimDigest {
            length
        })),
        "{lane:?}",
    );
}
