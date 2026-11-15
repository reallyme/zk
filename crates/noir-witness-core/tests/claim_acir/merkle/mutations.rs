// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{
    circuit::{
        brillig::BrilligOutputs,
        opcodes::{BlackBoxFuncCall, FunctionInput},
        Opcode,
    },
    native_types::Witness,
    AcirField, FieldElement as F,
};

use super::{
    prove, ClaimAcirError, ClaimAcirErrorReason, ClaimMembershipInputs, Equations, HashLane,
    DIGEST_LEN,
};

pub(in crate::merkle) fn check(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    inputs: &ClaimMembershipInputs,
) -> Result<(), ClaimAcirError> {
    let equations = Equations::new(opcodes);
    let mut reversed_direction = opcodes.to_vec();
    let flags = equations.direction_flags(inputs.index, 0);
    let want = *flags
        .first()
        .ok_or(ClaimAcirError(ClaimAcirErrorReason::InvalidMutation))?;

    // Leave the direction equations intact and substitute the index bit
    // for its complement in the products that select the children.
    let bit = equations.divisions(inputs.index, 1)
        .find(|division| equations.assertions.iter().any(|expr| {
            expr.q_c.is_zero() && expr.linear_combinations.is_empty()
                && matches!(expr.mul_terms.as_slice(), [(c, a, b)] if !c.is_zero()
                    && ((*a == want && *b == division.remainder) || (*b == want && *a == division.remainder)))
        }))
        .ok_or(ClaimAcirError(ClaimAcirErrorReason::InvalidMutation))?.remainder;
    for opcode in &mut reversed_direction {
        if let Opcode::AssertZero(expression) = opcode {
            let is_product_assignment = matches!(expression.linear_combinations.as_slice(), [(_, target)] if *target != want);
            if !is_product_assignment {
                continue;
            }
            for (_, left, right) in &mut expression.mul_terms {
                if *left == want {
                    *left = bit;
                }
                if *right == want {
                    *right = bit;
                }
            }
        }
    }
    assert_eq!(
        prove(lane, &reversed_direction, inputs).map(|_| ()),
        Err(ClaimAcirError(ClaimAcirErrorReason::InvalidHashWiring {
            level: 0
        }))
    );

    let mut missing_root = opcodes.to_vec();
    let root_byte = Witness(inputs.root_start);
    missing_root.retain(|opcode| {
        !matches!(opcode, Opcode::AssertZero(expr)
            if expr.q_c.is_zero() && expr.mul_terms.is_empty()
            && matches!(expr.linear_combinations.as_slice(), [(a, left), (b, right)]
                if *a == -*b && (*left == root_byte || *right == root_byte)))
    });
    assert_eq!(
        prove(lane, &missing_root, inputs).map(|_| ()),
        Err(ClaimAcirError(ClaimAcirErrorReason::MissingRootEquality {
            position: 0
        }))
    );

    let mut bad_hash = opcodes.to_vec();
    let changed = bad_hash
        .iter_mut()
        .rev()
        .find_map(|opcode| match (lane, opcode) {
            (
                HashLane::Poseidon2,
                Opcode::BlackBoxFuncCall(BlackBoxFuncCall::Poseidon2Permutation { inputs, .. }),
            ) => inputs.last_mut(),
            (
                HashLane::Sha256,
                Opcode::BlackBoxFuncCall(BlackBoxFuncCall::Sha256Compression {
                    hash_values, ..
                }),
            ) => hash_values.last_mut(),
            _ => None,
        })
        .ok_or(ClaimAcirError(ClaimAcirErrorReason::InvalidMutation))?;
    *changed = FunctionInput::Constant(F::zero());
    assert_eq!(
        prove(lane, &bad_hash, inputs).map(|_| ()),
        Err(ClaimAcirError(ClaimAcirErrorReason::InvalidHashWiring {
            level: 5
        }))
    );

    if matches!(lane, HashLane::Poseidon2) {
        check_noncanonical_digest(opcodes, inputs)?;
    }

    Ok(())
}

fn check_noncanonical_digest(
    opcodes: &[Opcode<F>],
    inputs: &ClaimMembershipInputs,
) -> Result<(), ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidMutation);
    let (position, high_byte) = opcodes
        .iter()
        .enumerate()
        .rev()
        .find_map(|(position, opcode)| {
            let Opcode::BrilligCall { outputs, .. } = opcode else {
                return None;
            };
            let [BrilligOutputs::Array(bytes)] = outputs.as_slice() else {
                return None;
            };
            if bytes.len() != DIGEST_LEN {
                return None;
            }
            Some((position, *bytes.last()?))
        })
        .ok_or(invalid)?;
    let (prefix, suffix) = opcodes.split_at_checked(position).ok_or(invalid)?;
    let mut missing_comparison = prefix.to_vec();
    // Preserve byte ranges and linear recomposition while removing the
    // equations that link the high byte to its equality indicator.
    missing_comparison.extend(suffix.iter().filter(|opcode| {
        !matches!(opcode, Opcode::AssertZero(expr) if expr.mul_terms.iter().any(|(_, left, right)|
            *left == high_byte || *right == high_byte))
    }).cloned());
    assert!(missing_comparison.len() < opcodes.len());
    assert_eq!(
        prove(HashLane::Poseidon2, &missing_comparison, inputs).map(|_| ()),
        Err(ClaimAcirError(ClaimAcirErrorReason::InvalidDigestEncoding))
    );
    Ok(())
}
