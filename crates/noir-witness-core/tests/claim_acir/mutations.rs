// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{
    circuit::{
        opcodes::{BlackBoxFuncCall, FunctionInput},
        Circuit, Opcode,
    },
    native_types::Witness,
    AcirField, FieldElement,
};

use super::{
    constraints::prove_shape,
    error::{ClaimAcirError, ClaimAcirErrorReason},
    layout::{ClaimMembershipInputs, CLAIM_VALUE_BYTES},
};

pub(super) fn check(
    circuit: &Circuit<FieldElement>,
    inputs: &ClaimMembershipInputs,
) -> Result<(), ClaimAcirError> {
    let mut missing_depth = circuit.opcodes.clone();
    missing_depth.retain(|opcode| {
        !matches!(opcode, Opcode::AssertZero(expression)
            if expression.mul_terms.is_empty()
            && matches!(expression.linear_combinations.as_slice(),
                [(_, witness)] if *witness == inputs.path_length))
    });
    assert_eq!(
        prove_shape(&missing_depth, inputs),
        Err(ClaimAcirError(ClaimAcirErrorReason::MissingPathDepth))
    );

    let mut missing_length_range = circuit.opcodes.clone();
    missing_length_range.retain(|opcode| {
        !matches!(opcode, Opcode::BlackBoxFuncCall(BlackBoxFuncCall::RANGE {
            input: FunctionInput::Witness(witness), ..
        }) if *witness == inputs.value_length)
    });
    assert_eq!(
        prove_shape(&missing_length_range, inputs),
        Err(ClaimAcirError(ClaimAcirErrorReason::MissingLengthRange))
    );

    let mut missing_nonzero_length = circuit.opcodes.clone();
    missing_nonzero_length.retain(|opcode| {
        !matches!(opcode, Opcode::AssertZero(expression)
            if expression.linear_combinations.is_empty() && !expression.q_c.is_zero()
            && matches!(expression.mul_terms.as_slice(),
                [(_, left, right)] if *left == inputs.value_length || *right == inputs.value_length))
    });
    assert_eq!(
        prove_shape(&missing_nonzero_length, inputs),
        Err(ClaimAcirError(ClaimAcirErrorReason::MissingNonzeroLength))
    );

    for (input, reason) in [
        (
            inputs.value_length,
            ClaimAcirErrorReason::MissingMaximumLength,
        ),
        (inputs.index, ClaimAcirErrorReason::MissingIndexBound),
    ] {
        let mut missing_comparison = circuit.opcodes.clone();
        missing_comparison.retain(|opcode| {
            !matches!(opcode, Opcode::AssertZero(expression)
                if expression.mul_terms.is_empty() && expression.linear_combinations.len() == 3
                && expression.linear_combinations.iter().any(|(_, witness)| *witness == input))
        });
        assert_eq!(
            prove_shape(&missing_comparison, inputs),
            Err(ClaimAcirError(reason))
        );
    }

    let position = CLAIM_VALUE_BYTES
        .checked_sub(1)
        .ok_or(ClaimAcirError(ClaimAcirErrorReason::InvalidMutation))?;
    let last_byte = Witness(
        inputs
            .value_start
            .checked_add(position)
            .ok_or(ClaimAcirError(ClaimAcirErrorReason::InvalidMutation))?,
    );
    let mut missing_padding = circuit.opcodes.clone();
    missing_padding.retain(|opcode| {
        !matches!(opcode, Opcode::AssertZero(expression)
            if expression.q_c.is_zero() && expression.linear_combinations.is_empty()
            && matches!(expression.mul_terms.as_slice(),
                [(_, left, right)] if *left == last_byte || *right == last_byte))
    });
    assert_eq!(
        prove_shape(&missing_padding, inputs),
        Err(ClaimAcirError(ClaimAcirErrorReason::MissingPadding {
            position
        }))
    );

    Ok(())
}
