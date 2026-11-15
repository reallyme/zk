// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{
    circuit::{
        opcodes::{BlackBoxFuncCall, FunctionInput},
        Opcode,
    },
    native_types::{Expression, Witness},
    AcirField, FieldElement as F,
};

use super::{
    expiry_bytes, prove, ClaimAcirError, ClaimAcirErrorReason, ClaimInputs, Equations, HashLane,
    DIGEST_BYTES,
};

pub(crate) fn check(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    inputs: &ClaimInputs,
) -> Result<(), ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidMutation);
    let binding = &inputs.binding;
    let (position, signature_output) = opcodes
        .iter()
        .enumerate()
        .find_map(|(position, opcode)| match opcode {
            Opcode::BlackBoxFuncCall(BlackBoxFuncCall::EcdsaSecp256r1 { output, .. }) => {
                Some((position, *output))
            }
            _ => None,
        })
        .ok_or(invalid)?;

    let mut changed = opcodes.to_vec();
    let Some(Opcode::BlackBoxFuncCall(BlackBoxFuncCall::EcdsaSecp256r1 { predicate, .. })) =
        changed.get_mut(position)
    else {
        return Err(invalid);
    };
    *predicate = FunctionInput::Constant(F::zero());
    expect_rejection(
        lane,
        &changed,
        inputs,
        ClaimAcirErrorReason::InvalidIssuerSignatureWiring,
    );

    // Substitute one verifier input at a time while keeping digest
    // computations and output assertions in place.
    for field in [
        SignatureField::IssuerKey,
        SignatureField::Digest,
        SignatureField::Signature,
    ] {
        let mut changed = opcodes.to_vec();
        let Some(Opcode::BlackBoxFuncCall(BlackBoxFuncCall::EcdsaSecp256r1 {
            public_key_x,
            hashed_message,
            signature,
            ..
        })) = changed.get_mut(position)
        else {
            return Err(invalid);
        };
        let (input, replacement) = match field {
            SignatureField::IssuerKey => (public_key_x.first_mut(), Witness(binding.subject_x)),
            SignatureField::Digest => (hashed_message.first_mut(), Witness(binding.envelope)),
            SignatureField::Signature => (
                signature.first_mut(),
                Witness(binding.signature.checked_add(1).ok_or(invalid)?),
            ),
        };
        *input.ok_or(invalid)? = FunctionInput::Witness(replacement);
        expect_rejection(
            lane,
            &changed,
            inputs,
            ClaimAcirErrorReason::InvalidIssuerSignatureWiring,
        );
    }

    let mut changed = opcodes.to_vec();
    let check = changed.iter_mut().find(|opcode| {
        matches!(opcode, Opcode::AssertZero(expr)
            if expr.mul_terms.is_empty() && matches!(expr.linear_combinations.as_slice(),
                [(coefficient, witness)] if *witness == signature_output && !coefficient.is_zero() && expr.q_c == -*coefficient))
    }).ok_or(invalid)?;
    *check = Opcode::AssertZero(Expression::zero());
    expect_rejection(
        lane,
        &changed,
        inputs,
        ClaimAcirErrorReason::MissingIssuerSignatureCheck,
    );

    let last_byte = DIGEST_BYTES.checked_sub(1).ok_or(invalid)?;
    for (start, position, reason) in [
        (
            binding.session,
            0,
            ClaimAcirErrorReason::MissingSessionEquality { position: 0 },
        ),
        (
            binding.credential,
            last_byte,
            ClaimAcirErrorReason::MissingCredentialEquality {
                position: last_byte,
            },
        ),
    ] {
        let witness = Witness(start.checked_add(position).ok_or(invalid)?);
        let mut changed = opcodes.to_vec();
        let equality = changed
            .iter_mut()
            .find(|opcode| {
                matches!(opcode, Opcode::AssertZero(expr)
                if expr.q_c.is_zero() && expr.mul_terms.is_empty()
                && matches!(expr.linear_combinations.as_slice(), [(a, left), (b, right)]
                    if !a.is_zero() && *a == -*b && (*left == witness || *right == witness)))
            })
            .ok_or(invalid)?;
        *equality = Opcode::AssertZero(Expression::zero());
        expect_rejection(lane, &changed, inputs, reason);
    }

    // Swap the high and low expiry bytes in the hash constraints while
    // preserving their original range checks and radix decompositions.
    let equations = Equations::new(opcodes);
    let expiry = expiry_bytes(&equations, binding.expiry)?;
    let high = *expiry.first().ok_or(invalid)?;
    let low = *expiry.last().ok_or(invalid)?;
    let after = changed_hash_terms(opcodes, binding.expiry, high, low);
    expect_rejection(
        lane,
        &after,
        inputs,
        ClaimAcirErrorReason::InvalidSessionHash,
    );

    for (old, new, reason) in [
        (
            binding.envelope,
            binding.subject_x,
            ClaimAcirErrorReason::InvalidIssuerSubjectHash,
        ),
        (
            inputs.membership.root_start,
            binding.envelope,
            ClaimAcirErrorReason::InvalidCredentialHash,
        ),
    ] {
        let mut changed = opcodes.to_vec();
        for opcode in &mut changed {
            if let Opcode::AssertZero(expr) = opcode {
                if expr.mul_terms.is_empty() {
                    for (_, witness) in &mut expr.linear_combinations {
                        if *witness == Witness(old) {
                            *witness = Witness(new);
                        }
                    }
                }
            }
        }
        expect_rejection(lane, &changed, inputs, reason);
    }
    Ok(())
}

enum SignatureField {
    IssuerKey,
    Digest,
    Signature,
}

fn expect_rejection(
    lane: HashLane,
    changed: &[Opcode<F>],
    inputs: &ClaimInputs,
    reason: ClaimAcirErrorReason,
) {
    assert_eq!(
        prove(lane, changed, inputs),
        Err(ClaimAcirError(reason)),
        "{lane:?}"
    );
}

fn changed_hash_terms(
    opcodes: &[Opcode<F>],
    expiry: Witness,
    high: Witness,
    low: Witness,
) -> Vec<Opcode<F>> {
    let mut changed = opcodes.to_vec();
    for opcode in &mut changed {
        let Opcode::AssertZero(expr) = opcode else {
            continue;
        };
        // Preserve the unsigned expiry divisions used to identify the
        // bytes. The packing equations can use a different radix.
        if expr.mul_terms.is_empty()
            && !expr
                .linear_combinations
                .iter()
                .any(|(_, witness)| *witness == expiry)
        {
            for (_, witness) in &mut expr.linear_combinations {
                if *witness == high {
                    *witness = low;
                } else if *witness == low {
                    *witness = high;
                }
            }
        }
    }
    changed
}
