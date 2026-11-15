// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{
    circuit::{opcodes::BlackBoxFuncCall, Opcode},
    native_types::{Expression, Witness},
    AcirField, FieldElement as F,
};

use super::{
    bindings::Preimage,
    fixed_transcript,
    prepared_authorization::{required_signature, Signer},
    ClaimAcirError, ClaimAcirErrorReason as Reason, Digest, HashLane,
};

#[derive(Clone, Copy)]
pub(super) enum Message<'a> {
    Digest(&'a Digest),
    Hash(HashLane, &'a Preimage),
}

pub(super) fn prove(
    opcodes: &[Opcode<F>],
    signer: Signer,
    message: Message<'_>,
) -> Result<(usize, Witness), ClaimAcirError> {
    let equations = fixed_transcript::equations(opcodes)?;
    let invalid = ClaimAcirError(Reason::InvalidSignedTranscript);
    let (position, outcome, digest) = required_signature(opcodes, &equations, signer)
        .map_err(|_| ClaimAcirError(Reason::MissingRequiredSignature))?;
    match message {
        Message::Digest(expected) => {
            if !digest
                .iter()
                .zip(expected)
                .all(|(actual, expected)| equations.equal(*actual, *expected))
            {
                return Err(invalid);
            }
        }
        Message::Hash(lane, preimage) => {
            fixed_transcript::prove(
                lane,
                opcodes.get(..position).ok_or(invalid)?,
                &equations,
                &digest,
                preimage,
                Reason::InvalidSignedTranscript,
            )?;
        }
    }
    Ok((position, outcome))
}

pub(super) fn check(
    opcodes: &[Opcode<F>],
    signer: Signer,
    message: Message<'_>,
) -> Result<(), ClaimAcirError> {
    let (position, outcome) = prove(opcodes, signer, message)?;
    let invalid = ClaimAcirError(Reason::InvalidMutation);
    let mut changed = opcodes.to_vec();
    let Some(Opcode::BlackBoxFuncCall(BlackBoxFuncCall::EcdsaSecp256r1 { hashed_message, .. })) =
        changed.get_mut(position)
    else {
        return Err(invalid);
    };
    hashed_message.swap(0, 1);
    assert_eq!(
        prove(&changed, signer, message),
        Err(ClaimAcirError(Reason::InvalidSignedTranscript))
    );

    let mut changed = opcodes.to_vec();
    let equality = changed
        .iter_mut()
        .find(|opcode| {
            matches!(opcode, Opcode::AssertZero(expr) if expr.mul_terms.is_empty() && matches!(
                expr.linear_combinations.as_slice(), [(coefficient, witness)]
                if *witness == outcome && !coefficient.is_zero() && expr.q_c == -*coefficient
            ))
        })
        .ok_or(invalid)?;
    *equality = Opcode::AssertZero(Expression::zero());
    assert_eq!(
        prove(&changed, signer, message),
        Err(ClaimAcirError(Reason::MissingRequiredSignature))
    );
    Ok(())
}
