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
    affine::{evaluate, Affine},
    bindings::{expiry_bytes, matches_bytes, Preimage},
    digest_range,
    equations::{Equations, DIVISION_BOUND_BITS},
    prepared_binding::find_sha_digest,
    sha, ClaimAcirError, ClaimAcirErrorReason, Digest, BYTE_BITS,
};

const TAG: &[u8] = b"PKAUTH1";
const SHA_BLOCKS: usize = 2;
const HOLDER_X_START: u32 = 64;
const HOLDER_Y_LOW_BYTE: Witness = Witness(127);
const TOKEN_NONCE_START: u32 = 128;
const PREPARED_FROM: Witness = Witness(160);
const PREPARED_UNTIL: Witness = Witness(161);

#[derive(Clone, Copy, Debug)]
pub(crate) struct Signer {
    pub(crate) x: u32,
    pub(crate) y: u32,
    pub(crate) signature: u32,
}

pub(crate) fn prove(opcodes: &[Opcode<F>], signer: Signer) -> Result<(), ClaimAcirError> {
    if F::modulus().bits() <= DIVISION_BOUND_BITS {
        return Err(ClaimAcirError(ClaimAcirErrorReason::UnsupportedField));
    }
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidPreparedHolderAuthorization);
    let equations = Equations::new(opcodes);
    let (_, _, digest) = required_signature(opcodes, &equations, signer)?;
    let stage = find_sha_digest(opcodes, &equations, &digest, SHA_BLOCKS).map_err(|_| invalid)?;
    let before = opcodes.get(..stage.end).ok_or(invalid)?;
    let x = digest_range(HOLDER_X_START)?;
    let nonce = digest_range(TOKEN_NONCE_START)?;
    let from = expiry_bytes(&equations, PREPARED_FROM)?;
    let until = expiry_bytes(&equations, PREPARED_UNTIL)?;

    let matched =
        check_compressed_prefix(&equations, HOLDER_Y_LOW_BYTE, |prefix, control, value| {
            let mut preimage = Preimage::new(TAG, [&x[..], &nonce, &from, &until]);
            preimage.bytes.insert(TAG.len(), prefix);
            let mut values = equations.constants.clone();
            values.extend(preimage.symbols.clone());
            values.insert(control, value);
            sha::verify_hash(before, &stage, values, &preimage.symbols, &preimage.bytes)
        });
    if !matched {
        return Err(invalid);
    }
    Ok(())
}

pub(super) fn check_compressed_prefix(
    equations: &Equations<'_>,
    y_low: Witness,
    check: impl Fn(Affine, Witness, Affine) -> bool,
) -> bool {
    if !equations.fits(y_low, BYTE_BITS) {
        return false;
    }
    // Bounded division fixes the remainder to the low bit of y. The
    // corresponding zero flag, when present, has the opposite value.
    let bits = equations
        .direction_bits(y_low, 0)
        .into_iter()
        .map(|bit| (bit, [false, true]));
    let flags = equations
        .direction_flags(y_low, 0)
        .into_iter()
        .map(|flag| (flag, [true, false]));
    bits.chain(flags).any(|(control, values)| {
        [2_u32, 3].into_iter().zip(values).all(|(prefix, value)| {
            check(
                Affine::constant(F::from(prefix)),
                control,
                Affine::constant(F::from(value)),
            )
        })
    })
}

pub(super) fn required_signature(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    signer: Signer,
) -> Result<(usize, Witness, Digest), ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidPreparedHolderSignature);
    let expected_x = digest_range(signer.x)?;
    let expected_y = digest_range(signer.y)?;
    let signature_end = signer.signature.checked_add(64).ok_or(invalid)?;
    for (position, opcode) in opcodes.iter().enumerate() {
        let Opcode::BlackBoxFuncCall(BlackBoxFuncCall::EcdsaSecp256r1 {
            public_key_x,
            public_key_y,
            signature,
            hashed_message,
            predicate,
            output,
        }) = opcode
        else {
            continue;
        };
        if !matches_bytes(public_key_x.as_ref(), expected_x.into_iter(), equations)
            || !matches_bytes(public_key_y.as_ref(), expected_y.into_iter(), equations)
            || !matches_bytes(
                signature.as_ref(),
                (signer.signature..signature_end).map(Witness),
                equations,
            )
            || evaluate(*predicate, &equations.constants).and_then(|value| value.scalar())
                != Some(F::one())
            || equations.constants.get(output).and_then(Affine::scalar) != Some(F::one())
        {
            continue;
        }
        let digest: Option<Vec<_>> = hashed_message
            .iter()
            .map(|input| match input {
                FunctionInput::Witness(witness) => Some(*witness),
                FunctionInput::Constant(_) => None,
            })
            .collect();
        return Ok((
            position,
            *output,
            digest.ok_or(invalid)?.try_into().map_err(|_| invalid)?,
        ));
    }
    Err(invalid)
}

pub(crate) fn check_mutations(opcodes: &[Opcode<F>], signer: Signer) -> Result<(), ClaimAcirError> {
    let (position, output, _) = required_signature(opcodes, &Equations::new(opcodes), signer)?;
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidMutation);
    let expected = Err(ClaimAcirError(
        ClaimAcirErrorReason::InvalidPreparedHolderSignature,
    ));
    let mut changed = opcodes.to_vec();
    let Some(Opcode::BlackBoxFuncCall(BlackBoxFuncCall::EcdsaSecp256r1 { predicate, .. })) =
        changed.get_mut(position)
    else {
        return Err(invalid);
    };
    *predicate = FunctionInput::Constant(F::zero());
    assert_eq!(prove(&changed, signer), expected);

    let mut changed = opcodes.to_vec();
    let assertion = changed.iter_mut().find(|opcode| {
        matches!(opcode, Opcode::AssertZero(expr)
            if expr.mul_terms.is_empty() && matches!(expr.linear_combinations.as_slice(),
                [(coefficient, witness)] if *witness == output && !coefficient.is_zero() && expr.q_c == -*coefficient))
    }).ok_or(invalid)?;
    *assertion = Opcode::AssertZero(Expression::zero());
    assert_eq!(prove(&changed, signer), expected);
    Ok(())
}
