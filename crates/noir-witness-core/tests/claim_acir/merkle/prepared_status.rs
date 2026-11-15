// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{
    circuit::{
        opcodes::{BlackBoxFuncCall, FunctionInput},
        Opcode,
    },
    native_types::Witness,
    AcirField, FieldElement as F,
};

use super::{
    bindings::{expiry_bytes, Preimage},
    digest_range,
    equations::{Equations, DIVISION_BOUND_BITS},
    prepared_authorization::{required_signature, Signer},
    prepared_binding::find_sha_digest,
    sha, ClaimAcirError, ClaimAcirErrorReason, BYTE_BITS,
};

const TAG: &[u8] = b"BINDVLD1";
const SHA_BLOCKS: usize = 3;

#[derive(Clone, Copy)]
pub(crate) struct SignedStatusInputs {
    pub(crate) envelope: u32,
    pub(crate) root: u32,
    pub(crate) signature: u32,
    pub(crate) valid_from: Witness,
    pub(crate) valid_until: Witness,
    pub(crate) status_index: Witness,
    pub(crate) url_hash: u32,
    pub(crate) list_id: u32,
    pub(crate) purpose: Witness,
}

pub(crate) fn prove(
    opcodes: &[Opcode<F>],
    inputs: SignedStatusInputs,
) -> Result<(), ClaimAcirError> {
    if F::modulus().bits() <= DIVISION_BOUND_BITS {
        return Err(ClaimAcirError(ClaimAcirErrorReason::UnsupportedField));
    }
    let equations = Equations::new(opcodes);
    let (_, _, expected_digest) = required_signature(
        opcodes,
        &equations,
        Signer {
            x: 0,
            y: 32,
            signature: inputs.signature,
        },
    )
    .map_err(|_| ClaimAcirError(ClaimAcirErrorReason::InvalidPreparedStatusSignature))?;
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidPreparedStatusBinding);
    let stage =
        find_sha_digest(opcodes, &equations, &expected_digest, SHA_BLOCKS).map_err(|_| invalid)?;
    let before = opcodes.get(..stage.end).ok_or(invalid)?;
    let envelope = digest_range(inputs.envelope)?;
    let root = digest_range(inputs.root)?;
    if envelope
        .iter()
        .chain(&root)
        .any(|byte| !equations.fits(*byte, BYTE_BITS))
    {
        return Err(invalid);
    }
    let from = expiry_bytes(&equations, inputs.valid_from)?;
    let until = expiry_bytes(&equations, inputs.valid_until)?;
    let url = digest_range(inputs.url_hash)?;
    let list = digest_range(inputs.list_id)?;
    let index = expiry_bytes(&equations, inputs.status_index)?;
    let purpose = [inputs.purpose];
    let expected = Preimage::new(
        TAG,
        [
            &envelope[..],
            &root,
            &from,
            &until,
            &url,
            &list,
            &index,
            &purpose,
        ],
    );
    let mut values = equations.constants.clone();
    values.extend(expected.symbols.clone());
    if !sha::verify_hash(before, &stage, values, &expected.symbols, &expected.bytes) {
        return Err(invalid);
    }
    Ok(())
}

pub(crate) fn check_mutations(
    opcodes: &[Opcode<F>],
    inputs: SignedStatusInputs,
) -> Result<(), ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidMutation);
    let (position, _, _) = required_signature(
        opcodes,
        &Equations::new(opcodes),
        Signer {
            x: 0,
            y: 32,
            signature: inputs.signature,
        },
    )?;
    let mut wrong_issuer = opcodes.to_vec();
    let Some(Opcode::BlackBoxFuncCall(BlackBoxFuncCall::EcdsaSecp256r1 { public_key_x, .. })) =
        wrong_issuer.get_mut(position)
    else {
        return Err(invalid);
    };
    *public_key_x.first_mut().ok_or(invalid)? = FunctionInput::Witness(Witness(64));
    assert_eq!(
        prove(&wrong_issuer, inputs),
        Err(ClaimAcirError(
            ClaimAcirErrorReason::InvalidPreparedStatusSignature
        )),
    );

    // Exchange the list ID and URL in the candidate statement while
    // inspecting the same constraints. Both are public 32-byte arguments.
    let swapped = SignedStatusInputs {
        list_id: inputs.url_hash,
        url_hash: inputs.list_id,
        ..inputs
    };
    assert_eq!(
        prove(opcodes, swapped),
        Err(ClaimAcirError(
            ClaimAcirErrorReason::InvalidPreparedStatusBinding
        ))
    );
    Ok(())
}
