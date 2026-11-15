// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{
    circuit::{opcodes::BlackBoxFuncCall, Opcode},
    native_types::{Expression, Witness},
    AcirField, FieldElement as F,
};

use crate::layout::{DIGEST_LEN, SIGNATURE_BYTES};

use super::{
    bindings::{expiry_bytes, sha_stages, unsigned_be_bytes, Preimage},
    common_root_joins, digest_range,
    equations::{Equations, DIVISION_BOUND_BITS},
    prepared_authorization::{required_signature, Signer},
    sha,
    signed_status::{comparison_constraint, Operand},
    ClaimAcirError, ClaimAcirErrorReason, Stage, BYTE_BITS,
};

const ROOT_TAG: &[u8] = b"RMROOT1";
const SIGNATURE_TAG: &[u8] = b"RMRA1";
const IDENTITY_TAG: &[u8] = b"RMRAID1";
const ROOT_PREIMAGE_BYTES: usize = ROOT_TAG.len() + DIGEST_LEN;
const SIGNATURE_PREIMAGE_BYTES: usize =
    SIGNATURE_TAG.len() + 2 * DIGEST_LEN + 2 * size_of::<u64>() + size_of::<u32>();
const IDENTITY_PREIMAGE_BYTES: usize = IDENTITY_TAG.len() + 3 * DIGEST_LEN + 64;

#[derive(Clone, Copy)]
pub(crate) struct Inputs {
    pub(crate) authority: Signer,
    pub(crate) policy: u32,
    pub(crate) issued: Witness,
    pub(crate) expires: Witness,
    pub(crate) epoch: Witness,
    pub(crate) request_at: Witness,
    pub(crate) presentation_expires: Witness,
    pub(crate) joins: common_root_joins::Inputs,
}

struct Trace {
    signature: Witness,
    transcript: usize,
    identity: Stage,
    expiry_rule: usize,
    joins: common_root_joins::Trace,
}

pub(crate) fn check(opcodes: &[Opcode<F>], inputs: Inputs) -> Result<(), ClaimAcirError> {
    let trace = prove(opcodes, inputs)?;
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidMutation);
    let mut changed = opcodes.to_vec();
    let required = changed
        .iter_mut()
        .find(|opcode| {
            matches!(opcode, Opcode::AssertZero(expression)
            if expression.mul_terms.is_empty()
                && matches!(expression.linear_combinations.as_slice(), [(a, witness)]
                    if *witness == trace.signature && !a.is_zero() && expression.q_c == -*a))
        })
        .ok_or(invalid)?;
    *required = Opcode::AssertZero(Expression::zero());
    assert_eq!(
        prove(&changed, inputs).map(|_| ()),
        Err(ClaimAcirError(
            ClaimAcirErrorReason::InvalidCommonRootAttestationSignature
        ))
    );

    for (position, reason) in [
        (
            trace.transcript,
            ClaimAcirErrorReason::InvalidCommonRootAttestationDigest,
        ),
        (
            *trace.identity.hashes.last().ok_or(invalid)?,
            ClaimAcirErrorReason::InvalidCommonRootAttestationIdentity,
        ),
    ] {
        let mut changed = opcodes.to_vec();
        let Some(Opcode::BlackBoxFuncCall(BlackBoxFuncCall::Sha256Compression {
            inputs: block,
            ..
        })) = changed.get_mut(position)
        else {
            return Err(invalid);
        };
        // The second block of the signed digest holds the times and epoch.
        // The last block of the attestation ID holds signature bytes.
        block.swap(2, 3);
        assert_eq!(
            prove(&changed, inputs).map(|_| ()),
            Err(ClaimAcirError(reason))
        );
    }

    let mut changed = opcodes.to_vec();
    *changed.get_mut(trace.expiry_rule).ok_or(invalid)? = Opcode::AssertZero(Expression::zero());
    assert_eq!(
        prove(&changed, inputs).map(|_| ()),
        Err(ClaimAcirError(
            ClaimAcirErrorReason::InvalidCommonRootAttestationTime
        ))
    );
    common_root_joins::check_mutations(opcodes, inputs.joins, trace.identity.digest, &trace.joins)
}

fn prove(opcodes: &[Opcode<F>], inputs: Inputs) -> Result<Trace, ClaimAcirError> {
    if F::modulus().bits() <= DIVISION_BOUND_BITS {
        return Err(ClaimAcirError(ClaimAcirErrorReason::UnsupportedField));
    }
    let equations = Equations::new(opcodes);
    let invalid_signature =
        ClaimAcirError(ClaimAcirErrorReason::InvalidCommonRootAttestationSignature);
    let (_, signature, signed_digest) =
        required_signature(opcodes, &equations, inputs.authority).map_err(|_| invalid_signature)?;
    let [commitment, transcript, identity] = sha_stages(
        opcodes,
        &equations,
        [
            ROOT_PREIMAGE_BYTES,
            SIGNATURE_PREIMAGE_BYTES,
            IDENTITY_PREIMAGE_BYTES,
        ],
    )?;
    let invalid_digest = ClaimAcirError(ClaimAcirErrorReason::InvalidCommonRootAttestationDigest);
    if !transcript
        .digest
        .iter()
        .zip(signed_digest)
        .all(|(computed, signed)| equations.equal(*computed, signed))
    {
        return Err(invalid_digest);
    }

    let root = digest_range(inputs.joins.root.root_start)?;
    let policy = digest_range(inputs.policy)?;
    if root
        .iter()
        .chain(&policy)
        .any(|byte| !equations.fits(*byte, BYTE_BITS))
    {
        return Err(invalid_digest);
    }
    let root_preimage = Preimage::new(ROOT_TAG, [&root[..]]);
    verify_hash(opcodes, &equations, &commitment, &root_preimage).ok_or(invalid_digest)?;
    let issued = expiry_bytes(&equations, inputs.issued).map_err(|_| invalid_digest)?;
    let expires = expiry_bytes(&equations, inputs.expires).map_err(|_| invalid_digest)?;
    let epoch = unsigned_be_bytes::<{ size_of::<u32>() }>(&equations, inputs.epoch)
        .map_err(|_| invalid_digest)?;
    let signed = Preimage::new(
        SIGNATURE_TAG,
        [&commitment.digest[..], &policy, &issued, &expires, &epoch],
    );
    verify_hash(opcodes, &equations, &transcript, &signed).ok_or(invalid_digest)?;

    let invalid_identity =
        ClaimAcirError(ClaimAcirErrorReason::InvalidCommonRootAttestationIdentity);
    let key_x = digest_range(inputs.authority.x)?;
    let key_y = digest_range(inputs.authority.y)?;
    let signature_end = inputs
        .authority
        .signature
        .checked_add(SIGNATURE_BYTES)
        .ok_or(invalid_identity)?;
    let signature_bytes: Vec<_> = (inputs.authority.signature..signature_end)
        .map(Witness)
        .collect();
    // The required P-256 opcode consumes these same key and signature bytes.
    // Its byte operands and the two proved SHA digests justify the packing.
    let id = Preimage::new(
        IDENTITY_TAG,
        [&key_x[..], &key_y, &transcript.digest, &signature_bytes],
    );
    verify_hash(opcodes, &equations, &identity, &id).ok_or(invalid_identity)?;

    let expiry_rule = prove_times(opcodes, &equations, inputs)?;
    let joins = common_root_joins::prove(opcodes, &equations, inputs.joins, identity.digest)?;
    let transcript = *transcript.hashes.last().ok_or(invalid_digest)?;
    Ok(Trace {
        signature,
        transcript,
        identity,
        expiry_rule,
        joins,
    })
}

fn verify_hash(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    stage: &Stage,
    preimage: &Preimage,
) -> Option<()> {
    let before = opcodes.get(..stage.end)?;
    let mut values = equations.constants.clone();
    values.extend(preimage.symbols.clone());
    sha::verify_hash(before, stage, values, &preimage.symbols, &preimage.bytes).then_some(())
}

fn prove_times(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    inputs: Inputs,
) -> Result<usize, ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidCommonRootAttestationTime);
    let check = |lower, upper, strict| {
        comparison_constraint(
            opcodes,
            equations,
            Operand::Witness(lower),
            Operand::Witness(upper),
            strict,
        )
        .ok_or(invalid)
    };
    check(inputs.issued, inputs.request_at, false)?;
    check(inputs.request_at, inputs.expires, true)?;
    check(inputs.request_at, inputs.presentation_expires, true)?;
    check(inputs.presentation_expires, inputs.expires, true)
}
