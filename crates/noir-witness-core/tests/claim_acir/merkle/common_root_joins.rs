// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{
    circuit::{opcodes::BlackBoxFuncCall, Opcode},
    native_types::Expression,
    AcirField, FieldElement as F,
};

use super::{
    bindings::Preimage,
    digest_range,
    equations::{Equations, DIVISION_BOUND_BITS},
    inner::locate_nonzero_salt_check,
    prepared_binding::find_sha_digest,
    sha, ClaimAcirError, ClaimAcirErrorReason, Digest, Stage, BYTE_BITS,
};

const ROOT_TAG: &[u8] = b"RMRJOIN1";
const ATTESTATION_TAG: &[u8] = b"RMATJOIN1";
const JOIN_BLOCKS: usize = 3;

#[derive(Clone, Copy)]
pub(crate) struct Inputs {
    pub(crate) root: u32,
    pub(crate) salt: u32,
    pub(crate) request: [u32; 3],
    pub(crate) root_join: u32,
    pub(crate) attestation_join: u32,
}

pub(super) struct Trace {
    pub(super) root: Stage,
    attestation: Stage,
    salt_rule: usize,
}

pub(crate) fn check_status_joins(
    opcodes: &[Opcode<F>],
    inputs: Inputs,
    attestation_id: u32,
) -> Result<usize, ClaimAcirError> {
    let id = digest_range(attestation_id)?;
    let trace = prove(opcodes, &Equations::new(opcodes), inputs, id)?;
    check_mutations(opcodes, inputs, id, &trace)?;
    trace
        .root
        .hashes
        .first()
        .copied()
        .ok_or(ClaimAcirError(ClaimAcirErrorReason::InvalidCommonRootJoin))
}

pub(super) fn prove(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    inputs: Inputs,
    attestation_id: Digest,
) -> Result<Trace, ClaimAcirError> {
    if F::modulus().bits() <= DIVISION_BOUND_BITS {
        return Err(ClaimAcirError(ClaimAcirErrorReason::UnsupportedField));
    }
    let digest = digest_range(inputs.root)?;
    let salt = digest_range(inputs.salt)?;
    let [challenge, audience, transaction] = inputs.request.map(digest_range);
    let [challenge, audience, transaction] = [challenge?, audience?, transaction?];
    let make_preimage = |tag: &[u8], digest: &Digest| {
        Preimage::new(
            tag,
            [&digest[..], &salt, &challenge, &audience, &transaction],
        )
    };
    let root_preimage = make_preimage(ROOT_TAG, &digest);
    let attestation_preimage = make_preimage(ATTESTATION_TAG, &attestation_id);
    let root = prove_hash(
        opcodes,
        equations,
        inputs.root_join,
        &root_preimage,
        ClaimAcirErrorReason::InvalidCommonRootJoin,
    )?;
    let attestation = prove_hash(
        opcodes,
        equations,
        inputs.attestation_join,
        &attestation_preimage,
        ClaimAcirErrorReason::InvalidCommonRootAttestationJoin,
    )?;
    let start = *root
        .hashes
        .first()
        .ok_or(ClaimAcirError(ClaimAcirErrorReason::InvalidCommonRootJoin))?;
    let prefix = opcodes
        .get(..start)
        .ok_or(ClaimAcirError(ClaimAcirErrorReason::InvalidCommonRootJoin))?;
    let salt_rule = locate_nonzero_salt_check(prefix, &equations.constants, &salt).ok_or(
        ClaimAcirError(ClaimAcirErrorReason::MissingCommonRootJoinSalt),
    )?;
    Ok(Trace {
        root,
        attestation,
        salt_rule,
    })
}

fn prove_hash(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    public_join: u32,
    preimage: &Preimage,
    reason: ClaimAcirErrorReason,
) -> Result<Stage, ClaimAcirError> {
    let invalid = ClaimAcirError(reason);
    if preimage
        .symbols
        .keys()
        .any(|byte| !equations.fits(*byte, BYTE_BITS))
    {
        return Err(invalid);
    }
    let stage = find_sha_digest(opcodes, equations, &digest_range(public_join)?, JOIN_BLOCKS)
        .map_err(|_| invalid)?;
    let before = opcodes.get(..stage.end).ok_or(invalid)?;
    let mut values = equations.constants.clone();
    values.extend(preimage.symbols.clone());
    if !sha::verify_hash(before, &stage, values, &preimage.symbols, &preimage.bytes) {
        return Err(invalid);
    }
    Ok(stage)
}

pub(super) fn check_mutations(
    opcodes: &[Opcode<F>],
    inputs: Inputs,
    attestation_id: Digest,
    trace: &Trace,
) -> Result<(), ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidMutation);
    for (stage, reason) in [
        (&trace.root, ClaimAcirErrorReason::InvalidCommonRootJoin),
        (
            &trace.attestation,
            ClaimAcirErrorReason::InvalidCommonRootAttestationJoin,
        ),
    ] {
        let mut changed = opcodes.to_vec();
        let position = *stage.hashes.first().ok_or(invalid)?;
        let Some(Opcode::BlackBoxFuncCall(BlackBoxFuncCall::Sha256Compression {
            inputs: block,
            ..
        })) = changed.get_mut(position)
        else {
            return Err(invalid);
        };
        // These words fall inside the root or attestation ID. Leave the
        // digest equality intact while changing what it authenticates.
        block.swap(3, 4);
        assert_eq!(
            prove(&changed, &Equations::new(&changed), inputs, attestation_id).map(|_| ()),
            Err(ClaimAcirError(reason))
        );
    }
    let mut changed = opcodes.to_vec();
    *changed.get_mut(trace.salt_rule).ok_or(invalid)? = Opcode::AssertZero(Expression::zero());
    assert_eq!(
        prove(&changed, &Equations::new(&changed), inputs, attestation_id).map(|_| ()),
        Err(ClaimAcirError(
            ClaimAcirErrorReason::MissingCommonRootJoinSalt
        ))
    );
    Ok(())
}
