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
pub(crate) struct RootJoinInputs {
    pub(crate) root_start: u32,
    pub(crate) salt: u32,
    pub(crate) request: [u32; 3],
    pub(crate) public_join: u32,
}

#[derive(Clone, Copy)]
pub(crate) struct Inputs {
    pub(crate) root: RootJoinInputs,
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
    let (root, salt_rule) = prove_root(opcodes, equations, inputs.root)?;
    let attestation_preimage = preimage(ATTESTATION_TAG, attestation_id, inputs.root)?;
    let attestation = prove_hash(
        opcodes,
        equations,
        inputs.attestation_join,
        &attestation_preimage,
        ClaimAcirErrorReason::InvalidCommonRootAttestationJoin,
    )?;
    Ok(Trace {
        root,
        attestation,
        salt_rule,
    })
}

pub(crate) fn check_lineage_root(
    opcodes: &[Opcode<F>],
    inputs: RootJoinInputs,
) -> Result<(), ClaimAcirError> {
    let (stage, salt_rule) = prove_root(opcodes, &Equations::new(opcodes), inputs)?;
    let changed = reorder_join_input(opcodes, &stage)?;
    assert_eq!(
        prove_root(&changed, &Equations::new(&changed), inputs).map(|_| ()),
        Err(ClaimAcirError(ClaimAcirErrorReason::InvalidCommonRootJoin)),
    );
    let changed = remove_salt_check(opcodes, salt_rule)?;
    assert_eq!(
        prove_root(&changed, &Equations::new(&changed), inputs).map(|_| ()),
        Err(ClaimAcirError(
            ClaimAcirErrorReason::MissingCommonRootJoinSalt
        )),
    );
    Ok(())
}

fn prove_root(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    inputs: RootJoinInputs,
) -> Result<(Stage, usize), ClaimAcirError> {
    if F::modulus().bits() <= DIVISION_BOUND_BITS {
        return Err(ClaimAcirError(ClaimAcirErrorReason::UnsupportedField));
    }
    let root_preimage = preimage(ROOT_TAG, digest_range(inputs.root_start)?, inputs)?;
    let root = prove_hash(
        opcodes,
        equations,
        inputs.public_join,
        &root_preimage,
        ClaimAcirErrorReason::InvalidCommonRootJoin,
    )?;
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidCommonRootJoin);
    let start = *root.hashes.first().ok_or(invalid)?;
    let prefix = opcodes.get(..start).ok_or(invalid)?;
    let salt = digest_range(inputs.salt)?;
    let salt_rule = locate_nonzero_salt_check(prefix, &equations.constants, &salt).ok_or(
        ClaimAcirError(ClaimAcirErrorReason::MissingCommonRootJoinSalt),
    )?;
    Ok((root, salt_rule))
}

fn preimage(
    tag: &[u8],
    digest: Digest,
    inputs: RootJoinInputs,
) -> Result<Preimage, ClaimAcirError> {
    let salt = digest_range(inputs.salt)?;
    let [challenge, audience, transaction] = inputs.request.map(digest_range);
    Ok(Preimage::new(
        tag,
        [&digest[..], &salt, &challenge?, &audience?, &transaction?],
    ))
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
    for (stage, reason) in [
        (&trace.root, ClaimAcirErrorReason::InvalidCommonRootJoin),
        (
            &trace.attestation,
            ClaimAcirErrorReason::InvalidCommonRootAttestationJoin,
        ),
    ] {
        let changed = reorder_join_input(opcodes, stage)?;
        assert_eq!(
            prove(&changed, &Equations::new(&changed), inputs, attestation_id).map(|_| ()),
            Err(ClaimAcirError(reason))
        );
    }
    let changed = remove_salt_check(opcodes, trace.salt_rule)?;
    assert_eq!(
        prove(&changed, &Equations::new(&changed), inputs, attestation_id).map(|_| ()),
        Err(ClaimAcirError(
            ClaimAcirErrorReason::MissingCommonRootJoinSalt
        ))
    );
    Ok(())
}

fn reorder_join_input(
    opcodes: &[Opcode<F>],
    stage: &Stage,
) -> Result<Vec<Opcode<F>>, ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidMutation);
    let mut changed = opcodes.to_vec();
    let position = *stage.hashes.first().ok_or(invalid)?;
    let Some(Opcode::BlackBoxFuncCall(BlackBoxFuncCall::Sha256Compression {
        inputs: block, ..
    })) = changed.get_mut(position)
    else {
        return Err(invalid);
    };
    // These words fall inside the root or attestation ID. Leave the
    // digest equality intact while changing what it authenticates.
    block.swap(3, 4);
    Ok(changed)
}

fn remove_salt_check(
    opcodes: &[Opcode<F>],
    position: usize,
) -> Result<Vec<Opcode<F>>, ClaimAcirError> {
    let mut changed = opcodes.to_vec();
    *changed
        .get_mut(position)
        .ok_or(ClaimAcirError(ClaimAcirErrorReason::InvalidMutation))? =
        Opcode::AssertZero(Expression::zero());
    Ok(changed)
}
