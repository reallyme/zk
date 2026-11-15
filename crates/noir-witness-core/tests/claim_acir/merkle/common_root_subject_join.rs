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
    prepared_binding::{find_sha_digest, signature_key_bytes},
    sha, ClaimAcirError, ClaimAcirErrorReason, BYTE_BITS,
};

const SUBJECT_JOIN_TAG: &[u8] = b"RMSJOIN1";
const SUBJECT_JOIN_BLOCKS: usize = 4;

#[derive(Clone, Copy)]
pub(crate) struct SubjectJoinInputs {
    pub(crate) public_count: u32,
    pub(crate) public_join: u32,
    pub(crate) subject: [u32; 2],
    pub(crate) join_salt: u32,
    pub(crate) request: [u32; 3],
}

pub(crate) fn check(
    opcodes: &[Opcode<F>],
    inputs: SubjectJoinInputs,
) -> Result<&[Opcode<F>], ClaimAcirError> {
    let (start, salt_rule) = prove_join(opcodes, inputs)?;
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidMutation);
    let mut changed = opcodes.to_vec();
    let Some(Opcode::BlackBoxFuncCall(BlackBoxFuncCall::Sha256Compression {
        inputs: block, ..
    })) = changed.get_mut(start)
    else {
        return Err(invalid);
    };
    // Use two distinct words of the subject key so the digest changes
    // while the final assertion still targets the original opcode output.
    block.swap(2, 3);
    assert_eq!(prove_join(&changed, inputs), Err(invalid_join()));

    let mut changed = opcodes.to_vec();
    *changed.get_mut(salt_rule).ok_or(invalid)? = Opcode::AssertZero(Expression::zero());
    assert_eq!(
        prove_join(&changed, inputs),
        Err(ClaimAcirError(
            ClaimAcirErrorReason::MissingCommonRootSubjectJoinSalt
        ))
    );

    // The claim circuits emit this join after their membership checks.
    // The first join compression marks the end of the membership slice.
    opcodes.get(..start).ok_or(invalid_join())
}

fn prove_join(
    opcodes: &[Opcode<F>],
    inputs: SubjectJoinInputs,
) -> Result<(usize, usize), ClaimAcirError> {
    if F::modulus().bits() <= DIVISION_BOUND_BITS {
        return Err(ClaimAcirError(ClaimAcirErrorReason::UnsupportedField));
    }
    let equations = Equations::new(opcodes);
    let stage = find_sha_digest(
        opcodes,
        &equations,
        &digest_range(inputs.public_join)?,
        SUBJECT_JOIN_BLOCKS,
    )
    .map_err(|_| invalid_join())?;
    let start = *stage.hashes.first().ok_or(invalid_join())?;
    let [x, y] = inputs.subject;
    let [challenge, audience, transaction] = inputs.request;
    let join_salt = digest_range(inputs.join_salt)?;
    let fields = [
        digest_range(x)?,
        digest_range(y)?,
        join_salt,
        digest_range(challenge)?,
        digest_range(audience)?,
        digest_range(transaction)?,
    ];
    let preimage = Preimage::new(
        SUBJECT_JOIN_TAG,
        fields.iter().map(|field| field.as_slice()),
    );
    let key_bytes = signature_key_bytes(opcodes, &equations);
    if preimage.symbols.keys().any(|byte| {
        byte.0 >= inputs.public_count
            && !equations.fits(*byte, BYTE_BITS)
            && !key_bytes.contains(byte)
    }) {
        return Err(ClaimAcirError(ClaimAcirErrorReason::MissingByteRange));
    }
    let mut values = equations.constants.clone();
    values.extend(preimage.symbols.clone());
    let before = opcodes.get(..stage.end).ok_or(invalid_join())?;
    if !sha::verify_hash(before, &stage, values, &preimage.symbols, &preimage.bytes) {
        return Err(invalid_join());
    }

    let prefix = opcodes.get(..start).ok_or(invalid_join())?;
    let last_hash = prefix
        .iter()
        .rposition(|opcode| {
            matches!(
                opcode,
                Opcode::BlackBoxFuncCall(
                    BlackBoxFuncCall::Sha256Compression { .. }
                        | BlackBoxFuncCall::Poseidon2Permutation { .. }
                )
            )
        })
        .and_then(|position| position.checked_add(1))
        .ok_or(invalid_join())?;
    let checks = prefix.get(last_hash..).ok_or(invalid_join())?;
    // Claim checks sit immediately before this transcript. Lineage checks
    // the same salt before hashing the common root commitment.
    let assertion = locate_nonzero_salt_check(checks, &equations.constants, &join_salt)
        .and_then(|position| last_hash.checked_add(position))
        .or_else(|| locate_nonzero_salt_check(prefix, &equations.constants, &join_salt))
        .ok_or(ClaimAcirError(
            ClaimAcirErrorReason::MissingCommonRootSubjectJoinSalt,
        ))?;
    Ok((start, assertion))
}

fn invalid_join() -> ClaimAcirError {
    ClaimAcirError(ClaimAcirErrorReason::InvalidCommonRootSubjectJoin)
}
