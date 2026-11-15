// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{circuit::Opcode, native_types::Expression, AcirField, FieldElement as F};

use super::{
    bindings::Preimage,
    canonical,
    equations::{Equations, DIVISION_BOUND_BITS},
    poseidon,
    prepared_binding::{find_poseidon_digest, find_sha_digest, signature_key_bytes},
    sha, ClaimAcirError, ClaimAcirErrorReason as Reason, Digest, HashLane, Stage, BYTE_BITS,
};

const SHA_PADDING_SUFFIX_BYTES: usize = 1 + size_of::<u64>();
const SHA_BLOCK_BYTES: usize = 64;

pub(super) fn equations(opcodes: &[Opcode<F>]) -> Result<Equations<'_>, ClaimAcirError> {
    if F::modulus().bits() <= DIVISION_BOUND_BITS {
        return Err(ClaimAcirError(Reason::UnsupportedField));
    }
    Ok(Equations::new(opcodes))
}

pub(super) fn prove(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    digest: &Digest,
    preimage: &Preimage,
    reason: Reason,
) -> Result<Stage, ClaimAcirError> {
    let invalid = ClaimAcirError(reason);
    let (stage, canonical_end) = match lane {
        HashLane::Sha256 => {
            let blocks = preimage
                .bytes
                .len()
                .checked_add(SHA_PADDING_SUFFIX_BYTES)
                .ok_or(invalid)?
                .div_ceil(SHA_BLOCK_BYTES);
            (
                find_sha_digest(opcodes, equations, digest, blocks).map_err(|_| invalid)?,
                None,
            )
        }
        HashLane::Poseidon2 => {
            find_poseidon_digest(opcodes, equations, digest).map_err(|_| invalid)?
        }
    };
    let key_bytes = signature_key_bytes(opcodes, equations);
    if preimage
        .symbols
        .keys()
        .any(|byte| !equations.fits(*byte, BYTE_BITS) && !key_bytes.contains(byte))
    {
        return Err(ClaimAcirError(Reason::MissingByteRange));
    }
    let before = opcodes.get(..stage.end).ok_or(invalid)?;
    let mut values = equations.constants.clone();
    values.extend(preimage.symbols.clone());
    let matches = match lane {
        HashLane::Sha256 => {
            sha::verify_hash(before, &stage, values, &preimage.symbols, &preimage.bytes)
        }
        HashLane::Poseidon2 => poseidon::verify_hash(before, &stage, values, &preimage.bytes),
    };
    if !matches {
        return Err(invalid);
    }
    if let Some(end) = canonical_end {
        if !canonical::prove(opcodes.get(stage.end..end).ok_or(invalid)?, &stage.digest) {
            return Err(invalid);
        }
    }
    Ok(stage)
}

pub(super) fn check_output_equality(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    public: &Digest,
    preimage: &Preimage,
    reason: Reason,
) -> Result<(), ClaimAcirError> {
    let equalities = equations(opcodes)?;
    let stage = prove(lane, opcodes, &equalities, public, preimage, reason)?;
    let mut changed = opcodes.to_vec();
    let invalid = ClaimAcirError(Reason::InvalidMutation);
    let assertion = changed
        .iter_mut()
        .find(|opcode| {
            matches!(opcode, Opcode::AssertZero(expr)
            if expr.mul_terms.is_empty() && expr.q_c.is_zero()
                && matches!(expr.linear_combinations.as_slice(), [(a, left), (b, right)]
                    if !a.is_zero() && *a == -*b && stage.digest.iter().zip(public).any(
                        |(computed, published)| {
                            (computed == left && published == right)
                                || (published == left && computed == right)
                        })))
        })
        .ok_or(invalid)?;
    *assertion = Opcode::AssertZero(Expression::zero());
    assert_eq!(
        prove(
            lane,
            &changed,
            &equations(&changed)?,
            public,
            preimage,
            reason
        )
        .map(|_| ()),
        Err(ClaimAcirError(reason))
    );
    Ok(())
}
