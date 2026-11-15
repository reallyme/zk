// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{circuit::Opcode, native_types::Witness, AcirField, FieldElement as F};

use crate::layout::{CLAIM_TREE_DEPTH, DIGEST_BYTES};

use super::{
    super::{canonical, poseidon},
    byte_constant, digest_range, sha, Affine, ClaimAcirError, ClaimAcirErrorReason, Digest,
    Equations, HashLane, Inputs, Preimage, Stage, BYTE_BITS,
};

const CLAIM_TAG: &[u8] = b"CLM1";
const LEAF_TAG: &[u8] = b"LEAF1";
const NODE_TAG: &[u8; 5] = b"NODE1";
const LINEAGE_NAME: &[u8] = b"reallyme.lineage.v1";
const VALUE_LENGTH: u32 = 2 * DIGEST_BYTES;
const MEMBERSHIP_HASHES: usize = 8;

pub(super) struct DerivedClaim<'a> {
    pub(super) context: Digest,
    pub(super) tag: Digest,
    pub(super) salt: &'a [Witness],
    pub(super) start: usize,
}

pub(super) fn verify(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    inputs: Inputs,
    derived: DerivedClaim<'_>,
) -> Result<usize, ClaimAcirError> {
    use ClaimAcirErrorReason::{
        InvalidLineageClaimDigest, InvalidLineageLeaf, InvalidLineagePath,
        InvalidLineageRootEquality, MissingLineageSlotZero, MissingPathDepth,
    };

    if equations
        .constants
        .get(&inputs.leaf_index)
        .and_then(Affine::scalar)
        != Some(F::zero())
    {
        return Err(ClaimAcirError(MissingLineageSlotZero));
    }
    if equations
        .constants
        .get(&inputs.path_length)
        .and_then(Affine::scalar)
        != Some(F::from(CLAIM_TREE_DEPTH))
    {
        return Err(ClaimAcirError(MissingPathDepth));
    }
    let stages = match lane {
        HashLane::Sha256 => {
            sha::ordered_stages(opcodes, equations, derived.start, [2; MEMBERSHIP_HASHES])?
        }
        HashLane::Poseidon2 => {
            let mut all = poseidon::collect_stages(opcodes, equations)?;
            if all.len()
                != MEMBERSHIP_HASHES
                    .checked_add(1)
                    .ok_or(ClaimAcirError(InvalidLineageLeaf))?
            {
                return Err(ClaimAcirError(InvalidLineageLeaf));
            }
            // The final stage is the separately checked CREDB1 digest.
            // Each preceding digest must be canonically encoded before it
            // can be consumed by the next hash or compared with the root.
            for stages in all.windows(2) {
                let [stage, next] = stages else {
                    return Err(ClaimAcirError(InvalidLineageLeaf));
                };
                let end = *next
                    .hashes
                    .first()
                    .ok_or(ClaimAcirError(InvalidLineageLeaf))?;
                let suffix = opcodes
                    .get(stage.end..end)
                    .ok_or(ClaimAcirError(InvalidLineageLeaf))?;
                if !canonical::prove(suffix, &stage.digest) {
                    return Err(ClaimAcirError(ClaimAcirErrorReason::InvalidDigestEncoding));
                }
            }
            all.truncate(MEMBERSHIP_HASHES);
            all.try_into()
                .map_err(|_| ClaimAcirError(InvalidLineageLeaf))?
        }
    };
    let [claim, leaf, nodes @ ..] = &stages;
    let mut preimage = Preimage::new(
        CLAIM_TAG,
        [&derived.context[..], &derived.tag, derived.salt],
    );
    preimage.bytes.splice(
        CLAIM_TAG.len()..CLAIM_TAG.len(),
        VALUE_LENGTH.to_be_bytes().into_iter().map(byte_constant),
    );
    check_hash(
        lane,
        opcodes,
        equations,
        claim,
        &preimage,
        InvalidLineageClaimDigest,
    )?;

    let name = sha::digest_constants(LINEAGE_NAME).ok_or(ClaimAcirError(InvalidLineageLeaf))?;
    let mut preimage = Preimage::new(LEAF_TAG, [&claim.digest[..]]);
    preimage.bytes.splice(
        LEAF_TAG.len()..LEAF_TAG.len(),
        name.into_iter().map(byte_constant),
    );
    check_hash(
        lane,
        opcodes,
        equations,
        leaf,
        &preimage,
        InvalidLineageLeaf,
    )?;
    let mut current = leaf.digest;
    let mut end = leaf.end;
    for (level, stage) in (0..CLAIM_TREE_DEPTH).zip(nodes) {
        let invalid = ClaimAcirError(InvalidLineagePath { level });
        let sibling = level
            .checked_mul(DIGEST_BYTES)
            .and_then(|skip| inputs.path_start.checked_add(skip))
            .ok_or(invalid)?;
        let sibling = digest_range(sibling)?;
        if !sibling.iter().all(|byte| equations.fits(*byte, BYTE_BITS)) {
            return Err(invalid);
        }
        // The checked zero index puts the accumulated digest on the
        // left at every level of the unique reserved claim slot.
        let preimage = Preimage::new(NODE_TAG, [&current[..], &sibling]);
        check_hash(
            lane,
            opcodes,
            equations,
            stage,
            &preimage,
            InvalidLineagePath { level },
        )?;
        current = stage.digest;
        end = stage.end;
    }
    let invalid = ClaimAcirError(InvalidLineageRootEquality);
    let expected = digest_range(inputs.claim_root)?;
    if !current
        .iter()
        .zip(expected)
        .all(|(actual, root)| equations.equal(*actual, root))
    {
        return Err(invalid);
    }
    let first = *current.first().ok_or(invalid)?;
    let root_byte = Witness(inputs.claim_root);
    let position = opcodes
        .get(end..)
        .ok_or(invalid)?
        .iter()
        .position(|opcode| {
            matches!(opcode, Opcode::AssertZero(expr)
            if expr.mul_terms.is_empty() && expr.q_c.is_zero()
                && matches!(expr.linear_combinations.as_slice(), [(a, x), (b, y)]
                    if !a.is_zero() && *a == -*b
                        && ((*x == first && *y == root_byte) || (*y == first && *x == root_byte))))
        })
        .ok_or(invalid)?;
    end.checked_add(position).ok_or(invalid)
}

fn check_hash(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    stage: &Stage,
    preimage: &Preimage,
    reason: ClaimAcirErrorReason,
) -> Result<(), ClaimAcirError> {
    let invalid = ClaimAcirError(reason);
    let before = opcodes.get(..stage.end).ok_or(invalid)?;
    let mut values = equations.constants.clone();
    values.extend(preimage.symbols.clone());
    let valid = match lane {
        HashLane::Sha256 => {
            sha::verify_hash(before, stage, values, &preimage.symbols, &preimage.bytes)
        }
        HashLane::Poseidon2 => poseidon::verify_hash(before, stage, values, &preimage.bytes),
    };
    valid.then_some(()).ok_or(invalid)
}
