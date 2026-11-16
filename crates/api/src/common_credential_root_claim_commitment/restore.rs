// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_sha2_256::digest as sha256;
use zeroize::Zeroizing;

use crate::circuits::ZkCredentialHashAlgorithm;

use super::{
    invalid,
    transcript::{empty_subtree_digests, opening_leaf_digest, parent_digest},
    ZkCommonCredentialRootClaimCommitmentError, ZkCommonCredentialRootClaimCommitmentReason,
    ZkCommonCredentialRootClaimOpening, ZkCommonCredentialRootClaimsCommitment, CLAIM_TREE_DEPTH,
    HASH_BYTES, LINEAGE_NAME, LINEAGE_VALUE_BYTES, MAX_CLAIM_VALUE_BYTES, MAX_LEAVES, MIN_LEAVES,
    SALT_BYTES,
};

impl ZkCommonCredentialRootClaimsCommitment {
    /// Reconstitute private openings only after decrypting wallet-owned
    /// storage. Each path is checked against the issuer-authenticated root;
    /// positional and lineage constraints prevent path substitution.
    pub fn restore_verified(
        issuer_root: [u8; HASH_BYTES],
        openings: Vec<ZkCommonCredentialRootClaimOpening>,
    ) -> Result<Self, ZkCommonCredentialRootClaimCommitmentError> {
        Self::restore_verified_for_lane(ZkCredentialHashAlgorithm::Sha256, issuer_root, openings)
    }

    /// Restore private openings under the exact issuer-authenticated hash lane.
    /// A stored Poseidon2 opening must never be reinterpreted as SHA-256.
    pub fn restore_verified_for_lane(
        credential_hash_algorithm: ZkCredentialHashAlgorithm,
        issuer_root: [u8; HASH_BYTES],
        openings: Vec<ZkCommonCredentialRootClaimOpening>,
    ) -> Result<Self, ZkCommonCredentialRootClaimCommitmentError> {
        let lineage_hash = sha256(LINEAGE_NAME.as_bytes()).into_bytes();
        verify_restored_openings(
            credential_hash_algorithm,
            &issuer_root,
            &openings,
            |lane, root, earlier, opening, leaf_count| {
                require_opening_fields(
                    earlier.len(),
                    opening.leaf_index,
                    &opening.name_hash,
                    &lineage_hash,
                    opening.value.len(),
                    &opening.salt,
                )?;
                if earlier
                    .iter()
                    .any(|prior| prior.name_hash == opening.name_hash)
                {
                    return Err(invalid(
                        ZkCommonCredentialRootClaimCommitmentReason::InvalidOpening,
                    ));
                }
                verify_opening(lane, root, opening, leaf_count)
            },
        )?;
        Ok(Self {
            credential_hash_algorithm,
            root: issuer_root,
            openings,
        })
    }
}

fn verify_restored_openings(
    lane: ZkCredentialHashAlgorithm,
    issuer_root: &[u8; HASH_BYTES],
    openings: &[ZkCommonCredentialRootClaimOpening],
    mut verify: impl FnMut(
        ZkCredentialHashAlgorithm,
        &[u8; HASH_BYTES],
        &[ZkCommonCredentialRootClaimOpening],
        &ZkCommonCredentialRootClaimOpening,
        usize,
    ) -> Result<(), ZkCommonCredentialRootClaimCommitmentError>,
) -> Result<(), ZkCommonCredentialRootClaimCommitmentError> {
    let leaf_count = openings.len();
    if !(MIN_LEAVES..=MAX_LEAVES).contains(&leaf_count) {
        return Err(invalid(
            ZkCommonCredentialRootClaimCommitmentReason::InvalidClaimCount,
        ));
    }
    // Each successful step extends the verified prefix by one opening.
    // A failure stops the traversal before any later opening can be used.
    for (position, opening) in openings.iter().enumerate() {
        verify(
            lane,
            issuer_root,
            &openings[..position],
            opening,
            leaf_count,
        )?;
    }
    Ok(())
}

fn require_opening_fields(
    position: usize,
    leaf_index: u32,
    name_hash: &[u8; HASH_BYTES],
    lineage_hash: &[u8; HASH_BYTES],
    value_len: usize,
    salt: &[u8; SALT_BYTES],
) -> Result<(), ZkCommonCredentialRootClaimCommitmentError> {
    let expected_index = u32::try_from(position)
        .map_err(|_| invalid(ZkCommonCredentialRootClaimCommitmentReason::SizeExceeded))?;
    let is_lineage = name_hash == lineage_hash;
    if leaf_index != expected_index
        || salt.iter().all(|byte| *byte == 0)
        || !(1..=MAX_CLAIM_VALUE_BYTES).contains(&value_len)
        || is_lineage != (position == 0)
        || (is_lineage && value_len != LINEAGE_VALUE_BYTES)
    {
        return Err(invalid(
            ZkCommonCredentialRootClaimCommitmentReason::InvalidOpening,
        ));
    }
    Ok(())
}

fn verify_opening(
    credential_hash_algorithm: ZkCredentialHashAlgorithm,
    issuer_root: &[u8; HASH_BYTES],
    opening: &ZkCommonCredentialRootClaimOpening,
    leaf_count: usize,
) -> Result<(), ZkCommonCredentialRootClaimCommitmentError> {
    verify_opening_with(
        credential_hash_algorithm,
        issuer_root,
        opening,
        leaf_count,
        opening_leaf_digest,
        empty_subtree_digests,
        parent_digest,
    )
}

fn verify_opening_with(
    lane: ZkCredentialHashAlgorithm,
    issuer_root: &[u8; HASH_BYTES],
    opening: &ZkCommonCredentialRootClaimOpening,
    leaf_count: usize,
    hash_leaf: impl FnOnce(
        ZkCredentialHashAlgorithm,
        &ZkCommonCredentialRootClaimOpening,
    ) -> Result<[u8; HASH_BYTES], ZkCommonCredentialRootClaimCommitmentError>,
    empty_subtrees: impl FnOnce(
        ZkCredentialHashAlgorithm,
    ) -> Result<
        [[u8; HASH_BYTES]; CLAIM_TREE_DEPTH],
        ZkCommonCredentialRootClaimCommitmentError,
    >,
    mut hash_parent: impl FnMut(
        ZkCredentialHashAlgorithm,
        &[u8; HASH_BYTES],
        &[u8; HASH_BYTES],
    )
        -> Result<[u8; HASH_BYTES], ZkCommonCredentialRootClaimCommitmentError>,
) -> Result<(), ZkCommonCredentialRootClaimCommitmentError> {
    let mut digest = Zeroizing::new(hash_leaf(lane, opening)?);
    let index = usize::try_from(opening.leaf_index)
        .map_err(|_| invalid(ZkCommonCredentialRootClaimCommitmentReason::SizeExceeded))?;
    let mut position = ClaimPathPosition {
        index,
        width: leaf_count,
    };
    let mut siblings = opening.siblings.iter();
    // Every opening spans the full fixed depth. A position beyond the issued
    // leaves at any level must hold the canonical empty subtree.
    for empty in empty_subtrees(lane)?.iter() {
        let sibling = siblings
            .next()
            .ok_or_else(|| invalid(ZkCommonCredentialRootClaimCommitmentReason::InvalidOpening))?;
        *digest = position.advance(lane, &digest, sibling, empty, &mut hash_parent)?;
    }
    if siblings.next().is_some() || &*digest != issuer_root {
        return Err(invalid(
            ZkCommonCredentialRootClaimCommitmentReason::InvalidOpening,
        ));
    }
    Ok(())
}

struct ClaimPathPosition {
    index: usize,
    width: usize,
}

impl ClaimPathPosition {
    fn advance(
        &mut self,
        lane: ZkCredentialHashAlgorithm,
        digest: &[u8; HASH_BYTES],
        sibling: &[u8; HASH_BYTES],
        empty: &[u8; HASH_BYTES],
        hash_parent: impl FnOnce(
            ZkCredentialHashAlgorithm,
            &[u8; HASH_BYTES],
            &[u8; HASH_BYTES],
        )
            -> Result<[u8; HASH_BYTES], ZkCommonCredentialRootClaimCommitmentError>,
    ) -> Result<[u8; HASH_BYTES], ZkCommonCredentialRootClaimCommitmentError> {
        if (self.index ^ 1) >= self.width && sibling != empty {
            return Err(invalid(
                ZkCommonCredentialRootClaimCommitmentReason::InvalidOpening,
            ));
        }
        let (left, right) = if self.index.is_multiple_of(2) {
            (digest, sibling)
        } else {
            (sibling, digest)
        };
        let parent = hash_parent(lane, left, right)?;
        self.index /= 2;
        self.width = self.width.div_ceil(2);
        Ok(parent)
    }
}

#[cfg(kani)]
#[path = "tests/restoration_proofs.rs"]
mod proofs;
