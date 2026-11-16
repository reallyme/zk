// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::common_root::{
    common_credential_root_issuer_status_opening,
    verify_common_credential_root_issuer_status_opening,
};

use super::{fixture_error, hash, ClaimAcirError, DigestBytes, HashLane, Reason, DIGEST_BYTES};

pub(super) const MAX_DEPTH: usize = 12;
pub(super) const CHUNK_BITS: u64 = 256;
const BITS_PER_BYTE: u64 = 8;

#[derive(Clone)]
pub(super) struct StatusOpening {
    pub(super) root: DigestBytes,
    pub(super) chunk: DigestBytes,
    pub(super) siblings: [DigestBytes; MAX_DEPTH],
    pub(super) depth: u32,
}

impl StatusOpening {
    pub(super) fn build(
        length: u64,
        index: u64,
        inactive: bool,
    ) -> Result<(Self, Vec<u8>), ClaimAcirError> {
        let byte_count =
            usize::try_from(length.div_ceil(BITS_PER_BYTE)).map_err(|_| fixture_error())?;
        let mut list = vec![u8::MAX; byte_count];
        // Start with every valid bit set so clearing only the chosen bit
        // exposes a wrong bit or byte offset. The wire tail is always zero.
        let tail = length % BITS_PER_BYTE;
        if tail != 0 {
            let mask = (1_u16 << u32::try_from(tail).map_err(|_| fixture_error())?) - 1;
            let last = list.last_mut().ok_or_else(fixture_error)?;
            *last = u8::try_from(mask).map_err(|_| fixture_error())?;
        }
        if index < length && !inactive {
            let byte = usize::try_from(index / BITS_PER_BYTE).map_err(|_| fixture_error())?;
            let bit = u32::try_from(index % BITS_PER_BYTE).map_err(|_| fixture_error())?;
            *list.get_mut(byte).ok_or_else(fixture_error)? &= !(1_u8 << bit);
        }

        let opening = Self::from_bytes(&list, length, index)?;
        Ok((opening, list))
    }

    pub(super) fn from_bytes(list: &[u8], length: u64, index: u64) -> Result<Self, ClaimAcirError> {
        let mut position = usize::try_from(index / CHUNK_BITS).map_err(|_| fixture_error())?;
        let mut opening_chunk = None;
        let mut leaves = Vec::new();
        for (leaf_index, bytes) in list.chunks(DIGEST_BYTES).enumerate() {
            let mut chunk = DigestBytes::default();
            chunk
                .get_mut(..bytes.len())
                .ok_or_else(fixture_error)?
                .copy_from_slice(bytes);
            leaves.push(leaf(&chunk)?);
            if leaf_index == position {
                opening_chunk = Some(chunk);
            }
        }
        if leaves.is_empty() && position == 0 {
            // Isolate the lower length bound with an otherwise well-formed
            // depth-zero opening and a root that commits to the empty length.
            let chunk = DigestBytes::default();
            leaves.push(leaf(&chunk)?);
            opening_chunk = Some(chunk);
        }
        let chunk = opening_chunk.ok_or_else(fixture_error)?;
        let width = leaves
            .len()
            .checked_next_power_of_two()
            .ok_or_else(fixture_error)?;
        leaves.resize(width, hash(HashLane::Sha256, &[b"RMCSE1"])?);

        let mut siblings = [DigestBytes::default(); MAX_DEPTH];
        let mut depth = 0_u32;
        // Compute the tree in leaf order before applying index bits to the
        // witness. The compiled verifier takes the opposite route.
        let mut level = leaves;
        for sibling in &mut siblings {
            if level.len() == 1 {
                break;
            }
            *sibling = *level.get(position ^ 1).ok_or_else(fixture_error)?;
            let (pairs, remainder) = level.as_chunks::<2>();
            if !remainder.is_empty() {
                return Err(fixture_error());
            }
            level = pairs
                .iter()
                .map(|[left, right]| node(left, right))
                .collect::<Result<_, _>>()?;
            position /= 2;
            depth = depth.checked_add(1).ok_or_else(fixture_error)?;
        }
        let [digest] = level.as_slice() else {
            return Err(fixture_error());
        };
        let root = commit(length, digest)?;
        Ok(Self {
            root,
            chunk,
            siblings,
            depth,
        })
    }

    pub(super) fn compare_wallet(
        &self,
        encoded: &[u8],
        length: u64,
        index: u64,
    ) -> Result<(), ClaimAcirError> {
        let mismatch = ClaimAcirError(Reason::StatusOpeningReferenceMismatch);
        let active_depth = usize::try_from(self.depth).map_err(|_| mismatch)?;
        let reference_path = self.siblings.get(..active_depth).ok_or(mismatch)?;
        let (root, opening) = common_credential_root_issuer_status_opening(encoded, length, index)
            .map_err(|_| mismatch)?;
        if root != self.root
            || opening.chunk() != &self.chunk
            || opening.siblings() != reference_path
        {
            return Err(mismatch);
        }
        verify_common_credential_root_issuer_status_opening(&self.root, length, index, &opening)
            .map_err(|_| mismatch)
    }
}

pub(super) fn leaf(chunk: &DigestBytes) -> Result<DigestBytes, ClaimAcirError> {
    hash(HashLane::Sha256, &[b"RMCSL1", chunk])
}

pub(super) fn node(left: &DigestBytes, right: &DigestBytes) -> Result<DigestBytes, ClaimAcirError> {
    hash(HashLane::Sha256, &[b"RMCSN1", left, right])
}

pub(super) fn commit(length: u64, digest: &DigestBytes) -> Result<DigestBytes, ClaimAcirError> {
    hash(
        HashLane::Sha256,
        &[b"RMCSR1", &length.to_be_bytes(), digest],
    )
}
