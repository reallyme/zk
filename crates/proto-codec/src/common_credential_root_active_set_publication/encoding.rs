// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::Message;
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;
use zeroize::Zeroizing;

#[cfg(any(feature = "native", feature = "wasm"))]
use super::ID_BYTES;
use super::{
    error, ZkRootActiveSetPublicationError, ZkRootActiveSetPublicationReason,
    MAX_ROOT_ACTIVE_SET_PUBLICATION_BYTES,
};

/// Encode a publication with a bounded, fallible allocation.
pub(super) fn canonical_publication_bytes(
    wire: &pb::ZkRootActiveSetPublication,
) -> Result<Zeroizing<Vec<u8>>, ZkRootActiveSetPublicationError> {
    let maximum = u32::try_from(MAX_ROOT_ACTIVE_SET_PUBLICATION_BYTES)
        .map_err(|_| error(ZkRootActiveSetPublicationReason::Capacity))?;
    let encoded_len = wire
        .try_encoded_len()
        .map_err(|_| error(ZkRootActiveSetPublicationReason::Capacity))?;
    if encoded_len > maximum {
        return Err(error(ZkRootActiveSetPublicationReason::Capacity));
    }
    let encoded_len = usize::try_from(encoded_len)
        .map_err(|_| error(ZkRootActiveSetPublicationReason::Capacity))?;
    let mut encoded = Zeroizing::new(Vec::new());
    encoded
        .try_reserve_exact(encoded_len)
        .map_err(|_| error(ZkRootActiveSetPublicationReason::Capacity))?;
    wire.try_encode_bounded(maximum, &mut *encoded)
        .map_err(|_| error(ZkRootActiveSetPublicationReason::Capacity))?;
    Ok(encoded)
}

#[cfg(any(feature = "native", feature = "wasm"))]
pub(super) fn canonical_ids(
    ids: &[[u8; ID_BYTES]],
) -> Result<Zeroizing<Vec<[u8; ID_BYTES]>>, ZkRootActiveSetPublicationError> {
    let mut copied = Zeroizing::new(Vec::new());
    copied
        .try_reserve_exact(ids.len())
        .map_err(|_| error(ZkRootActiveSetPublicationReason::Capacity))?;
    copied.extend_from_slice(ids);
    copied.sort();
    if copied.iter().any(|id| id.iter().all(|byte| *byte == 0))
        || copied.windows(2).any(|pair| pair[0] == pair[1])
    {
        return Err(error(
            ZkRootActiveSetPublicationReason::InvalidAuthorityInput,
        ));
    }
    Ok(copied)
}
