// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{
    collections::{hash_map::Entry, HashMap},
    ptr,
};

use reallyme_zk_api::errors::{ZkError, ZkErrorReason};
use zeroize::Zeroizing;

use super::ReallyMeZkPlatformBuffer;

#[derive(Default)]
pub(super) struct BufferRegistry {
    entries: HashMap<usize, Zeroizing<Vec<u8>>>,
}

impl BufferRegistry {
    pub(super) fn register(
        &mut self,
        owner_id: usize,
        mut bytes: Zeroizing<Vec<u8>>,
    ) -> Result<ReallyMeZkPlatformBuffer, ZkError> {
        self.entries
            .try_reserve(1)
            .map_err(|_| ZkError::new(ZkErrorReason::ResourceExhausted))?;
        let Entry::Vacant(entry) = self.entries.entry(owner_id) else {
            return Err(ZkError::new(ZkErrorReason::BackendFailure));
        };
        let output = ReallyMeZkPlatformBuffer {
            ptr: bytes.as_mut_ptr(),
            len: bytes.len(),
            capacity: bytes.capacity(),
            owner_id,
        };
        // Moving the vector into the registry preserves its allocation. This
        // owner stays live until a matching descriptor removes it.
        entry.insert(bytes);
        Ok(output)
    }

    pub(super) fn take(&mut self, buffer: ReallyMeZkPlatformBuffer) -> Option<Zeroizing<Vec<u8>>> {
        let Entry::Occupied(entry) = self.entries.entry(buffer.owner_id) else {
            return None;
        };
        let bytes = entry.get();
        let registered = ReallyMeZkPlatformBuffer {
            ptr: bytes.as_ptr().cast_mut(),
            len: bytes.len(),
            capacity: bytes.capacity(),
            owner_id: *entry.key(),
        };
        remove_matching_buffer(registered, buffer, || entry.remove())
    }
}

fn remove_matching_buffer<T>(
    registered: ReallyMeZkPlatformBuffer,
    supplied: ReallyMeZkPlatformBuffer,
    remove: impl FnOnce() -> T,
) -> Option<T> {
    // Ownership stays in the occupied entry until the entire descriptor
    // matches. In particular, a failed release leaves the owner reachable
    // through its original descriptor.
    (ptr::eq(registered.ptr, supplied.ptr)
        && registered.len == supplied.len
        && registered.capacity == supplied.capacity
        && registered.owner_id == supplied.owner_id)
        .then(remove)
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
#[path = "buffer_registry/tests/proofs.rs"]
mod proofs;
