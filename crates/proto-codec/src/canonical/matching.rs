// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{EncodeSink, Message, SizeCache};
use reallyme_zk_api::errors::{ZkError, ZkErrorReason};

use super::check_size;

/// Check both the generated size and every emitted byte without copying the
/// transcript into a second owned buffer.
pub(crate) fn matches(message: &impl Message, original: &[u8]) -> bool {
    matches_bounded(message, original, usize::MAX).is_ok_and(core::convert::identity)
}

pub(super) fn matches_bounded(
    message: &impl Message,
    original: &[u8],
    maximum: usize,
) -> Result<bool, ZkError> {
    let mut sizes = SizeCache::new();
    let size = usize::try_from(message.compute_size(&mut sizes))
        .map_err(|_| ZkError::new(ZkErrorReason::LengthOverflow))?;
    check_size(size, maximum)?;
    if size != original.len() {
        return Ok(false);
    }
    let mut comparison = WireComparison {
        remaining: Some(original),
    };
    message.write_to(&mut sizes, &mut comparison);
    Ok(comparison.is_exact())
}

struct WireComparison<'a> {
    remaining: Option<&'a [u8]>,
}

impl WireComparison<'_> {
    fn is_exact(&self) -> bool {
        self.remaining.is_some_and(<[u8]>::is_empty)
    }
}

impl EncodeSink for WireComparison<'_> {
    fn put_u8(&mut self, value: u8) {
        self.put_slice(&[value]);
    }

    fn put_slice(&mut self, source: &[u8]) {
        // A difference or excess byte makes the entire stream ineligible.
        // Subsequent fields cannot restore a matched prefix.
        self.remaining = self.remaining.and_then(|rest| {
            let (prefix, suffix) = rest.split_at_checked(source.len())?;
            equal_bytes(prefix, source).then_some(suffix)
        });
    }

    fn put_u32_le(&mut self, value: u32) {
        self.put_slice(&value.to_le_bytes());
    }

    fn put_u64_le(&mut self, value: u64) {
        self.put_slice(&value.to_le_bytes());
    }
}

// The stream check can model this primitive while verifying the bounds
// and the exact slices supplied to it.
fn equal_bytes(prefix: &[u8], generated: &[u8]) -> bool {
    prefix == generated
}

#[cfg(kani)]
#[path = "matching/tests/proofs/mod.rs"]
mod proofs;
#[cfg(test)]
mod tests;
