// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{EncodeSink, Message, SizeCache};

/// Check both the generated size and every emitted byte without copying the
/// transcript into a second owned buffer.
pub(crate) fn matches(message: &impl Message, original: &[u8]) -> bool {
    let mut sizes = SizeCache::new();
    if usize::try_from(message.compute_size(&mut sizes)).ok() != Some(original.len()) {
        return false;
    }
    let mut comparison = WireComparison {
        remaining: Some(original),
    };
    message.write_to(&mut sizes, &mut comparison);
    comparison.is_exact()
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
        self.remaining = self.remaining.and_then(|rest| rest.strip_prefix(source));
    }

    fn put_u32_le(&mut self, value: u32) {
        self.put_slice(&value.to_le_bytes());
    }

    fn put_u64_le(&mut self, value: u64) {
        self.put_slice(&value.to_le_bytes());
    }
}

#[cfg(kani)]
mod proofs;
