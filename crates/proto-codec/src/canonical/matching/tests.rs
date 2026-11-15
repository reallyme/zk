// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::EncodeSink;
use reallyme_zk_api::proofs::MAX_PROOF_BYTES;

use super::WireComparison;

#[test]
fn a_maximum_proof_chunk_requires_exact_bytes_in_a_separate_allocation() {
    let input: Vec<u8> = (0..=u8::MAX).cycle().take(MAX_PROOF_BYTES).collect();
    let tail = [0x7f, 0x91];
    let mut framed = input.clone();
    framed.extend_from_slice(&tail);
    let mut content = input;
    let mut comparison = WireComparison {
        remaining: Some(framed.as_slice()),
    };

    comparison.put_slice(&content);
    let suffix = &framed[MAX_PROOF_BYTES..];
    assert!(comparison
        .remaining
        .is_some_and(|rest| core::ptr::eq(rest, suffix)));
    assert!(!comparison.is_exact());
    comparison.put_slice(&tail);
    assert!(comparison.is_exact());

    // Check the actual byte primitive at each part of a maximum-size
    // chunk and use the same continuation after each mismatch.
    for index in [0, MAX_PROOF_BYTES / 2, MAX_PROOF_BYTES - 1] {
        content[index] ^= 1;
        let mut comparison = WireComparison {
            remaining: Some(framed.as_slice()),
        };
        comparison.put_slice(&content);
        assert!(comparison.remaining.is_none(), "offset {index}");
        comparison.put_slice(&tail);
        assert!(!comparison.is_exact());
        content[index] ^= 1;
    }
}
