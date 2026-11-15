// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::EncodeSink;

use crate::persona_credential_evidence_auth::REQUEST_WIRE_LIMIT;

use super::WireComparison;

#[kani::proof]
#[kani::unwind(258)]
fn comparing_a_generated_chunk_preserves_the_original_suffix() {
    let original: [u8; REQUEST_WIRE_LIMIT] = kani::any();
    let length = usize::from(kani::any::<u16>());
    let emitted = usize::from(kani::any::<u16>());
    kani::assume(length <= original.len() && emitted <= original.len());
    let (change, position): (bool, u8) = kani::any();
    let position = usize::from(position);
    let mut output = original;
    if change {
        output[position] ^= 1;
    }
    let input = &original[..length];
    let mut compare = WireComparison {
        remaining: Some(input),
    };
    compare.put_slice(&output[..emitted]);
    let matched = emitted <= length && (!change || position >= emitted);
    if matched {
        let suffix = compare.remaining.expect("the complete chunk matches");
        assert!(core::ptr::eq(suffix, &input[emitted..]));
        assert_eq!(compare.is_exact(), emitted == length);
    } else {
        assert!(compare.remaining.is_none());
        // A later write completing the length cannot erase an earlier
        // mismatch or turn a stream with excess bytes into a match.
        compare.put_slice(input);
        assert!(!compare.is_exact());
    }
    kani::cover!(matched && length == REQUEST_WIRE_LIMIT && emitted == length);
    kani::cover!(matched && emitted < length);
    kani::cover!(change && position == REQUEST_WIRE_LIMIT - 1 && emitted == length);
    kani::cover!(emitted > length);
}

#[kani::proof]
#[kani::unwind(258)]
fn comparing_a_generated_chunk_rejects_any_different_byte() {
    let original: [u8; REQUEST_WIRE_LIMIT] = kani::any();
    let generated: [u8; REQUEST_WIRE_LIMIT] = kani::any();
    let size = usize::from(kani::any::<u16>());
    let position = usize::from(kani::any::<u8>());
    kani::assume(size <= original.len() && position < size);
    kani::assume(original[position] != generated[position]);
    let mut compare = WireComparison {
        remaining: Some(&original[..size]),
    };
    compare.put_slice(&generated[..size]);
    assert!(compare.remaining.is_none());
    kani::cover!(size == 1);
    kani::cover!(size == REQUEST_WIRE_LIMIT && position == size - 1);
}
