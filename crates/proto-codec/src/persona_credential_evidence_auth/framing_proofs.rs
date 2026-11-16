// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::encoding::{decode_varint, encode_varint};

use super::{
    signing_preimage, ZkPersonaCredentialEvidenceAuthReason, AUTH_DOMAIN, REQUEST_DOMAIN,
    SIGNING_PREIMAGE_CAPACITY,
};

#[cfg(any(feature = "native", feature = "wasm"))]
#[path = "framing_proofs/matched_request.rs"]
mod matched_request;

#[kani::proof]
#[kani::unwind(9)]
fn reviewed_signing_domains_have_disjoint_prefixes() {
    // The three literals outside this crate are checked against the emitted
    // bytes by the status, credential binding, and token authorization proofs.
    let domains: [&[u8]; 5] = [
        REQUEST_DOMAIN,
        AUTH_DOMAIN,
        b"RMRSTAT1",
        b"PRECB2",
        b"PKAUTH1",
    ];
    let left: usize = kani::any();
    let right: usize = kani::any();
    kani::assume(left < right && right < domains.len());
    assert!(!domains[left].starts_with(domains[right]));
    assert!(!domains[right].starts_with(domains[left]));
}

#[kani::proof]
#[kani::unwind(266)]
fn signing_prefix_preserves_wire_bytes_and_rejects_oversized_input() {
    let request: bool = kani::any();
    let (actual_domain, expected_domain) = if request {
        (REQUEST_DOMAIN, b"RMPREQ1\0")
    } else {
        (AUTH_DOMAIN, b"RMPAUTH1")
    };
    let bytes: [u8; 257] = kani::any();
    let length: usize = kani::any();
    kani::assume(length <= bytes.len());
    let mut buffer = [0; SIGNING_PREIMAGE_CAPACITY];
    let result = signing_preimage(actual_domain, &bytes[..length], &mut buffer);
    if length == 257 {
        assert_eq!(
            result
                .expect_err("first oversized payload is rejected")
                .reason(),
            ZkPersonaCredentialEvidenceAuthReason::InvalidEncoding
        );
        kani::cover!(length == 257);
        return;
    }
    let frame = result.expect("bounded wire bytes fit in the transcript");
    assert_eq!(frame.len(), 8 + length);

    let position: usize = kani::any();
    kani::assume(position < frame.len());
    let expected = if position < 8 {
        expected_domain[position]
    } else {
        bytes[position - 8]
    };
    assert_eq!(frame[position], expected);
    kani::cover!(!request && length == 104 && position == 0);
    kani::cover!(request && length == 230 && position == 237);
    kani::cover!(length == 256 && position == 263);
}

#[kani::proof]
#[kani::unwind(12)]
fn buffa_timestamp_varint_is_minimal_and_recovers_every_u64() {
    let timestamp: u64 = kani::any();
    let mut encoded = Vec::with_capacity(10);
    encode_varint(timestamp, &mut encoded);

    let (value, length) = canonical_varint(&encoded);
    assert_eq!(value, timestamp);
    assert_eq!(length, encoded.len());
    let mut remaining = encoded.as_slice();
    assert_eq!(
        decode_varint(&mut remaining).expect("canonical varint decodes"),
        timestamp
    );
    assert!(remaining.is_empty());
    kani::cover!(timestamp == 0 && length == 1);
    kani::cover!(timestamp == u64::MAX && length == 10);
}

fn canonical_varint(input: &[u8]) -> (u64, usize) {
    let mut value = 0_u64;
    for index in 0..10 {
        let byte = input[index];
        let low = byte & 0x7f;
        assert!(index < 9 || low <= 1);
        value |= u64::from(low) << (7 * index);
        if byte < 0x80 {
            assert!(index == 0 || low != 0, "nonminimal unsigned varint");
            return (value, index + 1);
        }
    }
    panic!("unsigned varint does not terminate within ten bytes");
}
