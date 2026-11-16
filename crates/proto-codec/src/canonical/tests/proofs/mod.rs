// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::cell::Cell;

use buffa::{
    encoding::{Tag, WireType},
    DecodeContext, Message,
};
use reallyme_zk_api::errors::{ZkError, ZkErrorReason};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1::ZkReleaseIndex;

use crate::persona_credential_evidence_auth::REQUEST_WIRE_LIMIT;

use super::{admit, check_size};

mod length_delimited;
mod payload;
mod varint;

#[kani::proof]
fn exact_wire_size_gate_enforces_the_inclusive_maximum() {
    let (length, maximum): (usize, usize) = kani::any();
    let reason = check_size(length, maximum)
        .err()
        .map(|error| error.reason());
    assert_eq!(
        reason,
        if length > maximum {
            Some(ZkErrorReason::MessageTooLarge)
        } else {
            None
        }
    );
    kani::cover!(length == maximum && length > 0);
    kani::cover!(maximum.checked_add(1) == Some(length));
}

#[kani::proof]
#[kani::unwind(10)]
fn exact_wire_gate_routes_only_original_bytes_and_preserves_codec_failures() {
    const BOUND: usize = 8;
    let original: [u8; BOUND] = kani::any();
    let canonical: [u8; BOUND] = kani::any();
    let (original_len, canonical_len, maximum): (usize, usize, usize) = kani::any();
    kani::assume(original_len <= BOUND && canonical_len <= BOUND);
    let input = &original[..original_len];
    let (parse_failed, encode_failed): (bool, bool) = kani::any();
    let decoded: u64 = kani::any();
    let mut parsed = false;
    let mut encoded = false;
    let result = admit(
        input,
        maximum,
        |given| {
            assert!(core::ptr::eq(given, input));
            parsed = true;
            if parse_failed {
                return Err(ZkError::new(ZkErrorReason::MalformedProtobuf));
            }
            Ok(decoded)
        },
        |owner| {
            assert_eq!(*owner, decoded);
            encoded = true;
            if encode_failed {
                return Err(ZkError::new(ZkErrorReason::ResourceExhausted));
            }
            Ok(&canonical[..canonical_len])
        },
    );
    let oversized = original_len > maximum;
    let mut matching = original_len == canonical_len;
    for index in 0..original_len {
        matching &= original[index] == canonical[index];
    }
    assert_eq!(parsed, !oversized);
    assert_eq!(encoded, !oversized && !parse_failed);
    let expected = if oversized {
        Err(ZkError::new(ZkErrorReason::MessageTooLarge))
    } else if parse_failed {
        Err(ZkError::new(ZkErrorReason::MalformedProtobuf))
    } else if encode_failed {
        Err(ZkError::new(ZkErrorReason::ResourceExhausted))
    } else if matching {
        Ok(decoded)
    } else {
        Err(ZkError::new(ZkErrorReason::MalformedProtobuf))
    };
    assert_eq!(result, expected);
    kani::cover!(oversized && !parsed);
    kani::cover!(!oversized && parse_failed && !encoded);
    kani::cover!(encoded && encode_failed);
    kani::cover!(encoded && !encode_failed && original_len != canonical_len);
    kani::cover!(encoded && !encode_failed && original_len == canonical_len && !matching);
    kani::cover!(encoded && !encode_failed && matching && original_len == BOUND);
}

#[kani::proof]
#[kani::unwind(258)]
fn exact_wire_gate_preserves_owner_for_equal_bytes_through_prepared_limit() {
    let original: [u8; REQUEST_WIRE_LIMIT] = kani::any();
    // Use distinct owners so admission requires byte equality across the
    // two allocations.
    let canonical = original;
    let length = prepared_length();
    let input = &original[..length];
    let decoded: u64 = kani::any();
    assert!(!core::ptr::eq(input, &canonical[..length]));
    assert_eq!(
        admit(
            input,
            REQUEST_WIRE_LIMIT,
            |given| {
                assert!(core::ptr::eq(given, input));
                Ok(decoded)
            },
            |owner| {
                assert_eq!(*owner, decoded);
                Ok(&canonical[..length])
            },
        ),
        Ok(decoded)
    );
    kani::cover!(length == 0);
    kani::cover!(length == REQUEST_WIRE_LIMIT);
}

#[kani::proof]
#[kani::unwind(258)]
fn exact_wire_gate_rejects_equal_length_mismatches_through_prepared_limit() {
    let original: [u8; REQUEST_WIRE_LIMIT] = kani::any();
    let canonical: [u8; REQUEST_WIRE_LIMIT] = kani::any();
    let length = prepared_length();
    let mismatched = usize::from(kani::any::<u8>());
    kani::assume(mismatched < length);
    kani::assume(original[mismatched] != canonical[mismatched]);
    assert_eq!(
        admit(
            &original[..length],
            REQUEST_WIRE_LIMIT,
            |_| Ok(()),
            |_| Ok(&canonical[..length]),
        ),
        Err(ZkError::new(ZkErrorReason::MalformedProtobuf))
    );
    kani::cover!(length == 1 && mismatched == 0);
    kani::cover!(length == REQUEST_WIRE_LIMIT && mismatched == length - 1);
}

#[kani::proof]
#[kani::unwind(3)]
fn exact_wire_gate_rejects_unequal_lengths_through_prepared_limit() {
    let original: [u8; REQUEST_WIRE_LIMIT] = kani::any();
    let canonical: [u8; REQUEST_WIRE_LIMIT] = kani::any();
    let original_len = prepared_length();
    let canonical_len = prepared_length();
    kani::assume(original_len != canonical_len);
    assert_eq!(
        admit(
            &original[..original_len],
            REQUEST_WIRE_LIMIT,
            |_| Ok(()),
            |_| Ok(&canonical[..canonical_len]),
        ),
        Err(ZkError::new(ZkErrorReason::MalformedProtobuf))
    );
    kani::cover!(original_len == REQUEST_WIRE_LIMIT && canonical_len == 0);
    kani::cover!(original_len == 0 && canonical_len == REQUEST_WIRE_LIMIT);
}

fn prepared_length() -> usize {
    let length = usize::from(kani::any::<u16>());
    kani::assume(length <= REQUEST_WIRE_LIMIT);
    length
}

#[kani::proof]
#[kani::unwind(5)]
fn exact_wire_release_version_field_preserves_value_and_consumes_only_the_varint() {
    const SENTINEL: u8 = 0xa5;
    let value: u8 = kani::any();
    kani::assume((1..=127).contains(&value));
    let overlong: bool = kani::any();
    let canonical = [value, SENTINEL];
    let alias = [value | 0x80, 0, SENTINEL];
    let mut bytes: &[u8] = if overlong { &alias } else { &canonical };
    let mut index = ZkReleaseIndex {
        format_version: 0x100,
        ..Default::default()
    };
    let unknown_fields = Cell::new(0);
    let context = DecodeContext::new(16, &unknown_fields);
    index
        .merge_field(Tag::new(1, WireType::Varint), &mut bytes, context)
        .expect("one complete version field decodes");
    assert_eq!(index.format_version, u32::from(value));
    assert_eq!(bytes, &[SENTINEL]);
    kani::cover!(overlong && value == 1);
    kani::cover!(!overlong && value == 127);
}
