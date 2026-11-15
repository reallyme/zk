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

use super::{admit, check_size};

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
