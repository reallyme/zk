// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::cell::Cell;

use buffa::encoding::{decode_unknown_field, Tag, WireType};
use buffa::types::{decode_int32, merge_bytes};
use buffa::{DecodeContext, DecodeError};

use super::super::{RECURSION_LIMIT, REQUEST_WIRE_LIMIT};

const DIGEST_BYTES: usize = 32;
const DIGEST_WIRE_BYTES: usize = 1 + DIGEST_BYTES;

#[kani::proof]
#[kani::unwind(3)]
fn canonical_enum_consumes_one_byte_independently_of_the_suffix() {
    let storage: [u8; REQUEST_WIRE_LIMIT] = kani::any();
    kani::assume(storage[0] < 128);
    let length = usize::from(kani::any::<u16>());
    kani::assume((1..=storage.len()).contains(&length));
    let mut input = &storage[..length];
    let value = decode_int32(&mut input).expect("one-byte enum decodes");
    assert_eq!(value, i32::from(storage[0]));
    assert!(core::ptr::eq(input, &storage[1..length]));
    kani::cover!(length == 1 && value == 0);
    kani::cover!(length == REQUEST_WIRE_LIMIT && value == 127);
}

#[kani::proof]
#[kani::unwind(3)]
fn zero_unknown_field_budget_rejects_before_reading_any_suffix() {
    const WIRE_TYPES: [WireType; 6] = [
        WireType::Varint,
        WireType::Fixed64,
        WireType::LengthDelimited,
        WireType::StartGroup,
        WireType::EndGroup,
        WireType::Fixed32,
    ];
    let wire = usize::from(kani::any::<u8>());
    kani::assume(wire < WIRE_TYPES.len());
    let field: u32 = kani::any();
    kani::assume((1..=u32::MAX >> 3).contains(&field));
    let tag = Tag::new(field, WIRE_TYPES[wire]);
    let storage: [u8; REQUEST_WIRE_LIMIT] = kani::any();
    let length = usize::from(kani::any::<u16>());
    kani::assume(length <= storage.len());
    let original = &storage[..length];
    let mut input = original;
    let allowance = Cell::new(0);
    let memory = Cell::new(REQUEST_WIRE_LIMIT);
    let context = DecodeContext::new(RECURSION_LIMIT, &allowance).with_element_memory(&memory);

    let outcome = decode_unknown_field(tag, &mut input, context);
    assert!(matches!(
        outcome,
        Err(DecodeError::UnknownFieldLimitExceeded)
    ));
    assert!(core::ptr::eq(input, original));
    assert_eq!(allowance.get(), 0);
    assert_eq!(memory.get(), REQUEST_WIRE_LIMIT);
    kani::cover!(length == 0);
    kani::cover!(WIRE_TYPES[wire] == WireType::StartGroup);
}

#[kani::proof]
#[kani::unwind(5)]
fn digest_merge_consumes_exact_payload_and_preserves_every_suffix() {
    let mut storage: [u8; REQUEST_WIRE_LIMIT] = kani::any();
    storage[0] = u8::try_from(DIGEST_BYTES).expect("digest length fits in one byte");
    let length = usize::from(kani::any::<u16>());
    kani::assume((1..=storage.len()).contains(&length));
    let mut input = &storage[..length];
    let mut owner = Vec::new();
    let outcome = merge_bytes(&mut owner, &mut input);

    if length < DIGEST_WIRE_BYTES {
        assert!(matches!(outcome, Err(DecodeError::UnexpectedEof)));
        assert!(owner.is_empty());
        assert!(core::ptr::eq(input, &storage[1..length]));
    } else {
        assert!(outcome.is_ok());
        assert_eq!(owner.len(), DIGEST_BYTES);
        let byte = usize::from(kani::any::<u8>());
        kani::assume(byte < DIGEST_BYTES);
        assert_eq!(owner[byte], storage[byte + 1]);
        assert!(core::ptr::eq(input, &storage[DIGEST_WIRE_BYTES..length]));
    }
    kani::cover!(length == DIGEST_WIRE_BYTES - 1);
    kani::cover!(length == DIGEST_WIRE_BYTES);
    kani::cover!(length == REQUEST_WIRE_LIMIT);
}
