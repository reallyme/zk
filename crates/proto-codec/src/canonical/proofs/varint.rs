// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{
    encoding::{decode_varint, encode_varint, varint_len},
    DecodeError,
};

mod scalars;

const MAX_VARINT_OCTETS: usize = 10;
const CONTINUATION_BIT: u8 = 0x80;
const DATA_MASK: u8 = CONTINUATION_BIT - 1;
const DATA_BITS: usize = 7;

#[derive(Clone, Copy)]
enum FramingError {
    Truncated,
    Overflow,
}

#[kani::proof]
#[kani::unwind(12)]
fn contiguous_varint_decodes_with_every_short_buffer_length() {
    let bytes: [u8; MAX_VARINT_OCTETS] = kani::any();
    let available = usize::from(kani::any::<u8>());
    kani::assume(available <= bytes.len());
    let original = &bytes[..available];
    let expected = reference_varint(original);
    assert_varint(original, expected);

    kani::cover!(matches!(expected, Err(FramingError::Truncated)) && available == 9);
    kani::cover!(matches!(expected, Err(FramingError::Overflow)) && bytes[9] >= 0x80);
    kani::cover!(matches!(expected, Ok((0, 10))));
    kani::cover!(matches!(expected, Ok((u64::MAX, 10))));
}

#[kani::proof]
#[kani::unwind(12)]
fn contiguous_varint_decodes_without_consuming_the_payload_in_the_fast_path() {
    // From eleven bytes onward Buffa uses the same unrolled decoder, which
    // can inspect only the first ten octets. The extra byte models the tail.
    let bytes: [u8; MAX_VARINT_OCTETS + 1] = kani::any();
    let expected = reference_varint(&bytes);
    assert_varint(&bytes, expected);

    kani::cover!(matches!(expected, Ok((0, 1))) && bytes[1] != 0);
    kani::cover!(matches!(expected, Ok((u64::MAX, 10))) && bytes[10] != 0);
    kani::cover!(matches!(expected, Err(FramingError::Overflow)));
}

#[kani::proof]
#[kani::unwind(12)]
fn canonical_varint_writes_the_unique_minimal_base_128_representation() {
    let value: u64 = kani::any();
    let mut encoded = Vec::with_capacity(MAX_VARINT_OCTETS);
    encode_varint(value, &mut encoded);
    let width = encoded.len();
    assert!((1..=MAX_VARINT_OCTETS).contains(&width));
    assert_eq!(varint_len(value), width);

    // A width is minimal exactly when it fits the integer and, past the
    // first octet, losing one digit would discard nonzero high bits.
    let wide_value = u128::from(value);
    assert_eq!(wide_value >> (width * DATA_BITS), 0);
    assert!(width == 1 || wide_value >> ((width - 1) * DATA_BITS) != 0);

    let index = usize::from(kani::any::<u8>());
    kani::assume(index < width);
    let digit = u8::try_from((value >> (index * DATA_BITS)) & u64::from(DATA_MASK))
        .expect("a base-128 digit fits in one octet");
    let continuation = if index + 1 == width {
        0
    } else {
        CONTINUATION_BIT
    };
    assert_eq!(encoded[index], digit | continuation);

    kani::cover!(value == 0 && index == 0);
    kani::cover!(value == 128 && index == 0 && width == 2);
    kani::cover!(value == u64::MAX && index == 9 && width == MAX_VARINT_OCTETS);
}

fn assert_varint(input: &[u8], expected: Result<(u64, usize), FramingError>) {
    let mut remaining = input;
    let result = decode_varint(&mut remaining);
    match expected {
        Ok((value, width)) => {
            assert!(matches!(result, Ok(actual) if actual == value));
            assert!(core::ptr::eq(remaining, &input[width..]));
        }
        Err(FramingError::Truncated) => {
            assert!(matches!(result, Err(DecodeError::UnexpectedEof)));
        }
        Err(FramingError::Overflow) => {
            assert!(matches!(result, Err(DecodeError::VarintTooLong)));
        }
    }
}

fn reference_varint(bytes: &[u8]) -> Result<(u64, usize), FramingError> {
    // Accumulate the base-128 integer at a wider width before checking the
    // protobuf range. This is independent of the decoder's narrow partial sums.
    let mut value: u128 = 0;
    for (index, byte) in bytes.iter().copied().take(MAX_VARINT_OCTETS).enumerate() {
        value += u128::from(byte & DATA_MASK) << (index * DATA_BITS);
        if byte < CONTINUATION_BIT {
            return u64::try_from(value)
                .map(|bounded| (bounded, index + 1))
                .map_err(|_| FramingError::Overflow);
        }
    }
    if bytes.len() >= MAX_VARINT_OCTETS {
        Err(FramingError::Overflow)
    } else {
        Err(FramingError::Truncated)
    }
}
