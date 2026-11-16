// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{DecodeOptions, Message};
use reallyme_zk_api::errors::{ZkError, ZkErrorReason};

mod matching;

#[cfg(any(feature = "native", feature = "wasm"))]
pub(crate) use matching::matches as matches_generated;
pub(crate) use matching::matches_bounded as matches_generated_bounded;

pub(crate) const EXACT_MESSAGE_RECURSION_LIMIT: u32 = 16;
const EXACT_MESSAGE_UNKNOWN_FIELD_LIMIT: usize = 0;

/// Admits only the encoder's exact representation of the decoded owner.
pub(crate) fn decode<M: Message, B: AsRef<[u8]>>(
    bytes: &[u8],
    maximum: usize,
    encode: impl FnOnce(&M) -> Result<B, ZkError>,
) -> Result<M, ZkError> {
    admit(
        bytes,
        maximum,
        |original| parse(original, maximum, EXACT_MESSAGE_RECURSION_LIMIT),
        encode,
    )
}

pub(crate) fn parse<M: Message>(
    bytes: &[u8],
    maximum: usize,
    recursion_limit: u32,
) -> Result<M, ZkError> {
    parse_with_element_memory_limit(bytes, maximum, recursion_limit, maximum)
}

fn parse_with_element_memory_limit<M: Message>(
    bytes: &[u8],
    maximum: usize,
    recursion_limit: u32,
    element_memory_limit: usize,
) -> Result<M, ZkError> {
    DecodeOptions::new()
        .with_recursion_limit(recursion_limit)
        .with_unknown_field_limit(EXACT_MESSAGE_UNKNOWN_FIELD_LIMIT)
        .with_element_memory_limit(element_memory_limit)
        .with_max_message_size(maximum)
        .decode_from_slice::<M>(bytes)
        .map_err(|_| ZkError::new(ZkErrorReason::MalformedProtobuf))
}

fn admit<M, B: AsRef<[u8]>>(
    bytes: &[u8],
    maximum: usize,
    parse: impl FnOnce(&[u8]) -> Result<M, ZkError>,
    encode: impl FnOnce(&M) -> Result<B, ZkError>,
) -> Result<M, ZkError> {
    admit_if(bytes, maximum, parse, |message| {
        Ok(encode(message)?.as_ref() == bytes)
    })
}

/// Decode a bounded transcript and compare its generated encoding in place.
pub(crate) fn decode_generated<M: Message>(
    bytes: &[u8],
    maximum: usize,
    recursion_limit: u32,
) -> Result<M, ZkError> {
    admit_generated(bytes, maximum, |original| {
        parse(original, maximum, recursion_limit)
    })
}

/// Retain the encoded-size limit when replacing a bounded encoder with an
/// in-place comparison. Normalization can expand a noncanonical message.
pub(crate) fn decode_generated_bounded<M: Message>(
    bytes: &[u8],
    maximum: usize,
    recursion_limit: u32,
) -> Result<M, ZkError> {
    decode_generated_bounded_with_element_memory_limit(bytes, maximum, recursion_limit, maximum)
}

pub(crate) fn decode_generated_bounded_with_element_memory_limit<M: Message>(
    bytes: &[u8],
    maximum: usize,
    recursion_limit: u32,
    element_memory_limit: usize,
) -> Result<M, ZkError> {
    admit_if(
        bytes,
        maximum,
        |original| {
            parse_with_element_memory_limit(
                original,
                maximum,
                recursion_limit,
                element_memory_limit,
            )
        },
        |message| matching::matches_bounded(message, bytes, maximum),
    )
}

fn admit_generated<M: Message>(
    bytes: &[u8],
    maximum: usize,
    parse: impl FnOnce(&[u8]) -> Result<M, ZkError>,
) -> Result<M, ZkError> {
    admit_if(bytes, maximum, parse, |message| {
        Ok(matching::matches(message, bytes))
    })
}

fn admit_if<M>(
    bytes: &[u8],
    maximum: usize,
    parse: impl FnOnce(&[u8]) -> Result<M, ZkError>,
    canonical: impl FnOnce(&M) -> Result<bool, ZkError>,
) -> Result<M, ZkError> {
    check_size(bytes.len(), maximum)?;
    let message = parse(bytes)?;

    // Protobuf can merge or normalize distinct wire encodings into one owner.
    // Require equality here, before the caller interprets any proof metadata.
    if !canonical(&message)? {
        return Err(ZkError::new(ZkErrorReason::MalformedProtobuf));
    }
    Ok(message)
}

fn check_size(length: usize, maximum: usize) -> Result<(), ZkError> {
    if length > maximum {
        return Err(ZkError::new(ZkErrorReason::MessageTooLarge));
    }
    Ok(())
}

#[cfg(test)]
mod nested_field_tests;
#[cfg(kani)]
#[path = "canonical/tests/proofs/mod.rs"]
mod proofs;
#[cfg(test)]
mod repeated_tests;
