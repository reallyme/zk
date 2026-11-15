// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{DecodeOptions, Message};
use reallyme_zk_api::errors::{ZkError, ZkErrorReason};

const EXACT_MESSAGE_RECURSION_LIMIT: u32 = 16;
const EXACT_MESSAGE_UNKNOWN_FIELD_LIMIT: usize = 0;

/// Admits only the encoder's exact representation of the decoded owner.
pub(crate) fn decode<M: Message, B: AsRef<[u8]>>(
    bytes: &[u8],
    maximum: usize,
    encode: impl FnOnce(&M) -> Result<B, ZkError>,
) -> Result<M, ZkError> {
    decode_with_recursion_limit(bytes, maximum, EXACT_MESSAGE_RECURSION_LIMIT, encode)
}

pub(crate) fn decode_with_recursion_limit<M: Message, B: AsRef<[u8]>>(
    bytes: &[u8],
    maximum: usize,
    recursion_limit: u32,
    encode: impl FnOnce(&M) -> Result<B, ZkError>,
) -> Result<M, ZkError> {
    admit(
        bytes,
        maximum,
        |original| parse(original, maximum, recursion_limit),
        encode,
    )
}

pub(crate) fn parse<M: Message>(
    bytes: &[u8],
    maximum: usize,
    recursion_limit: u32,
) -> Result<M, ZkError> {
    DecodeOptions::new()
        .with_recursion_limit(recursion_limit)
        .with_unknown_field_limit(EXACT_MESSAGE_UNKNOWN_FIELD_LIMIT)
        .with_element_memory_limit(maximum)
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
    check_size(bytes.len(), maximum)?;
    let message = parse(bytes)?;

    // Protobuf can merge or normalize distinct wire encodings into one owner.
    // Require equality here, before the caller interprets any proof metadata.
    if encode(&message)?.as_ref() != bytes {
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

#[cfg(kani)]
mod proofs;
