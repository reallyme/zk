// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use serde::{de::DeserializeOwned, Serialize};

use super::{
    ReleaseEvidenceError as Error, ReleaseEvidenceErrorReason as Reason, MAX_RECORD_BYTES,
};

pub(super) fn encode<T: Serialize>(record: &T) -> Result<Vec<u8>, Error> {
    let mut encoded = serde_json::to_vec(record).map_err(|_| Error::new(Reason::Record))?;
    let length = encoded
        .len()
        .checked_add(1)
        .ok_or(Error::new(Reason::Limit))?;
    if length > MAX_RECORD_BYTES {
        return Err(Reason::Limit.into());
    }
    encoded
        .try_reserve_exact(1)
        .map_err(|_| Error::new(Reason::Limit))?;
    encoded.push(b'\n');
    Ok(encoded)
}

pub(super) fn decode<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T, Error> {
    if bytes.is_empty() || bytes.len() > MAX_RECORD_BYTES {
        return Err(Reason::Limit.into());
    }
    let record: T = serde_json::from_slice(bytes).map_err(|_| Error::new(Reason::Record))?;
    // Unknown and duplicate fields are rejected by the hardened generated
    // decoder, including in nested archives. The protobuf mapping owns enum,
    // bytes, and integer parsing; no parallel field-name schema is maintained.
    // Bound the normalized output before another adapter can retain it.
    let _encoded = encode(&record)?;
    Ok(record)
}

// Signed byte identities admit only the deterministic encoding of this schema.
const RECORD_RECURSION_LIMIT: u32 = 16;

pub(super) fn binary_decode<T: buffa::Message>(bytes: &[u8]) -> Result<T, Error> {
    if bytes.is_empty() || bytes.len() > MAX_RECORD_BYTES {
        return Err(Reason::Limit.into());
    }
    let record = buffa::DecodeOptions::new()
        .with_recursion_limit(RECORD_RECURSION_LIMIT)
        .with_unknown_field_limit(0)
        .with_element_memory_limit(MAX_RECORD_BYTES)
        .with_max_message_size(MAX_RECORD_BYTES)
        .decode_from_slice::<T>(bytes)
        .map_err(|_| Error::new(Reason::Record))?;
    if binary_encode(&record)? != bytes {
        return Err(Reason::Record.into());
    }
    Ok(record)
}

pub(super) fn binary_encode<T: buffa::Message>(record: &T) -> Result<Vec<u8>, Error> {
    let length = usize::try_from(record.compute_size(&mut buffa::SizeCache::new()))
        .map_err(|_| Error::new(Reason::Limit))?;
    if length == 0 || length > MAX_RECORD_BYTES {
        return Err(Reason::Limit.into());
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length)
        .map_err(|_| Error::new(Reason::Limit))?;
    record
        .try_encode(&mut bytes)
        .map_err(|_| Error::new(Reason::Record))?;
    Ok(bytes)
}
