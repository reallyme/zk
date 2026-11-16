// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{
    encoding::{decode_varint, varint_len},
    EnumValue,
};

use super::{
    wire::{digest_field, protocol_from_proto, response_mode_from_proto, DIGEST_FIELD_BYTES},
    ZkPersonaCredentialEvidenceVerifierRequest,
};

const PROTOCOL_TAG: u8 = 0x08;
const RESPONSE_MODE_TAG: u8 = 0x10;
const NONCE_TAG: u8 = 0x1a;
const AUDIENCE_TAG: u8 = 0x22;
const TRANSACTION_TAG: u8 = 0x2a;
const CLAIMS_TAG: u8 = 0x32;
const POLICY_TAG: u8 = 0x3a;
const TRANSPORT_TAG: u8 = 0x42;
const ISSUED_AT_TAG: u8 = 0x48;
const EXPIRES_AT_TAG: u8 = 0x50;
const ENUM_FIELDS_BYTES: usize = 4;
const MAX_TIMESTAMP_FIELD_BYTES: usize = 1 + 10;
pub(super) const PREFIX_BYTES: usize = ENUM_FIELDS_BYTES + 6 * DIGEST_FIELD_BYTES;
pub(super) const MAX_FRAME_BYTES: usize = PREFIX_BYTES + 2 * MAX_TIMESTAMP_FIELD_BYTES;

impl ZkPersonaCredentialEvidenceVerifierRequest {
    pub(super) fn from_canonical_frame(encoded: &[u8]) -> Option<Self> {
        if encoded.len() > MAX_FRAME_BYTES {
            return None;
        }
        // Keep the transport frame fixed through all six commitments. Only
        // the optional protobuf scalar fields at the end vary in length.
        let (prefix, suffix) = encoded.split_first_chunk::<PREFIX_BYTES>()?;
        let (issued, expires) = timestamps(suffix)?;
        Self::from_canonical_prefix(prefix, issued, expires)
    }

    pub(super) fn from_canonical_prefix(
        prefix: &[u8; PREFIX_BYTES],
        issued_at_unix: u64,
        expires_at_unix: u64,
    ) -> Option<Self> {
        let ([PROTOCOL_TAG, protocol, RESPONSE_MODE_TAG, response_mode], remaining) =
            prefix.split_first_chunk::<ENUM_FIELDS_BYTES>()?
        else {
            return None;
        };
        let protocol = protocol_from_proto(&EnumValue::from(i32::from(*protocol))).ok()?;
        let response_mode =
            response_mode_from_proto(&EnumValue::from(i32::from(*response_mode))).ok()?;
        let (nonce, remaining) = digest_field(remaining, NONCE_TAG)?;
        let (audience, remaining) = digest_field(remaining, AUDIENCE_TAG)?;
        let (transaction, remaining) = digest_field(remaining, TRANSACTION_TAG)?;
        let (claims, remaining) = digest_field(remaining, CLAIMS_TAG)?;
        let (policy, remaining) = digest_field(remaining, POLICY_TAG)?;
        let (transport, []) = digest_field(remaining, TRANSPORT_TAG)? else {
            return None;
        };
        Some(Self {
            protocol,
            response_mode,
            nonce: *nonce,
            audience_sha256: *audience,
            transaction_data_sha256: *transaction,
            requested_claims_sha256: *claims,
            verifier_policy_sha256: *policy,
            transport_context_sha256: *transport,
            issued_at_unix,
            expires_at_unix,
        })
    }
}

pub(super) fn timestamps(bytes: &[u8]) -> Option<(u64, u64)> {
    let (issued, remaining) = optional_timestamp(bytes, ISSUED_AT_TAG)?;
    let (expires, []) = optional_timestamp(remaining, EXPIRES_AT_TAG)? else {
        return None;
    };
    Some((issued, expires))
}

pub(super) fn optional_timestamp(bytes: &[u8], tag: u8) -> Option<(u64, &[u8])> {
    let Some((field, value_bytes)) = bytes.split_first() else {
        return Some((0, bytes));
    };
    if *field != tag {
        return Some((0, bytes));
    }
    let mut remaining = value_bytes;
    let value = decode_varint(&mut remaining).ok()?;
    // Proto3 omits a zero scalar. Every present timestamp uses a minimal
    // varint and leaves the rest of the original input available for parsing.
    let consumed = value_bytes.len().checked_sub(remaining.len())?;
    if value == 0 || consumed != varint_len(value) {
        return None;
    }
    Some((value, remaining))
}
