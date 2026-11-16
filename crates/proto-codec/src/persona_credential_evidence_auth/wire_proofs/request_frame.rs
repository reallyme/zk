// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::super::{
    request_frame::{optional_timestamp, timestamps},
    REQUEST_WIRE_LIMIT,
};
use super::{
    decode_persona_credential_evidence_verifier_request, Protocol, Request, DIGEST_FIELD_BYTES,
    REQUEST_DIGESTS_START, REQUEST_INTERVAL_START, RESPONSE_MODES,
};

#[path = "request_frame/admission.rs"]
mod admission;

const TIMESTAMP_BYTES: usize = 22;
const MAX_VARINT_BYTES: usize = 10;

#[kani::proof]
#[kani::unwind(9)]
#[kani::stub(<Request as core::ops::Drop>::drop, super::drop_request_after_write)]
fn request_prefix_preserves_all_fields_in_schema_order() {
    let prefix: [u8; REQUEST_INTERVAL_START] = kani::any();
    let (issued, expires): (u64, u64) = kani::any();
    let protocol = prefix[1];
    let response = prefix[3];
    let mut expected = prefix[0] == 0x08
        && prefix[2] == 0x10
        && matches!(protocol, 1 | 2)
        && (1..=7).contains(&response);
    for (slot, tag) in [0x1a, 0x22, 0x2a, 0x32, 0x3a, 0x42].into_iter().enumerate() {
        let offset = REQUEST_DIGESTS_START + slot * DIGEST_FIELD_BYTES;
        expected &= prefix[offset] == tag && prefix[offset + 1] == 32;
    }
    let request = Request::from_canonical_prefix(&prefix, issued, expires);
    assert_eq!(request.is_some(), expected);
    if let Some(request) = request {
        assert_eq!(
            request.protocol,
            if protocol == 1 {
                Protocol::ReallyMeDirect
            } else {
                Protocol::OpenId4Vp
            }
        );
        assert_eq!(
            request.response_mode,
            RESPONSE_MODES[usize::from(response - 1)]
        );
        assert_eq!(
            (request.issued_at_unix, request.expires_at_unix),
            (issued, expires)
        );
        let slot = usize::from(kani::any::<u8>());
        let position = usize::from(kani::any::<u8>());
        kani::assume(slot < 6 && position < 32);
        let observed = [
            &request.nonce,
            &request.audience_sha256,
            &request.transaction_data_sha256,
            &request.requested_claims_sha256,
            &request.verifier_policy_sha256,
            &request.transport_context_sha256,
        ];
        let offset = REQUEST_DIGESTS_START + slot * DIGEST_FIELD_BYTES + 2;
        assert_eq!(observed[slot][position], prefix[offset + position]);
    }
    kani::cover!(expected && protocol == 1);
    kani::cover!(expected && protocol == 2 && response == 7);
    kani::cover!(!expected);
}

#[kani::proof]
#[kani::unwind(13)]
fn optional_request_timestamp_preserves_value_and_original_suffix() {
    let data: [u8; TIMESTAMP_BYTES] = kani::any();
    let length = usize::from(kani::any::<u8>());
    kani::assume(length <= data.len());
    let tag = if kani::any() { 0x48 } else { 0x50 };
    let input = &data[..length];
    let expected = reference_timestamp(input, tag);
    let actual = optional_timestamp(input, tag);

    assert_eq!(actual.is_some(), expected.is_some());
    if let (Some((actual_value, suffix)), Some((value, width))) = (actual, expected) {
        assert_eq!(actual_value, value);
        assert!(core::ptr::eq(suffix, &input[width..]));
    }
    kani::cover!(expected == Some((0, 0)) && length == 0);
    kani::cover!(expected == Some((u64::MAX, 11)) && length == 22);
    kani::cover!(expected.is_none() && input == [tag, 0]);
    kani::cover!(expected.is_none() && input == [tag, 0x81, 0]);
    kani::cover!(expected.is_none() && input == [tag, 0x80]);
}

#[kani::proof]
#[kani::unwind(13)]
#[kani::stub(super::super::request_frame::optional_timestamp, model_timestamp_field)]
fn request_timestamp_suffix_requires_canonical_order_and_exact_exhaustion() {
    let data: [u8; TIMESTAMP_BYTES] = kani::any();
    let length = usize::from(kani::any::<u8>());
    kani::assume(length <= data.len());
    let bytes = &data[..length];
    let expected = reference_timestamp(bytes, 0x48).and_then(|(issued, first_width)| {
        reference_timestamp(&bytes[first_width..], 0x50)
            .filter(|(_, second_width)| first_width + second_width == length)
            .map(|(expires, _)| (issued, expires))
    });
    let actual = timestamps(bytes);
    assert_eq!(actual, expected);
    kani::cover!(actual == Some((0, 0)));
    kani::cover!(actual == Some((0, 1)));
    kani::cover!(actual == Some((u64::MAX - 1, u64::MAX)) && length == TIMESTAMP_BYTES);
    kani::cover!(actual.is_none() && bytes == [0x50, 0x01, 0x48, 0x01]);
}

#[kani::proof]
#[kani::unwind(3)]
#[kani::stub(
    super::super::rejected_request_encoding,
    super::holder_frame::model_rejection_diagnostics
)]
fn request_decoder_rejects_lengths_outside_the_frame_bounds() {
    let data: [u8; REQUEST_WIRE_LIMIT + 1] = kani::any();
    let length = usize::from(kani::any::<u16>());
    kani::assume(length <= data.len() && !(208..=230).contains(&length));
    assert!(decode_persona_credential_evidence_verifier_request(&data[..length]).is_err());
    kani::cover!(length == 207);
    kani::cover!(length == 231);
    kani::cover!(length == REQUEST_WIRE_LIMIT + 1);
}

// The field proof checks this model for every available byte count in the
// production suffix, including its returned pointer into the original slice.
#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
fn model_timestamp_field(bytes: &[u8], tag: u8) -> Option<(u64, &[u8])> {
    reference_timestamp(bytes, tag).map(|(value, width)| (value, &bytes[width..]))
}

fn reference_timestamp(bytes: &[u8], tag: u8) -> Option<(u64, usize)> {
    let Some((first, rest)) = bytes.split_first() else {
        return Some((0, 0));
    };
    if *first != tag {
        return Some((0, 0));
    }
    // Decode the base-128 integer in a wider accumulator. The highest
    // emitted digit must be nonzero, including a one-byte explicit default.
    let mut value = 0_u128;
    for (position, octet) in rest.iter().copied().take(MAX_VARINT_BYTES).enumerate() {
        value += u128::from(octet & 0x7f) << (7 * position);
        if octet < 0x80 {
            if octet == 0 {
                return None;
            }
            return u64::try_from(value).ok().map(|word| (word, position + 2));
        }
    }
    None
}
