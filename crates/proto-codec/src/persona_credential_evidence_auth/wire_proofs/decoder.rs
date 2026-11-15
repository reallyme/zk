// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::cell::Cell;

use buffa::encoding::{encode_varint, Tag, WireType};
use buffa::{DecodeContext, Message};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;

const SENTINEL: u8 = 0xa5;

#[kani::proof]
#[kani::unwind(38)]
fn request_field_decoder_preserves_every_canonical_digest() {
    let field: u8 = kani::any();
    kani::assume((3..=8).contains(&field));
    let digest: [u8; 32] = kani::any();
    let mut wire = pb::ZkPersonaCredentialEvidenceVerifierRequestV1::default();
    merge_digest(&mut wire, field, &digest);
    let fields = [
        wire.nonce.as_slice(),
        wire.audience_sha256.as_slice(),
        wire.transaction_data_sha256.as_slice(),
        wire.requested_claims_sha256.as_slice(),
        wire.verifier_policy_sha256.as_slice(),
        wire.transport_context_sha256.as_slice(),
    ];
    let selected = usize::from(field - 3);
    assert_eq!(fields[selected], &digest);
    for (index, bytes) in fields.into_iter().enumerate() {
        assert_eq!(bytes.len(), if index == selected { 32 } else { 0 });
    }
    kani::cover!(field == 3);
    kani::cover!(field == 8);
}

#[kani::proof]
#[kani::unwind(38)]
fn holder_field_decoder_preserves_every_canonical_digest() {
    let field: u8 = kani::any();
    kani::assume((2..=4).contains(&field));
    let digest: [u8; 32] = kani::any();
    let mut wire = pb::ZkPersonaCredentialEvidencePresentationAuthV1::default();
    merge_digest(&mut wire, field, &digest);
    let fields = [
        wire.evidence_proof_set_sha256.as_slice(),
        wire.current_state_sha256.as_slice(),
        wire.verifier_request_sha256.as_slice(),
    ];
    let selected = usize::from(field - 2);
    assert_eq!(fields[selected], &digest);
    for (index, bytes) in fields.into_iter().enumerate() {
        assert_eq!(bytes.len(), if index == selected { 32 } else { 0 });
    }
    kani::cover!(field == 2);
    kani::cover!(field == 4);
}

#[kani::proof]
#[kani::unwind(13)]
fn request_field_decoder_assigns_each_timestamp_in_the_full_u64_range() {
    let issued: bool = kani::any();
    let timestamp: u64 = kani::any();
    let mut wire = pb::ZkPersonaCredentialEvidenceVerifierRequestV1::default();
    // Distinct prior values check that a merge changes just the selected word.
    wire.issued_at_unix = 200;
    wire.expires_at_unix = 300;
    let mut bytes = Vec::with_capacity(11);
    encode_varint(timestamp, &mut bytes);
    bytes.push(SENTINEL);
    let tag = Tag::new(if issued { 9 } else { 10 }, WireType::Varint);
    merge_field(&mut wire, tag, &bytes);
    assert_eq!(
        (wire.issued_at_unix, wire.expires_at_unix),
        if issued {
            (timestamp, 300)
        } else {
            (200, timestamp)
        }
    );
    kani::cover!(issued && timestamp == 0);
    kani::cover!(!issued && timestamp == u64::MAX);
}

#[kani::proof]
#[kani::unwind(6)]
fn generated_field_decoders_preserve_the_single_byte_enum_numbers() {
    let id: u8 = kani::any();
    kani::assume(id < 128);
    let bytes = [id, SENTINEL];
    let raw = i32::from(id);

    let (previous_protocol, previous_mode): (i32, i32) = kani::any();
    let mut request = pb::ZkPersonaCredentialEvidenceVerifierRequestV1::default();
    request.protocol = previous_protocol.into();
    request.response_mode = previous_mode.into();
    let protocol: bool = kani::any();
    merge_field(
        &mut request,
        Tag::new(if protocol { 1 } else { 2 }, WireType::Varint),
        &bytes,
    );
    assert_eq!(
        request.protocol.to_i32(),
        if protocol { raw } else { previous_protocol }
    );
    assert_eq!(
        request.response_mode.to_i32(),
        if protocol { previous_mode } else { raw }
    );

    let mut auth = pb::ZkPersonaCredentialEvidencePresentationAuthV1::default();
    merge_field(&mut auth, Tag::new(1, WireType::Varint), &bytes);
    assert_eq!(auth.mode_id.to_i32(), raw);
    kani::cover!(protocol && id == 2);
    kani::cover!(!protocol && id == 7);
    kani::cover!(id == 127);
}

#[kani::proof]
#[kani::unwind(3)]
fn canonical_scalar_and_digest_tag_bytes_select_the_expected_field() {
    let number: u8 = kani::any();
    kani::assume((1..=10).contains(&number));
    let is_digest: bool = kani::any();
    let wire_type = if is_digest {
        WireType::LengthDelimited
    } else {
        WireType::Varint
    };
    let bytes = [(number << 3) | if is_digest { 2 } else { 0 }, SENTINEL];
    let mut remaining = bytes.as_slice();
    let tag = Tag::decode(&mut remaining).expect("single-byte tag decodes");
    assert_eq!(tag.field_number(), u32::from(number));
    assert_eq!(tag.wire_type(), wire_type);
    assert_eq!(remaining, &[SENTINEL]);
}

fn merge_digest(wire: &mut impl Message, field: u8, digest: &[u8; 32]) {
    let mut value = [0; 34];
    value[0] = 32;
    value[1..33].copy_from_slice(digest);
    value[33] = SENTINEL;
    merge_field(
        wire,
        Tag::new(u32::from(field), WireType::LengthDelimited),
        &value,
    );
}

fn merge_field(wire: &mut impl Message, tag: Tag, mut bytes: &[u8]) {
    let unknown = Cell::new(0);
    let allocation = Cell::new(256);
    let context = DecodeContext::new(4, &unknown).with_element_memory(&allocation);
    wire.merge_field(tag, &mut bytes, context)
        .expect("generated field decoder accepts the input");
    assert_eq!(bytes, &[SENTINEL]);
}
