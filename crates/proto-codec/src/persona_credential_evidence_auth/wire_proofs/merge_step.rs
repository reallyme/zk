// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::cell::Cell;

use buffa::encoding::{encode_varint, Tag, WireType};
use buffa::{DecodeContext, ExtensionSet, Message};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1::{
    ZkPersonaCredentialEvidencePresentationAuthV1 as HolderWire,
    ZkPersonaCredentialEvidenceVerifierRequestV1 as RequestWire,
};

use super::super::{RECURSION_LIMIT, REQUEST_WIRE_LIMIT};

const DIGEST_BYTES: usize = 32;
const COPY_BYTES: usize = 1 + DIGEST_BYTES;

// Each request role has a concrete generated dispatch tag. Separate the
// allocation paths while keeping arbitrary contents in every populated field.
macro_rules! request_digest_merge_proof {
    ($proof:ident, $slot:literal) => {
        #[kani::proof]
        #[kani::unwind(9)]
        #[kani::stub(<RequestWire as core::ops::Drop>::drop, drop_request_wire)]
        fn $proof() {
            assert_request_digest_step::<$slot>();
        }
    };
}

request_digest_merge_proof!(request_digest_step_preserves_nonce, 0);
request_digest_merge_proof!(request_digest_step_preserves_audience, 1);
request_digest_merge_proof!(request_digest_step_preserves_transaction_data, 2);
request_digest_merge_proof!(request_digest_step_preserves_requested_claims, 3);
request_digest_merge_proof!(request_digest_step_preserves_verifier_policy, 4);
request_digest_merge_proof!(request_digest_step_preserves_transport_context, 5);

fn assert_request_digest_step<const SLOT: usize>() {
    let digests: [[u8; DIGEST_BYTES]; 6] = kani::any();
    let (protocol, mode, issued, expires): (i32, i32, u64, u64) = kani::any();
    let mut wire = RequestWire::default();
    wire.protocol = protocol.into();
    wire.response_mode = mode.into();
    wire.issued_at_unix = issued;
    wire.expires_at_unix = expires;
    populate_request_prefix(&mut wire, &digests, SLOT);
    let tag = Tag::new(3 + u32::try_from(SLOT).unwrap(), WireType::LengthDelimited);
    merge_current_slot(&mut wire, tag, &digests[SLOT]);
    assert_eq!(
        (wire.protocol.to_i32(), wire.response_mode.to_i32()),
        (protocol, mode)
    );
    assert_eq!(
        (wire.issued_at_unix, wire.expires_at_unix),
        (issued, expires)
    );
    assert!(wire.unknown_fields().is_empty());
    assert_prefix(request_digests(&wire), &digests, SLOT);
    kani::cover!(protocol == 2 && mode == 7);
}

#[kani::proof]
#[kani::unwind(7)]
#[kani::stub(
    <HolderWire as core::ops::Drop>::drop,
    drop_holder_wire
)]
fn generated_holder_digest_step_preserves_the_parsed_prefix() {
    let slot = usize::from(kani::any::<u8>());
    let digests: [[u8; DIGEST_BYTES]; 3] = kani::any();
    kani::assume(slot < digests.len());
    let mode: i32 = kani::any();
    let mut wire = HolderWire::default();
    wire.mode_id = mode.into();
    wire.evidence_proof_set_sha256 = preceding_slot(&digests[0], 0, slot);
    wire.current_state_sha256 = preceding_slot(&digests[1], 1, slot);
    wire.verifier_request_sha256 = preceding_slot(&digests[2], 2, slot);
    let tag = Tag::new(2 + u32::try_from(slot).unwrap(), WireType::LengthDelimited);
    merge_current_slot(&mut wire, tag, &digests[slot]);
    assert_eq!(wire.mode_id.to_i32(), mode);
    assert!(wire.unknown_fields().is_empty());
    assert_prefix(
        [
            &wire.evidence_proof_set_sha256,
            &wire.current_state_sha256,
            &wire.verifier_request_sha256,
        ],
        &digests,
        slot,
    );
    kani::cover!(slot == 0);
    kani::cover!(slot == 2);
}

#[kani::proof]
#[kani::unwind(14)]
#[kani::stub(
    <RequestWire as core::ops::Drop>::drop,
    drop_request_wire
)]
fn generated_request_time_step_preserves_the_parsed_prefix() {
    const MAX_TIMESTAMP_BYTES: usize = 10;
    const MAX_TRAILING_FIELD_BYTES: usize = 1 + MAX_TIMESTAMP_BYTES;
    let digests: [[u8; DIGEST_BYTES]; 6] = kani::any();
    let (protocol, mode, issued, expires): (i32, i32, u64, u64) = kani::any();
    let mut wire = RequestWire::default();
    wire.protocol = protocol.into();
    wire.response_mode = mode.into();
    wire.issued_at_unix = issued;
    wire.expires_at_unix = expires;
    populate_request_prefix(&mut wire, &digests, digests.len());

    let issue_field: bool = kani::any();
    let timestamp: u64 = kani::any();
    let suffix: [u8; MAX_TRAILING_FIELD_BYTES] = kani::any();
    let suffix_len = usize::from(kani::any::<u8>());
    kani::assume(suffix_len <= suffix.len());
    let mut input = Vec::with_capacity(MAX_TIMESTAMP_BYTES + MAX_TRAILING_FIELD_BYTES);
    encode_varint(timestamp, &mut input);
    let width = input.len();
    input.extend_from_slice(&suffix[..suffix_len]);
    let tag = Tag::new(if issue_field { 9 } else { 10 }, WireType::Varint);
    merge_and_check_suffix(&mut wire, tag, &input, width);

    assert_eq!(
        (wire.protocol.to_i32(), wire.response_mode.to_i32()),
        (protocol, mode)
    );
    assert_eq!(
        (wire.issued_at_unix, wire.expires_at_unix),
        if issue_field {
            (timestamp, expires)
        } else {
            (issued, timestamp)
        }
    );
    assert!(wire.unknown_fields().is_empty());
    assert_prefix(request_digests(&wire), &digests, digests.len() - 1);
    kani::cover!(issue_field && timestamp == 0 && suffix_len == MAX_TRAILING_FIELD_BYTES);
    kani::cover!(!issue_field && timestamp == u64::MAX && suffix_len == 0);
}

fn request_digests(wire: &RequestWire) -> [&Vec<u8>; 6] {
    [
        &wire.nonce,
        &wire.audience_sha256,
        &wire.transaction_data_sha256,
        &wire.requested_claims_sha256,
        &wire.verifier_policy_sha256,
        &wire.transport_context_sha256,
    ]
}

fn populate_request_prefix(wire: &mut RequestWire, digests: &[[u8; DIGEST_BYTES]; 6], slot: usize) {
    wire.nonce = preceding_slot(&digests[0], 0, slot);
    wire.audience_sha256 = preceding_slot(&digests[1], 1, slot);
    wire.transaction_data_sha256 = preceding_slot(&digests[2], 2, slot);
    wire.requested_claims_sha256 = preceding_slot(&digests[3], 3, slot);
    wire.verifier_policy_sha256 = preceding_slot(&digests[4], 4, slot);
    wire.transport_context_sha256 = preceding_slot(&digests[5], 5, slot);
}

fn preceding_slot(digest: &[u8; DIGEST_BYTES], index: usize, slot: usize) -> Vec<u8> {
    if index < slot {
        digest.to_vec()
    } else {
        Vec::new()
    }
}

fn merge_current_slot(wire: &mut impl Message, tag: Tag, digest: &[u8; DIGEST_BYTES]) {
    let mut storage: [u8; REQUEST_WIRE_LIMIT] = kani::any();
    storage[0] = u8::try_from(DIGEST_BYTES).unwrap();
    storage[1..COPY_BYTES].copy_from_slice(digest);
    let length = usize::from(kani::any::<u16>());
    kani::assume((COPY_BYTES..=storage.len()).contains(&length));
    merge_and_check_suffix(wire, tag, &storage[..length], COPY_BYTES);
}

fn merge_and_check_suffix(wire: &mut impl Message, tag: Tag, original: &[u8], consumed: usize) {
    let mut input = original;
    let allowance = Cell::new(0);
    let memory = Cell::new(REQUEST_WIRE_LIMIT);
    let context = DecodeContext::new(RECURSION_LIMIT, &allowance).with_element_memory(&memory);
    wire.merge_field(tag, &mut input, context)
        .expect("the next canonical field is accepted");
    assert!(core::ptr::eq(input, &original[consumed..]));
}

fn assert_prefix<const N: usize>(
    owners: [&Vec<u8>; N],
    digests: &[[u8; DIGEST_BYTES]; N],
    through: usize,
) {
    for (index, owner) in owners.into_iter().enumerate() {
        assert_eq!(owner.len(), if index <= through { DIGEST_BYTES } else { 0 });
    }
    let (slot, byte) = kani::any::<(u8, u8)>();
    let (slot, byte) = (usize::from(slot), usize::from(byte));
    kani::assume(slot <= through && byte < DIGEST_BYTES);
    assert_eq!(owners[slot][byte], digests[slot][byte]);
}

#[allow(
    dead_code,
    reason = "Erasure after the merge assertions is outside their scope"
)]
fn drop_holder_wire(_: &mut HolderWire) {}

#[allow(
    dead_code,
    reason = "Erasure after the merge assertions is outside their scope"
)]
fn drop_request_wire(_: &mut RequestWire) {}
