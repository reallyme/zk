// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::cell::Cell;
use core::sync::atomic::{AtomicBool, Ordering::Relaxed};

use buffa::bytes::Buf;
use buffa::encoding::{encode_varint, Tag};
use buffa::{DecodeContext, DecodeError, ExtensionSet, Message};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1::{
    ZkPersonaCredentialEvidencePresentationAuthV1 as HolderWire,
    ZkPersonaCredentialEvidenceVerifierRequestV1 as RequestWire,
};

use super::super::{AUTH_WIRE_LIMIT, RECURSION_LIMIT, REQUEST_WIRE_LIMIT};
use super::composition::decode_one_byte_tag;

const DIGEST_BYTES: usize = 32;
const DIGEST_HEADER_BYTES: usize = 2;
const DIGEST_FIELD_BYTES: usize = DIGEST_HEADER_BYTES + DIGEST_BYTES;
const HOLDER_DIGEST_TAGS: [u8; 3] = [0x12, 0x1a, 0x22];
const REQUEST_DIGEST_TAGS: [u8; 6] = [0x1a, 0x22, 0x2a, 0x32, 0x3a, 0x42];

// Each request role has a concrete generated dispatch tag. Separate the
// allocation paths while keeping arbitrary contents in every populated field.
macro_rules! request_digest_merge_proof {
    ($proof:ident, $slot:literal) => {
        #[kani::proof]
        #[kani::unwind(3)]
        #[kani::stub(zeroize::optimization_barrier, super::model_zeroize_barrier)]
        #[kani::stub(Tag::decode, decode_one_merge_tag)]
        #[kani::stub(<RequestWire as core::ops::Drop>::drop, drop_request_wire)]
        fn $proof() {
            assert_request_digest_step::<$slot>();
        }
    };
}

request_digest_merge_proof!(request_digest_loop_step_preserves_nonce, 0);
request_digest_merge_proof!(request_digest_loop_step_preserves_audience, 1);
request_digest_merge_proof!(request_digest_loop_step_preserves_transaction_data, 2);
request_digest_merge_proof!(request_digest_loop_step_preserves_requested_claims, 3);
request_digest_merge_proof!(request_digest_loop_step_preserves_verifier_policy, 4);
request_digest_merge_proof!(request_digest_loop_step_preserves_transport_context, 5);

fn assert_request_digest_step<const SLOT: usize>() {
    let digests = symbolic_request_digests();
    let (protocol, mode, issued, expires): (i32, i32, u64, u64) = kani::any();
    let mut wire = RequestWire::default();
    wire.protocol = protocol.into();
    wire.response_mode = mode.into();
    wire.issued_at_unix = issued;
    wire.expires_at_unix = expires;
    populate_request_prefix(&mut wire, &digests, SLOT);
    merge_current_slot::<REQUEST_WIRE_LIMIT>(&mut wire, REQUEST_DIGEST_TAGS[SLOT], &digests[SLOT]);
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
#[kani::unwind(3)]
#[kani::stub(Tag::decode, decode_one_merge_tag)]
#[kani::stub(
    <HolderWire as core::ops::Drop>::drop,
    drop_holder_wire
)]
#[kani::stub(zeroize::optimization_barrier, super::model_zeroize_barrier)]
fn generated_holder_digest_loop_step_preserves_the_parsed_prefix() {
    let slot = usize::from(kani::any::<u8>());
    let digests = [kani::any(), kani::any(), kani::any()];
    kani::assume(slot < digests.len());
    let mode: i32 = kani::any();
    let mut wire = HolderWire::default();
    wire.mode_id = mode.into();
    wire.evidence_proof_set_sha256 = preceding_slot(&digests[0], 0, slot);
    wire.current_state_sha256 = preceding_slot(&digests[1], 1, slot);
    wire.verifier_request_sha256 = preceding_slot(&digests[2], 2, slot);
    merge_current_slot::<AUTH_WIRE_LIMIT>(&mut wire, HOLDER_DIGEST_TAGS[slot], &digests[slot]);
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
#[kani::stub(Tag::decode, decode_one_merge_tag)]
#[kani::stub(
    <RequestWire as core::ops::Drop>::drop,
    drop_request_wire
)]
fn request_issuance_loop_step_preserves_the_parsed_prefix() {
    assert_request_time_step::<true>();
}

#[kani::proof]
#[kani::unwind(14)]
#[kani::stub(Tag::decode, decode_one_merge_tag)]
#[kani::stub(<RequestWire as core::ops::Drop>::drop, drop_request_wire)]
fn request_expiry_loop_step_preserves_the_parsed_prefix() {
    assert_request_time_step::<false>();
}

fn assert_request_time_step<const ISSUE: bool>() {
    const MAX_TIMESTAMP_BYTES: usize = 10;
    const MAX_TIMESTAMP_FIELD_BYTES: usize = 1 + MAX_TIMESTAMP_BYTES;
    let digests = symbolic_request_digests();
    let (protocol, mode, issued, expires): (i32, i32, u64, u64) = kani::any();
    let mut wire = RequestWire::default();
    wire.protocol = protocol.into();
    wire.response_mode = mode.into();
    wire.issued_at_unix = issued;
    wire.expires_at_unix = expires;
    populate_request_prefix(&mut wire, &digests, digests.len());

    let timestamp: u64 = kani::any();
    // The writer changes only the tag and varint prefix. The untouched
    // symbolic bytes represent any suffix the merge step must leave unread.
    let mut input: [u8; 2 * MAX_TIMESTAMP_FIELD_BYTES] = kani::any();
    input[0] = if ISSUE { 0x48 } else { 0x50 };
    let mut output = &mut input[1..MAX_TIMESTAMP_FIELD_BYTES];
    encode_varint(timestamp, &mut output);
    let width = MAX_TIMESTAMP_FIELD_BYTES
        .checked_sub(output.len())
        .expect("the writer only consumes output space");
    let suffix_len = usize::from(kani::any::<u8>());
    kani::assume(suffix_len <= MAX_TIMESTAMP_FIELD_BYTES);
    let length = width
        .checked_add(suffix_len)
        .expect("the prefix and suffix each fit a timestamp field");
    merge_and_check_suffix(&mut wire, &input[..length], width, REQUEST_WIRE_LIMIT);

    assert_eq!(
        (wire.protocol.to_i32(), wire.response_mode.to_i32()),
        (protocol, mode)
    );
    assert_eq!(
        (wire.issued_at_unix, wire.expires_at_unix),
        if ISSUE {
            (timestamp, expires)
        } else {
            (issued, timestamp)
        }
    );
    assert!(wire.unknown_fields().is_empty());
    assert_prefix(request_digests(&wire), &digests, digests.len() - 1);
    kani::cover!(timestamp == 0 && suffix_len == MAX_TIMESTAMP_FIELD_BYTES);
    kani::cover!(timestamp == u64::MAX && suffix_len == 0);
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

fn symbolic_request_digests() -> [[u8; DIGEST_BYTES]; 6] {
    // Generate each digest independently. The field operation then
    // determines the unwind bound.
    [
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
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

fn merge_current_slot<const LIMIT: usize>(
    wire: &mut impl Message,
    tag: u8,
    digest: &[u8; DIGEST_BYTES],
) {
    let mut storage: [u8; LIMIT] = kani::any();
    storage[..DIGEST_HEADER_BYTES].copy_from_slice(&[tag, u8::try_from(DIGEST_BYTES).unwrap()]);
    storage[DIGEST_HEADER_BYTES..DIGEST_FIELD_BYTES].copy_from_slice(digest);
    let length = usize::from(kani::any::<u16>());
    kani::assume((DIGEST_FIELD_BYTES..=storage.len()).contains(&length));
    merge_and_check_suffix(wire, &storage[..length], DIGEST_FIELD_BYTES, LIMIT);
}

static TAG_READ: AtomicBool = AtomicBool::new(false);

pub(super) fn merge_and_check_suffix(
    wire: &mut impl Message,
    original: &[u8],
    consumed: usize,
    memory_limit: usize,
) {
    let mut input = original;
    let allowance = Cell::new(0);
    let memory = Cell::new(memory_limit);
    let context = DecodeContext::new(RECURSION_LIMIT, &allowance).with_element_memory(&memory);
    let suffix = &original[consumed..];
    TAG_READ.store(false, Relaxed);
    // The shared parser calls this loop with a zero limit. Stop it at
    // the next field boundary to check one iteration on the actual owner.
    wire.merge_to_limit(&mut input, context, suffix.len())
        .expect("the next canonical field is accepted");
    assert!(TAG_READ.load(Relaxed));
    assert!(core::ptr::eq(input, suffix));
    assert_eq!(allowance.get(), 0);
    assert_eq!(memory.get(), memory_limit);
}

#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
pub(super) fn decode_one_merge_tag(source: &mut impl Buf) -> Result<Tag, DecodeError> {
    // Decode the actual input byte using the independently verified tag
    // contract. An attempt to read the next field fails the proof.
    assert!(!TAG_READ.swap(true, Relaxed));
    decode_one_byte_tag(source)
}

fn assert_prefix<const N: usize>(
    owners: [&Vec<u8>; N],
    digests: &[[u8; DIGEST_BYTES]; N],
    through: usize,
) {
    let (slot, byte) = kani::any::<(u8, u8)>();
    let (slot, byte) = (usize::from(slot), usize::from(byte));
    kani::assume(slot < N && byte < DIGEST_BYTES);
    if slot <= through {
        assert_eq!(owners[slot].len(), DIGEST_BYTES);
        assert_eq!(owners[slot][byte], digests[slot][byte]);
    } else {
        assert!(owners[slot].is_empty());
    }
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
