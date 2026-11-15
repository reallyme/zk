// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::{cell::Cell, mem::ManuallyDrop};

use buffa::{
    bytes::Buf,
    encoding::{encode_varint, Tag, WireType},
    DecodeContext, Message,
};
use reallyme_zk_api::{
    common_root::COMMON_CREDENTIAL_ROOT_V1_MAX_RAW_PUBLIC_INPUT_BYTES,
    proofs::{MAX_PROOF_BYTES, MAX_PUBLIC_INPUT_BYTES},
};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;

use super::{arbitrary_payload, assert_payload, MAX_PREFIX_BYTES, MAX_ZK_PROTO_OPERATION_BYTES};

#[kani::proof]
#[kani::unwind(13)]
fn generated_compact_proof_field_copies_the_complete_original_payload() {
    assert_generated_payload_field::<pb::ZkProofPackage>(5, MAX_PROOF_BYTES, |owner| &owner.proof);
}

#[kani::proof]
#[kani::unwind(13)]
fn generated_common_root_proof_field_copies_the_complete_original_payload() {
    assert_generated_payload_field::<pb::ZkCommonCredentialRootRawProofPackage>(
        4,
        MAX_PROOF_BYTES,
        |owner| &owner.proof,
    );
}

#[kani::proof]
#[kani::unwind(13)]
fn generated_status_proof_field_copies_the_complete_original_payload() {
    assert_generated_payload_field::<pb::ZkCredentialStatusProofPackage>(
        4,
        MAX_PROOF_BYTES,
        |owner| &owner.proof,
    );
}

#[kani::proof]
#[kani::unwind(13)]
fn generated_compact_public_inputs_copy_the_complete_original_payload() {
    assert_generated_payload_field::<pb::ZkPublicInputs>(1, MAX_PUBLIC_INPUT_BYTES, |owner| {
        &owner.encoded
    });
}

#[kani::proof]
#[kani::unwind(13)]
fn generated_raw_public_inputs_copy_the_complete_original_payload() {
    assert_generated_payload_field::<pb::ZkCommonCredentialRootRawPublicInputs>(
        4,
        COMMON_CREDENTIAL_ROOT_V1_MAX_RAW_PUBLIC_INPUT_BYTES,
        |owner| &owner.raw_fields,
    );
}

fn assert_generated_payload_field<M: Message>(
    number: u32,
    maximum: usize,
    payload: impl FnOnce(&M) -> &[u8],
) {
    let (body, length) = arbitrary_payload(maximum);
    let mut prefix = Vec::with_capacity(MAX_PREFIX_BYTES);
    encode_varint(u64::try_from(length).expect("protobuf length"), &mut prefix);
    let mut input = prefix.as_slice().chain(body);
    // Generated-owner destruction has separate tests. This harness checks
    // parser ownership without unwinding an allocation-sized drop loop.
    let mut wire = ManuallyDrop::new(M::default());
    let unknown = Cell::new(0);
    let memory = Cell::new(MAX_ZK_PROTO_OPERATION_BYTES);
    let context = DecodeContext::new(crate::canonical::EXACT_MESSAGE_RECURSION_LIMIT, &unknown)
        .with_element_memory(&memory);

    wire.merge_field(
        Tag::new(number, WireType::LengthDelimited),
        &mut input,
        context,
    )
    .expect("a complete generated field");
    assert_eq!(unknown.get(), 0);
    assert!(input.first_ref().is_empty());
    assert!(core::ptr::eq(*input.last_ref(), &body[length..]));
    assert_payload(payload(&wire), body, length, maximum);
}
