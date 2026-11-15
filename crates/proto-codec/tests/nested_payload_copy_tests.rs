// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Check generated proof envelopes at nested public-input framing boundaries.

use core::cell::Cell;

use buffa::{
    encoding::{encode_varint, varint_len, Tag, WireType},
    DecodeContext, DecodeError, Message,
};
use reallyme_zk_api::{
    common_root::COMMON_CREDENTIAL_ROOT_V1_MAX_RAW_PUBLIC_INPUT_BYTES,
    proofs::MAX_PUBLIC_INPUT_BYTES,
};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;
use reallyme_zk_proto_codec::operation::MAX_ZK_PROTO_OPERATION_BYTES;

const ORIGINAL_PROOF: [u8; 3] = [0xa3, 0x09, 0x7d];
const REQUEST_SUFFIX: [u8; 3] = [0x12, 0x01, 0xc4];
const COMPACT_INPUT_BYTES_TAG: u8 = 0x0a;
const RAW_INPUT_BYTES_TAG: u8 = 0x22;

#[test]
fn compact_proof_decodes_nested_inputs_within_the_declared_frame() {
    assert_nested_field::<pb::ZkProofPackage>(
        6,
        COMPACT_INPUT_BYTES_TAG,
        MAX_PUBLIC_INPUT_BYTES,
        |wire| wire.proof = ORIGINAL_PROOF.to_vec(),
        |wire| {
            (
                &wire.proof,
                wire.public_inputs
                    .as_option()
                    .map(|input| input.encoded.as_slice()),
            )
        },
    );
}

#[test]
fn common_root_proof_decodes_nested_inputs_within_the_declared_frame() {
    assert_nested_field::<pb::ZkCommonCredentialRootRawProofPackage>(
        5,
        RAW_INPUT_BYTES_TAG,
        COMMON_CREDENTIAL_ROOT_V1_MAX_RAW_PUBLIC_INPUT_BYTES,
        |wire| wire.proof = ORIGINAL_PROOF.to_vec(),
        |wire| {
            (
                &wire.proof,
                wire.public_inputs
                    .as_option()
                    .map(|input| input.raw_fields.as_slice()),
            )
        },
    );
}

#[test]
fn issuer_status_proof_decodes_nested_inputs_within_the_declared_frame() {
    assert_nested_field::<pb::ZkCredentialStatusProofPackage>(
        5,
        RAW_INPUT_BYTES_TAG,
        COMMON_CREDENTIAL_ROOT_V1_MAX_RAW_PUBLIC_INPUT_BYTES,
        |wire| wire.proof = ORIGINAL_PROOF.to_vec(),
        |wire| {
            (
                &wire.proof,
                wire.public_inputs
                    .as_option()
                    .map(|input| input.raw_fields.as_slice()),
            )
        },
    );
}

#[allow(
    clippy::expect_used,
    reason = "Fixture construction and successful decoding are test assertions"
)]
fn assert_nested_field<M: Message>(
    field: u32,
    inner_tag: u8,
    maximum: usize,
    install_proof: impl Fn(&mut M),
    payloads: impl Fn(&M) -> (&[u8], Option<&[u8]>),
) {
    // 125/126 crosses the outer varint transition. 127/128 crosses
    // the inner transition while keeping the enclosing suffix present.
    for length in [0, 1, 125, 126, 127, 128, maximum] {
        let payload: Vec<u8> = (0..=u8::MAX).cycle().take(length).collect();
        let length_value = u64::try_from(length).expect("test length fits in protobuf");
        let header_length = varint_len(length_value)
            .checked_add(1)
            .expect("tag and length");
        let child_length = length_value
            .checked_add(u64::try_from(header_length).expect("test header fits in protobuf"))
            .expect("header and payload");
        for truncated in [false, true] {
            let mut bytes = Vec::new();
            let declared = child_length
                .checked_sub(u64::from(truncated))
                .expect("child has a field header");
            encode_varint(declared, &mut bytes);
            bytes.push(inner_tag);
            encode_varint(length_value, &mut bytes);
            bytes.extend_from_slice(&payload);
            let suffix = bytes.len();
            bytes.extend_from_slice(&REQUEST_SUFFIX);
            let mut input = bytes.as_slice();
            let unknown = Cell::new(0);
            let memory = Cell::new(MAX_ZK_PROTO_OPERATION_BYTES);
            let context = DecodeContext::new(16, &unknown).with_element_memory(&memory);
            let mut wire = M::default();
            install_proof(&mut wire);
            let result = wire.merge_field(
                Tag::new(field, WireType::LengthDelimited),
                &mut input,
                context,
            );
            if truncated {
                assert!(matches!(result, Err(DecodeError::UnexpectedEof)));
            } else {
                result.expect("valid nested payload");
                assert_eq!(
                    payloads(&wire),
                    (&ORIGINAL_PROOF[..], Some(payload.as_slice()))
                );
                assert!(core::ptr::eq(input, &bytes[suffix..]));
            }
        }
    }
}
