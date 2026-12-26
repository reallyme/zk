// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{
    encoding::{encode_varint, Tag, WireType},
    Message,
};
use reallyme_zk_api::errors::ZkErrorReason;
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;

use super::{
    decode_generated_bounded, decode_generated_bounded_with_element_memory_limit, parse,
    parse_with_element_memory_limit, EXACT_MESSAGE_RECURSION_LIMIT,
};

const FIRST_DIGEST: [u8; 32] = [0x2c; 32];
const SECOND_DIGEST: [u8; 32] = [0xb1; 32];
const DIGEST_BYTES_FIELD: u32 = 1;
const CIRCUIT_REF_FIELD: u32 = 3;
const CIRCUIT_NAME_FIELD: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Identity {
    Manifest,
    ArtifactSet,
}

impl Identity {
    // Wire lengths and heap charges are independent. Each distinct boxed
    // child costs its in-memory size, even when its wire payload is empty.
    fn child_bytes(self) -> usize {
        match self {
            Self::Manifest => core::mem::size_of::<pb::ZkArtifactManifestDigest>(),
            Self::ArtifactSet => core::mem::size_of::<pb::ZkArtifactSetIdentity>(),
        }
    }
}

fn decode_identity<M: Message>(wire: &[u8], heap: usize) -> Result<M, ZkErrorReason> {
    decode_generated_bounded_with_element_memory_limit(
        wire,
        wire.len(),
        EXACT_MESSAGE_RECURSION_LIMIT,
        heap,
    )
    .map_err(|error| error.reason())
}

#[test]
fn compact_identity_arms_merge_only_their_own_child() {
    use pb::zk_proof_package::ArtifactIdentity;

    check_identity_arms::<pb::ZkProofPackage>(8, 9, |package| {
        package
            .artifact_identity
            .as_ref()
            .map(|identity| match identity {
                ArtifactIdentity::ArtifactManifestSha256(digest) => {
                    (Identity::Manifest, digest.value.as_slice())
                }
                ArtifactIdentity::ArtifactSetIdentitySha256(digest) => {
                    (Identity::ArtifactSet, digest.value.as_slice())
                }
            })
    });
}

#[test]
fn raw_identity_arms_merge_only_their_own_child() {
    use pb::zk_common_credential_root_raw_proof_package::ArtifactIdentity;

    check_identity_arms::<pb::ZkCommonCredentialRootRawProofPackage>(8, 7, |package| {
        package
            .artifact_identity
            .as_ref()
            .map(|identity| match identity {
                ArtifactIdentity::ArtifactManifestSha256(digest) => {
                    (Identity::Manifest, digest.value.as_slice())
                }
                ArtifactIdentity::ArtifactSetIdentitySha256(digest) => {
                    (Identity::ArtifactSet, digest.value.as_slice())
                }
            })
    });
}

#[allow(
    clippy::expect_used,
    reason = "Successful fixture decodes are test assertions"
)]
fn check_identity_arms<M: Message>(
    manifest: u32,
    artifact_set: u32,
    identity: impl Fn(&M) -> Option<(Identity, &[u8])>,
) {
    let manifest = (manifest, Identity::Manifest);
    let artifact_set = (artifact_set, Identity::ArtifactSet);
    let mut first_payload = Vec::new();
    let mut second_payload = Vec::new();
    put_frame(&mut first_payload, DIGEST_BYTES_FIELD, &FIRST_DIGEST);
    put_frame(&mut second_payload, DIGEST_BYTES_FIELD, &SECOND_DIGEST);

    for ((first_field, first_kind), (other_field, other_kind)) in
        [(manifest, artifact_set), (artifact_set, manifest)]
    {
        let mut original = Vec::new();
        put_frame(&mut original, first_field, &first_payload);
        let first_heap = first_kind.child_bytes();
        let below = first_heap.checked_sub(1).expect("nonempty identity owner");
        assert_eq!(
            decode_identity::<M>(&original, below).err(),
            Some(ZkErrorReason::MalformedProtobuf)
        );
        let canonical = decode_identity::<M>(&original, first_heap)
            .expect("one identity is canonical at its exact allocation limit");
        assert_eq!(
            identity(&canonical),
            Some((first_kind, FIRST_DIGEST.as_slice()))
        );

        // Missing bytes in a same-arm child preserve the old value. An
        // empty child in a different arm starts from a fresh identity.
        for (field, payload, expected) in [
            (first_field, &[][..], (first_kind, FIRST_DIGEST.as_slice())),
            (
                first_field,
                second_payload.as_slice(),
                (first_kind, SECOND_DIGEST.as_slice()),
            ),
            (other_field, &[][..], (other_kind, &[][..])),
            (
                other_field,
                second_payload.as_slice(),
                (other_kind, SECOND_DIGEST.as_slice()),
            ),
        ] {
            let mut alias = original.clone();
            put_frame(&mut alias, field, payload);
            let heap = if field == first_field {
                first_heap
            } else {
                first_heap
                    .checked_add(other_kind.child_bytes())
                    .expect("two identity owners")
            };
            let parse_alias = |limit| {
                parse_with_element_memory_limit::<M>(
                    &alias,
                    alias.len(),
                    EXACT_MESSAGE_RECURSION_LIMIT,
                    limit,
                )
            };
            assert_eq!(
                parse_alias(heap.checked_sub(1).expect("nonempty identity owners"))
                    .err()
                    .map(|error| error.reason()),
                Some(ZkErrorReason::MalformedProtobuf)
            );
            let merged =
                parse_alias(heap).expect("the protobuf parser can normalize competing identities");
            assert_eq!(identity(&merged), Some(expected));
            // Ensure rejection is due to noncanonical wire bytes even with
            // sufficient allocation budget for both identities.
            assert_eq!(
                decode_identity::<M>(&alias, heap).err(),
                Some(ZkErrorReason::MalformedProtobuf)
            );
            assert_noncanonical::<M>(&alias);
        }
    }
}

#[test]
#[allow(
    clippy::expect_used,
    reason = "Successful fixture decodes are test assertions"
)]
fn compact_wire_admission_rejects_a_split_circuit_reference() {
    let mut wire = Vec::new();
    // Empty/default members are omitted. These two children can merge
    // into one exact reference even though their wire representation differs.
    put_frame(&mut wire, CIRCUIT_REF_FIELD, &[0x10, 1]);
    put_frame(&mut wire, CIRCUIT_REF_FIELD, &[0x18, 2, 0x20, 1]);
    let merged = parse::<pb::ZkProofPackage>(&wire, wire.len(), EXACT_MESSAGE_RECURSION_LIMIT)
        .expect("protobuf permits merging singular children");
    let reference = merged.circuit_ref.as_option().expect("merged reference");
    assert_eq!(
        (
            reference.family.to_i32(),
            reference.stage.to_i32(),
            reference.circuit_revision
        ),
        (1, 2, 1)
    );
    assert_noncanonical::<pb::ZkProofPackage>(&wire);
}

#[test]
fn compact_wire_admission_rejects_invalid_utf8_in_a_nested_proof_name() {
    let mut proof = Vec::new();
    // Invalid continuation after the first octet of a two-octet sequence.
    put_frame(&mut proof, CIRCUIT_NAME_FIELD, &[0xc2, 0x20]);
    let mut stage = Vec::new();
    put_frame(&mut stage, 3, &proof);
    assert_noncanonical::<pb::ZkClaimProofBundleStageProofPackage>(&stage);
}

#[test]
#[allow(
    clippy::expect_used,
    reason = "Successful fixture decodes are test assertions"
)]
fn compact_wire_admission_rejects_scalar_aliases_in_nested_circuit_metadata() {
    const HIGH_BITS_ALIAS: u64 = 0x1_0000_0001;
    // The circuit family is an enum/int32. The revision uses uint32.
    for (tag, family, revision) in [(0x10, 1, 0), (0x20, 0, 1)] {
        let mut reference = vec![tag];
        encode_varint(HIGH_BITS_ALIAS, &mut reference);
        let mut wire = Vec::new();
        put_frame(&mut wire, CIRCUIT_REF_FIELD, &reference);
        let parsed = parse::<pb::ZkProofPackage>(&wire, wire.len(), EXACT_MESSAGE_RECURSION_LIMIT)
            .expect("protobuf projects these aliases into a 32-bit word");
        let metadata = parsed
            .circuit_ref
            .as_option()
            .expect("decoded circuit reference");
        assert_eq!(
            (metadata.family.to_i32(), metadata.circuit_revision),
            (family, revision)
        );
        assert_noncanonical::<pb::ZkProofPackage>(&wire);
    }
}

fn assert_noncanonical<M: Message>(wire: &[u8]) {
    let result = decode_generated_bounded::<M>(wire, wire.len(), EXACT_MESSAGE_RECURSION_LIMIT);
    assert_eq!(
        result.err().map(|error| error.reason()),
        Some(ZkErrorReason::MalformedProtobuf)
    );
}

#[allow(clippy::expect_used, reason = "Fixture lengths are test assertions")]
fn put_frame(wire: &mut Vec<u8>, field: u32, payload: &[u8]) {
    Tag::new(field, WireType::LengthDelimited).encode(wire);
    encode_varint(u64::try_from(payload.len()).expect("bounded fixture"), wire);
    wire.extend_from_slice(payload);
}
