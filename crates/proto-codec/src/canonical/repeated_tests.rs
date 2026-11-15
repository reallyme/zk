// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{
    encoding::{encode_varint, varint_len},
    Message, MessageField,
};
use reallyme_zk_api::{
    claim_bundle::ZkClaimProofBundleStage, common_root::COMMON_CREDENTIAL_ROOT_V1_PROOF_COUNT,
    errors::ZkErrorReason, proofs::MAX_PROOF_BYTES,
};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;

use super::{decode_generated_bounded, parse, EXACT_MESSAGE_RECURSION_LIMIT};

const COMPACT_VERSION: [u8; 2] = [0x10, 1];
const COMPACT_REPEATED_TAG: u8 = 0x1a;
const COMMON_ROOT_MODE: [u8; 2] = [0x08, 1];
const COMMON_ROOT_REPEATED_TAG: u8 = 0x2a;

#[test]
fn compact_and_status_qualified_wire_admission_preserve_each_repeated_proof() {
    let mut claim = pb::ZkClaimProofBundle {
        format_version: u32::from(COMPACT_VERSION[1]),
        ..Default::default()
    };
    for &stage in ZkClaimProofBundleStage::ALL {
        let mut proof = pb::ZkProofPackage::default();
        let stage = crate::release::production_stage_to_proto(stage);
        proof.proof = synthetic_proof(buffa::EnumValue::from(stage).to_i32());
        claim.stages.push(pb::ZkClaimProofBundleStageProofPackage {
            stage: stage.into(),
            proof: MessageField::some(proof),
            ..Default::default()
        });
    }
    let repeated_size = claim.stages[0].encoded_len();
    let canonical_claim = claim.encode_to_vec();
    let alias_claim = interleave_scalar(
        &canonical_claim,
        COMPACT_VERSION,
        COMPACT_REPEATED_TAG,
        repeated_size,
    );
    assert_canonical_and_alias(&claim, &canonical_claim, &alias_claim);

    let mut status = pb::ZkCredentialStatusProofPackage::default();
    status.proof = synthetic_proof(31);
    let envelope = pb::ZkStatusQualifiedClaimProofBundle {
        claim_proof_bundle: MessageField::some(claim),
        issuer_credential_status: MessageField::some(status),
        __buffa_unknown_fields: Default::default(),
    };
    let canonical_envelope = envelope.encode_to_vec();
    let alias_envelope = replace_claim_bytes(&canonical_envelope, &canonical_claim, &alias_claim);
    assert_canonical_and_alias(&envelope, &canonical_envelope, &alias_envelope);
}

#[test]
fn common_root_wire_admission_preserves_each_of_the_nine_repeated_proofs() {
    let mut presentation = pb::ZkCommonCredentialRootPresentation {
        persona_mode: i32::from(COMMON_ROOT_MODE[1]).into(),
        ..Default::default()
    };
    let slots = reallyme_zk_api::common_root::ZkCommonCredentialRootProofSlot::ALL;
    assert_eq!(slots.len(), COMMON_CREDENTIAL_ROOT_V1_PROOF_COUNT);
    for &slot in slots {
        let mut proof = pb::ZkCommonCredentialRootRawProofPackage::default();
        proof.slot =
            crate::common_credential_root::common_credential_root_slot_to_proto(slot).into();
        proof.proof = synthetic_proof(proof.slot.to_i32());
        presentation.proofs.push(proof);
    }
    let repeated_size = presentation.proofs[0].encoded_len();
    let canonical = presentation.encode_to_vec();
    let alias = interleave_scalar(
        &canonical,
        COMMON_ROOT_MODE,
        COMMON_ROOT_REPEATED_TAG,
        repeated_size,
    );
    assert_canonical_and_alias(&presentation, &canonical, &alias);
}

#[allow(
    clippy::expect_used,
    reason = "The synthetic role marker must fit in one byte"
)]
fn synthetic_proof(role: i32) -> Vec<u8> {
    vec![u8::try_from(role).expect("positive test ordinal"); MAX_PROOF_BYTES]
}

#[allow(clippy::expect_used, reason = "Fixture bounds are test assertions")]
fn interleave_scalar(canonical: &[u8], scalar: [u8; 2], tag: u8, first_length: u32) -> Vec<u8> {
    let payload = usize::try_from(first_length).expect("bounded fixture payload");
    let body_end = scalar
        .len()
        .checked_add(1)
        .and_then(|size| size.checked_add(varint_len(u64::from(first_length))))
        .and_then(|size| size.checked_add(payload))
        .expect("first repeated field fits in the fixture");
    assert_eq!(&canonical[..scalar.len()], &scalar);
    assert_eq!(canonical[scalar.len()], tag);
    let mut alias = Vec::with_capacity(canonical.len());
    alias.extend_from_slice(&canonical[scalar.len()..body_end]);
    alias.extend_from_slice(&scalar);
    alias.extend_from_slice(&canonical[body_end..]);
    alias
}

#[allow(clippy::expect_used, reason = "Fixture bounds are test assertions")]
fn replace_claim_bytes(canonical: &[u8], claim: &[u8], alias: &[u8]) -> Vec<u8> {
    // Status-qualified field 1 contains the complete compact bundle.
    assert_eq!(claim.len(), alias.len());
    let mut alternate = vec![0x0a];
    encode_varint(
        u64::try_from(claim.len()).expect("bounded compact envelope"),
        &mut alternate,
    );
    let start = alternate.len();
    let end = start.checked_add(claim.len()).expect("bounded compact end");
    assert_eq!(&canonical[..start], &alternate);
    assert_eq!(&canonical[start..end], claim);
    alternate.extend_from_slice(alias);
    alternate.extend_from_slice(&canonical[end..]);
    alternate
}

#[allow(
    clippy::expect_used,
    reason = "Successful fixture decodes are test assertions"
)]
fn assert_canonical_and_alias<M: Message>(owner: &M, canonical: &[u8], alias: &[u8]) {
    let maximum = canonical.len();
    assert_eq!(alias.len(), maximum);
    assert!(alias != canonical);
    let decoded = decode_generated_bounded::<M>(canonical, maximum, EXACT_MESSAGE_RECURSION_LIMIT)
        .expect("canonical repeated fields decode");
    assert!(&decoded == owner);
    let normalized = parse::<M>(alias, maximum, EXACT_MESSAGE_RECURSION_LIMIT)
        .expect("the generated parser can normalize the equal-size alias");
    assert!(&normalized == owner);
    let result = decode_generated_bounded::<M>(alias, maximum, EXACT_MESSAGE_RECURSION_LIMIT);
    assert_eq!(
        result.err().map(|error| error.reason()),
        Some(ZkErrorReason::MalformedProtobuf)
    );
}
