// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{EnumValue, Message, MessageField};
use reallyme_zk_api::{
    circuits::{ZkCircuitFamily, ZkCredentialHashAlgorithm},
    errors::{ZkError, ZkErrorReason},
    proofs::{ABSENT_TRANSACTION_DATA_HASH, MAX_PROOF_BYTES},
};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;
use reallyme_zk_proto_codec::status_qualified::{
    decode_status_qualified_claim_proof_bundle, encode_status_qualified_claim_proof_bundle,
};

use zeroize::Zeroizing;

use super::claim_proof_bundle;

const FIELD_BYTES: usize = 32;
const FIELD_COUNT: usize = 292;

fn set_bytes(fields: &mut [u8], start: usize, value: &[u8]) {
    for (offset, byte) in value.iter().enumerate() {
        fields[(start + offset) * FIELD_BYTES + FIELD_BYTES - 1] = *byte;
    }
}

fn set_u64(fields: &mut [u8], field: usize, value: u64) {
    let start = field * FIELD_BYTES + FIELD_BYTES - 8;
    fields[start..start + 8].copy_from_slice(&value.to_be_bytes());
}

fn status_package() -> pb::ZkCredentialStatusProofPackage {
    let mut raw_fields = vec![0_u8; FIELD_COUNT * FIELD_BYTES];
    set_bytes(&mut raw_fields, 0, &[1; 32]);
    set_bytes(&mut raw_fields, 32, &[2; 32]);
    set_bytes(&mut raw_fields, 64, &ABSENT_TRANSACTION_DATA_HASH);
    set_bytes(&mut raw_fields, 96, &[3; 32]);
    set_bytes(&mut raw_fields, 128, &[4; 32]);
    set_u64(&mut raw_fields, 160, 42);
    set_bytes(&mut raw_fields, 161, &[12; 32]);
    set_bytes(&mut raw_fields, 193, &[13; 32]);
    set_u64(&mut raw_fields, 225, 256);
    set_bytes(&mut raw_fields, 226, &[14; 32]);
    set_bytes(&mut raw_fields, 258, &[15; 32]);
    set_bytes(&mut raw_fields, 290, &[1]);
    set_u64(&mut raw_fields, 291, 40);
    let circuit_ref = pb::ZkCircuitRef {
        credential_hash_algorithm: EnumValue::from(
            pb::ZkCredentialHashAlgorithm::ZK_CREDENTIAL_HASH_ALGORITHM_SHA256,
        ),
        family: EnumValue::from(pb::ZkCircuitFamily::ZK_CIRCUIT_FAMILY_COMMON_CREDENTIAL_ROOT_V1),
        stage: EnumValue::from(pb::ZkCircuitStage::ZK_CIRCUIT_STAGE_ISSUER_CREDENTIAL_STATUS),
        circuit_revision: 1,
        __buffa_unknown_fields: Default::default(),
    };
    pb::ZkCredentialStatusProofPackage {
        circuit_ref: MessageField::some(circuit_ref.clone()),
        proof_suite: EnumValue::from(
            pb::ZkProofSuite::ZK_PROOF_SUITE_BARRETENBERG_ULTRA_HONK_KECCAK_ZK_NO_IPA,
        ),
        artifact_set_identity_sha256: MessageField::some(pb::ZkArtifactSetIdentity { value: vec![7;32], __buffa_unknown_fields: Default::default() }),
        proof: vec![0x51],
        public_inputs: MessageField::some(pb::ZkCommonCredentialRootRawPublicInputs {
            persona_mode: EnumValue::from(
                pb::ZkCommonCredentialRootPersonaMode::ZK_COMMON_CREDENTIAL_ROOT_PERSONA_MODE_PRIVATE_PERSONA_V1,
            ),
            slot: EnumValue::from(
                pb::ZkCommonCredentialRootProofSlot::ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_ISSUER_CREDENTIAL_STATUS_0,
            ),
            circuit_ref: MessageField::some(circuit_ref),
            raw_fields,
            __buffa_unknown_fields: Default::default(),
        }),
        __buffa_unknown_fields: Default::default(),
    }
}

fn wire_message() -> Result<pb::ZkStatusQualifiedClaimProofBundle, ZkError> {
    Ok(pb::ZkStatusQualifiedClaimProofBundle {
        claim_proof_bundle: MessageField::some(claim_proof_bundle()?),
        issuer_credential_status: MessageField::some(status_package()),
        __buffa_unknown_fields: Default::default(),
    })
}

fn encode_untrusted(message: &pb::ZkStatusQualifiedClaimProofBundle) -> Result<Vec<u8>, ZkError> {
    let mut bytes = Vec::new();
    message
        .try_encode_bounded(2 * 1024 * 1024, &mut bytes)
        .map_err(|_| ZkError::new(ZkErrorReason::MessageTooLarge))?;
    Ok(bytes)
}

#[test]
fn status_qualified_protobuf_round_trips_canonically() -> Result<(), ZkError> {
    let wire = encode_untrusted(&wire_message()?)?;
    let bundle = decode_status_qualified_claim_proof_bundle(&wire)?;
    let encoded = encode_status_qualified_claim_proof_bundle(&bundle)?;
    assert_eq!(encoded.as_slice(), wire.as_slice());
    Ok(())
}

#[test]
fn status_qualified_protobuf_rejects_cross_credential_substitution() -> Result<(), ZkError> {
    let mut message = wire_message()?;
    let status = message.issuer_credential_status.get_or_insert_default();
    let raw = status.public_inputs.get_or_insert_default();
    set_bytes(&mut raw.raw_fields, 161, &[0x99]);
    let error = decode_status_qualified_claim_proof_bundle(&encode_untrusted(&message)?)
        .err()
        .ok_or(ZkError::new(ZkErrorReason::BackendFailure))?;
    assert_eq!(error.reason(), ZkErrorReason::BindingMismatch);
    Ok(())
}

#[test]
fn status_qualified_protobuf_requires_fifth_proof() -> Result<(), ZkError> {
    let mut message = wire_message()?;
    message.issuer_credential_status = MessageField::none();
    let error = decode_status_qualified_claim_proof_bundle(&encode_untrusted(&message)?)
        .err()
        .ok_or(ZkError::new(ZkErrorReason::BackendFailure))?;
    assert_eq!(error.reason(), ZkErrorReason::MissingStage);
    Ok(())
}

#[test]
fn status_qualified_preserves_all_five_payloads_in_both_lanes() -> Result<(), ZkError> {
    for (lane, wire_lane) in [
        (
            ZkCredentialHashAlgorithm::Sha256,
            pb::ZkCredentialHashAlgorithm::ZK_CREDENTIAL_HASH_ALGORITHM_SHA256,
        ),
        (
            ZkCredentialHashAlgorithm::Poseidon2,
            pb::ZkCredentialHashAlgorithm::ZK_CREDENTIAL_HASH_ALGORITHM_POSEIDON2,
        ),
    ] {
        for direct in [false, true] {
            let mut message = wire_message()?;
            let claim = message.claim_proof_bundle.get_or_insert_default();
            claim.credential_hash_algorithm = EnumValue::from(wire_lane);
            if direct {
                claim.bundle_kind = EnumValue::from(pb::ZkClaimProofBundleKind::ZK_CLAIM_PROOF_BUNDLE_KIND_CREDENTIAL_SUBJECT_CLAIM_V1);
            }
            for stage in &mut claim.stages {
                stage.bundle_kind = claim.bundle_kind;
                let package = stage.proof.get_or_insert_default();
                let reference = package.circuit_ref.get_or_insert_default();
                reference.credential_hash_algorithm = EnumValue::from(wire_lane);
                if direct {
                    reference.family = EnumValue::from(
                        pb::ZkCircuitFamily::ZK_CIRCUIT_FAMILY_CREDENTIAL_SUBJECT_CLAIM_V1,
                    );
                    package.circuit_id =
                        EnumValue::from(pb::ZkCircuitId::ZK_CIRCUIT_ID_CREDENTIAL_SUBJECT_CLAIM_V1);
                    package.circuit_id_string = "rm-zk-credential-subject-claim-v1".to_owned();
                }
                let marker = package
                    .proof
                    .first()
                    .copied()
                    .ok_or(ZkError::new(ZkErrorReason::EmptyInput))?;
                package.proof.resize(MAX_PROOF_BYTES, marker);
            }
            let status = message.issuer_credential_status.get_or_insert_default();
            status.proof.resize(MAX_PROOF_BYTES, 0x51);
            status
                .circuit_ref
                .get_or_insert_default()
                .credential_hash_algorithm = EnumValue::from(wire_lane);
            status
                .public_inputs
                .get_or_insert_default()
                .circuit_ref
                .get_or_insert_default()
                .credential_hash_algorithm = EnumValue::from(wire_lane);

            let bytes = Zeroizing::new(encode_untrusted(&message)?);
            let decoded = decode_status_qualified_claim_proof_bundle(&bytes)?;
            let status = message
                .issuer_credential_status
                .as_option()
                .ok_or(ZkError::new(ZkErrorReason::MissingStage))?;
            let status_inputs = status
                .public_inputs
                .as_option()
                .ok_or(ZkError::new(ZkErrorReason::EmptyInput))?;
            assert_eq!(
                decoded
                    .issuer_credential_status()
                    .public_inputs()
                    .as_bytes(),
                status_inputs.raw_fields
            );
            assert_eq!(
                decoded.issuer_credential_status().proof_bytes().as_bytes(),
                status.proof
            );
            assert_eq!(
                decoded
                    .issuer_credential_status()
                    .public_inputs()
                    .circuit_ref()
                    .credential_hash_algorithm,
                lane
            );
            let expected_family = if direct {
                ZkCircuitFamily::CredentialSubjectClaimV1
            } else {
                ZkCircuitFamily::PrivatePersonaClaimV1
            };
            let original = message
                .claim_proof_bundle
                .as_option()
                .ok_or(ZkError::new(ZkErrorReason::MissingStage))?;
            for (stage, wire) in decoded
                .claim_proof_bundle()
                .stage_proofs()
                .iter()
                .zip(&original.stages)
            {
                let wire = wire
                    .proof
                    .as_option()
                    .ok_or(ZkError::new(ZkErrorReason::MissingStage))?;
                let inputs = wire
                    .public_inputs
                    .as_option()
                    .ok_or(ZkError::new(ZkErrorReason::EmptyInput))?;
                assert_eq!(stage.proof().circuit_ref().family, expected_family);
                assert_eq!(stage.proof().circuit_ref().credential_hash_algorithm, lane);
                assert_eq!(stage.proof().proof_bytes(), wire.proof);
                assert_eq!(stage.proof().public_inputs().as_bytes(), inputs.encoded);
            }
            assert_eq!(
                encode_status_qualified_claim_proof_bundle(&decoded)?.as_slice(),
                bytes.as_slice()
            );
        }
    }
    Ok(())
}

#[test]
fn status_qualified_rejects_nested_source_aliases_and_duplicate_status_fields(
) -> Result<(), ZkError> {
    let mut mode = wire_message()?;
    mode.issuer_credential_status.get_or_insert_default().public_inputs.get_or_insert_default()
        .persona_mode = EnumValue::from(pb::ZkCommonCredentialRootPersonaMode::ZK_COMMON_CREDENTIAL_ROOT_PERSONA_MODE_PUBLIC_PERSONA_V1);
    let mut slot = wire_message()?;
    slot.issuer_credential_status.get_or_insert_default().public_inputs.get_or_insert_default()
        .slot = EnumValue::from(pb::ZkCommonCredentialRootProofSlot::ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_ISSUER_CREDENTIAL_STATUS_1);
    let mut lane = wire_message()?;
    lane.issuer_credential_status
        .get_or_insert_default()
        .public_inputs
        .get_or_insert_default()
        .circuit_ref
        .get_or_insert_default()
        .credential_hash_algorithm =
        EnumValue::from(pb::ZkCredentialHashAlgorithm::ZK_CREDENTIAL_HASH_ALGORITHM_POSEIDON2);
    for alias in [mode, slot, lane] {
        let bytes = Zeroizing::new(encode_untrusted(&alias)?);
        assert_eq!(
            decode_status_qualified_claim_proof_bundle(&bytes)
                .err()
                .map(|error| error.reason()),
            Some(ZkErrorReason::StageMismatch)
        );
    }

    let extra = pb::ZkStatusQualifiedClaimProofBundle {
        claim_proof_bundle: MessageField::none(),
        issuer_credential_status: MessageField::some(status_package()),
        __buffa_unknown_fields: Default::default(),
    };
    let mut duplicate = Zeroizing::new(encode_untrusted(&wire_message()?)?);
    duplicate.extend_from_slice(&Zeroizing::new(encode_untrusted(&extra)?));
    assert_eq!(
        decode_status_qualified_claim_proof_bundle(&duplicate)
            .err()
            .map(|error| error.reason()),
        Some(ZkErrorReason::MalformedProtobuf)
    );
    Ok(())
}

#[path = "status_qualified_tests/verify_operation.rs"]
mod verify_operation;
