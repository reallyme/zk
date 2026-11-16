// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{Message, MessageField};
use reallyme_zk_api::{
    circuits::ZkCredentialHashAlgorithm as DomainHash,
    claim_bundle::ZkClaimProofBundleStage as DomainStage,
    errors::{ZkError, ZkErrorReason},
};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1::{
    self as pb,
    __buffa::oneof::{
        zk_provider_operation_response::Outcome,
        zk_provider_operation_result::Result as ProviderResult,
    },
};
use reallyme_zk_proto_codec::{
    operation::ZkProviderOperation,
    verification_vector::{decode_verification_vector_set, ExpectedVerificationOutcome},
};

use super::{circuit_ref, error_response, success_response, vector_set};

#[test]
fn wire_header_aliases_are_rejected_as_noncanonical() -> Result<(), ZkError> {
    let encoded = vector_set(
        pb::ZkVerificationVectorMutation::ZK_VERIFICATION_VECTOR_MUTATION_NONE,
        success_response(false),
        false,
    )?
    .encode_to_vec();
    let vectors = encoded
        .strip_prefix(&[0x08, 0x01])
        .ok_or(ZkError::new(ZkErrorReason::MalformedProtobuf))?;
    for header in [[0x08, 0x81, 0x00].as_slice(), &[0x08, 0x01, 0x08, 0x01]] {
        let input = [header, vectors].concat();
        assert_eq!(
            decode_verification_vector_set(&input)
                .err()
                .map(|error| error.reason()),
            Some(ZkErrorReason::MalformedProtobuf)
        );
    }
    Ok(())
}

#[test]
fn expected_stage_identity_must_match_the_base_operation() -> Result<(), ZkError> {
    let mut response = success_response(false);
    let Some(Outcome::Result(result)) = response.outcome.as_mut() else {
        return Err(ZkError::new(ZkErrorReason::MissingOperation));
    };
    let Some(ProviderResult::StageVerification(verification)) = result.result.as_mut() else {
        return Err(ZkError::new(ZkErrorReason::MissingOperation));
    };
    verification.circuit_ref =
        MessageField::some(circuit_ref(DomainHash::Sha256, DomainStage::Claim));
    let encoded = vector_set(
        pb::ZkVerificationVectorMutation::ZK_VERIFICATION_VECTOR_MUTATION_NONE,
        response,
        false,
    )?
    .encode_to_vec();
    let reason = decode_verification_vector_set(&encoded)
        .err()
        .map(|error| error.reason());

    assert_eq!(reason, Some(ZkErrorReason::StageMismatch));
    Ok(())
}

#[test]
fn mutation_expected_error_must_match_exactly() -> Result<(), ZkError> {
    let encoded = vector_set(
        pb::ZkVerificationVectorMutation::ZK_VERIFICATION_VECTOR_MUTATION_EMPTY_PROOF,
        error_response(ZkErrorReason::InvalidProof),
        false,
    )?
    .encode_to_vec();
    let reason = decode_verification_vector_set(&encoded)
        .err()
        .map(|error| error.reason());

    assert_eq!(reason, Some(ZkErrorReason::InvalidClaimProofBundle));
    Ok(())
}

#[test]
fn bundle_session_vector_preserves_current_and_historical_declarations() -> Result<(), ZkError> {
    let mutation =
        pb::ZkVerificationVectorMutation::ZK_VERIFICATION_VECTOR_MUTATION_WRONG_BUNDLE_SESSION_BINDING;
    for reason in [ZkErrorReason::InvalidProof, ZkErrorReason::BindingMismatch] {
        let encoded = vector_set(mutation, error_response(reason), true)?.encode_to_vec();
        let decoded = decode_verification_vector_set(&encoded)?;
        let vector = decoded
            .vectors()
            .first()
            .ok_or(ZkError::new(ZkErrorReason::InvalidClaimProofBundle))?;
        assert!(matches!(
            vector.expected_outcome(),
            ExpectedVerificationOutcome::Error(error) if error.reason() == reason
        ));
        assert!(matches!(
            vector.execute()?,
            ZkProviderOperation::VerifyClaimProofBundle { .. }
        ));
    }
    Ok(())
}
