// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_artifacts::Digest32;
use reallyme_zk_proto_codec::exchange::validate_operation_exchange;

use super::{
    bundle_operation, decode_verification_vector_set, pb, success_response, vector_set, DomainHash,
    Message, Operation, Outcome, ProviderResult, ZkError, ZkErrorReason,
};

#[test]
fn baseline_reports_require_the_bundles_session_link_commitment() -> Result<(), ZkError> {
    for &lane in DomainHash::ALL {
        let request = bundle_operation(lane)?.encode_to_vec();
        let mut response = success_response(true);
        response.request_sha256 = Digest32::sha256(&request).as_bytes().to_vec();
        validate_operation_exchange(&request, &response.encode_to_vec())?;

        let Some(Outcome::Result(result)) = response.outcome.as_mut() else {
            return Err(ZkError::new(ZkErrorReason::MissingOperation));
        };
        let Some(ProviderResult::ClaimProofBundleVerification(verification)) =
            result.result.as_mut()
        else {
            return Err(ZkError::new(ZkErrorReason::MissingOperation));
        };
        let statement = verification.statement.get_or_insert_default();
        statement.session_link_commitment[0] ^= 1;
        assert_eq!(
            validate_operation_exchange(&request, &response.encode_to_vec())
                .err()
                .map(|error| error.reason()),
            Some(ZkErrorReason::BackendFailure)
        );
        let vector = vector_set(
            pb::ZkVerificationVectorMutation::ZK_VERIFICATION_VECTOR_MUTATION_NONE,
            response,
            true,
        )?;
        assert_eq!(
            decode_verification_vector_set(&vector.encode_to_vec())
                .err()
                .map(|error| error.reason()),
            Some(ZkErrorReason::StageMismatch)
        );
    }
    Ok(())
}

#[test]
fn positive_bundle_expectations_are_bound_to_nonce_issuer_and_claim() -> Result<(), ZkError> {
    let mutation = pb::ZkVerificationVectorMutation::ZK_VERIFICATION_VECTOR_MUTATION_NONE;
    let mut wrong_issuer = success_response(true);
    let Some(Outcome::Result(result)) = wrong_issuer.outcome.as_mut() else {
        return Err(ZkError::new(ZkErrorReason::MissingOperation));
    };
    let Some(ProviderResult::ClaimProofBundleVerification(verification)) = result.result.as_mut()
    else {
        return Err(ZkError::new(ZkErrorReason::MissingOperation));
    };
    let statement = verification.statement.get_or_insert_default();
    statement.issuer.get_or_insert_default().x[0] ^= 1;
    let issuer_reason =
        decode_verification_vector_set(&vector_set(mutation, wrong_issuer, true)?.encode_to_vec())
            .err()
            .map(|error| error.reason());
    assert_eq!(issuer_reason, Some(ZkErrorReason::StageMismatch));

    let mut wrong_claim = success_response(true);
    let Some(Outcome::Result(result)) = wrong_claim.outcome.as_mut() else {
        return Err(ZkError::new(ZkErrorReason::MissingOperation));
    };
    let Some(ProviderResult::ClaimProofBundleVerification(verification)) = result.result.as_mut()
    else {
        return Err(ZkError::new(ZkErrorReason::MissingOperation));
    };
    verification.statement.get_or_insert_default().claim_value[0] ^= 1;
    let claim_reason =
        decode_verification_vector_set(&vector_set(mutation, wrong_claim, true)?.encode_to_vec())
            .err()
            .map(|error| error.reason());
    assert_eq!(claim_reason, Some(ZkErrorReason::StageMismatch));

    let mut wrong_nonce = vector_set(mutation, success_response(true), true)?;
    let operation = wrong_nonce
        .vectors
        .first_mut()
        .ok_or(ZkError::new(ZkErrorReason::InvalidClaimProofBundle))?
        .base_operation
        .get_or_insert_default();
    let Some(Operation::VerifyClaimProofBundle(bundle)) = operation.operation.as_mut() else {
        return Err(ZkError::new(ZkErrorReason::MissingOperation));
    };
    bundle.expected_binding.get_or_insert_default().nonce_hash[0] ^= 1;
    let nonce_reason = decode_verification_vector_set(&wrong_nonce.encode_to_vec())
        .err()
        .map(|error| error.reason());
    assert_eq!(nonce_reason, Some(ZkErrorReason::BindingMismatch));
    Ok(())
}
