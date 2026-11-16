// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{Message, MessageField};
use reallyme_zk_api::{
    claim_bundle::{ZkClaimProofBundle, ZkPresentationBoundClaimBundleVerifyRequest},
    errors::{ZkError, ZkErrorReason},
    keys::ZkIssuerPublicKey,
    proofs::ZkProofSuite,
};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;
use reallyme_zk_proto_codec::{
    exchange::validate_operation_exchange,
    operation::{encode_sensitive_operation_request, ZkSensitiveProviderRequest},
    result::{
        decode_operation_response, encode_claim_proof_bundle_response,
        encode_claim_proof_bundle_verification_response, ZkClaimProofBundleVerificationReport,
        ZkProviderOperationOutcome, ZkProviderOperationResult,
    },
};
use zeroize::Zeroizing;

use super::{
    api_error, fixture_error, verification, ClaimAcirError, DigestBytes, Presentation,
    REFERENCE_STAGES,
};

pub(super) fn check_pair(
    first: &Presentation,
    second: &Presentation,
    issuer: ZkIssuerPublicKey,
    name: DigestBytes,
    value: &[u8],
) -> Result<(), ClaimAcirError> {
    let original = exchange(first, issuer, name, value)?;
    let changed = exchange(second, issuer, name, value)?;
    assert_ne!(
        original.report.session_link_commitment,
        changed.report.session_link_commitment
    );
    assert_eq!(
        original.report.statement.credential_binding()
            == changed.report.statement.credential_binding(),
        first.request == second.request,
    );
    let diagnostic = format!("{:?}", original.report);
    assert_eq!(diagnostic, format!("{:?}", changed.report));
    assert!(diagnostic.contains(r#"statement: "<redacted>""#));
    assert!(diagnostic.contains(r#"session_link_commitment: "<redacted>""#));
    for (request, response) in [
        (&original.request, &changed.response),
        (&changed.request, &original.response),
    ] {
        assert_eq!(
            validate_operation_exchange(request, response)
                .err()
                .map(|error| error.reason()),
            Some(ZkErrorReason::BackendFailure)
        );
    }
    Ok(())
}

struct Exchange {
    request: Zeroizing<Vec<u8>>,
    response: Zeroizing<Vec<u8>>,
    report: Box<ZkClaimProofBundleVerificationReport>,
}

fn exchange(
    presentation: &Presentation,
    issuer: ZkIssuerPublicKey,
    name: DigestBytes,
    value: &[u8],
) -> Result<Exchange, ClaimAcirError> {
    let bundle = presentation
        .bundle(presentation.request, None)
        .map_err(api_error)?;
    let now = presentation
        .expiry
        .checked_sub(1)
        .ok_or_else(fixture_error)?;
    let trusted_issuers = [issuer];
    let request = ZkPresentationBoundClaimBundleVerifyRequest::try_new(
        &bundle,
        ZkProofSuite::PRODUCTION,
        presentation.request,
        &trusted_issuers,
        now,
    )
    .map_err(api_error)?;
    let verified = verification::verify_at(presentation, request, issuer, name, value)?;
    let request = encode_verify_request(&bundle, issuer, now).map_err(api_error)?;
    let response =
        encode_claim_proof_bundle_verification_response(&request, &verified).map_err(api_error)?;
    validate_operation_exchange(&request, &response).map_err(api_error)?;
    let ZkProviderOperationOutcome::Success(result) = decode_operation_response(&response)
        .map_err(api_error)?
        .into_outcome()
    else {
        return Err(fixture_error());
    };
    let ZkProviderOperationResult::ClaimProofBundleVerification(report) = *result else {
        return Err(fixture_error());
    };
    assert_eq!(report.bundle_kind, presentation.kind);
    assert_eq!(
        usize::from(report.verified_stage_count),
        REFERENCE_STAGES.len()
    );
    assert_eq!(report.proof_suite, ZkProofSuite::PRODUCTION);
    assert_eq!(report.statement.issuer(), issuer);
    assert!(report.statement.persona().is_none());
    assert_eq!(report.statement.claim_name_hash(), name);
    assert!(report.statement.claim_value() == value);
    assert_eq!(
        report.statement.presentation_expiry_unix(),
        presentation.expiry
    );
    assert_eq!(
        report.statement.credential_binding(),
        presentation.credential_binding
    );
    assert_eq!(report.session_link_commitment, presentation.session_binding);
    Ok(Exchange {
        request,
        response,
        report,
    })
}

fn encode_verify_request(
    bundle: &ZkClaimProofBundle,
    issuer: ZkIssuerPublicKey,
    now: u64,
) -> Result<Zeroizing<Vec<u8>>, ZkError> {
    use pb::{
        zk_provider_operation_request::Operation, zk_provider_operation_response::Outcome,
        zk_provider_operation_result::Result as ProviderResult,
    };

    // Transfer the canonical bundle package from the proving response into
    // the verification request, as an SDK does between the two operations.
    let encoded_bundle = encode_claim_proof_bundle_response(&[], bundle)?;
    let mut response = pb::ZkProviderOperationResponse::decode(&mut encoded_bundle.as_slice())
        .map_err(|_| ZkError::new(ZkErrorReason::MalformedProtobuf))?;
    let missing = ZkError::new(ZkErrorReason::MissingOperation);
    let Some(Outcome::Result(mut result)) = response.outcome.take() else {
        return Err(missing);
    };
    let Some(ProviderResult::ClaimProofBundle(bundle)) = result.result.take() else {
        return Err(missing);
    };
    encode_sensitive_operation_request(ZkSensitiveProviderRequest::new(
        pb::ZkProviderOperationRequest {
            operation: Some(Operation::VerifyClaimProofBundle(Box::new(
                pb::ZkClaimProofBundleVerifyOperation {
                    expected_binding: bundle.session_binding.clone(),
                    expected_proof_suite: bundle.proof_suite,
                    claim_proof_bundle: MessageField::some(*bundle),
                    trusted_issuers: vec![pb::ZkP256PublicKey {
                        x: issuer.x.to_vec(),
                        y: issuer.y.to_vec(),
                        ..Default::default()
                    }],
                    verification_time_unix: now,
                    ..Default::default()
                },
            ))),
            ..Default::default()
        },
    ))
}
