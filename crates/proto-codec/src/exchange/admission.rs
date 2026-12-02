// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::operation_kind;
use super::ZkProviderOperationKind;
use crate::operation::{decode_operation_request, ZkProviderOperation};
use reallyme_zk_api::errors::ZkError;

/// Admits a request for platform dispatch using the shared production policy.
///
/// Structural decoding also serves diagnostic and negative conformance vectors.
/// Platform adapters use this entry point before an injected transport sees the
/// request, so issuer trust, lifetime, and suite policy remain in the Rust core.
pub fn validate_operation_request(
    request_bytes: &[u8],
) -> Result<ZkProviderOperationKind, ZkError> {
    use reallyme_zk_api::claim_bundle::ZkPresentationBoundClaimBundleVerifyRequest;
    let operation = decode_operation_request(request_bytes)?;
    match &operation {
        ZkProviderOperation::VerifyClaimProofBundle {
            claim_proof_bundle,
            expected_proof_suite,
            expected_binding,
            trusted_issuers,
            verification_time_unix,
        } => {
            ZkPresentationBoundClaimBundleVerifyRequest::try_new(
                claim_proof_bundle,
                *expected_proof_suite,
                *expected_binding,
                trusted_issuers,
                *verification_time_unix,
            )?;
        }
        ZkProviderOperation::VerifyStatusQualifiedClaimProofBundle {
            status_qualified_claim_proof_bundle,
            expected_proof_suite,
            expected_binding,
            trusted_issuers,
            verification_time_unix,
            ..
        } => {
            ZkPresentationBoundClaimBundleVerifyRequest::try_new(
                status_qualified_claim_proof_bundle.claim_proof_bundle(),
                *expected_proof_suite,
                *expected_binding,
                trusted_issuers,
                *verification_time_unix,
            )?;
        }
        _ => {}
    }
    Ok(operation_kind(&operation))
}
