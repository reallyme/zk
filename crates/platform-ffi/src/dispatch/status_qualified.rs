// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    claim_bundle::{
        verify_status_qualified_claim_proof_bundle_with,
        ZkPresentationBoundClaimBundleVerifyRequest, ZkStatusQualifiedClaimProofBundle,
        ZkStatusQualifiedClaimProofBundleVerifyRequest,
    },
    errors::ZkError,
    issuer_status::ZkIssuerStatusFeed,
    keys::ZkIssuerPublicKey,
    proofs::{ZkProofSuite, ZkSessionBinding},
};
use reallyme_zk_backend_bb::{validate_status_qualified_proof_lengths, BarretenbergBundleProvider};
use reallyme_zk_proto_codec::result::encode_status_qualified_claim_proof_bundle_verification_response;
use zeroize::Zeroizing;

use crate::context::PlatformContext;

use super::{
    backend_adapter::BorrowedPlatformBackend, bundle::bundle_credential_hash_algorithm,
    supplied_issuer_status::SuppliedIssuerStatusAuthority,
};

/// Verifier-owned policy for one status-qualified verification.
pub(super) struct StatusQualifiedVerifierPolicy<'a> {
    pub(super) expected_proof_suite: ZkProofSuite,
    pub(super) expected_binding: ZkSessionBinding,
    pub(super) trusted_issuers: &'a [ZkIssuerPublicKey],
    pub(super) verification_time_unix: u64,
    pub(super) current_issuer_status: ZkIssuerStatusFeed,
    pub(super) expected_issuer: ZkIssuerPublicKey,
}

/// Verifies all five proofs and the verifier-supplied current issuer status
/// list, and encodes the result only for the status-qualified value the API
/// mints after every join succeeds.
pub(super) fn verify_status_qualified_claim_proof_bundle(
    context: &PlatformContext,
    request_bytes: &[u8],
    bundle: &ZkStatusQualifiedClaimProofBundle,
    policy: StatusQualifiedVerifierPolicy<'_>,
) -> Result<Zeroizing<Vec<u8>>, ZkError> {
    let StatusQualifiedVerifierPolicy {
        expected_proof_suite,
        expected_binding,
        trusted_issuers,
        verification_time_unix,
        current_issuer_status,
        expected_issuer,
    } = policy;
    // Reject a malformed late stage before fetching any keys or verifying the
    // earlier claim stages. The linked backend still checks its own ABI.
    validate_status_qualified_proof_lengths(bundle)?;
    let claim_proof_bundle = bundle.claim_proof_bundle();
    let credential_hash_algorithm = bundle_credential_hash_algorithm(claim_proof_bundle)?;
    let resolver = context.resolver(
        claim_proof_bundle.bundle_kind(),
        credential_hash_algorithm,
        expected_proof_suite,
    )?;
    let bundle_provider =
        BarretenbergBundleProvider::new(BorrowedPlatformBackend::new(context.backend()), resolver);
    // The status circuit resolves through the common-credential-root artifact
    // set, which the platform context pins separately from the claim stages.
    let status_provider = BarretenbergBundleProvider::new(context.backend(), context);
    let expected_status_purpose = current_issuer_status.purpose;
    let status_authority =
        SuppliedIssuerStatusAuthority::new(expected_issuer, current_issuer_status);
    let bundle_request = ZkPresentationBoundClaimBundleVerifyRequest::try_new(
        claim_proof_bundle,
        expected_proof_suite,
        expected_binding,
        trusted_issuers,
        verification_time_unix,
    )?;
    let request = ZkStatusQualifiedClaimProofBundleVerifyRequest::try_new(
        bundle_request,
        bundle.issuer_credential_status(),
        &status_authority,
        expected_status_purpose,
    )?;
    let verification = verify_status_qualified_claim_proof_bundle_with(
        &bundle_provider,
        &status_provider,
        request,
    )?;
    encode_status_qualified_claim_proof_bundle_verification_response(request_bytes, &verification)
}
