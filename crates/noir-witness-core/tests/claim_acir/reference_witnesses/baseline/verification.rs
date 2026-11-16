// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::sync::atomic::{AtomicBool, Ordering};

use reallyme_zk_api::{
    claim_bundle::{
        verify_presentation_bound_claim_bundle_with, ZkClaimProofBundle,
        ZkPresentationBoundClaimBundleVerification, ZkPresentationBoundClaimBundleVerifier,
        ZkPresentationBoundClaimBundleVerifyRequest, MAX_PRESENTATION_LIFETIME_SECONDS,
    },
    errors::{ZkError, ZkErrorReason},
    keys::ZkIssuerPublicKey,
    proofs::{ZkProofSuite, ZkSessionBinding},
};
use reallyme_zk_backend_bb::BarretenbergPublicInputCodec;
use zeroize::Zeroizing;

use super::{algorithm, api_error, ClaimAcirError, DigestBytes, Presentation, REFERENCE_STAGES};

pub(super) fn reject_request(
    presentation: &Presentation,
    other: ZkSessionBinding,
    issuer: ZkIssuerPublicKey,
) -> Result<(), ClaimAcirError> {
    assert_eq!(
        presentation
            .bundle(other, None)
            .err()
            .map(|error| error.reason()),
        Some(ZkErrorReason::BindingMismatch)
    );
    let bundle = presentation
        .bundle(presentation.request, None)
        .map_err(api_error)?;
    let clock = presentation
        .expiry
        .checked_sub(1)
        .ok_or_else(super::fixture_error)?;
    assert_eq!(
        ZkPresentationBoundClaimBundleVerifyRequest::try_new(
            &bundle,
            ZkProofSuite::PRODUCTION,
            other,
            &[issuer],
            clock,
        )
        .err()
        .map(|error| error.reason()),
        Some(ZkErrorReason::BindingMismatch)
    );
    Ok(())
}

pub(super) fn check_statement(
    presentation: &Presentation,
    issuer: ZkIssuerPublicKey,
    name: DigestBytes,
    value: &[u8],
) -> Result<(), ClaimAcirError> {
    let bundle = presentation
        .bundle(presentation.request, None)
        .map_err(api_error)?;
    let trusted_issuers = [issuer];
    let admit = |now| {
        ZkPresentationBoundClaimBundleVerifyRequest::try_new(
            &bundle,
            ZkProofSuite::PRODUCTION,
            presentation.request,
            &trusted_issuers,
            now,
        )
    };
    let expiry = presentation.expiry;
    let first_positive_clock = super::FIRST_CLOCK;
    let after_expiry = expiry.checked_add(1);
    let earliest = expiry.checked_sub(MAX_PRESENTATION_LIFETIME_SECONDS);
    let too_early = earliest.and_then(|now| now.checked_sub(1));

    // The solved stages supply the same unsigned expiry at every clock.
    // Only verifier admission determines whether a clock may use them.
    for now in [Some(0), Some(expiry), after_expiry].into_iter().flatten() {
        assert_eq!(
            admit(now).err().map(|error| error.reason()),
            Some(ZkErrorReason::PresentationExpired),
            "expiry {expiry}, clock {now}"
        );
    }
    if let Some(now) = too_early.filter(|now| *now >= first_positive_clock) {
        assert_eq!(
            admit(now).err().map(|error| error.reason()),
            Some(ZkErrorReason::PresentationExpiryTooFar)
        );
    }
    if let Some(last_valid) = expiry
        .checked_sub(1)
        .filter(|now| *now >= first_positive_clock)
    {
        let first_valid = earliest
            .unwrap_or(first_positive_clock)
            .max(first_positive_clock);
        verify_at(
            presentation,
            admit(first_valid).map_err(api_error)?,
            issuer,
            name,
            value,
        )?;
        if last_valid != first_valid {
            verify_at(
                presentation,
                admit(last_valid).map_err(api_error)?,
                issuer,
                name,
                value,
            )?;
        }
    }
    Ok(())
}

pub(super) fn verify_at(
    presentation: &Presentation,
    request: ZkPresentationBoundClaimBundleVerifyRequest<'_>,
    issuer: ZkIssuerPublicKey,
    name: DigestBytes,
    value: &[u8],
) -> Result<ZkPresentationBoundClaimBundleVerification, ClaimAcirError> {
    let mut verifier = CapturedWitnessVerifier::new(presentation, request);
    let verified =
        verify_presentation_bound_claim_bundle_with(&verifier, request).map_err(api_error)?;
    assert!(*verifier.called.get_mut());
    assert_eq!(verified.bundle_kind(), presentation.kind);
    assert_eq!(
        usize::from(verified.verified_stage_count()),
        REFERENCE_STAGES.len()
    );
    assert_eq!(verified.proof_suite(), ZkProofSuite::PRODUCTION);
    let statement = verified.statement();
    assert_eq!(statement.issuer(), issuer);
    assert!(statement.persona().is_none());
    assert_eq!(statement.presentation_expiry_unix(), presentation.expiry);
    assert_eq!(statement.claim_name_hash(), name);
    assert!(statement.claim_value() == value);
    assert_eq!(
        statement.credential_binding(),
        presentation.credential_binding
    );
    assert_eq!(
        statement.session_link_commitment(),
        presentation.session_binding
    );

    *verifier.called.get_mut() = false;
    verifier.proof_result = Err(ZkError::new(ZkErrorReason::InvalidProof));
    assert_eq!(
        verify_presentation_bound_claim_bundle_with(&verifier, request)
            .err()
            .map(|error| error.reason()),
        Some(ZkErrorReason::InvalidProof)
    );
    assert!(*verifier.called.get_mut());
    Ok(verified)
}

// Keep the captured ACIR bytes independent of the bundle under verification.
// This models the proof verdict and tests the API's handoff and result. The
// linked release gate separately verifies generated Barretenberg proofs.
pub(super) struct CapturedWitnessVerifier<'a> {
    presentation: &'a Presentation,
    bundle: &'a ZkClaimProofBundle,
    trusted_issuers: &'a [ZkIssuerPublicKey],
    now: u64,
    proof_result: Result<(), ZkError>,
    called: AtomicBool,
}

impl<'a> CapturedWitnessVerifier<'a> {
    pub(super) fn new(
        presentation: &'a Presentation,
        request: ZkPresentationBoundClaimBundleVerifyRequest<'a>,
    ) -> Self {
        Self {
            presentation,
            bundle: request.bundle(),
            trusted_issuers: request.trusted_issuers(),
            now: request.verification_time_unix(),
            proof_result: Ok(()),
            called: AtomicBool::new(false),
        }
    }

    pub(super) fn was_called(&self) -> bool {
        self.called.load(Ordering::Relaxed)
    }
}

impl ZkPresentationBoundClaimBundleVerifier for CapturedWitnessVerifier<'_> {
    fn verify_presentation_bound_claim_bundle_evidence(
        &self,
        request: ZkPresentationBoundClaimBundleVerifyRequest<'_>,
    ) -> Result<(), ZkError> {
        assert!(!self.called.swap(true, Ordering::Relaxed));
        assert!(core::ptr::eq(request.bundle(), self.bundle));
        assert!(core::ptr::eq(
            request.trusted_issuers(),
            self.trusted_issuers
        ));
        assert_eq!(request.expected_binding(), self.presentation.request);
        assert_eq!(request.expected_proof_suite(), ZkProofSuite::PRODUCTION);
        assert_eq!(request.verification_time_unix(), self.now);

        let stages = request.bundle().stage_proofs();
        assert_eq!(stages.len(), REFERENCE_STAGES.len());
        assert_eq!(stages.len(), self.presentation.stages.len());
        for ((&stage, proof), witness) in REFERENCE_STAGES
            .iter()
            .zip(stages)
            .zip(&self.presentation.stages)
        {
            let reference = self
                .presentation
                .kind
                .source_ref(algorithm(self.presentation.lane), stage);
            assert_eq!(proof.stage(), stage);
            assert_eq!(proof.proof().circuit_ref(), reference);
            let encoded = Zeroizing::new(BarretenbergPublicInputCodec::encode(
                reference,
                proof.proof().public_inputs(),
            )?);
            assert!(encoded.as_slice() == witness.raw.as_slice());
        }
        self.proof_result
    }
}
