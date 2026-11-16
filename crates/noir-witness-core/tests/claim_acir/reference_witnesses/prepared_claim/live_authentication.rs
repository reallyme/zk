// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::sync::atomic::{AtomicUsize, Ordering};

use buffa::{DecodeOptions, Message};
use p256::ecdsa::SigningKey;
use reallyme_zk_api::{
    errors::{ZkError, ZkErrorReason},
    keys::ZkIssuerPublicKey,
    persona_evidence::{
        ZkPersonaCredentialEvidenceHolderPublicKey, ZkPersonaCredentialEvidenceReplayChallenge,
        ZkPersonaCredentialEvidenceReplayError, ZkPersonaCredentialEvidenceReplayStore,
        ZkPersonaCredentialEvidenceStageVerifier, ZkPersonaCredentialEvidenceValidityWindow,
    },
    proofs::ZkProofSuite,
};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1::ZkPersonaCredentialEvidencePresentation;
use reallyme_zk_proto_codec::{
    persona_credential_evidence_auth::{
        ZkPersonaCredentialEvidenceRequestProtocol, ZkPersonaCredentialEvidenceResponseMode,
        ZkPersonaCredentialEvidenceVerifierRequest,
    },
    persona_credential_evidence_presentation::{
        build_persona_credential_evidence_presentation_with_signature,
        persona_credential_evidence_signing_digest,
        verify_persona_credential_evidence_presentation_with,
        ZkPersonaCredentialEvidencePresentationError,
        ZkPersonaCredentialEvidencePresentationPolicy,
        ZkPersonaCredentialEvidencePresentationReason as Rejection,
        ZkPersonaCredentialEvidenceProofSetRef,
    },
};
use zeroize::Zeroizing;

use super::super::super::prepared::sign;
use super::{
    algorithm, api_error, ClaimAcirError, ExpectedStatus, Presentation, Proof, Reason,
    CLAIM_LENGTH, CLAIM_NAME, REQUEST_TIME, STAGE_COUNT, STATUS, WINDOW,
};

pub(super) fn check(
    original: &Presentation,
    other: &Presentation,
    issuer: ZkIssuerPublicKey,
    holder: &SigningKey,
    expected_holder: ZkPersonaCredentialEvidenceHolderPublicKey,
) -> Result<(), ClaimAcirError> {
    let proofs = original.proofs().map_err(api_error)?;
    let other_proofs = other.proofs().map_err(api_error)?;
    let request = verifier_request([0x81; 32]);
    let digest = |proofs: &[Proof; STAGE_COUNT]| {
        persona_credential_evidence_signing_digest(
            credential(proofs),
            &proofs[STATUS],
            &request,
            REQUEST_TIME,
        )
        .map_err(transport_error)
    };
    let signed = build_persona_credential_evidence_presentation_with_signature(
        credential(&proofs),
        &proofs[STATUS],
        &request,
        REQUEST_TIME,
        sign(holder, &digest(&proofs)?)?,
    )
    .map_err(transport_error)?;

    // Both tokens authorized this holder. Its valid signature over the second
    // token must still fail for the first token's exact proof envelopes.
    let mut substituted = DecodeOptions::new()
        .with_max_message_size(signed.len())
        .decode_from_slice::<ZkPersonaCredentialEvidencePresentation>(&signed)
        .map_err(|_| ClaimAcirError(Reason::InvalidReferenceFixture))?;
    substituted.holder_signature_p256_raw = sign(holder, &digest(&other_proofs)?)?.to_vec();
    let substituted = Zeroizing::new(substituted.encode_to_vec());

    let authority = ExpectedStatus {
        issuer,
        feed: &original.feed,
    };
    let claim: Vec<_> = (1..=u8::MAX).take(CLAIM_LENGTH).collect();
    let replay = ReplayStore {
        expected: &request,
        attempts: AtomicUsize::new(0),
    };
    let verify =
        |bytes: &[u8], authenticated: &ZkPersonaCredentialEvidenceVerifierRequest, calls| {
            let backend = ExactStages {
                expected: &proofs,
                calls: AtomicUsize::new(0),
            };
            let result = verify_persona_credential_evidence_presentation_with(
                &backend,
                &replay,
                bytes,
                authenticated,
                ZkPersonaCredentialEvidencePresentationPolicy {
                    mode: original.mode,
                    credential_hash_algorithm: algorithm(original.lane),
                    trusted_issuers: &[issuer],
                    status_authority: &authority,
                    expected_claim_name_hash: &CLAIM_NAME,
                    expected_claim_value: &claim,
                    now_unix: REQUEST_TIME,
                },
            );
            assert_eq!(backend.calls.load(Ordering::Relaxed), calls);
            result
        };

    let other_request = verifier_request([0x82; 32]);
    assert_eq!(
        verify(&signed, &other_request, 0)
            .err()
            .map(|error| error.reason()),
        Some(Rejection::PolicyMismatch)
    );
    assert_eq!(
        verify(&substituted, &request, STAGE_COUNT)
            .err()
            .map(|error| error.reason()),
        Some(Rejection::HolderAuthenticationFailed)
    );
    assert_eq!(replay.attempts.load(Ordering::Relaxed), 0);

    let accepted = verify(&signed, &request, STAGE_COUNT).map_err(transport_error)?;
    let evidence = accepted.evidence();
    assert!(evidence.holder_key() == expected_holder);
    assert_eq!(evidence.mode(), original.mode);
    assert_eq!(
        evidence.credential_hash_algorithm(),
        algorithm(original.lane)
    );
    assert_eq!(evidence.proof_suite(), ZkProofSuite::PRODUCTION);
    assert_eq!(
        evidence.proof_window(),
        ZkPersonaCredentialEvidenceValidityWindow::try_new(WINDOW[0], WINDOW[1])
            .map_err(|_| ClaimAcirError(Reason::PreparedReferenceInputsMismatch))?
    );
    assert_eq!(replay.attempts.load(Ordering::Relaxed), 1);
    assert_eq!(
        verify(&signed, &request, STAGE_COUNT)
            .err()
            .map(|error| error.reason()),
        Some(Rejection::NonceReplay)
    );
    assert_eq!(replay.attempts.load(Ordering::Relaxed), 2);
    Ok(())
}

fn verifier_request(nonce: [u8; 32]) -> ZkPersonaCredentialEvidenceVerifierRequest {
    ZkPersonaCredentialEvidenceVerifierRequest {
        protocol: ZkPersonaCredentialEvidenceRequestProtocol::OpenId4Vp,
        response_mode: ZkPersonaCredentialEvidenceResponseMode::DirectPostJwt,
        nonce,
        audience_sha256: [0x83; 32],
        transaction_data_sha256: [0x84; 32],
        requested_claims_sha256: [0x85; 32],
        verifier_policy_sha256: [0x86; 32],
        transport_context_sha256: [0x87; 32],
        issued_at_unix: WINDOW[0],
        expires_at_unix: WINDOW[1],
    }
}

fn credential(proofs: &[Proof; STAGE_COUNT]) -> ZkPersonaCredentialEvidenceProofSetRef<'_> {
    let [issuer_envelope, claim_root, signed_validity, selected_claim, _] = proofs;
    ZkPersonaCredentialEvidenceProofSetRef {
        issuer_envelope,
        claim_root,
        signed_validity,
        selected_claim,
    }
}

struct ExactStages<'a> {
    expected: &'a [Proof; STAGE_COUNT],
    calls: AtomicUsize,
}

impl ZkPersonaCredentialEvidenceStageVerifier for ExactStages<'_> {
    fn verify_persona_credential_evidence_stage_proof(
        &self,
        actual: &Proof,
    ) -> Result<(), ZkError> {
        // Decoding creates new owners. The modeled proof verdict applies only
        // when their metadata and bytes match the original solved stage.
        let slot = self.calls.fetch_add(1, Ordering::Relaxed);
        if self.expected.get(slot).is_some_and(|expected| {
            actual.mode() == expected.mode()
                && actual.proof_suite() == expected.proof_suite()
                && actual.artifact_set_identity_sha256() == expected.artifact_set_identity_sha256()
                && actual.proof_bytes().as_bytes() == expected.proof_bytes().as_bytes()
                && actual.public_inputs().circuit_ref() == expected.public_inputs().circuit_ref()
                && actual.public_inputs().as_bytes() == expected.public_inputs().as_bytes()
        }) {
            Ok(())
        } else {
            Err(ZkError::new(ZkErrorReason::InvalidProof))
        }
    }
}

struct ReplayStore<'a> {
    expected: &'a ZkPersonaCredentialEvidenceVerifierRequest,
    attempts: AtomicUsize,
}

impl ZkPersonaCredentialEvidenceReplayStore for ReplayStore<'_> {
    fn consume(
        &self,
        challenge: &ZkPersonaCredentialEvidenceReplayChallenge,
        now_unix: u64,
    ) -> Result<(), ZkPersonaCredentialEvidenceReplayError> {
        let attempt = self.attempts.fetch_add(1, Ordering::Relaxed);
        if challenge.nonce() != &self.expected.nonce
            || challenge.audience_sha256() != &self.expected.audience_sha256
            || challenge.expires_at_unix() != self.expected.expires_at_unix
            || now_unix != REQUEST_TIME
        {
            return Err(ZkPersonaCredentialEvidenceReplayError::invalid_challenge());
        }
        if attempt == 0 {
            Ok(())
        } else {
            Err(ZkPersonaCredentialEvidenceReplayError::already_consumed())
        }
    }
}

fn transport_error(error: ZkPersonaCredentialEvidencePresentationError) -> ClaimAcirError {
    ClaimAcirError(Reason::PreparedTransportRejected(error.reason()))
}
