// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Complete verifier-side prepared presentation admission.
//!
//! The caller constructs `ZkPersonaCredentialEvidenceVerifierRequest` from an authenticated
//! direct or OpenID4VP request and supplies an independently authenticated,
//! rollback-protected shared issuer status feed. Presentation-supplied request
//! and status fields never become authorities by themselves.

#[cfg(any(feature = "native", feature = "wasm"))]
use buffa::Message;
#[cfg(any(feature = "native", feature = "wasm"))]
use reallyme_zk_api::persona_evidence::ZkPersonaCredentialEvidenceReplayStore;
use reallyme_zk_api::{
    circuits::ZkCredentialHashAlgorithm,
    issuer_status::ZkIssuerStatusAuthority,
    keys::ZkIssuerPublicKey,
    persona_evidence::{ZkPersonaCredentialEvidenceMode, ZkVerifiedPersonaCredentialEvidence},
};
#[cfg(any(feature = "native", feature = "wasm"))]
use reallyme_zk_api::{
    errors::ZkError,
    persona_evidence::{
        verify_persona_credential_evidence_with, ZkPersonaCredentialEvidenceStageVerifier,
        ZkPersonaCredentialEvidenceVerifyRequest,
        PERSONA_CREDENTIAL_EVIDENCE_V1_MAX_RAW_PUBLIC_INPUT_BYTES,
    },
    proofs::MAX_PROOF_BYTES,
};
use thiserror::Error;
#[cfg(any(feature = "native", feature = "wasm"))]
use zeroize::Zeroizing;

#[cfg(any(feature = "native", feature = "wasm"))]
mod build;
#[cfg(any(feature = "native", feature = "wasm"))]
mod holder_authentication;
#[cfg(any(feature = "native", feature = "wasm"))]
mod stages;
#[cfg(any(feature = "native", feature = "wasm"))]
mod transport;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use build::{
    build_persona_credential_evidence_presentation,
    build_persona_credential_evidence_presentation_with_signature,
    persona_credential_evidence_signing_digest, ZkPersonaCredentialEvidenceHolderSigner,
    ZkPersonaCredentialEvidenceProofSetRef, ZkPersonaCredentialEvidenceSignerError,
};

#[cfg(any(feature = "native", feature = "wasm"))]
use crate::persona_credential_evidence_auth::ZkPersonaCredentialEvidenceVerifierRequest;
#[cfg(any(feature = "native", feature = "wasm"))]
use crate::{
    persona_credential_evidence_auth::{
        decode_persona_credential_evidence_presentation_auth, ZkPersonaCredentialEvidenceAuthError,
    },
    persona_credential_evidence_proof_set::canonical_credential_evidence_bytes,
    persona_credential_evidence_stage_proof::persona_credential_evidence_stage_proof_from_proto,
};

#[cfg(any(feature = "native", feature = "wasm"))]
const MAX_PREPARED_PRESENTATION_BYTES: usize = (5 * MAX_PROOF_BYTES)
    + (5 * PERSONA_CREDENTIAL_EVIDENCE_V1_MAX_RAW_PUBLIC_INPUT_BYTES)
    + (32 * 1024);

/// Stable, non-sensitive reason for rejecting a prepared presentation.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ZkPersonaCredentialEvidencePresentationReason {
    /// The protobuf has unknown, duplicate, malformed, or oversized fields.
    #[error("invalid prepared presentation encoding")]
    InvalidEncoding,
    /// The presentation does not match the verifier's selected mode or request.
    #[error("prepared presentation policy mismatch")]
    PolicyMismatch,
    /// The independently authenticated request is malformed or outside its time window.
    #[error("prepared presentation request rejected")]
    RequestRejected,
    /// A proof, issuer, status, claim, or proof-window check failed.
    #[error("prepared presentation evidence rejected")]
    EvidenceRejected,
    /// Live P-256 holder authentication failed.
    #[error("prepared presentation holder authentication failed")]
    HolderAuthenticationFailed,
    /// The holder's signing provider could not complete the live signature.
    #[error("prepared presentation holder signing failed")]
    HolderSigningFailed,
    /// The verifier challenge could not be consumed exactly once.
    #[error("prepared presentation nonce replayed")]
    NonceReplay,
    /// Durable replay state could not be read or committed safely.
    #[error("prepared presentation replay store unavailable")]
    ReplayStoreUnavailable,
}

/// Typed presentation error without proof bytes, claims, or request metadata.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("prepared presentation rejected: {reason}")]
pub struct ZkPersonaCredentialEvidencePresentationError {
    reason: ZkPersonaCredentialEvidencePresentationReason,
}

impl ZkPersonaCredentialEvidencePresentationError {
    /// Stable reason suitable for deterministic FFI mapping.
    #[must_use]
    pub const fn reason(self) -> ZkPersonaCredentialEvidencePresentationReason {
        self.reason
    }
}

#[cfg(any(feature = "native", feature = "wasm"))]
fn rejected(
    reason: ZkPersonaCredentialEvidencePresentationReason,
) -> ZkPersonaCredentialEvidencePresentationError {
    ZkPersonaCredentialEvidencePresentationError { reason }
}

#[cfg(any(feature = "native", feature = "wasm"))]
fn evidence_rejected(_error: ZkError) -> ZkPersonaCredentialEvidencePresentationError {
    rejected(ZkPersonaCredentialEvidencePresentationReason::EvidenceRejected)
}

#[cfg(any(feature = "native", feature = "wasm"))]
fn authentication_rejected(
    _error: ZkPersonaCredentialEvidenceAuthError,
) -> ZkPersonaCredentialEvidencePresentationError {
    rejected(ZkPersonaCredentialEvidencePresentationReason::HolderAuthenticationFailed)
}

#[cfg(any(feature = "native", feature = "wasm"))]
fn request_rejected(
    _error: ZkPersonaCredentialEvidenceAuthError,
) -> ZkPersonaCredentialEvidencePresentationError {
    rejected(ZkPersonaCredentialEvidencePresentationReason::RequestRejected)
}

/// Prepared presentation accepted under the caller's authenticated request,
/// trusted status feed, holder key, and durable nonce-consumption policy.
/// This type can only be constructed by the complete verifier boundary.
pub struct AcceptedPersonaCredentialEvidencePresentation {
    evidence: ZkVerifiedPersonaCredentialEvidence,
}

impl AcceptedPersonaCredentialEvidencePresentation {
    /// Authenticated evidence whose holder key signed the accepted request.
    #[must_use]
    pub const fn evidence(&self) -> &ZkVerifiedPersonaCredentialEvidence {
        &self.evidence
    }

    /// Transfer the fully accepted evidence to a protocol verifier after the
    /// current status, holder signature, and replay checks have succeeded.
    #[must_use]
    pub fn into_evidence(self) -> ZkVerifiedPersonaCredentialEvidence {
        self.evidence
    }
}

/// Verifier-selected claim, issuer, status, and mode policy.
pub struct ZkPersonaCredentialEvidencePresentationPolicy<'a> {
    /// Only this mode may satisfy the verifier request.
    pub mode: ZkPersonaCredentialEvidenceMode,
    /// Only this issuer credential hash lane may satisfy the verifier request.
    pub credential_hash_algorithm: ZkCredentialHashAlgorithm,
    /// Trusted issuer keys for this selected claim.
    pub trusted_issuers: &'a [ZkIssuerPublicKey],
    /// Source that authenticates the issuer's current shared status feed.
    pub status_authority: &'a dyn ZkIssuerStatusAuthority,
    /// Hash of the exact requested claim name.
    pub expected_claim_name_hash: &'a [u8; 32],
    /// Public claim result required by policy.
    pub expected_claim_value: &'a [u8],
    /// Trusted verifier time in Unix seconds.
    pub now_unix: u64,
}

/// Verify a canonical prepared presentation and consume the live challenge.
/// Private-mode wallet reservation is a separate holder-side requirement.
#[cfg(any(feature = "native", feature = "wasm"))]
pub fn verify_persona_credential_evidence_presentation_with(
    verifier: &dyn ZkPersonaCredentialEvidenceStageVerifier,
    nonce_consumer: &dyn ZkPersonaCredentialEvidenceReplayStore,
    presentation_bytes: &[u8],
    authenticated_request: &ZkPersonaCredentialEvidenceVerifierRequest,
    policy: ZkPersonaCredentialEvidencePresentationPolicy<'_>,
) -> Result<
    AcceptedPersonaCredentialEvidencePresentation,
    ZkPersonaCredentialEvidencePresentationError,
> {
    let (mut wire, header, request) =
        transport::admit(presentation_bytes, authenticated_request, &policy)?;
    let packages = stages::Stages {
        issuer_envelope: wire.issuer_envelope.take(),
        claim_root: wire.claim_root.take(),
        signed_validity: wire.signed_validity.take(),
        selected_claim: wire.selected_claim.take(),
        current_state: wire.current_state.take(),
    };
    let verified = packages.verify_and_authenticate(
        canonical_credential_evidence_bytes,
        |status| Zeroizing::new(status.encode_to_vec()),
        persona_credential_evidence_stage_proof_from_proto,
        |proofs| {
            let request = ZkPersonaCredentialEvidenceVerifyRequest::try_new(
                header.mode,
                header.credential_hash_algorithm,
                header.proof_suite,
                &proofs.issuer_envelope,
                &proofs.claim_root,
                &proofs.signed_validity,
                &proofs.selected_claim,
                &proofs.current_state,
                policy.trusted_issuers,
                policy.status_authority,
                policy.expected_claim_name_hash,
                policy.expected_claim_value,
                policy.now_unix,
            )?;
            verify_persona_credential_evidence_with(verifier, request)
        },
        |verified, evidence, current_state| {
            let auth_wire = wire.auth.take().ok_or_else(|| {
                rejected(ZkPersonaCredentialEvidencePresentationReason::InvalidEncoding)
            })?;
            let auth_canonical = Zeroizing::new(auth_wire.try_encode_to_vec().map_err(|_| {
                rejected(ZkPersonaCredentialEvidencePresentationReason::InvalidEncoding)
            })?);
            let auth = decode_persona_credential_evidence_presentation_auth(&auth_canonical)
                .map_err(authentication_rejected)?;
            holder_authentication::VerifiedPackages {
                mode: header.mode,
                evidence,
                current_state,
                request: &request,
                holder_key: verified.holder_key(),
            }
            .authenticate_and_consume(
                &auth,
                &wire.holder_signature_p256_raw,
                nonce_consumer,
                policy.now_unix,
            )
        },
    )?;
    Ok(AcceptedPersonaCredentialEvidencePresentation { evidence: verified })
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "test-only fixture construction and assertions fail at the exact unexpected result"
)]
#[path = "persona_credential_evidence_presentation/tests.rs"]
mod tests;
