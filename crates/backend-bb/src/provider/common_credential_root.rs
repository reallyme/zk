// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact-artifact verification of the nine common-credential-root presentation slots.

use crate::{
    linked::{BbCommonCredentialRootRawVerifyRequest, LinkedBarretenbergBackend},
    proof_lengths::validate_expected_proof_len,
    BbExactCircuitArtifacts,
};
use reallyme_zk_api::{
    artifacts::ZkArtifactIdentity,
    circuits::ZkCircuitRef,
    common_root::{
        ZkCommonCredentialRootPersonaMode, ZkCommonCredentialRootProof,
        ZkCommonCredentialRootProofSlot, ZkCommonCredentialRootVerifier,
        ZkCommonCredentialRootVerifyRequest,
    },
    errors::{ZkError, ZkErrorReason},
    issuer_status::{ZkIssuerCredentialStatusProof, ZkIssuerCredentialStatusVerifier},
    proofs::ZkProofSuite,
};

use super::{BarretenbergBundleProvider, BarretenbergCommonCredentialRootArtifactResolver};

#[cfg(kani)]
#[path = "common_credential_root/tests/proofs/mod.rs"]
mod proofs;

impl<B, R> ZkCommonCredentialRootVerifier for BarretenbergBundleProvider<B, R>
where
    B: LinkedBarretenbergBackend,
    R: BarretenbergCommonCredentialRootArtifactResolver,
{
    fn verify_common_credential_root_evidence(
        &self,
        request: &ZkCommonCredentialRootVerifyRequest<'_>,
    ) -> Result<(), ZkError> {
        if !self
            .backend
            .supports_proof_suite(request.expected_proof_suite())
        {
            return Err(ZkError::new(ZkErrorReason::UnsupportedProofSuite));
        }

        let mode = request.persona_mode();
        let suite = request.expected_proof_suite();
        verify_required_slots(
            request.proofs(),
            ZkCommonCredentialRootProof::slot,
            |slot, proof| {
                let expected_ref =
                    mode.source_ref(request.expected_credential_hash_algorithm(), slot);
                if proof.public_inputs().circuit_ref() != expected_ref
                    || proof.proof_suite() != suite
                {
                    return Err(ZkError::new(ZkErrorReason::StageMismatch));
                }
                validate_expected_proof_len(expected_ref, proof.proof_bytes().as_bytes().len())
            },
            |slot, proof| {
                let circuit_ref = proof.public_inputs().circuit_ref();
                let artifacts = self
                    .artifact_resolver
                    .resolve_common_credential_root_artifacts(mode, slot, circuit_ref, suite)?;
                dispatch_verified_slot(circuit_ref, suite, proof, &artifacts, |request| {
                    self.backend.verify_common_credential_root_raw(request)
                })
            },
        )
    }
}

fn dispatch_verified_slot<'a>(
    circuit_ref: ZkCircuitRef,
    suite: ZkProofSuite,
    proof: &'a ZkCommonCredentialRootProof,
    artifacts: &'a BbExactCircuitArtifacts,
    verify: impl FnOnce(BbCommonCredentialRootRawVerifyRequest<'a>) -> Result<(), ZkError>,
) -> Result<(), ZkError> {
    validate_slot_artifacts(
        circuit_ref,
        artifacts.circuit_ref(),
        proof.artifact_identity(),
        artifacts.artifact_identity(),
    )?;
    verify(BbCommonCredentialRootRawVerifyRequest {
        circuit_ref,
        proof_suite: suite,
        artifact_identity: proof.artifact_identity(),
        artifacts,
        proof_bytes: proof.proof_bytes(),
        public_inputs: proof.public_inputs(),
    })
}

fn verify_required_slots<T>(
    proofs: &[T],
    slot_of: impl Fn(&T) -> ZkCommonCredentialRootProofSlot,
    mut validate: impl FnMut(ZkCommonCredentialRootProofSlot, &T) -> Result<(), ZkError>,
    mut verify: impl FnMut(ZkCommonCredentialRootProofSlot, &T) -> Result<(), ZkError>,
) -> Result<(), ZkError> {
    let required = ZkCommonCredentialRootProofSlot::ALL;
    if proofs.len() != required.len() {
        return Err(ZkError::new(ZkErrorReason::InvalidClaimProofBundle));
    }
    // Check the entire shape before resolving any artifact or starting any
    // linked verification. An invalid late slot must not cost eight proofs.
    for (&slot, proof) in required.iter().zip(proofs) {
        if slot_of(proof) != slot {
            return Err(ZkError::new(ZkErrorReason::StageMismatch));
        }
        validate(slot, proof)?;
    }
    // Some slots share a circuit and VK. Iterate the canonical slots so
    // every original proof and input owner reaches the verifier separately.
    for (&slot, proof) in required.iter().zip(proofs) {
        verify(slot, proof)?;
    }
    Ok(())
}

fn validate_slot_artifacts(
    expected_ref: ZkCircuitRef,
    resolved_ref: ZkCircuitRef,
    claimed_identity: ZkArtifactIdentity,
    resolved_identity: ZkArtifactIdentity,
) -> Result<(), ZkError> {
    if resolved_ref != expected_ref || resolved_identity != claimed_identity {
        return Err(ZkError::new(ZkErrorReason::ArtifactMismatch));
    }
    Ok(())
}

impl<B, R> ZkIssuerCredentialStatusVerifier for BarretenbergBundleProvider<B, R>
where
    B: LinkedBarretenbergBackend,
    R: BarretenbergCommonCredentialRootArtifactResolver,
{
    fn verify_issuer_credential_status(
        &self,
        proof: &ZkIssuerCredentialStatusProof,
    ) -> Result<(), ZkError> {
        verify_issuer_status_with(
            proof,
            |suite| self.backend.supports_proof_suite(suite),
            |mode, slot, reference, suite| {
                self.artifact_resolver
                    .resolve_common_credential_root_artifacts(mode, slot, reference, suite)
            },
            |request| self.backend.verify_common_credential_root_raw(request),
        )
    }
}

fn verify_issuer_status_with(
    proof: &ZkIssuerCredentialStatusProof,
    supports_suite: impl FnOnce(ZkProofSuite) -> bool,
    resolve: impl FnOnce(
        ZkCommonCredentialRootPersonaMode,
        ZkCommonCredentialRootProofSlot,
        ZkCircuitRef,
        ZkProofSuite,
    ) -> Result<BbExactCircuitArtifacts, ZkError>,
    verify: impl FnOnce(BbCommonCredentialRootRawVerifyRequest<'_>) -> Result<(), ZkError>,
) -> Result<(), ZkError> {
    let suite = proof.proof_suite();
    if !supports_suite(suite) {
        return Err(ZkError::new(ZkErrorReason::UnsupportedProofSuite));
    }
    let circuit_ref = proof.public_inputs().circuit_ref();
    validate_expected_proof_len(circuit_ref, proof.proof_bytes().as_bytes().len())?;
    // Both common-root issuer-status slots and the request-bound fifth stage
    // share one source circuit. Slot 0 is the canonical artifact lookup.
    let artifacts = resolve(
        ZkCommonCredentialRootPersonaMode::PrivatePersona,
        ZkCommonCredentialRootProofSlot::IssuerCredentialStatus0,
        circuit_ref,
        suite,
    )?;
    let artifact_identity = proof.artifact_set_identity_sha256().into();
    validate_slot_artifacts(
        circuit_ref,
        artifacts.circuit_ref(),
        artifact_identity,
        artifacts.artifact_identity(),
    )?;
    verify(BbCommonCredentialRootRawVerifyRequest {
        circuit_ref,
        proof_suite: suite,
        artifact_identity,
        artifacts: &artifacts,
        proof_bytes: proof.proof_bytes(),
        public_inputs: proof.public_inputs(),
    })
}
