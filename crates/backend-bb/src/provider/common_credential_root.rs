// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact-artifact verification of the nine common-credential-root presentation slots.

use crate::{
    linked::{BbCommonCredentialRootRawVerifyRequest, LinkedBarretenbergBackend},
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

        verify_required_slots(
            request.proofs(),
            ZkCommonCredentialRootProof::slot,
            |slot, proof| {
                let mode = request.persona_mode();
                let circuit_ref =
                    mode.source_ref(request.expected_credential_hash_algorithm(), slot);
                let suite = request.expected_proof_suite();
                if proof.public_inputs().circuit_ref() != circuit_ref
                    || proof.proof_suite() != suite
                {
                    return Err(ZkError::new(ZkErrorReason::StageMismatch));
                }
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
    mut verify: impl FnMut(ZkCommonCredentialRootProofSlot, &T) -> Result<(), ZkError>,
) -> Result<(), ZkError> {
    let required = ZkCommonCredentialRootProofSlot::ALL;
    if proofs.len() != required.len() {
        return Err(ZkError::new(ZkErrorReason::InvalidClaimProofBundle));
    }
    // Some slots share a circuit and VK. Iterate the canonical slots so
    // every original proof and input owner reaches the verifier separately.
    for (&slot, proof) in required.iter().zip(proofs) {
        if slot_of(proof) != slot {
            return Err(ZkError::new(ZkErrorReason::StageMismatch));
        }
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
        if !self.backend.supports_proof_suite(proof.proof_suite()) {
            return Err(ZkError::new(ZkErrorReason::UnsupportedProofSuite));
        }
        let circuit_ref = proof.public_inputs().circuit_ref();
        // Both common-credential-root slots and the request-bound fifth stage use one
        // exact source circuit and VK. Slot 0 is its canonical artifact lookup.
        let artifacts = self
            .artifact_resolver
            .resolve_common_credential_root_artifacts(
                ZkCommonCredentialRootPersonaMode::PrivatePersona,
                ZkCommonCredentialRootProofSlot::IssuerCredentialStatus0,
                circuit_ref,
                proof.proof_suite(),
            )?;
        if artifacts.circuit_ref() != circuit_ref
            || artifacts.artifact_identity() != proof.artifact_set_identity_sha256().into()
        {
            return Err(ZkError::new(ZkErrorReason::ArtifactMismatch));
        }
        self.backend
            .verify_common_credential_root_raw(BbCommonCredentialRootRawVerifyRequest {
                circuit_ref,
                proof_suite: proof.proof_suite(),
                artifact_identity: proof.artifact_set_identity_sha256().into(),
                artifacts: &artifacts,
                proof_bytes: proof.proof_bytes(),
                public_inputs: proof.public_inputs(),
            })
    }
}
