// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact byte lengths for the linked production proof suite.

use reallyme_zk_api::{
    circuits::{ZkCircuitFamily, ZkCircuitRef, ZkCircuitStage, ZkCredentialHashAlgorithm},
    claim_bundle::{ZkClaimProofBundle, ZkStatusQualifiedClaimProofBundle},
    errors::{ZkError, ZkErrorReason},
    proofs::ZkProof,
};

#[cfg(test)]
mod tests;

#[cfg(kani)]
#[path = "proof_lengths/tests/proofs.rs"]
mod proofs;

/// Checks the length of a compact proof for its exact production circuit.
/// Verification adapters can run this before resolving the program or key.
pub fn validate_production_proof_length(proof: &ZkProof) -> Result<(), ZkError> {
    proof.proof_suite().require_production()?;
    validate_expected_proof_len(proof.circuit_ref(), proof.proof_bytes().len())
}

/// Checks all four claim-bundle proof lengths against the production ABI.
///
/// Run before loading artifacts or submitting any stage for verification.
pub fn validate_claim_bundle_proof_lengths(bundle: &ZkClaimProofBundle) -> Result<(), ZkError> {
    bundle.proof_suite().require_production()?;
    validate_bundle_lengths(compact_proof_lengths(bundle))
}

/// Checks all five proof lengths against the exact production circuit ABI.
///
/// Run before resolving any artifacts for the bundle. This borrows the original
/// proofs so validation cannot replace or re-encode the verifier's inputs.
pub fn validate_status_qualified_proof_lengths(
    bundle: &ZkStatusQualifiedClaimProofBundle,
) -> Result<(), ZkError> {
    let status = bundle.issuer_credential_status();
    let status_length = (
        status.public_inputs().circuit_ref(),
        status.proof_bytes().as_bytes().len(),
    );
    validate_bundle_lengths(
        compact_proof_lengths(bundle.claim_proof_bundle()).chain(core::iter::once(status_length)),
    )
}

fn compact_proof_lengths(
    bundle: &ZkClaimProofBundle,
) -> impl Iterator<Item = (ZkCircuitRef, usize)> + '_ {
    bundle.stage_proofs().iter().map(|stage| {
        let proof = stage.proof();
        (proof.circuit_ref(), proof.proof_bytes().len())
    })
}

fn validate_bundle_lengths(
    proofs: impl Iterator<Item = (ZkCircuitRef, usize)>,
) -> Result<(), ZkError> {
    for (circuit_ref, actual_len) in proofs {
        validate_expected_proof_len(circuit_ref, actual_len)?;
    }
    Ok(())
}

pub(crate) fn validate_expected_proof_len(
    circuit_ref: ZkCircuitRef,
    actual_len: usize,
) -> Result<(), ZkError> {
    let expected_len = expected_production_proof_len(circuit_ref)?;
    if actual_len != expected_len {
        return Err(ZkError::new(ZkErrorReason::InvalidProofEncoding));
    }
    Ok(())
}

pub(crate) fn expected_production_proof_len(circuit_ref: ZkCircuitRef) -> Result<usize, ZkError> {
    if circuit_ref.revision != ZkCircuitRef::CURRENT_REVISION {
        return Err(ZkError::new(ZkErrorReason::UnsupportedCircuit));
    }
    let len = match (
        circuit_ref.credential_hash_algorithm,
        circuit_ref.family,
        circuit_ref.stage,
    ) {
        (
            ZkCredentialHashAlgorithm::Sha256,
            ZkCircuitFamily::CredentialSubjectClaimV1 | ZkCircuitFamily::PrivatePersonaClaimV1,
            ZkCircuitStage::Session,
        ) => 9_152,
        (
            ZkCredentialHashAlgorithm::Sha256,
            ZkCircuitFamily::CredentialSubjectClaimV1 | ZkCircuitFamily::PrivatePersonaClaimV1,
            ZkCircuitStage::CredentialEnvelope,
        ) => 8_768,
        (
            ZkCredentialHashAlgorithm::Sha256,
            ZkCircuitFamily::CredentialSubjectClaimV1 | ZkCircuitFamily::PrivatePersonaClaimV1,
            ZkCircuitStage::CredentialRoot,
        ) => 9_152,
        (
            ZkCredentialHashAlgorithm::Sha256,
            ZkCircuitFamily::CredentialSubjectClaimV1 | ZkCircuitFamily::PrivatePersonaClaimV1,
            ZkCircuitStage::Claim,
        ) => 9_536,
        (
            ZkCredentialHashAlgorithm::Sha256,
            ZkCircuitFamily::CredentialSubjectClaimV1,
            ZkCircuitStage::ClaimBundle4,
        ) => 9_920,
        (
            ZkCredentialHashAlgorithm::Sha256,
            ZkCircuitFamily::PrivatePersonaClaimV1,
            ZkCircuitStage::ClaimBundle4,
        ) => 10_304,
        (
            ZkCredentialHashAlgorithm::Poseidon2,
            ZkCircuitFamily::CredentialSubjectClaimV1 | ZkCircuitFamily::PrivatePersonaClaimV1,
            ZkCircuitStage::Session
            | ZkCircuitStage::CredentialEnvelope
            | ZkCircuitStage::CredentialRoot,
        ) => 8_768,
        (
            ZkCredentialHashAlgorithm::Poseidon2,
            ZkCircuitFamily::CredentialSubjectClaimV1,
            ZkCircuitStage::Claim,
        ) => 9_152,
        (
            ZkCredentialHashAlgorithm::Poseidon2,
            ZkCircuitFamily::PrivatePersonaClaimV1,
            ZkCircuitStage::Claim,
        ) => 9_536,
        (
            ZkCredentialHashAlgorithm::Poseidon2,
            ZkCircuitFamily::CredentialSubjectClaimV1 | ZkCircuitFamily::PrivatePersonaClaimV1,
            ZkCircuitStage::ClaimBundle4,
        ) => 9_920,
        (
            ZkCredentialHashAlgorithm::Sha256,
            ZkCircuitFamily::CommonCredentialRootV1,
            ZkCircuitStage::PublicSession,
        ) => 9_152,
        (
            ZkCredentialHashAlgorithm::Poseidon2,
            ZkCircuitFamily::CommonCredentialRootV1,
            ZkCircuitStage::PublicSession,
        ) => 8_768,
        (
            ZkCredentialHashAlgorithm::Sha256 | ZkCredentialHashAlgorithm::Poseidon2,
            ZkCircuitFamily::CommonCredentialRootV1,
            ZkCircuitStage::RootAttestation,
        ) => 9_152,
        (
            ZkCredentialHashAlgorithm::Sha256 | ZkCredentialHashAlgorithm::Poseidon2,
            ZkCircuitFamily::CommonCredentialRootV1,
            ZkCircuitStage::RootStatus
            | ZkCircuitStage::Lineage
            | ZkCircuitStage::IssuerCredentialStatus
            | ZkCircuitStage::PrivatePersonaClaim
            | ZkCircuitStage::PublicPersonaClaim,
        ) => 9_536,
        (
            ZkCredentialHashAlgorithm::Sha256 | ZkCredentialHashAlgorithm::Poseidon2,
            ZkCircuitFamily::PersonaCredentialEvidenceV1,
            ZkCircuitStage::EvidenceIssuerEnvelope
            | ZkCircuitStage::EvidenceClaimRoot
            | ZkCircuitStage::EvidenceSignedValidity,
        ) => 9_152,
        (
            ZkCredentialHashAlgorithm::Sha256 | ZkCredentialHashAlgorithm::Poseidon2,
            ZkCircuitFamily::PersonaCredentialEvidenceV1,
            ZkCircuitStage::EvidencePublicClaim
            | ZkCircuitStage::EvidencePrivateClaim
            | ZkCircuitStage::EvidenceCurrentState,
        ) => 9_536,
        (_, _, _) => return Err(ZkError::new(ZkErrorReason::UnsupportedCircuit)),
    };
    Ok(len)
}
