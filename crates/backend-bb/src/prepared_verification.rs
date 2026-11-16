// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    circuits::ZkCircuitRef, errors::ZkError,
    persona_evidence::ZkPersonaCredentialEvidenceStageProof, proofs::ZkProofSuite,
};

use crate::{proof_lengths::validate_expected_proof_len, BbExactCircuitArtifacts};

#[cfg(kani)]
#[path = "prepared_verification/tests/proofs.rs"]
mod proofs;

pub(crate) fn validate_stage_proof_length(
    proof: &ZkPersonaCredentialEvidenceStageProof,
) -> Result<(), ZkError> {
    proof.proof_suite().require_production()?;
    validate_expected_proof_len(
        proof.public_inputs().circuit_ref(),
        proof.proof_bytes().as_bytes().len(),
    )
}

pub(crate) fn verify_prepared_stage_with(
    proof: &ZkPersonaCredentialEvidenceStageProof,
    resolve: impl FnOnce(ZkCircuitRef, ZkProofSuite) -> Result<BbExactCircuitArtifacts, ZkError>,
    verify: impl FnOnce(
        &ZkPersonaCredentialEvidenceStageProof,
        &BbExactCircuitArtifacts,
    ) -> Result<(), ZkError>,
) -> Result<(), ZkError> {
    // Standalone requests cross this gate even when no presentation preflight
    // ran. Artifact resolution and the linked command can both be expensive.
    validate_stage_proof_length(proof)?;
    let artifacts = resolve(proof.public_inputs().circuit_ref(), proof.proof_suite())?;
    verify(proof, &artifacts)
}
