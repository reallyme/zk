// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared BBAPI raw-field framing after each profile validates its own ABI.

use reallyme_zk_api::{
    artifacts::{ZkArtifactIdentity, ZkArtifactSetIdentity},
    circuits::ZkCircuitRef,
    common_root::ZkCommonCredentialRootRawPublicInputs,
    errors::{ZkError, ZkErrorReason},
    persona_evidence::ZkPersonaCredentialEvidenceStageProof,
    proofs::{ZkProofBytes, ZkProofSuite},
};
use reallyme_zk_artifacts::{ArtifactKind, VerifiedArtifactBytes};
use zeroize::Zeroizing;

use super::BbapiCircuitVerifyCommand;
use crate::{
    bbapi_abi::{
        message::{BbapiLimits, BbapiMessage},
        pack::{
            pack_array_header, pack_bin, pack_field_vector, pack_map_header, pack_str,
            pack_verify_settings,
        },
    },
    proof_lengths::validate_expected_proof_len,
    BbExactCircuitArtifacts,
};

#[cfg(kani)]
#[path = "raw_verify/tests/proofs.rs"]
mod proofs;

impl BbapiCircuitVerifyCommand {
    /// Builds a verify command for common-credential-root raw public inputs.
    pub(crate) fn try_new_raw_common_credential_root(
        verification_key: &VerifiedArtifactBytes,
        circuit_ref: ZkCircuitRef,
        proof_suite: ZkProofSuite,
        proof_bytes: &ZkProofBytes,
        public_inputs: &ZkCommonCredentialRootRawPublicInputs,
    ) -> Result<Self, ZkError> {
        if public_inputs.circuit_ref() != circuit_ref {
            return Err(ZkError::new(ZkErrorReason::StageMismatch));
        }
        Self::try_new_raw_fields(
            verification_key,
            circuit_ref,
            proof_suite,
            proof_bytes,
            public_inputs.as_bytes(),
        )
    }

    /// Builds a verify command from the separately validated prepared ABI.
    pub(crate) fn try_new_raw_prepared(
        artifacts: &BbExactCircuitArtifacts,
        proof: &ZkPersonaCredentialEvidenceStageProof,
    ) -> Result<Self, ZkError> {
        let suite = proof.proof_suite();
        suite.require_production()?;
        let public_inputs = proof.public_inputs();
        let circuit_ref = public_inputs.circuit_ref();
        check_prepared_artifact_route(
            circuit_ref,
            artifacts.circuit_ref(),
            proof.artifact_set_identity_sha256(),
            artifacts.artifact_identity(),
        )?;
        Self::try_new_raw_fields(
            artifacts.verification_key(),
            circuit_ref,
            suite,
            proof.proof_bytes(),
            public_inputs.as_bytes(),
        )
    }

    fn try_new_raw_fields(
        verification_key: &VerifiedArtifactBytes,
        circuit_ref: ZkCircuitRef,
        proof_suite: ZkProofSuite,
        proof_bytes: &ZkProofBytes,
        public_inputs: &[u8],
    ) -> Result<Self, ZkError> {
        if verification_key.kind() != ArtifactKind::VerificationKey {
            return Err(ZkError::new(ZkErrorReason::ArtifactMismatch));
        }
        if proof_suite != ZkProofSuite::PRODUCTION {
            return Err(ZkError::new(ZkErrorReason::UnsupportedProofSuite));
        }
        // Raw lanes pin the exact production proof length per circuit, as the
        // staged lane does, before any bytes reach the backend.
        validate_expected_proof_len(circuit_ref, proof_bytes.as_bytes().len())?;

        let mut encoded = Zeroizing::new(Vec::new());
        pack_array_header(&mut encoded, 1)?;
        pack_array_header(&mut encoded, 2)?;
        pack_str(&mut encoded, "CircuitVerify")?;
        pack_map_header(&mut encoded, 4)?;
        pack_str(&mut encoded, "verification_key")?;
        pack_bin(&mut encoded, verification_key.as_bytes())?;
        pack_str(&mut encoded, "public_inputs")?;
        pack_field_vector(&mut encoded, public_inputs)?;
        pack_str(&mut encoded, "proof")?;
        pack_field_vector(&mut encoded, proof_bytes.as_bytes())?;
        pack_str(&mut encoded, "settings")?;
        pack_verify_settings(&mut encoded, BbapiLimits::standard())?;

        let message = BbapiMessage::try_from_slice(encoded.as_slice())?;
        if message.as_bytes().len() != encoded.len() {
            return Err(ZkError::new(ZkErrorReason::BackendFailure));
        }
        Ok(Self { encoded })
    }
}

fn check_prepared_artifact_route(
    expected_circuit: ZkCircuitRef,
    resolved_circuit: ZkCircuitRef,
    expected_identity: ZkArtifactSetIdentity,
    resolved_identity: ZkArtifactIdentity,
) -> Result<(), ZkError> {
    if resolved_circuit != expected_circuit {
        return Err(ZkError::new(ZkErrorReason::StageMismatch));
    }
    if resolved_identity != expected_identity.into() {
        return Err(ZkError::new(ZkErrorReason::ArtifactMismatch));
    }
    Ok(())
}
