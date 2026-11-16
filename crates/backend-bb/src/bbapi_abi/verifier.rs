// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    errors::{ZkError, ZkErrorReason},
    proofs::ZkProofSuite,
};

use super::{decode_circuit_verify_response, BbapiCircuitVerifyCommand};
use crate::{
    BbCommonCredentialRootRawVerifyRequest, BbExactCircuitVerifyRequest, BbStageVerifyRequest,
};

#[cfg(kani)]
#[path = "verifier/tests/proofs/mod.rs"]
mod proofs;

pub(crate) fn admit_stage(
    request: BbStageVerifyRequest<'_>,
) -> Result<BbapiCircuitVerifyCommand, ZkError> {
    if request.proof_suite != ZkProofSuite::PRODUCTION
        || request.proof.proof_suite() != ZkProofSuite::PRODUCTION
        || request.artifacts.manifest().proof_suite() != ZkProofSuite::PRODUCTION
    {
        return Err(ZkError::new(ZkErrorReason::UnsupportedProofSuite));
    }
    if request.proof.circuit_ref() != request.circuit_ref
        || request.artifacts.manifest().bundle_kind() != request.bundle_kind
        || request.artifacts.manifest().stage() != request.stage
        || request.artifacts.manifest().circuit_ref() != request.circuit_ref
    {
        return Err(ZkError::new(ZkErrorReason::StageMismatch));
    }
    if request.proof.artifact_identity() != request.artifacts.manifest().manifest_sha256().into() {
        return Err(ZkError::new(ZkErrorReason::ArtifactMismatch));
    }
    request
        .expected_binding
        .decode_and_validate(request.circuit_ref, request.proof.public_inputs())?;

    BbapiCircuitVerifyCommand::try_new(request.artifacts.verification_key(), request.proof)
}

pub(crate) fn admit_exact(
    request: BbExactCircuitVerifyRequest<'_>,
) -> Result<BbapiCircuitVerifyCommand, ZkError> {
    if request.proof_suite != ZkProofSuite::PRODUCTION
        || request.proof.proof_suite() != ZkProofSuite::PRODUCTION
    {
        return Err(ZkError::new(ZkErrorReason::UnsupportedProofSuite));
    }
    if request.proof.circuit_ref() != request.circuit_ref
        || request.artifacts.circuit_ref() != request.circuit_ref
    {
        return Err(ZkError::new(ZkErrorReason::StageMismatch));
    }
    if request.proof.artifact_identity() != request.artifact_identity {
        return Err(ZkError::new(ZkErrorReason::ArtifactMismatch));
    }
    if request.artifacts.artifact_identity() != request.artifact_identity {
        return Err(ZkError::new(ZkErrorReason::ArtifactMismatch));
    }
    request
        .expected_binding
        .decode_and_validate(request.circuit_ref, request.proof.public_inputs())?;

    BbapiCircuitVerifyCommand::try_new(request.artifacts.verification_key(), request.proof)
}

pub(crate) fn admit_common_root(
    request: BbCommonCredentialRootRawVerifyRequest<'_>,
) -> Result<BbapiCircuitVerifyCommand, ZkError> {
    if request.proof_suite != ZkProofSuite::PRODUCTION {
        return Err(ZkError::new(ZkErrorReason::UnsupportedProofSuite));
    }
    if request.artifacts.circuit_ref() != request.circuit_ref
        || request.public_inputs.circuit_ref() != request.circuit_ref
    {
        return Err(ZkError::new(ZkErrorReason::StageMismatch));
    }
    if request.artifacts.artifact_identity() != request.artifact_identity {
        return Err(ZkError::new(ZkErrorReason::ArtifactMismatch));
    }

    BbapiCircuitVerifyCommand::try_new_raw_common_credential_root(
        request.artifacts.verification_key(),
        request.circuit_ref,
        request.proof_suite,
        request.proof_bytes,
        request.public_inputs,
    )
}

// Hold the admitted process guard through the call and decoding of its
// response. Command construction failure reaches neither operation.
pub(crate) fn verify_command<G, R: AsRef<[u8]>>(
    command: Result<BbapiCircuitVerifyCommand, ZkError>,
    acquire_ready: impl FnOnce() -> Result<G, ZkError>,
    call: impl FnOnce(&[u8]) -> Result<R, ZkError>,
) -> Result<(), ZkError> {
    let command = command?;
    let _process_guard = acquire_ready()?;
    let response = call(command.as_bytes())?;
    decode_circuit_verify_response(response.as_ref())
}
