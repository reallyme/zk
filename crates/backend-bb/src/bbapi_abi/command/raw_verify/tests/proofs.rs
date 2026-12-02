// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    artifacts::{ZkArtifactManifestDigest, ZkArtifactSetIdentity},
    capabilities::{PersonaBinding, SubjectBinding, ZkCircuitCapabilities},
    circuits::{ZkCircuitStage, ZkCredentialHashAlgorithm as Lane},
    persona_evidence::{
        ZkPersonaCredentialEvidenceMode as Mode,
        ZkPersonaCredentialEvidenceRawPublicInputs as Inputs,
        ZkPersonaCredentialEvidenceSourceStage as Stage, ZkPersonaCredentialEvidenceStageProof,
    },
};
use reallyme_zk_artifacts::Digest32;

use super::{
    check_prepared_artifact_route, ArtifactKind, BbExactCircuitArtifacts,
    BbapiCircuitVerifyCommand, VerifiedArtifactBytes, Zeroizing, ZkCircuitRef, ZkError,
    ZkErrorReason, ZkProofBytes, ZkProofSuite,
};

const STAGES: [Stage; 6] = [
    Stage::IssuerEnvelope,
    Stage::ClaimRoot,
    Stage::SignedValidity,
    Stage::PublicClaim,
    Stage::PrivateClaim,
    Stage::CurrentState,
];

#[kani::proof]
#[kani::unwind(35)]
#[kani::stub(
    reallyme_zk_api::persona_credential_evidence_public_inputs::validate,
    admitted_input
)]
#[kani::stub(
    reallyme_zk_api::persona_credential_evidence_public_inputs::stage_from_ref,
    admitted_source
)]
#[kani::stub(
    reallyme_zk_api::capabilities::circuit_ref_capabilities,
    modeled_capabilities
)]
#[kani::stub(Digest32::sha256, modeled_hash)]
#[kani::stub(BbapiCircuitVerifyCommand::try_new_raw_fields, model_command)]
#[kani::stub(zeroize::optimization_barrier, zeroize_model::optimization_barrier)]
fn prepared_command_uses_only_exact_artifacts_and_original_inputs() {
    verify_prepared_command().expect("fixture owners meet the admitted boundary");
}

fn verify_prepared_command() -> Result<(), ZkError> {
    let (lane, stage) = source_coordinate();
    let source = stage.source_ref(lane);
    let mode = match stage {
        Stage::PublicClaim => Mode::PublicPersonaV1,
        Stage::PrivateClaim => Mode::PrivatePersonaOneTimeV1,
        _ if kani::any() => Mode::PublicPersonaV1,
        _ => Mode::PrivatePersonaOneTimeV1,
    };
    let suite = if kani::any() {
        ZkProofSuite::PRODUCTION
    } else {
        ZkProofSuite::BarretenbergUltraHonkPoseidon2ZkNoIpa
    };
    let input = [lane_marker(lane)?, stage_marker(source.stage)?, kani::any()];
    let proof_bytes: [u8; 2] = kani::any();
    let identity = ZkArtifactSetIdentity::from_bytes([1; 32]);
    let proof = ZkPersonaCredentialEvidenceStageProof::try_from_parts(
        mode,
        suite,
        identity,
        ZkProofBytes::try_copy_from_slice(&proof_bytes)?,
        Inputs::try_copy_from_slice(source, &input)?,
    )?;
    let same_identity: bool = kani::any();
    let resolved_identity = if same_identity {
        identity
    } else {
        ZkArtifactSetIdentity::from_bytes([2; 32])
    };
    let bytecode = [0x71];
    let key = [0x6b, kani::any()];
    let artifacts = BbExactCircuitArtifacts::try_new(
        source,
        resolved_identity,
        VerifiedArtifactBytes::try_copy_from_slice(
            ArtifactKind::AcirBytecode,
            &bytecode,
            Digest32::sha256(&bytecode),
        )?,
        VerifiedArtifactBytes::try_copy_from_slice(
            ArtifactKind::VerificationKey,
            &key,
            Digest32::sha256(&key),
        )?,
    )?;
    let result = BbapiCircuitVerifyCommand::try_new_raw_prepared(&artifacts, &proof);
    let expected = if suite != ZkProofSuite::PRODUCTION {
        Some(ZkErrorReason::UnsupportedProofSuite)
    } else if !same_identity {
        Some(ZkErrorReason::ArtifactMismatch)
    } else {
        None
    };
    assert_eq!(result.as_ref().err().map(|error| error.reason()), expected);
    if let Ok(command) = result {
        assert_eq!(
            command.as_bytes(),
            [
                key[0],
                key[1],
                proof_bytes[0],
                proof_bytes[1],
                input[0],
                input[1],
                input[2]
            ]
        );
    }
    kani::cover!(expected.is_none() && source == Stage::PublicClaim.source_ref(Lane::Sha256));
    kani::cover!(expected.is_none() && source == Stage::PrivateClaim.source_ref(Lane::Poseidon2));
    kani::cover!(expected == Some(ZkErrorReason::ArtifactMismatch));
    kani::cover!(expected == Some(ZkErrorReason::UnsupportedProofSuite));
    Ok(())
}

#[kani::proof]
#[kani::unwind(35)]
fn prepared_artifact_route_rejects_foreign_stage_lane_revision_and_identity() {
    let (lane, stage) = source_coordinate();
    let (resolved_lane, resolved_stage) = source_coordinate();
    let source = stage.source_ref(lane);
    let mut resolved_source = resolved_stage.source_ref(resolved_lane);
    resolved_source.revision = kani::any();
    let expected_bytes: [u8; 32] = kani::any();
    let resolved_bytes: [u8; 32] = kani::any();
    let manifest_identity = kani::any();
    let expected_identity = ZkArtifactSetIdentity::from_bytes(expected_bytes);
    let resolved_identity = if manifest_identity {
        ZkArtifactManifestDigest::from_bytes(resolved_bytes).into()
    } else {
        ZkArtifactSetIdentity::from_bytes(resolved_bytes).into()
    };
    let failure = if stage != resolved_stage
        || lane != resolved_lane
        || source.revision != resolved_source.revision
    {
        Some(ZkErrorReason::StageMismatch)
    } else if manifest_identity || expected_bytes != resolved_bytes {
        Some(ZkErrorReason::ArtifactMismatch)
    } else {
        None
    };
    let result = check_prepared_artifact_route(
        source,
        resolved_source,
        expected_identity,
        resolved_identity,
    );
    assert_eq!(result.err().map(|error| error.reason()), failure);
    let same_identity = !manifest_identity && expected_bytes == resolved_bytes;
    let current_revision = source.revision == resolved_source.revision;
    kani::cover!(failure.is_none());
    kani::cover!(
        failure == Some(ZkErrorReason::StageMismatch)
            && same_identity
            && current_revision
            && stage == resolved_stage
            && lane == Lane::Sha256
            && resolved_lane == Lane::Poseidon2
    );
    kani::cover!(
        failure == Some(ZkErrorReason::StageMismatch)
            && same_identity
            && current_revision
            && stage == resolved_stage
            && lane == Lane::Poseidon2
            && resolved_lane == Lane::Sha256
    );
    kani::cover!(
        failure == Some(ZkErrorReason::StageMismatch)
            && same_identity
            && current_revision
            && lane == resolved_lane
            && stage == Stage::IssuerEnvelope
            && resolved_stage == Stage::ClaimRoot
    );
    kani::cover!(
        failure == Some(ZkErrorReason::ArtifactMismatch)
            && manifest_identity
            && expected_bytes == resolved_bytes
    );
}

fn source_coordinate() -> (Lane, Stage) {
    let lane = if kani::any() {
        Lane::Sha256
    } else {
        Lane::Poseidon2
    };
    let position: usize = kani::any();
    kani::assume(position < STAGES.len());
    (lane, STAGES[position])
}

fn lane_marker(lane: Lane) -> Result<u8, ZkError> {
    match lane {
        Lane::Sha256 => Ok(1),
        Lane::Poseidon2 => Ok(2),
        _ => Err(ZkError::new(ZkErrorReason::UnsupportedCircuit)),
    }
}

fn stage_marker(stage: ZkCircuitStage) -> Result<u8, ZkError> {
    match stage {
        ZkCircuitStage::EvidenceIssuerEnvelope => Ok(1),
        ZkCircuitStage::EvidenceClaimRoot => Ok(2),
        ZkCircuitStage::EvidenceSignedValidity => Ok(3),
        ZkCircuitStage::EvidencePublicClaim => Ok(4),
        ZkCircuitStage::EvidencePrivateClaim => Ok(5),
        ZkCircuitStage::EvidenceCurrentState => Ok(6),
        _ => Err(ZkError::new(ZkErrorReason::UnsupportedCircuit)),
    }
}

#[allow(dead_code, reason = "Kani resolves the model from the stub attribute")]
fn model_command(
    key: &VerifiedArtifactBytes,
    circuit_ref: ZkCircuitRef,
    suite: ZkProofSuite,
    proof: &ZkProofBytes,
    public: &[u8],
) -> Result<BbapiCircuitVerifyCommand, ZkError> {
    assert_eq!(key.kind(), ArtifactKind::VerificationKey);
    assert_eq!(key.as_bytes().len(), 2);
    assert_eq!(proof.as_bytes().len(), 2);
    assert_eq!(public.len(), 3);
    assert_eq!(
        public[0],
        lane_marker(circuit_ref.credential_hash_algorithm)?
    );
    assert_eq!(public[1], stage_marker(circuit_ref.stage)?);
    assert_eq!(suite, ZkProofSuite::PRODUCTION);
    let mut encoded = Zeroizing::new(Vec::new());
    encoded.extend_from_slice(key.as_bytes());
    encoded.extend_from_slice(proof.as_bytes());
    encoded.extend_from_slice(public);
    Ok(BbapiCircuitVerifyCommand { encoded })
}

#[allow(dead_code, reason = "Kani resolves the model from the stub attribute")]
fn admitted_input(_: Stage, bytes: &[u8]) -> Result<(), ZkError> {
    assert_eq!(bytes.len(), 3);
    Ok(())
}

// The command proof begins with a typed, registered source. Model the
// source lookup without scanning the full registry during every admission
// check. Exact raw owner construction is exercised against all 12 circuits
// by the sealed prepared scope and the linked qualification.
#[allow(dead_code, reason = "Kani resolves the model from the stub attribute")]
fn admitted_source(reference: ZkCircuitRef) -> Result<Stage, ZkError> {
    let unsupported = ZkError::new(ZkErrorReason::UnsupportedCircuit);
    let stage = match reference.stage {
        ZkCircuitStage::EvidenceIssuerEnvelope => Stage::IssuerEnvelope,
        ZkCircuitStage::EvidenceClaimRoot => Stage::ClaimRoot,
        ZkCircuitStage::EvidenceSignedValidity => Stage::SignedValidity,
        ZkCircuitStage::EvidencePublicClaim => Stage::PublicClaim,
        ZkCircuitStage::EvidencePrivateClaim => Stage::PrivateClaim,
        ZkCircuitStage::EvidenceCurrentState => Stage::CurrentState,
        _ => return Err(unsupported),
    };
    if stage.source_ref(reference.credential_hash_algorithm) != reference {
        return Err(unsupported);
    }
    Ok(stage)
}

#[allow(dead_code, reason = "Kani resolves the model from the stub attribute")]
fn modeled_capabilities(_: ZkCircuitRef) -> Result<ZkCircuitCapabilities, ZkError> {
    Ok(ZkCircuitCapabilities {
        subject_binding: SubjectBinding::Forbidden,
        persona_binding: PersonaBinding::Forbidden,
        may_be_correlated: false,
        disclosure_modes: &[],
        predicate_types: &[],
        semantic_guarantees: &[],
    })
}

#[allow(dead_code, reason = "Kani resolves the model from the stub attribute")]
fn modeled_hash(bytes: &[u8]) -> Digest32 {
    assert!(bytes.len() <= 2);
    let mut digest = [0; 32];
    digest[..bytes.len()].copy_from_slice(bytes);
    Digest32::from_bytes(digest)
}

#[path = "../../../tests/zeroize_model.rs"]
mod zeroize_model;
