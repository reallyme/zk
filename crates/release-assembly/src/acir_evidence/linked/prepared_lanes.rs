// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::path::Path;

use reallyme_zk_api::{
    circuits::{ZkCircuitRef, ZkCircuitStage},
    errors::ZkErrorReason,
    persona_evidence::{
        ZkPersonaCredentialEvidenceMode as Mode, ZkPersonaCredentialEvidenceRawPublicInputs,
        ZkPersonaCredentialEvidenceStageProof,
        PERSONA_CREDENTIAL_EVIDENCE_V1_MAX_RAW_PUBLIC_INPUT_BYTES,
    },
    proofs::{ZkProofBytes, ZkProofSuite, MAX_PROOF_BYTES},
};
use reallyme_zk_backend_bb::BbExactCircuitArtifacts;
use reallyme_zk_proto_codec::release::{ReleaseIndex, ReleasePersonaCredentialEvidenceArtifactPin};

use super::{
    circuit_directory,
    lane_evidence::{
        mismatched_evidence, opposite_lane, read_checked, record_for, require_rejection,
    },
    read_verified, ArtifactKind, Error, PersonaCredentialEvidenceArtifactLayout, Qualification,
    Record, VerifiedArtifactBytes,
};

pub(super) fn verify_separation(
    qualification: &Qualification<'_>,
    release_root: &Path,
    index: &ReleaseIndex,
    records: &[Record],
) -> Result<(), Error> {
    let pins = index.persona_credential_evidence_artifacts();
    for &target in pins {
        let circuit = target.circuit_ref();
        let foreign_lane = ZkCircuitRef {
            credential_hash_algorithm: opposite_lane(circuit)?,
            ..circuit
        };
        let foreign_mode_stage = match circuit.stage {
            ZkCircuitStage::EvidencePublicClaim => Some(ZkCircuitStage::EvidencePrivateClaim),
            ZkCircuitStage::EvidencePrivateClaim => Some(ZkCircuitStage::EvidencePublicClaim),
            _ => None,
        };
        let foreign_mode = foreign_mode_stage.map(|stage| ZkCircuitRef { stage, ..circuit });
        let target_record = record_for(records, circuit)?;
        for foreign_ref in std::iter::once(foreign_lane).chain(foreign_mode) {
            let foreign = pins
                .iter()
                .copied()
                .find(|pin| pin.circuit_ref() == foreign_ref)
                .ok_or_else(mismatched_evidence)?;
            verify_pair(
                qualification,
                release_root,
                target,
                foreign,
                target_record,
                record_for(records, foreign_ref)?,
            )?;
        }
    }
    Ok(())
}

fn verify_pair(
    qualification: &Qualification<'_>,
    release_root: &Path,
    target: ReleasePersonaCredentialEvidenceArtifactPin,
    foreign: ReleasePersonaCredentialEvidenceArtifactPin,
    target_record: &Record,
    foreign_record: &Record,
) -> Result<(), Error> {
    let circuit = target.circuit_ref();
    let foreign_ref = foreign.circuit_ref();
    let target_dir = circuit_directory(qualification.scratch, circuit);
    let foreign_dir = circuit_directory(qualification.scratch, foreign_ref);
    let layout = PersonaCredentialEvidenceArtifactLayout::try_new(release_root, circuit)?;
    let bytecode = read_verified(
        &layout.program(),
        ArtifactKind::AcirBytecode,
        target.bytecode_sha256(),
    )?;
    let key = read_verified(
        &target_dir.join("regenerated-key/vk"),
        ArtifactKind::VerificationKey,
        target.verification_key_sha256(),
    )?;
    let artifacts = BbExactCircuitArtifacts::try_new(
        circuit,
        target.artifact_identity_sha256(),
        bytecode,
        key,
    )?;
    let foreign_key = read_verified(
        &foreign_dir.join("regenerated-key/vk"),
        ArtifactKind::VerificationKey,
        foreign.verification_key_sha256(),
    )?;
    require_rejection(
        circuit,
        VerifiedArtifactBytes::try_copy_from_slice(
            ArtifactKind::VerificationKey,
            foreign_key.as_bytes(),
            target.verification_key_sha256(),
        ),
        ZkErrorReason::ArtifactMismatch,
    )?;

    let proof = read_checked(
        &foreign_dir.join("proof"),
        MAX_PROOF_BYTES,
        foreign_record.proof,
    )?;
    let target_proof = read_checked(
        &target_dir.join("proof"),
        MAX_PROOF_BYTES,
        target_record.proof,
    )?;
    let raw = read_checked(
        &foreign_dir.join("public-inputs"),
        PERSONA_CREDENTIAL_EVIDENCE_V1_MAX_RAW_PUBLIC_INPUT_BYTES,
        foreign_record.public_inputs,
    )?;
    if circuit.stage != foreign_ref.stage {
        let target_raw = read_checked(
            &target_dir.join("public-inputs"),
            PERSONA_CREDENTIAL_EVIDENCE_V1_MAX_RAW_PUBLIC_INPUT_BYTES,
            target_record.public_inputs,
        )?;
        // Require the proof to reach linked verification with the same
        // statement and proof size in either disclosure direction.
        if raw.as_slice() != target_raw.as_slice() || proof.len() != target_proof.len() {
            return Err(mismatched_evidence());
        }
    }
    let proof_rejection = if proof.len() == target_proof.len() {
        ZkErrorReason::InvalidProof
    } else {
        ZkErrorReason::InvalidProofEncoding
    };
    let target_mode = claim_mode(circuit.stage);
    let modes: &[Mode] = match &target_mode {
        Some(mode) => core::slice::from_ref(mode),
        None => &[Mode::PublicPersonaV1, Mode::PrivatePersonaOneTimeV1],
    };
    for &mode in modes {
        for (mode, reference, identity, expected) in [
            (
                claim_mode(foreign_ref.stage).unwrap_or(mode),
                foreign_ref,
                foreign.artifact_identity_sha256(),
                ZkErrorReason::StageMismatch,
            ),
            (
                mode,
                circuit,
                foreign.artifact_identity_sha256(),
                ZkErrorReason::ArtifactMismatch,
            ),
            (
                mode,
                circuit,
                target.artifact_identity_sha256(),
                proof_rejection,
            ),
        ] {
            // Preserve the whole foreign proof and raw field stream. Once
            // exact destination metadata is in place, only proof admission
            // and verification under the regenerated pinned key may reject.
            let inputs =
                ZkPersonaCredentialEvidenceRawPublicInputs::try_copy_from_slice(reference, &raw)?;
            let candidate = ZkPersonaCredentialEvidenceStageProof::try_from_parts(
                mode,
                ZkProofSuite::PRODUCTION,
                identity,
                ZkProofBytes::try_copy_from_slice(&proof)?,
                inputs,
            )?;
            require_rejection(
                circuit,
                qualification
                    .backend
                    .verify_persona_credential_evidence_stage_exact_circuit(&candidate, &artifacts),
                expected,
            )?;
        }
    }
    Ok(())
}

fn claim_mode(stage: ZkCircuitStage) -> Option<Mode> {
    match stage {
        ZkCircuitStage::EvidencePublicClaim => Some(Mode::PublicPersonaV1),
        ZkCircuitStage::EvidencePrivateClaim => Some(Mode::PrivatePersonaOneTimeV1),
        _ => None,
    }
}
