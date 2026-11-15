// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    artifacts::ZkArtifactIdentity,
    circuits::{ZkCircuitRef, ZkCredentialHashAlgorithm},
    claim_bundle::{
        ZkClaimProofBundle, ZkClaimProofBundleKind, ZkClaimProofBundleStage,
        ZkClaimProofBundleStageProof,
    },
    errors::{ZkError, ZkErrorReason},
    proofs::{ZkProof, ZkProofSuite, ZkSessionBinding},
};
use reallyme_zk_artifacts::ProductionArtifactManifest;

use crate::{
    linked::{BbStageVerifyRequest, LinkedBarretenbergBackend},
    proof_lengths::validate_claim_bundle_proof_lengths,
};

use super::{
    validation::{validate_hash_lane, validate_resolved_manifest, validate_stage_ref},
    BarretenbergArtifactResolver, BarretenbergBundleProvider,
};

impl<B: LinkedBarretenbergBackend, R: BarretenbergArtifactResolver>
    BarretenbergBundleProvider<B, R>
{
    pub(super) fn verify_required_bundle_stages(
        &self,
        bundle: &ZkClaimProofBundle,
        expected_binding: ZkSessionBinding,
    ) -> Result<(), ZkError> {
        if bundle.proof_suite() == ZkProofSuite::PRODUCTION {
            validate_claim_bundle_proof_lengths(bundle)?;
        }
        let profile = bundle.bundle_kind();
        let mut credential_hash_algorithm = None;

        verify_required_stages(
            bundle.stage_proofs(),
            ZkClaimProofBundleStageProof::stage,
            |stage, stage_proof| {
                let proof = stage_proof.proof();
                let circuit_ref = proof.circuit_ref();

                validate_stage_ref(profile, stage, circuit_ref)?;
                validate_hash_lane(&mut credential_hash_algorithm, circuit_ref)?;
                expected_binding.decode_and_validate(circuit_ref, proof.public_inputs())?;
                self.verify_resolved_stage(profile, stage, proof, expected_binding)
            },
        )
    }

    fn verify_resolved_stage(
        &self,
        profile: ZkClaimProofBundleKind,
        stage: ZkClaimProofBundleStage,
        proof: &ZkProof,
        expected_binding: ZkSessionBinding,
    ) -> Result<(), ZkError> {
        let circuit_ref = proof.circuit_ref();
        let proof_suite = proof.proof_suite();
        let artifacts = self
            .artifact_resolver
            .resolve_stage_verification_artifacts(profile, stage, circuit_ref, proof_suite)?;
        validate_verification_manifest(
            profile,
            stage,
            circuit_ref,
            proof_suite,
            proof.artifact_identity(),
            artifacts.manifest(),
        )?;
        self.backend.verify_stage(BbStageVerifyRequest {
            bundle_kind: profile,
            stage,
            circuit_ref,
            proof_suite,
            artifacts: &artifacts,
            proof,
            expected_binding,
        })
    }
}

pub(super) fn validate_bundle_manifest_query(
    configured_profile: ZkClaimProofBundleKind,
    configured_lane: ZkCredentialHashAlgorithm,
    configured_suite: ZkProofSuite,
    profile: ZkClaimProofBundleKind,
    circuit_ref: ZkCircuitRef,
    proof_suite: ZkProofSuite,
) -> Result<(), ZkError> {
    if configured_profile != profile || configured_lane != circuit_ref.credential_hash_algorithm {
        return Err(ZkError::new(ZkErrorReason::ArtifactMismatch));
    }
    if configured_suite != proof_suite {
        return Err(ZkError::new(ZkErrorReason::UnsupportedProofSuite));
    }
    Ok(())
}

pub(super) fn validate_verification_manifest(
    profile: ZkClaimProofBundleKind,
    stage: ZkClaimProofBundleStage,
    circuit_ref: ZkCircuitRef,
    proof_suite: ZkProofSuite,
    identity: ZkArtifactIdentity,
    manifest: &ProductionArtifactManifest,
) -> Result<(), ZkError> {
    validate_resolved_manifest(profile, stage, circuit_ref, manifest)?;
    if proof_suite != manifest.proof_suite() {
        return Err(ZkError::new(ZkErrorReason::UnsupportedProofSuite));
    }
    if identity != manifest.manifest_sha256().into() {
        return Err(ZkError::new(ZkErrorReason::ArtifactMismatch));
    }
    Ok(())
}

pub(super) fn verify_required_stages<T>(
    stage_proofs: &[T],
    stage_of: impl Fn(&T) -> ZkClaimProofBundleStage,
    mut verify: impl FnMut(ZkClaimProofBundleStage, &T) -> Result<(), ZkError>,
) -> Result<(), ZkError> {
    let required = ZkClaimProofBundleStage::ALL;
    if stage_proofs.len() != required.len() {
        return Err(ZkError::new(if stage_proofs.len() < required.len() {
            ZkErrorReason::MissingStage
        } else {
            ZkErrorReason::DuplicateStage
        }));
    }

    // The bundle owner already enforces this shape. The verification loop
    // independently requires every registry stage in that same order.
    for (&stage, proof) in required.iter().zip(stage_proofs) {
        if stage_of(proof) != stage {
            return Err(ZkError::new(ZkErrorReason::StageMismatch));
        }
        verify(stage, proof)?;
    }
    Ok(())
}
