// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    artifacts::ZkArtifactManifestDigest,
    capabilities::{circuit_ref_capabilities, ZkCircuitCapabilities},
    circuits::{ZkCircuitRef, ZkCredentialHashAlgorithm},
    claim_bundle::{ZkClaimProofBundleKind, ZkClaimProofBundleStage},
    errors::ZkError,
    proofs::ZkProofSuite,
};
use reallyme_zk_artifacts::{
    ArtifactDigests, ArtifactManifestPin, ArtifactToolchain, Digest32, ProductionArtifactManifest,
};

pub(super) fn manifest(
    profile: ZkClaimProofBundleKind,
    lane: ZkCredentialHashAlgorithm,
    stage: ZkClaimProofBundleStage,
    identity: ZkArtifactManifestDigest,
    key: Digest32,
) -> Result<ProductionArtifactManifest, ZkError> {
    let reference = profile.source_ref(lane, stage);
    let capabilities = circuit_ref_capabilities(reference)?;
    let toolchain = ArtifactToolchain::try_from_versions("1", "6")?;
    let digests = ArtifactDigests {
        noir_source_sha256: Digest32::from_bytes([1; 32]),
        bytecode_sha256: Digest32::from_bytes([2; 32]),
        verification_key_sha256: key,
        capability_registry_sha256: Digest32::from_bytes([3; 32]),
        vector_set_sha256: vec![Digest32::from_bytes([4; 32])],
    };
    ProductionArtifactManifest::try_new(
        profile,
        stage,
        reference,
        ArtifactManifestPin::try_new(ZkProofSuite::PRODUCTION, identity)?,
        toolchain,
        capabilities,
        digests,
    )
}

// Both calls during fixture construction must see the same capabilities.
// The harnesses check artifact pins and dispatch, with capability registry
// validity covered separately by the API and artifact tests.
#[allow(dead_code, reason = "Kani resolves this function from stub attributes")]
pub(super) fn model_capabilities(_: ZkCircuitRef) -> Result<ZkCircuitCapabilities, ZkError> {
    use reallyme_zk_api::capabilities::{PersonaBinding, SubjectBinding};
    Ok(ZkCircuitCapabilities {
        subject_binding: SubjectBinding::Forbidden,
        persona_binding: PersonaBinding::Forbidden,
        may_be_correlated: false,
        disclosure_modes: &[],
        predicate_types: &[],
        semantic_guarantees: &[],
    })
}
