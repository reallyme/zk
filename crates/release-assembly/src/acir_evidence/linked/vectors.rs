// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Replay the exact shipped vector cases through the production verifier.

use reallyme_zk_api::{circuits::ZkCredentialHashAlgorithm, claim_bundle::ZkClaimProofBundleKind};
use reallyme_zk_artifact_package::ReleasePackageLayout;
use reallyme_zk_artifacts::{Digest32, ProductionBundleManifest};
use reallyme_zk_backend_bb::{
    BarretenbergBundleProvider, ManifestBackedArtifactResolver, NativeBarretenbergBackend,
    NativeFilesystemArtifactStore,
};
use reallyme_zk_conformance::run_claim_proof_bundle_verification_vectors;
use reallyme_zk_proto_codec::{
    release::ReleaseIndex, verification_vector::MAX_ZK_VERIFICATION_VECTOR_SET_BYTES,
};
use zeroize::Zeroizing;

use super::{load_pinned_manifest, read_bounded, Error, Reason, ReviewedRelease};

pub(super) struct VerifiedVectorSet {
    pub(super) lane: ZkCredentialHashAlgorithm,
    pub(super) bundle: ZkClaimProofBundleKind,
    pub(super) digest: Digest32,
    pub(super) count: u32,
}

pub(super) fn verify_pinned_vectors(
    backend: &NativeBarretenbergBackend,
    reviewed: &ReviewedRelease<'_>,
    index: &ReleaseIndex,
) -> Result<Vec<VerifiedVectorSet>, Error> {
    let layout = ReleasePackageLayout::try_new(reviewed.root, reviewed.version)?;
    let mut completed = Vec::new();
    for pin in index.verification_vectors() {
        let lane = pin.credential_hash_algorithm();
        let bundle = pin.bundle_kind();
        let bytes = Zeroizing::new(read_bounded(
            &layout.verification_vector(lane, bundle),
            MAX_ZK_VERIFICATION_VECTOR_SET_BYTES,
        )?);
        let digest = pin.vector_set_sha256();
        if !digest.matches_sha256(&bytes) {
            return Err(Error::new(Reason::ConstraintEvidenceMismatch));
        }
        // Sealed admission already bound this exact vector digest to the
        // four manifest pins. Resolve the keys from the reviewed index.
        let mut manifests = Vec::new();
        for artifact in index
            .artifact_manifests()
            .iter()
            .copied()
            .filter(|artifact| {
                artifact.bundle_kind() == bundle
                    && artifact.circuit_ref().credential_hash_algorithm == lane
            })
        {
            let (_, manifest) = load_pinned_manifest(reviewed.root, artifact)?;
            manifests.push(manifest);
        }
        let resolver = ManifestBackedArtifactResolver::from_configured_trust_root(
            ProductionBundleManifest::try_from_stage_manifests(bundle, lane, manifests)?,
            NativeFilesystemArtifactStore::try_new(reviewed.root)?,
        );
        let provider = BarretenbergBundleProvider::new(backend, resolver);
        let summary =
            run_claim_proof_bundle_verification_vectors(&bytes, &provider).map_err(|error| {
                Error::new(Reason::QualificationVectorFailure {
                    lane,
                    bundle,
                    reason: error.reason(),
                })
            })?;
        let count = summary.total_cases;
        if count != pin.vector_count() {
            return Err(Error::new(Reason::ConstraintEvidenceMismatch));
        }
        completed.push(VerifiedVectorSet {
            lane,
            bundle,
            digest,
            count,
        });
    }
    Ok(completed)
}
