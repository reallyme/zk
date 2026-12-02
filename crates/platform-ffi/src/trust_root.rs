// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    artifacts::ZkArtifactManifestDigest,
    circuits::ZkCircuitRef,
    errors::{ZkError, ZkErrorReason},
    proofs::ZkProofSuite,
};
use reallyme_zk_artifacts::{ArtifactToolchain, Digest32, ProductionArtifactManifest};
use reallyme_zk_proto_codec::{
    artifact::decode_artifact_manifest,
    capability_registry::build_capability_registry,
    release::{decode_release_index, ReleaseArtifactPin, ReleaseIndex},
};

mod common_root;
mod prepared;
#[cfg(feature = "native")]
pub(crate) use common_root::{verify_pinned_key, CommonRootArtifactPin, PinnedCommonRootArtifact};
#[cfg(feature = "native")]
pub(crate) use prepared::PinnedPreparedArtifact;

#[cfg(kani)]
#[path = "trust_root/tests/proofs.rs"]
mod proofs;

pub(crate) const RELEASE_INDEX_SHA256_BYTES: usize = 32;
const PINNED_NARGO_VERSION: &[u8] = b"1.0.0";
const PINNED_BARRETENBERG_VERSION: &[u8] = b"6.1.0";
// The 6.1 backend preserves the 6.0 proof and verification-key formats. Keep
// published 6.0 artifacts usable under their original authenticated identities;
// accepting them must never rewrite their producer version or manifest pins.
const COMPATIBLE_BARRETENBERG_ARTIFACT_VERSION: &[u8] = b"6.0.0";

/// A canonical index admitted under the caller's configured trust root.
pub(crate) struct AdmittedReleaseIndex(ReleaseIndex);

impl AdmittedReleaseIndex {
    pub(crate) const fn index(&self) -> &ReleaseIndex {
        &self.0
    }

    pub(crate) fn stage_manifest(
        &self,
        circuit_ref: ZkCircuitRef,
    ) -> Result<PinnedStageManifest, ZkError> {
        let pin = select_stage_manifest_pin(self.0.artifact_manifests(), circuit_ref)?;
        Ok(PinnedStageManifest {
            pin,
            compatibility: self.compatibility(),
        })
    }

    fn compatibility(&self) -> ReleaseCompatibility {
        ReleaseCompatibility {
            toolchain: self.0.toolchain(),
            proof_suite: self.0.proof_suite(),
            registry: self.0.capability_registry_sha256(),
        }
    }
}

/// Manifest identity and release metadata carried together from pin selection
/// through decoding. Filesystem paths are derived from this same pin.
pub(crate) struct PinnedStageManifest {
    pin: ReleaseArtifactPin,
    compatibility: ReleaseCompatibility,
}

impl PinnedStageManifest {
    pub(crate) const fn pin(&self) -> ReleaseArtifactPin {
        self.pin
    }

    pub(crate) fn decode(&self, bytes: &[u8]) -> Result<ProductionArtifactManifest, ZkError> {
        let manifest = decode_pinned_bytes(
            bytes,
            Digest32::from_bytes(*self.pin.manifest_sha256().as_bytes()),
            decode_artifact_manifest,
        )?;
        // The pin authenticates the bytes. The semantic comparisons also
        // reject a pinned manifest copied from a different release coordinate.
        self.validate_manifest(
            manifest.circuit_ref(),
            manifest.manifest_sha256(),
            ReleaseCompatibility {
                toolchain: manifest.toolchain(),
                proof_suite: manifest.proof_suite(),
                registry: manifest.digests().capability_registry_sha256,
            },
        )?;
        Ok(manifest)
    }

    fn validate_manifest(
        &self,
        circuit_ref: ZkCircuitRef,
        digest: ZkArtifactManifestDigest,
        compatibility: ReleaseCompatibility,
    ) -> Result<(), ZkError> {
        if circuit_ref != self.pin.circuit_ref()
            || digest != self.pin.manifest_sha256()
            || compatibility != self.compatibility
        {
            return Err(ZkError::new(ZkErrorReason::ArtifactMismatch));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct ReleaseCompatibility {
    toolchain: ArtifactToolchain,
    proof_suite: ZkProofSuite,
    registry: Digest32,
}

pub(crate) fn decode_pinned_release_index(
    release_index_bytes: &[u8],
    expected_release_index_sha256_bytes: &[u8],
) -> Result<AdmittedReleaseIndex, ZkError> {
    let expected_digest = configured_digest(expected_release_index_sha256_bytes)?;
    let index = decode_pinned_bytes(release_index_bytes, expected_digest, decode_release_index)?;
    let toolchain = index.toolchain();
    validate_release_metadata(
        toolchain.nargo_version().as_bytes(),
        toolchain.barretenberg_version().as_bytes(),
        index.capability_registry_sha256(),
        || build_capability_registry().map(|registry| registry.sha256()),
    )?;
    Ok(AdmittedReleaseIndex(index))
}

fn configured_digest(bytes: &[u8]) -> Result<Digest32, ZkError> {
    let digest = <[u8; RELEASE_INDEX_SHA256_BYTES]>::try_from(bytes)
        .map_err(|_| ZkError::new(ZkErrorReason::ArtifactMismatch))?;
    Ok(Digest32::from_bytes(digest))
}

fn decode_pinned_bytes<T>(
    bytes: &[u8],
    expected_digest: Digest32,
    decode: impl FnOnce(&[u8]) -> Result<T, ZkError>,
) -> Result<T, ZkError> {
    if !expected_digest.matches_sha256(bytes) {
        return Err(ZkError::new(ZkErrorReason::ArtifactMismatch));
    }
    decode(bytes)
}

fn validate_release_metadata(
    nargo_version: &[u8],
    barretenberg_version: &[u8],
    registry_digest: Digest32,
    current_registry: impl FnOnce() -> Result<Digest32, ZkError>,
) -> Result<(), ZkError> {
    if nargo_version != PINNED_NARGO_VERSION
        || (barretenberg_version != PINNED_BARRETENBERG_VERSION
            && barretenberg_version != COMPATIBLE_BARRETENBERG_ARTIFACT_VERSION)
    {
        return Err(ZkError::new(ZkErrorReason::ArtifactMismatch));
    }
    // The current registry rejects retired circuit families even when the
    // caller retains the digest of a previously admitted release index.
    if registry_digest != current_registry()? {
        return Err(ZkError::new(ZkErrorReason::ArtifactMismatch));
    }
    Ok(())
}

fn select_stage_manifest_pin(
    pins: &[ReleaseArtifactPin],
    circuit_ref: ZkCircuitRef,
) -> Result<ReleaseArtifactPin, ZkError> {
    select_exact_pin(pins, circuit_ref, ReleaseArtifactPin::circuit_ref)
}

fn select_exact_pin<T: Copy>(
    pins: &[T],
    circuit_ref: ZkCircuitRef,
    source_ref: impl Fn(T) -> ZkCircuitRef,
) -> Result<T, ZkError> {
    pins.iter()
        .copied()
        .find(|&pin| source_ref(pin) == circuit_ref)
        .ok_or(ZkError::new(ZkErrorReason::ArtifactMismatch))
}
