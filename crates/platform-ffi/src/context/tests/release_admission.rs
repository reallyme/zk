// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    capabilities::circuit_ref_capabilities,
    circuits::{ZkCircuitRef, ZkCredentialHashAlgorithm},
    claim_bundle::{ZkClaimProofBundleKind, ZkClaimProofBundleStage},
};
use reallyme_zk_artifacts::{ArtifactDigests, ProductionArtifactManifestDraft};
use reallyme_zk_proto_codec::artifact::{encode_artifact_manifest, seal_artifact_manifest};

use super::{
    build_capability_registry, decode_pinned_release_index, encode_release_index,
    release_artifact_pins, release_vector_pins, ArtifactToolchain, ArtifactVersion, Digest32,
    ReleaseArtifactPin, ReleaseIndex, ZkArtifactManifestDigest, ZkError, ZkErrorReason,
    ZkProofSuite,
};

#[cfg(unix)]
use super::{PlatformContext, PlatformCrsMode};

const PROFILE: ZkClaimProofBundleKind = ZkClaimProofBundleKind::CredentialSubjectClaimV1;
const STAGE: ZkClaimProofBundleStage = ZkClaimProofBundleStage::Claim;
const REFERENCE: ZkCircuitRef = PROFILE.source_ref(ZkCredentialHashAlgorithm::Sha256, STAGE);

fn release_toolchain() -> Result<ArtifactToolchain, ZkError> {
    ArtifactToolchain::try_from_versions(
        reallyme_zk_release_process::PINNED_NARGO_VERSION,
        reallyme_zk_release_process::PINNED_BARRETENBERG_VERSION,
    )
}

#[test]
fn correctly_pinned_index_still_requires_canonical_bytes_and_current_toolchain(
) -> Result<(), ZkError> {
    let registry = build_capability_registry()?.sha256();
    let malformed = [0xff];
    let pin = Digest32::sha256(&malformed);
    assert_eq!(
        decode_pinned_release_index(&malformed, pin.as_bytes()).err(),
        Some(ZkError::new(ZkErrorReason::MalformedProtobuf))
    );
    for (nargo, bb) in [
        ("1.0.1", "6.1.0"),
        ("1.0.0", "6.0.1"),
        ("1.0.0", "6.2.0"),
        ("1.0.0-beta.25", "6.1.0"),
        ("1.0.0", "6.0"),
    ] {
        let index = index_with_pin(
            ArtifactToolchain::try_from_versions(nargo, bb)?,
            registry,
            None,
        )?;
        let bytes = encode_release_index(&index)?;
        let pin = Digest32::sha256(&bytes);
        assert_eq!(
            decode_pinned_release_index(&bytes, pin.as_bytes()).err(),
            Some(ZkError::new(ZkErrorReason::ArtifactMismatch))
        );
    }
    Ok(())
}

#[test]
fn pins_cover_exact_coordinates_in_both_hash_lanes() -> Result<(), ZkError> {
    let index = index_with_pin(
        release_toolchain()?,
        build_capability_registry()?.sha256(),
        None,
    )?;
    let bytes = encode_release_index(&index)?;
    let admitted = decode_pinned_release_index(&bytes, Digest32::sha256(&bytes).as_bytes())?;
    for &pin in index.artifact_manifests() {
        assert_eq!(admitted.stage_manifest(pin.circuit_ref())?.pin(), pin);
        let mut stale = pin.circuit_ref();
        stale.revision = stale
            .revision
            .checked_add(1)
            .ok_or(ZkError::new(ZkErrorReason::LengthOverflow))?;
        assert_eq!(
            admitted.stage_manifest(stale).err(),
            Some(ZkError::new(ZkErrorReason::ArtifactMismatch))
        );
    }
    Ok(())
}

#[test]
fn compatible_released_toolchain_retains_its_authenticated_identity() -> Result<(), ZkError> {
    let toolchain = ArtifactToolchain::try_from_versions("1.0.0", "6.0.0")?;
    let index = index_with_pin(toolchain, build_capability_registry()?.sha256(), None)?;
    let bytes = encode_release_index(&index)?;
    let expected_digest = Digest32::sha256(&bytes);
    let admitted = decode_pinned_release_index(&bytes, expected_digest.as_bytes())?;
    assert_eq!(admitted.index().toolchain(), toolchain);
    let mut tampered = bytes;
    tampered.push(0);
    assert_eq!(
        decode_pinned_release_index(&tampered, expected_digest.as_bytes()).err(),
        Some(ZkError::new(ZkErrorReason::ArtifactMismatch))
    );
    Ok(())
}

#[test]
fn pinned_manifest_admission_checks_real_wire_bytes_and_metadata() -> Result<(), ZkError> {
    let current_toolchain = release_toolchain()?;
    let current_registry = build_capability_registry()?.sha256();
    let other_lane = PROFILE.source_ref(ZkCredentialHashAlgorithm::Poseidon2, STAGE);
    let current_bytes = stage_bytes(REFERENCE, current_toolchain, current_registry)?;
    let cases = [
        (current_bytes.clone(), true, Ok(())),
        (current_bytes, false, Err(ZkErrorReason::ArtifactMismatch)),
        (
            stage_bytes(
                REFERENCE,
                ArtifactToolchain::try_from_versions("1.0.0", "6.0.0")?,
                current_registry,
            )?,
            true,
            Err(ZkErrorReason::ArtifactMismatch),
        ),
        (
            stage_bytes(other_lane, current_toolchain, current_registry)?,
            true,
            Err(ZkErrorReason::ArtifactMismatch),
        ),
        (
            stage_bytes(REFERENCE, current_toolchain, Digest32::from_bytes([5; 32]))?,
            true,
            Err(ZkErrorReason::ArtifactMismatch),
        ),
        (
            stage_bytes(
                REFERENCE,
                ArtifactToolchain::try_from_versions("1.0.1", "6.1.0")?,
                current_registry,
            )?,
            true,
            Err(ZkErrorReason::ArtifactMismatch),
        ),
        (vec![0xff], true, Err(ZkErrorReason::MalformedProtobuf)),
    ];
    for (bytes, pin_bytes, expected) in cases {
        let manifest_digest = if pin_bytes {
            ZkArtifactManifestDigest::from_bytes(*Digest32::sha256(&bytes).as_bytes())
        } else {
            ZkArtifactManifestDigest::from_bytes([0x80; 32])
        };
        let index = index_with_pin(current_toolchain, current_registry, Some(manifest_digest))?;
        let index_bytes = encode_release_index(&index)?;
        let admitted =
            decode_pinned_release_index(&index_bytes, Digest32::sha256(&index_bytes).as_bytes())?;
        let pinned = admitted.stage_manifest(REFERENCE)?;
        assert_eq!(pinned.pin().manifest_sha256(), manifest_digest);
        let result = pinned.decode(&bytes);
        if let Ok(manifest) = &result {
            assert_eq!(manifest.circuit_ref(), REFERENCE);
            assert_eq!(manifest.manifest_sha256(), manifest_digest);
            assert_eq!(manifest.toolchain(), current_toolchain);
            assert_eq!(
                manifest.digests().capability_registry_sha256,
                current_registry
            );
        }
        assert_eq!(result.map(|_| ()).map_err(|error| error.reason()), expected);
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn platform_loads_the_exact_pinned_manifest_from_disk() -> Result<(), ZkError> {
    use reallyme_zk_artifacts::ArtifactPackageLayout;
    use reallyme_zk_backend_bb::NativeBarretenbergBackend;

    let toolchain = release_toolchain()?;
    let registry = build_capability_registry()?.sha256();
    let bytes = stage_bytes(REFERENCE, toolchain, registry)?;
    let manifest_digest =
        ZkArtifactManifestDigest::from_bytes(*Digest32::sha256(&bytes).as_bytes());
    let index_bytes =
        encode_release_index(&index_with_pin(toolchain, registry, Some(manifest_digest))?)?;
    let admitted =
        decode_pinned_release_index(&index_bytes, Digest32::sha256(&index_bytes).as_bytes())?;
    let root = std::env::temp_dir().join(format!(
        "reallyme-zk-stage-manifest-admission-{}",
        std::process::id()
    ));
    std::fs::create_dir(&root).map_err(|_| ZkError::new(ZkErrorReason::BackendFailure))?;
    // This test reaches only the filesystem and parser, so keep the
    // process-global CRS state out of the fixture.
    let result = (|| {
        let context = PlatformContext::from_initialized(
            NativeBarretenbergBackend::try_new()?,
            root.clone(),
            admitted,
            PlatformCrsMode::VerifierOnly,
        );
        let layout = ArtifactPackageLayout::try_new(
            &root,
            REFERENCE.credential_hash_algorithm,
            PROFILE,
            STAGE,
            manifest_digest,
        )?;
        std::fs::create_dir_all(layout.directory())
            .map_err(|_| ZkError::new(ZkErrorReason::BackendFailure))?;
        std::fs::write(layout.manifest(), &bytes)
            .map_err(|_| ZkError::new(ZkErrorReason::BackendFailure))?;
        let accepted = context.stage_manifest_for_ref(REFERENCE, ZkProofSuite::PRODUCTION)?;
        assert_eq!(accepted.circuit_ref(), REFERENCE);
        assert_eq!(accepted.manifest_sha256(), manifest_digest);

        std::fs::write(layout.manifest(), [0xff])
            .map_err(|_| ZkError::new(ZkErrorReason::BackendFailure))?;
        assert_eq!(
            context
                .stage_manifest_for_ref(REFERENCE, ZkProofSuite::PRODUCTION)
                .err(),
            Some(ZkError::new(ZkErrorReason::ArtifactMismatch))
        );
        Ok(())
    })();
    let cleanup =
        std::fs::remove_dir_all(&root).map_err(|_| ZkError::new(ZkErrorReason::BackendFailure));
    result.and(cleanup)
}

fn index_with_pin(
    toolchain: ArtifactToolchain,
    registry: Digest32,
    manifest_digest: Option<ZkArtifactManifestDigest>,
) -> Result<ReleaseIndex, ZkError> {
    let mut pins = release_artifact_pins()?;
    if let Some(digest) = manifest_digest {
        let pin = pins
            .iter_mut()
            .find(|pin| pin.circuit_ref() == REFERENCE)
            .ok_or(ZkError::new(ZkErrorReason::MissingStage))?;
        *pin = ReleaseArtifactPin::try_new(PROFILE, STAGE, REFERENCE, digest)?;
    }
    ReleaseIndex::try_new(
        ArtifactVersion::try_from_token("0.1.0")?,
        toolchain,
        ZkProofSuite::PRODUCTION,
        registry,
        pins,
        release_vector_pins()?,
    )
}

fn stage_bytes(
    reference: ZkCircuitRef,
    toolchain: ArtifactToolchain,
    registry: Digest32,
) -> Result<Vec<u8>, ZkError> {
    let draft = ProductionArtifactManifestDraft::try_new(
        PROFILE,
        STAGE,
        reference,
        ZkProofSuite::PRODUCTION,
        toolchain,
        circuit_ref_capabilities(reference)?,
        ArtifactDigests {
            noir_source_sha256: Digest32::from_bytes([1; 32]),
            bytecode_sha256: Digest32::from_bytes([2; 32]),
            verification_key_sha256: Digest32::from_bytes([3; 32]),
            capability_registry_sha256: registry,
            vector_set_sha256: vec![Digest32::from_bytes([4; 32])],
        },
    )?;
    let sealed = seal_artifact_manifest(draft)?;
    encode_artifact_manifest(sealed.manifest())
}
