// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::path::{Path, PathBuf};

use reallyme_zk_api::{
    capabilities::circuit_ref_capabilities,
    circuits::{ZkCircuitFamily, ZkCircuitRef, ZkCircuitStage, ZkCredentialHashAlgorithm as Lane},
    claim_bundle::{ZkClaimProofBundleKind, ZkClaimProofBundleStage},
    common_root::{
        ZkCommonCredentialRootPersonaMode as Mode, ZkCommonCredentialRootProofSlot as Slot,
    },
};
use reallyme_zk_artifacts::{
    common_credential_root_source_closure_from_lock, exact_source_artifact_identity,
    ArtifactDigests, ArtifactPackageLayout, CommonCredentialRootArtifactLayout,
    ProductionArtifactManifestDraft,
};
use reallyme_zk_backend_bb::{
    BarretenbergCommonCredentialRootArtifactResolver, NativeBarretenbergBackend,
};
use reallyme_zk_proto_codec::{
    artifact::{encode_artifact_manifest, seal_artifact_manifest},
    release::ReleaseCommonCredentialRootArtifactPin,
};

use super::{
    build_capability_registry, decode_pinned_release_index, encode_release_index,
    release_artifact_pins, release_vector_pins, ArtifactToolchain, ArtifactVersion, Digest32,
    PlatformContext, PlatformCrsMode, ReleaseArtifactPin, ReleaseIndex, ZkError, ZkErrorReason,
    ZkProofSuite,
};

const SOURCE_LOCK: &[u8] = include_bytes!("../../../../circuits/modern-circuit-source-lock.tsv");
const PROGRAM: &[u8] = b"fixture program";
const SUITE: ZkProofSuite = ZkProofSuite::PRODUCTION;
const RAW_STAGES: [ZkCircuitStage; 7] = [
    ZkCircuitStage::RootAttestation,
    ZkCircuitStage::RootStatus,
    ZkCircuitStage::Lineage,
    ZkCircuitStage::IssuerCredentialStatus,
    ZkCircuitStage::PrivatePersonaClaim,
    ZkCircuitStage::PublicPersonaClaim,
    ZkCircuitStage::PublicSession,
];

#[test]
fn all_slots_resolve_release_pinned_keys_and_reject_disk_substitution() -> Result<(), ZkError> {
    let root = std::env::temp_dir().join(format!(
        "reallyme-zk-common-root-pin-test-{}",
        std::process::id()
    ));
    std::fs::create_dir(&root).map_err(io_error)?;
    let result = check_slots(&root);
    let cleanup = std::fs::remove_dir_all(&root).map_err(io_error);
    result.and(cleanup)
}

fn check_slots(root: &Path) -> Result<(), ZkError> {
    let (index, fixture) = stage_release(root)?;
    let bytes = encode_release_index(&index)?;
    let admitted = decode_pinned_release_index(&bytes, Digest32::sha256(&bytes).as_bytes())?;
    let context = PlatformContext::from_initialized(
        NativeBarretenbergBackend::try_new()?,
        root.to_path_buf(),
        admitted,
        PlatformCrsMode::VerifierOnly,
    );
    for &mode in Mode::ALL {
        for &lane in Lane::ALL {
            for &slot in Slot::ALL {
                let circuit_ref = mode.source_ref(lane, slot);
                let record = fixture
                    .iter()
                    .find(|record| record.circuit_ref == circuit_ref)
                    .ok_or(ZkError::new(ZkErrorReason::MissingStage))?;
                let resolve = || {
                    context.resolve_common_credential_root_artifacts(mode, slot, circuit_ref, SUITE)
                };
                let artifacts = resolve()?;
                assert_eq!(artifacts.circuit_ref(), circuit_ref);
                assert_eq!(artifacts.artifact_identity(), record.identity);
                assert_eq!(artifacts.verification_key().as_bytes(), record.key);
                assert_eq!(
                    artifacts.verification_key().digest(),
                    Digest32::sha256(&record.key)
                );
                assert_eq!(artifacts.bytecode().as_bytes(), PROGRAM);

                std::fs::write(&record.key_path, [0x7f; 2]).map_err(io_error)?;
                assert_eq!(
                    resolve().err(),
                    Some(ZkError::new(ZkErrorReason::ArtifactMismatch))
                );
                std::fs::write(&record.key_path, record.key).map_err(io_error)?;
            }
        }
    }
    Ok(())
}

struct Fixture {
    circuit_ref: ZkCircuitRef,
    identity: reallyme_zk_api::artifacts::ZkArtifactIdentity,
    key: [u8; 2],
    key_path: PathBuf,
}

fn stage_release(root: &Path) -> Result<(ReleaseIndex, Vec<Fixture>), ZkError> {
    let toolchain = ArtifactToolchain::try_from_versions(
        reallyme_zk_release_process::PINNED_NARGO_VERSION,
        reallyme_zk_release_process::PINNED_BARRETENBERG_VERSION,
    )?;
    let registry = build_capability_registry()?.sha256();
    let mut manifest_pins = release_artifact_pins()?;
    let mut raw_pins = Vec::new();
    let mut fixture = Vec::new();
    for (&lane, lane_marker) in Lane::ALL.iter().zip([0x41, 0x42]) {
        let session = Mode::PrivatePersona.source_ref(lane, Slot::Session);
        let (pin, record) = stage_session(root, session, toolchain, registry, [lane_marker, 0])?;
        let old_pin = manifest_pins
            .iter_mut()
            .find(|candidate| candidate.circuit_ref() == session)
            .ok_or(ZkError::new(ZkErrorReason::MissingStage))?;
        *old_pin = pin;
        fixture.push(record);

        for (stage, stage_marker) in RAW_STAGES.into_iter().zip(1_u8..) {
            let circuit_ref =
                ZkCircuitRef::new(lane, ZkCircuitFamily::CommonCredentialRootV1, stage);
            let (pin, record) = stage_raw(root, circuit_ref, [lane_marker, stage_marker])?;
            raw_pins.push(pin);
            fixture.push(record);
        }
    }
    let index = ReleaseIndex::try_new_with_common_credential_root(
        ArtifactVersion::try_from_token("0.1.0")?,
        toolchain,
        SUITE,
        registry,
        manifest_pins,
        release_vector_pins()?,
        raw_pins,
    )?;
    Ok((index, fixture))
}

fn stage_session(
    root: &Path,
    circuit_ref: ZkCircuitRef,
    toolchain: ArtifactToolchain,
    registry: Digest32,
    key: [u8; 2],
) -> Result<(ReleaseArtifactPin, Fixture), ZkError> {
    let profile = ZkClaimProofBundleKind::PrivatePersonaClaimV1;
    let stage = ZkClaimProofBundleStage::Session;
    let sealed = seal_artifact_manifest(ProductionArtifactManifestDraft::try_new(
        profile,
        stage,
        circuit_ref,
        SUITE,
        toolchain,
        circuit_ref_capabilities(circuit_ref)?,
        ArtifactDigests {
            noir_source_sha256: Digest32::from_bytes([1; 32]),
            bytecode_sha256: Digest32::sha256(PROGRAM),
            verification_key_sha256: Digest32::sha256(&key),
            capability_registry_sha256: registry,
            vector_set_sha256: vec![Digest32::from_bytes([4; 32])],
        },
    )?)?;
    let identity = sealed.manifest().manifest_sha256();
    let layout = ArtifactPackageLayout::try_new(
        root,
        circuit_ref.credential_hash_algorithm,
        profile,
        stage,
        identity,
    )?;
    std::fs::create_dir_all(layout.directory()).map_err(io_error)?;
    std::fs::write(
        layout.manifest(),
        encode_artifact_manifest(sealed.manifest())?,
    )
    .map_err(io_error)?;
    std::fs::write(layout.program(), PROGRAM).map_err(io_error)?;
    let key_path = layout.verification_key();
    std::fs::write(&key_path, key).map_err(io_error)?;
    let pin = ReleaseArtifactPin::try_new(profile, stage, circuit_ref, identity)?;
    Ok((
        pin,
        Fixture {
            circuit_ref,
            identity: identity.into(),
            key,
            key_path,
        },
    ))
}

fn stage_raw(
    root: &Path,
    circuit_ref: ZkCircuitRef,
    key: [u8; 2],
) -> Result<(ReleaseCommonCredentialRootArtifactPin, Fixture), ZkError> {
    let layout = CommonCredentialRootArtifactLayout::try_new(root, circuit_ref)?;
    std::fs::create_dir_all(layout.directory()).map_err(io_error)?;
    std::fs::write(layout.source_lock(), SOURCE_LOCK).map_err(io_error)?;
    std::fs::write(layout.program(), PROGRAM).map_err(io_error)?;
    let key_path = layout.verification_key();
    std::fs::write(&key_path, key).map_err(io_error)?;
    let closure = common_credential_root_source_closure_from_lock(SOURCE_LOCK, circuit_ref)?;
    let bytecode_sha256 = Digest32::sha256(PROGRAM);
    let key_sha256 = Digest32::sha256(&key);
    let identity =
        exact_source_artifact_identity(circuit_ref, closure, bytecode_sha256, key_sha256)?;
    let pin = ReleaseCommonCredentialRootArtifactPin::try_new(
        circuit_ref,
        Digest32::sha256(SOURCE_LOCK),
        closure,
        bytecode_sha256,
        key_sha256,
        identity,
    )?;
    Ok((
        pin,
        Fixture {
            circuit_ref,
            identity: identity.into(),
            key,
            key_path,
        },
    ))
}

fn io_error(_: std::io::Error) -> ZkError {
    ZkError::new(ZkErrorReason::BackendFailure)
}
