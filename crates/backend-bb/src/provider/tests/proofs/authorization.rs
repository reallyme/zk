// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    artifacts::{ZkArtifactIdentity, ZkArtifactManifestDigest, ZkArtifactSetIdentity},
    circuits::ZkCredentialHashAlgorithm,
    claim_bundle::{ZkClaimProofBundleKind, ZkClaimProofBundleStage},
    errors::{ZkError, ZkErrorReason},
    proofs::ZkProofSuite,
};
use reallyme_zk_artifacts::{ArtifactBytes, ArtifactKind, Digest32};

use crate::provider::{
    verification::{validate_bundle_manifest_query, validate_verification_manifest},
    BbStageVerificationArtifacts,
};

use super::{
    arbitrary_lane, arbitrary_profile, arbitrary_stage, arbitrary_suite, fixtures::manifest,
};

#[kani::proof]
fn configured_manifest_gate_requires_exact_profile_hash_lane_and_suite() {
    let profile = arbitrary_profile();
    let lane = arbitrary_lane();
    let suite = arbitrary_suite();
    let request_profile = arbitrary_profile();
    let reference = request_profile.source_ref(arbitrary_lane(), arbitrary_stage());
    let request_suite = arbitrary_suite();
    let result = validate_bundle_manifest_query(
        profile,
        lane,
        suite,
        request_profile,
        reference,
        request_suite,
    );
    let expected = if request_profile != profile || reference.credential_hash_algorithm != lane {
        Err(ZkErrorReason::ArtifactMismatch)
    } else if request_suite != suite {
        Err(ZkErrorReason::UnsupportedProofSuite)
    } else {
        Ok(())
    };
    assert_eq!(result.map_err(|error| error.reason()), expected);
    kani::cover!(expected.is_ok());
    kani::cover!(expected == Err(ZkErrorReason::UnsupportedProofSuite));
}

#[kani::proof]
#[kani::stub(
    reallyme_zk_api::capabilities::circuit_ref_capabilities,
    super::fixtures::model_capabilities
)]
#[kani::unwind(35)]
fn proof_identity_must_match_the_selected_manifest_with_its_type_and_suite() {
    check_proof_identity().expect("manifest and proof metadata fixtures must be valid");
}

fn check_proof_identity() -> Result<(), ZkError> {
    let profile = arbitrary_profile();
    let lane = arbitrary_lane();
    let stage = arbitrary_stage();
    let suite = ZkProofSuite::PRODUCTION;
    let mut pin: [u8; 32] = kani::any();
    pin[0] |= 1;
    let selected = manifest(
        profile,
        lane,
        stage,
        ZkArtifactManifestDigest::from_bytes(pin),
        Digest32::from_bytes([5; 32]),
    )?;
    let bytes: [u8; 32] = kani::any();
    let claims_manifest = kani::any();
    let identity = if claims_manifest {
        ZkArtifactIdentity::Manifest(ZkArtifactManifestDigest::from_bytes(bytes))
    } else {
        ZkArtifactIdentity::ArtifactSet(ZkArtifactSetIdentity::from_bytes(bytes))
    };
    let request_profile = arbitrary_profile();
    let request_stage = arbitrary_stage();
    let mut reference = arbitrary_profile().source_ref(arbitrary_lane(), arbitrary_stage());
    reference.revision = kani::any();
    let request_suite = arbitrary_suite();

    let result = validate_verification_manifest(
        request_profile,
        request_stage,
        reference,
        request_suite,
        identity,
        &selected,
    );
    let exact = request_profile == profile
        && request_stage == stage
        && reference == profile.source_ref(lane, stage)
        && request_suite == suite
        && claims_manifest
        && bytes == pin;
    assert_eq!(result.is_ok(), exact);
    let opposite_lane = match lane {
        ZkCredentialHashAlgorithm::Sha256 => ZkCredentialHashAlgorithm::Poseidon2,
        ZkCredentialHashAlgorithm::Poseidon2 => ZkCredentialHashAlgorithm::Sha256,
        _ => return Err(ZkError::new(ZkErrorReason::UnsupportedCircuit)),
    };
    let lane_only_mismatch = request_profile == profile
        && request_stage == stage
        && reference == profile.source_ref(opposite_lane, stage)
        && request_suite == suite
        && claims_manifest
        && bytes == pin;
    if lane_only_mismatch {
        assert_eq!(result, Err(ZkError::new(ZkErrorReason::ArtifactMismatch)));
    }
    kani::cover!(exact && result.is_ok());
    kani::cover!(lane_only_mismatch && lane == ZkCredentialHashAlgorithm::Sha256);
    kani::cover!(lane_only_mismatch && lane == ZkCredentialHashAlgorithm::Poseidon2);
    kani::cover!(bytes == pin && !claims_manifest && result.is_err());
    Ok(())
}

#[kani::proof]
#[kani::stub(
    reallyme_zk_api::capabilities::circuit_ref_capabilities,
    super::fixtures::model_capabilities
)]
#[kani::unwind(35)]
#[kani::stub(Digest32::sha256, super::model_sha256)]
fn manifest_key_admission_requires_the_pinned_digest_and_verification_key_kind() {
    check_key_pin().expect("bounded artifact fixtures must be valid");
}

fn check_key_pin() -> Result<(), ZkError> {
    let profile = ZkClaimProofBundleKind::CredentialSubjectClaimV1;
    let lane = ZkCredentialHashAlgorithm::Sha256;
    let stage = ZkClaimProofBundleStage::Session;
    let key = [0x72, 0xb3];
    let computed = Digest32::sha256(&key);
    let mut digest: [u8; 32] = kani::any();
    digest[0] |= 1;
    let pinned = if kani::any() {
        computed
    } else {
        Digest32::from_bytes(digest)
    };
    let kind = if kani::any() {
        ArtifactKind::VerificationKey
    } else {
        ArtifactKind::AcirBytecode
    };
    let selected = manifest(
        profile,
        lane,
        stage,
        ZkArtifactManifestDigest::from_bytes([6; 32]),
        pinned,
    )?;
    let bytes = ArtifactBytes::try_copy_from_slice(kind, &key)?;
    let result = BbStageVerificationArtifacts::from_manifest_key(&selected, bytes);
    let authorized = pinned == computed && kind == ArtifactKind::VerificationKey;
    assert_eq!(result.is_ok(), authorized);
    match result {
        Ok(admitted) => {
            assert_eq!(
                admitted.manifest().manifest_sha256(),
                selected.manifest_sha256()
            );
            assert_eq!(admitted.verification_key().as_bytes(), &key);
            assert_eq!(admitted.verification_key().digest(), pinned);
        }
        Err(error) => assert_eq!(error.reason(), ZkErrorReason::ArtifactMismatch),
    }
    kani::cover!(authorized);
    kani::cover!(!authorized);
    Ok(())
}
