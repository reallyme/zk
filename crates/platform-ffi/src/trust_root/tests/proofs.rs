// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    circuits::ZkCredentialHashAlgorithm,
    claim_bundle::{ZkClaimProofBundleKind, ZkClaimProofBundleStage},
};

use super::{
    configured_digest, decode_pinned_bytes, select_stage_manifest_pin, validate_release_metadata,
    ArtifactToolchain, Digest32, PinnedStageManifest, ReleaseArtifactPin, ReleaseCompatibility,
    ZkArtifactManifestDigest, ZkCircuitRef, ZkError, ZkErrorReason, ZkProofSuite,
};

const MISMATCH: ZkErrorReason = ZkErrorReason::ArtifactMismatch;
const PROFILE: ZkClaimProofBundleKind = ZkClaimProofBundleKind::CredentialSubjectClaimV1;
const LANE: ZkCredentialHashAlgorithm = ZkCredentialHashAlgorithm::Sha256;
const STAGE: ZkClaimProofBundleStage = ZkClaimProofBundleStage::Claim;
const CIRCUIT: ZkCircuitRef = PROFILE.source_ref(LANE, STAGE);

#[kani::proof]
fn configured_index_digest_requires_exact_width_and_bytes() {
    let bytes: [u8; 33] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= bytes.len());

    let result = configured_digest(&bytes[..len]).map_err(|error| error.reason());
    if len == 32 {
        let digest = result.expect("an exact-width digest must be accepted");
        assert_eq!(digest.as_bytes(), &bytes[..32]);
    } else {
        assert_eq!(result, Err(MISMATCH));
    }
    kani::cover!(result.is_ok());
    kani::cover!(result == Err(MISMATCH));
}

#[kani::proof]
#[kani::stub(Digest32::sha256, model_sha256)]
fn pinned_bytes_require_digest_match_before_decoding_the_exact_input() {
    let bytes: [u8; 2] = kani::any();
    let raw_digest: [u8; 32] = kani::any();
    let expected = Digest32::from_bytes(raw_digest);
    let mut hash = [0; 32];
    hash[0] = bytes[0];
    hash[31] = bytes[1];
    let matches = raw_digest == hash;
    let decoded = if kani::any() {
        Ok(kani::any::<u8>())
    } else {
        Err(ZkError::new(ZkErrorReason::MalformedProtobuf))
    };
    let mut called = false;

    let result = decode_pinned_bytes(&bytes, expected, |received| {
        called = true;
        assert!(core::ptr::eq(received, bytes.as_slice()));
        decoded
    });
    assert_eq!(called, matches);
    assert_eq!(
        result,
        if matches {
            decoded
        } else {
            Err(ZkError::new(MISMATCH))
        }
    );
    kani::cover!(result.is_ok());
    kani::cover!(matches && decoded.is_err());
    kani::cover!(!matches && decoded.is_ok());
}

// An injective hash on the two-byte fixture domain lets the solver exercise
// an independent, fully symbolic configured digest without evaluating SHA-256.
#[allow(dead_code, reason = "Kani resolves the model from the stub attribute")]
fn model_sha256(bytes: &[u8]) -> Digest32 {
    assert_eq!(bytes.len(), 2);
    let mut digest = [0; 32];
    digest[0] = bytes[0];
    digest[31] = bytes[1];
    Digest32::from_bytes(digest)
}

#[kani::proof]
#[kani::unwind(33)]
fn release_requires_both_current_toolchain_tokens_and_current_registry() {
    use reallyme_zk_artifacts::MAX_ARTIFACT_VERSION_BYTES;

    let nargo: [u8; MAX_ARTIFACT_VERSION_BYTES] = kani::any();
    let barretenberg: [u8; MAX_ARTIFACT_VERSION_BYTES] = kani::any();
    let nargo_len: usize = kani::any();
    let barretenberg_len: usize = kani::any();
    kani::assume(nargo_len <= nargo.len() && barretenberg_len <= barretenberg.len());
    let nargo = &nargo[..nargo_len];
    let barretenberg = &barretenberg[..barretenberg_len];
    let declared: [u8; 32] = kani::any();
    let current: [u8; 32] = kani::any();
    let current_result = if kani::any() {
        Ok(Digest32::from_bytes(current))
    } else {
        Err(ZkError::new(ZkErrorReason::ResourceExhausted))
    };
    let mut registry_called = false;
    let result =
        validate_release_metadata(nargo, barretenberg, Digest32::from_bytes(declared), || {
            registry_called = true;
            current_result
        });

    let toolchain_matches =
        nargo == b"1.0.0" && (barretenberg == b"6.1.0" || barretenberg == b"6.0.0");
    let expected = if !toolchain_matches {
        Err(MISMATCH)
    } else if let Err(error) = current_result {
        Err(error.reason())
    } else if declared != current {
        Err(MISMATCH)
    } else {
        Ok(())
    };
    assert_eq!(result.map_err(|error| error.reason()), expected);
    assert_eq!(registry_called, toolchain_matches);
    kani::cover!(result.is_ok());
    kani::cover!(result.is_ok() && barretenberg == b"6.0.0");
    kani::cover!(result.is_ok() && barretenberg == b"6.1.0");
    kani::cover!(toolchain_matches && declared != current && current_result.is_ok());
    kani::cover!(toolchain_matches && current_result.is_err());
}

#[kani::proof]
#[kani::unwind(33)]
fn stage_manifest_lookup_requires_exact_family_stage_lane_and_revision() {
    let subject = PROFILE;
    let persona = ZkClaimProofBundleKind::PrivatePersonaClaimV1;
    let poseidon = ZkCredentialHashAlgorithm::Poseidon2;
    let root = ZkClaimProofBundleStage::CredentialRoot;
    let refs = [
        CIRCUIT,
        persona.source_ref(LANE, STAGE),
        subject.source_ref(poseidon, STAGE),
        subject.source_ref(LANE, root),
    ];
    let pins = [
        pin(subject, STAGE, refs[0], [1; 32]),
        pin(persona, STAGE, refs[1], [2; 32]),
        pin(subject, STAGE, refs[2], [3; 32]),
        pin(subject, root, refs[3], [4; 32]),
    ];
    let family = if kani::any() { subject } else { persona };
    let lane = if kani::any() { LANE } else { poseidon };
    let stage = if kani::any() { STAGE } else { root };
    let mut requested = family.source_ref(lane, stage);
    requested.revision = kani::any();
    let mut expected = Err(MISMATCH);
    let available: [bool; 4] = kani::any();
    let mut candidates = [pins[0]; 4];
    let mut count = 0;
    for index in 0..refs.len() {
        if available[index] {
            candidates[count] = pins[index];
            count += 1;
            if refs[index].family == requested.family
                && refs[index].stage == requested.stage
                && refs[index].credential_hash_algorithm == requested.credential_hash_algorithm
                && refs[index].revision == requested.revision
            {
                expected = Ok(pins[index]);
            }
        }
    }
    let result = select_stage_manifest_pin(&candidates[..count], requested);
    assert_eq!(result.map_err(|error| error.reason()), expected);
    kani::cover!(result == Ok(pins[3]));
    kani::cover!(result.is_err() && count != 0);
}

#[kani::proof]
#[kani::unwind(66)]
fn stage_manifest_requires_pinned_identity_and_release_metadata() {
    let pinned_digest: [u8; 32] = kani::any();
    let candidate_digest: [u8; 32] = kani::any();
    let pinned_registry: [u8; 32] = kani::any();
    let candidate_registry: [u8; 32] = kani::any();
    let expected_toolchain =
        ArtifactToolchain::try_from_versions("1.0.0", "6.1.0").expect("valid review tokens");
    let nargo_matches: bool = kani::any();
    let barretenberg_matches: bool = kani::any();
    let candidate_toolchain = ArtifactToolchain::try_from_versions(
        if nargo_matches { "1.0.0" } else { "1.0.1" },
        if barretenberg_matches {
            "6.1.0"
        } else {
            "6.0.1"
        },
    )
    .expect("valid review tokens");
    let suite_matches: bool = kani::any();
    let suite = if suite_matches {
        ZkProofSuite::PRODUCTION
    } else {
        ZkProofSuite::BarretenbergUltraHonkPoseidon2ZkNoIpa
    };
    let pinned = PinnedStageManifest {
        pin: pin(PROFILE, STAGE, CIRCUIT, pinned_digest),
        compatibility: ReleaseCompatibility {
            toolchain: expected_toolchain,
            proof_suite: ZkProofSuite::PRODUCTION,
            registry: Digest32::from_bytes(pinned_registry),
        },
    };
    let mut circuit = if kani::any() {
        CIRCUIT
    } else {
        PROFILE.source_ref(ZkCredentialHashAlgorithm::Poseidon2, STAGE)
    };
    circuit.revision = kani::any();
    let result = pinned.validate_manifest(
        circuit,
        ZkArtifactManifestDigest::from_bytes(candidate_digest),
        ReleaseCompatibility {
            toolchain: candidate_toolchain,
            proof_suite: suite,
            registry: Digest32::from_bytes(candidate_registry),
        },
    );
    let exact = circuit == CIRCUIT
        && candidate_digest == pinned_digest
        && candidate_registry == pinned_registry
        && nargo_matches
        && barretenberg_matches
        && suite_matches;
    assert_eq!(
        result.map_err(|error| error.reason()),
        if exact { Ok(()) } else { Err(MISMATCH) }
    );
    kani::cover!(result.is_ok());
    kani::cover!(candidate_digest == pinned_digest && candidate_registry != pinned_registry);
}

fn pin(
    profile: ZkClaimProofBundleKind,
    stage: ZkClaimProofBundleStage,
    reference: ZkCircuitRef,
    digest: [u8; 32],
) -> ReleaseArtifactPin {
    ReleaseArtifactPin::try_new(
        profile,
        stage,
        reference,
        ZkArtifactManifestDigest::from_bytes(digest),
    )
    .expect("fixture coordinates are canonical")
}
