// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    artifacts::ZkArtifactSetIdentity,
    circuits::{ZkCircuitStage, ZkCredentialHashAlgorithm},
};
use reallyme_zk_artifacts::{exact_source_artifact_identity, Digest32};
use reallyme_zk_proto_codec::release::RELEASE_PERSONA_CREDENTIAL_EVIDENCE_ARTIFACT_COUNT;

use super::{
    select_prepared_pin, ArtifactKind, ReleasePersonaCredentialEvidenceArtifactPin,
    ZkCircuitFamily, ZkCircuitRef, ZkError, ZkErrorReason, ZkProofSuite,
};

const STAGES: [ZkCircuitStage; 6] = [
    ZkCircuitStage::EvidenceIssuerEnvelope,
    ZkCircuitStage::EvidenceClaimRoot,
    ZkCircuitStage::EvidenceSignedValidity,
    ZkCircuitStage::EvidencePublicClaim,
    ZkCircuitStage::EvidencePrivateClaim,
    ZkCircuitStage::EvidenceCurrentState,
];

#[kani::proof]
#[kani::unwind(34)]
#[kani::stub(exact_source_artifact_identity, modeled_identity)]
#[kani::stub(Digest32::sha256, modeled_key_hash)]
fn prepared_pin_requires_exact_source_and_authenticates_the_key_bytes() {
    let (lane, foreign_lane) = if kani::any() {
        (
            ZkCredentialHashAlgorithm::Sha256,
            ZkCredentialHashAlgorithm::Poseidon2,
        )
    } else {
        (
            ZkCredentialHashAlgorithm::Poseidon2,
            ZkCredentialHashAlgorithm::Sha256,
        )
    };
    let stage: usize = kani::any();
    kani::assume(stage < STAGES.len());
    let family = ZkCircuitFamily::PersonaCredentialEvidenceV1;
    let reference = ZkCircuitRef::new(lane, family, STAGES[stage]);
    let mut supplied = reference;
    supplied.revision = kani::any();
    if kani::any() {
        supplied.family = ZkCircuitFamily::CommonCredentialRootV1;
    }
    let key = [1, kani::any()];
    let wanted = pin(reference, &key);
    let decoy = if kani::any() {
        ZkCircuitRef::new(foreign_lane, family, STAGES[stage])
    } else {
        let other_stage: usize = kani::any();
        kani::assume(other_stage < STAGES.len() && other_stage != stage);
        ZkCircuitRef::new(lane, family, STAGES[other_stage])
    };
    let mut pins = [pin(decoy, &[2, 0]); RELEASE_PERSONA_CREDENTIAL_EVIDENCE_ARTIFACT_COUNT];
    let position: usize = kani::any();
    kani::assume(position < pins.len());
    let present: bool = kani::any();
    if present {
        pins[position] = wanted;
    }

    let suites = ZkProofSuite::ALL;
    let proposed: usize = kani::any();
    let configured: usize = kani::any();
    kani::assume(proposed < suites.len() && configured < suites.len());
    let proposed = suites[proposed];
    let configured = suites[configured];
    let selected = select_prepared_pin(&pins, configured, supplied, proposed);
    let expected = if proposed != ZkProofSuite::PRODUCTION {
        Err(ZkErrorReason::UnsupportedProofSuite)
    } else if configured != proposed || supplied != reference || !present {
        Err(ZkErrorReason::ArtifactMismatch)
    } else {
        Ok(wanted)
    };
    assert_eq!(
        selected
            .as_ref()
            .map(|pin| pin.pin())
            .map_err(|error| error.reason()),
        expected
    );
    if let Ok(selected) = selected {
        let bytes = [key[0], kani::any()];
        let verified = selected.verify_key(bytes.to_vec());
        assert_eq!(verified.is_ok(), bytes == key);
        if let Ok(verified) = verified {
            assert_eq!(verified.as_bytes(), key);
            assert_eq!(verified.kind(), ArtifactKind::VerificationKey);
            assert_eq!(verified.digest(), wanted.verification_key_sha256());
        }
        kani::cover!(position == pins.len() - 1 && bytes == key);
        kani::cover!(bytes != key);
    }
    kani::cover!(proposed == ZkProofSuite::PRODUCTION && configured == proposed && !present);
}

fn pin(reference: ZkCircuitRef, key: &[u8; 2]) -> ReleasePersonaCredentialEvidenceArtifactPin {
    let lock = Digest32::from_bytes([3; 32]);
    let closure = Digest32::from_bytes([4; 32]);
    let bytecode = Digest32::from_bytes([5; 32]);
    let digest = Digest32::sha256(key);
    ReleasePersonaCredentialEvidenceArtifactPin::try_new(
        reference,
        lock,
        closure,
        bytecode,
        digest,
        exact_source_artifact_identity(reference, closure, bytecode, digest)
            .expect("fixture identity is defined"),
    )
    .expect("fixture uses a valid source pin")
}

#[allow(dead_code, reason = "Kani resolves the model from the stub attribute")]
fn modeled_identity(
    _: ZkCircuitRef,
    _: Digest32,
    _: Digest32,
    key_digest: Digest32,
) -> Result<ZkArtifactSetIdentity, ZkError> {
    Ok(ZkArtifactSetIdentity::from_bytes(*key_digest.as_bytes()))
}

#[allow(dead_code, reason = "Kani resolves the model from the stub attribute")]
fn modeled_key_hash(bytes: &[u8]) -> Digest32 {
    assert_eq!(bytes.len(), 2);
    let mut digest = [0; 32];
    digest[..2].copy_from_slice(bytes);
    Digest32::from_bytes(digest)
}
