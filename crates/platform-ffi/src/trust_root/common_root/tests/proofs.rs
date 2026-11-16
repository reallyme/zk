// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::circuits::{ZkCircuitStage, ZkCredentialHashAlgorithm};

use super::{
    select_exact_pin, slot_artifact_route, verify_pinned_key, ArtifactBytes, ArtifactKind,
    Digest32, SlotArtifactRoute, ZkCircuitFamily, ZkCircuitRef,
    ZkCommonCredentialRootPersonaMode as Mode, ZkCommonCredentialRootProofSlot as Slot,
    ZkErrorReason, ZkProofSuite,
};

const SUITE: ZkProofSuite = ZkProofSuite::PRODUCTION;

#[kani::proof]
#[kani::unwind(10)]
fn every_common_root_slot_requires_its_exact_release_pin_route() {
    let lane = if kani::any() {
        ZkCredentialHashAlgorithm::Sha256
    } else {
        ZkCredentialHashAlgorithm::Poseidon2
    };
    let mode = if kani::any() {
        Mode::PrivatePersona
    } else {
        Mode::PublicPersona
    };
    let slots = Slot::ALL;
    let index: usize = kani::any();
    kani::assume(index < 9);
    let slot = slots[index];
    let (family, stage, route) = match index {
        0 => (
            ZkCircuitFamily::CommonCredentialRootV1,
            ZkCircuitStage::RootAttestation,
            SlotArtifactRoute::Raw,
        ),
        1 => (
            ZkCircuitFamily::CommonCredentialRootV1,
            ZkCircuitStage::RootStatus,
            SlotArtifactRoute::Raw,
        ),
        2 | 3 => (
            ZkCircuitFamily::CommonCredentialRootV1,
            ZkCircuitStage::Lineage,
            SlotArtifactRoute::Raw,
        ),
        4 | 5 => (
            ZkCircuitFamily::CommonCredentialRootV1,
            if mode == Mode::PrivatePersona {
                ZkCircuitStage::PrivatePersonaClaim
            } else {
                ZkCircuitStage::PublicPersonaClaim
            },
            SlotArtifactRoute::Raw,
        ),
        6 if mode == Mode::PrivatePersona => (
            ZkCircuitFamily::PrivatePersonaClaimV1,
            ZkCircuitStage::Session,
            SlotArtifactRoute::Session,
        ),
        6 => (
            ZkCircuitFamily::CommonCredentialRootV1,
            ZkCircuitStage::PublicSession,
            SlotArtifactRoute::Raw,
        ),
        _ => (
            ZkCircuitFamily::CommonCredentialRootV1,
            ZkCircuitStage::IssuerCredentialStatus,
            SlotArtifactRoute::Raw,
        ),
    };
    let expected = ZkCircuitRef::new(lane, family, stage);
    let other_index: usize = kani::any();
    kani::assume(other_index < slots.len());
    let mut supplied = if kani::any() {
        expected
    } else {
        mode.source_ref(lane, slots[other_index])
    };
    if kani::any() {
        supplied.family = ZkCircuitFamily::CredentialSubjectClaimV1;
    }
    supplied.revision = kani::any();
    let suite = if kani::any() {
        SUITE
    } else {
        ZkProofSuite::BarretenbergUltraHonkPoseidon2ZkNoIpa
    };
    let result =
        slot_artifact_route(SUITE, mode, slot, supplied, suite).map_err(|error| error.reason());
    let wanted = if suite != SUITE {
        Err(ZkErrorReason::UnsupportedProofSuite)
    } else if supplied != expected {
        Err(ZkErrorReason::ArtifactMismatch)
    } else {
        Ok(route)
    };
    assert_eq!(result, wanted);
    kani::cover!(result == Ok(SlotArtifactRoute::Session));
    kani::cover!(result == Ok(SlotArtifactRoute::Raw));
    kani::cover!(result == Err(ZkErrorReason::ArtifactMismatch));
}

#[kani::proof]
#[kani::unwind(16)]
fn common_root_lookup_returns_the_exact_index_entry_at_any_position() {
    use reallyme_zk_proto_codec::release::RELEASE_COMMON_CREDENTIAL_ROOT_ARTIFACT_COUNT;

    let lane = if kani::any() {
        ZkCredentialHashAlgorithm::Sha256
    } else {
        ZkCredentialHashAlgorithm::Poseidon2
    };
    let other_lane = if lane == ZkCredentialHashAlgorithm::Sha256 {
        ZkCredentialHashAlgorithm::Poseidon2
    } else {
        ZkCredentialHashAlgorithm::Sha256
    };
    let index: usize = kani::any();
    kani::assume(index < Slot::ALL.len());
    let reference = Mode::PublicPersona.source_ref(lane, Slot::ALL[index]);
    let mut decoy = Mode::PublicPersona.source_ref(other_lane, Slot::ALL[index]);
    if kani::any() {
        decoy = reference;
        decoy.revision = 0;
    }
    let wanted = (reference, kani::any::<u8>());
    let mut pins = [(decoy, kani::any::<u8>()); RELEASE_COMMON_CREDENTIAL_ROOT_ARTIFACT_COUNT];
    let position: usize = kani::any();
    kani::assume(position < pins.len());
    let present = kani::any();
    if present {
        pins[position] = wanted;
    }
    let result = select_exact_pin(&pins, reference, |pin| pin.0).map_err(|error| error.reason());
    assert_eq!(
        result,
        if present {
            Ok(wanted)
        } else {
            Err(ZkErrorReason::ArtifactMismatch)
        }
    );
    kani::cover!(present && position == pins.len() - 1);
    kani::cover!(!present && result.is_err());
}

#[kani::proof]
#[kani::unwind(34)]
#[kani::stub(Digest32::sha256, key_hash)]
fn admitted_key_requires_exact_pinned_digest_and_preserves_key_bytes() {
    let key: [u8; 2] = kani::any();
    let mut pinned: [u8; 32] = kani::any();
    let mut expected_hash = [0; 32];
    expected_hash[..key.len()].copy_from_slice(&key);
    if kani::any() {
        pinned = expected_hash;
    }
    let kind = if kani::any() {
        ArtifactKind::VerificationKey
    } else {
        ArtifactKind::AcirBytecode
    };
    let bytes = ArtifactBytes::try_copy_from_slice(kind, &key).expect("bounded fixture key");
    let result = verify_pinned_key(bytes, Digest32::from_bytes(pinned));
    let authorized = kind == ArtifactKind::VerificationKey && pinned == expected_hash;
    assert_eq!(result.is_ok(), authorized);
    if let Ok(verified) = result {
        assert_eq!(verified.as_bytes(), &key);
        assert_eq!(verified.digest().as_bytes(), &pinned);
        assert_eq!(verified.kind(), ArtifactKind::VerificationKey);
    }
    kani::cover!(authorized);
    kani::cover!(!authorized && kind == ArtifactKind::VerificationKey);
}

#[allow(dead_code, reason = "Kani resolves the model from the stub attribute")]
fn key_hash(bytes: &[u8]) -> Digest32 {
    assert_eq!(bytes.len(), 2);
    let mut digest = [0; 32];
    digest[..2].copy_from_slice(bytes);
    Digest32::from_bytes(digest)
}
