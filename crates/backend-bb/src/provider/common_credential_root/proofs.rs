// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::cell::Cell;

use reallyme_zk_api::{
    artifacts::{ZkArtifactManifestDigest, ZkArtifactSetIdentity},
    circuits::ZkCredentialHashAlgorithm,
    common_root::{
        ZkCommonCredentialRootPersonaMode as Mode, ZkCommonCredentialRootProofSlot as Slot,
    },
};

use super::{validate_slot_artifacts, verify_required_slots, ZkError, ZkErrorReason};

mod dispatch;

const SLOTS: [Slot; 9] = [
    Slot::RootAttestation,
    Slot::RootStatus,
    Slot::Lineage0,
    Slot::Lineage1,
    Slot::SelectedClaim0,
    Slot::SelectedClaim1,
    Slot::Session,
    Slot::IssuerCredentialStatus0,
    Slot::IssuerCredentialStatus1,
];

#[kani::proof]
#[kani::unwind(12)]
fn raw_bundle_requires_nine_distinct_slots_and_propagates_each_failure() {
    let change_at: usize = kani::any();
    let replacement: usize = kani::any();
    let length: usize = kani::any();
    let malformed_at: usize = kani::any();
    kani::assume(
        change_at <= SLOTS.len()
            && replacement < SLOTS.len()
            && length <= 10
            && malformed_at <= SLOTS.len(),
    );
    let mut input = [Slot::Session; 10];
    input[..SLOTS.len()].copy_from_slice(&SLOTS);
    input[change_at] = SLOTS[replacement];
    let outcomes: [bool; 9] = kani::any();
    let checks = Cell::new(0_usize);
    let mut calls = 0;
    let result = verify_required_slots(
        &input[..length],
        |slot| *slot,
        |slot, original| {
            let index = checks.get();
            assert_eq!(slot, SLOTS[index]);
            assert!(core::ptr::eq(original, &input[index]));
            checks.set(index + 1);
            if index == malformed_at {
                return Err(ZkError::new(ZkErrorReason::InvalidProofEncoding));
            }
            Ok(())
        },
        |slot, original| {
            assert_eq!(checks.get(), SLOTS.len());
            assert!(calls < SLOTS.len());
            assert_eq!(slot, SLOTS[calls]);
            assert!(core::ptr::eq(original, &input[calls]));
            let accepted = outcomes[calls];
            calls += 1;
            if accepted {
                Ok(())
            } else {
                Err(ZkError::new(ZkErrorReason::InvalidProof))
            }
        },
    );
    let mut expected_checks = 0;
    let mut expected_calls = 0;
    let mut expected = Ok(());
    if length != SLOTS.len() {
        expected = Err(ZkErrorReason::InvalidClaimProofBundle);
    } else {
        for (index, &slot) in SLOTS.iter().enumerate() {
            if slot != input[index] {
                expected = Err(ZkErrorReason::StageMismatch);
                break;
            }
            expected_checks += 1;
            if index == malformed_at {
                expected = Err(ZkErrorReason::InvalidProofEncoding);
                break;
            }
        }
    }
    if expected.is_ok() {
        for accepted in outcomes {
            expected_calls += 1;
            if !accepted {
                expected = Err(ZkErrorReason::InvalidProof);
                break;
            }
        }
    }
    assert_eq!(result.map_err(|error| error.reason()), expected);
    assert_eq!(checks.get(), expected_checks);
    assert_eq!(calls, expected_calls);
    kani::cover!(result.is_ok() && calls == 9);
    kani::cover!(result == Err(ZkError::new(ZkErrorReason::InvalidProof)) && calls == 9);
    kani::cover!(result == Err(ZkError::new(ZkErrorReason::StageMismatch)));
    kani::cover!(
        result == Err(ZkError::new(ZkErrorReason::InvalidProofEncoding))
            && checks.get() == 9
            && calls == 0
    );
}

#[kani::proof]
#[kani::unwind(34)]
fn each_raw_slot_requires_the_exact_circuit_and_typed_artifact_identity() {
    let lane = if kani::any() {
        ZkCredentialHashAlgorithm::Sha256
    } else {
        ZkCredentialHashAlgorithm::Poseidon2
    };
    let artifact_lane = if kani::any() {
        ZkCredentialHashAlgorithm::Sha256
    } else {
        ZkCredentialHashAlgorithm::Poseidon2
    };
    let mode = if kani::any() {
        Mode::PrivatePersona
    } else {
        Mode::PublicPersona
    };
    let slot: usize = kani::any();
    let other_slot: usize = kani::any();
    kani::assume(slot < SLOTS.len() && other_slot < SLOTS.len());
    let expected = mode.source_ref(lane, SLOTS[slot]);
    let mut actual = mode.source_ref(artifact_lane, SLOTS[other_slot]);
    actual.revision = kani::any();
    let first: [u8; 32] = kani::any();
    let second: [u8; 32] = kani::any();
    let first_manifest = kani::any();
    let second_manifest = kani::any();
    let identity = |bytes, manifest| {
        if manifest {
            ZkArtifactManifestDigest::from_bytes(bytes).into()
        } else {
            ZkArtifactSetIdentity::from_bytes(bytes).into()
        }
    };
    let result = validate_slot_artifacts(
        expected,
        actual,
        identity(first, first_manifest),
        identity(second, second_manifest),
    );
    assert_eq!(
        result.is_ok(),
        expected == actual && first == second && first_manifest == second_manifest
    );
    if lane != artifact_lane {
        assert_eq!(result, Err(ZkError::new(ZkErrorReason::ArtifactMismatch)));
    }
    kani::cover!(result.is_ok());
    kani::cover!(
        lane != artifact_lane
            && slot == other_slot
            && expected.revision == actual.revision
            && first == second
            && first_manifest == second_manifest
            && result == Err(ZkError::new(ZkErrorReason::ArtifactMismatch))
    );
    kani::cover!(
        expected == actual
            && first == second
            && first_manifest != second_manifest
            && result.is_err()
    );
}
