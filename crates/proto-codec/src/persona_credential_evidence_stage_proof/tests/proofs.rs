// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::EnumValue;
use reallyme_zk_api::{
    circuits::{ZkCircuitFamily as Family, ZkCircuitRef as Circuit, ZkCircuitStage as Stage},
    errors::{ZkError, ZkErrorReason as Reason},
    persona_evidence::{
        ZkPersonaCredentialEvidenceMode as Mode, ZkPersonaCredentialEvidenceSourceStage as Source,
    },
};

use super::{check_nested_stage, profile_from_proto, slot_from_proto, source_stage};

const WIRE_SLOTS: [(Stage, Source); 5] = [
    (Stage::EvidenceIssuerEnvelope, Source::IssuerEnvelope),
    (Stage::EvidenceClaimRoot, Source::ClaimRoot),
    (Stage::EvidenceSignedValidity, Source::SignedValidity),
    (Stage::EvidencePublicClaim, Source::PublicClaim),
    (Stage::EvidenceCurrentState, Source::CurrentState),
];

fn expected_stage(mode: Mode, slot: i32) -> Option<(Stage, Source)> {
    if mode == Mode::PrivatePersonaOneTimeV1 && slot == 4 {
        return Some((Stage::EvidencePrivateClaim, Source::PrivateClaim));
    }
    let index = usize::try_from(slot.checked_sub(1)?).ok()?;
    WIRE_SLOTS.get(index).copied()
}

#[kani::proof]
fn prepared_stage_metadata_selects_only_the_declared_mode_and_exact_source() {
    let circuit_index: usize = kani::any();
    kani::assume(circuit_index < Circuit::ALL.len());
    // Exercise the whole registry, including valid references of other families.
    let mut circuit_ref = Circuit::ALL[circuit_index];
    circuit_ref.revision = kani::any();
    let wire_mode: i32 = kani::any();
    let wire_slot: i32 = kani::any();

    let admitted = profile_from_proto(EnumValue::from(wire_mode)).and_then(|mode| {
        let slot = slot_from_proto(EnumValue::from(wire_slot))?;
        source_stage(mode, slot, circuit_ref)
    });
    let expected_mode = match wire_mode {
        1 => Some(Mode::PublicPersonaV1),
        2 => Some(Mode::PrivatePersonaOneTimeV1),
        _ => None,
    };
    let expected = expected_mode.map_or_else(
        || Err(ZkError::new(Reason::UnsupportedCircuit)),
        |mode| match expected_stage(mode, wire_slot) {
            Some((stage, source))
                if circuit_ref.family == Family::PersonaCredentialEvidenceV1
                    && circuit_ref.stage == stage
                    && circuit_ref.revision == 1 =>
            {
                Ok(source)
            }
            _ => Err(ZkError::new(Reason::StageMismatch)),
        },
    );

    assert_eq!(admitted, expected);
    kani::cover!(admitted == Ok(Source::PublicClaim));
    kani::cover!(admitted == Ok(Source::PrivateClaim));
    kani::cover!(admitted == Ok(Source::CurrentState));
    kani::cover!(
        expected_mode.is_some()
            && (1..=5).contains(&wire_slot)
            && circuit_ref.revision != 1
            && admitted.is_err()
    );
}

#[kani::proof]
fn prepared_stage_metadata_rejects_an_inconsistent_nested_owner() {
    let wire_mode: i32 = kani::any();
    let wire_slot: i32 = kani::any();
    let outer_wire_mode = if kani::any() { 1 } else { 2 };
    let mode = if outer_wire_mode == 1 {
        Mode::PublicPersonaV1
    } else {
        Mode::PrivatePersonaOneTimeV1
    };
    let outer_wire_slot: i32 = kani::any();
    kani::assume((1..=5).contains(&outer_wire_slot));
    let (stage, source) = expected_stage(mode, outer_wire_slot).expect("valid outer slot");
    let slot = slot_from_proto(EnumValue::from(outer_wire_slot)).expect("valid outer slot");
    let (outer_index, inner_index): (usize, usize) = kani::any();
    kani::assume(outer_index < Circuit::ALL.len());
    kani::assume(inner_index < Circuit::ALL.len());
    let outer = Circuit::ALL[outer_index];
    let inner = Circuit::ALL[inner_index];
    let resolution = match kani::any::<u8>() {
        0 => Ok(inner),
        1 => Err(ZkError::new(Reason::ArtifactMismatch)),
        2 => Err(ZkError::new(Reason::UnsupportedCircuit)),
        _ => Err(ZkError::new(Reason::UnknownCircuit)),
    };

    let mut resolved = false;
    let result = check_nested_stage(
        mode,
        slot,
        outer,
        EnumValue::from(wire_mode),
        EnumValue::from(wire_slot),
        || {
            resolved = true;
            resolution
        },
    );
    let expected = if !matches!(wire_mode, 1 | 2) {
        Err(ZkError::new(Reason::UnsupportedCircuit))
    } else if wire_mode != outer_wire_mode || wire_slot != outer_wire_slot {
        Err(ZkError::new(Reason::StageMismatch))
    } else {
        resolution.and_then(|reference| {
            if reference == outer
                && outer.family == Family::PersonaCredentialEvidenceV1
                && outer.stage == stage
            {
                Ok(source)
            } else {
                Err(ZkError::new(Reason::StageMismatch))
            }
        })
    };
    assert_eq!(result, expected);
    assert_eq!(
        resolved,
        wire_mode == outer_wire_mode && wire_slot == outer_wire_slot
    );

    kani::cover!(result == Ok(Source::PublicClaim));
    kani::cover!(result == Ok(Source::PrivateClaim));
    kani::cover!(resolved && result == Err(ZkError::new(Reason::ArtifactMismatch)));
    kani::cover!(resolved && result == Err(ZkError::new(Reason::UnsupportedCircuit)));
    kani::cover!(resolved && result == Err(ZkError::new(Reason::UnknownCircuit)));
    kani::cover!(
        resolved
            && resolution.is_ok()
            && outer.family == Family::PersonaCredentialEvidenceV1
            && inner.family == outer.family
            && inner.stage == outer.stage
            && inner.credential_hash_algorithm != outer.credential_hash_algorithm
            && result == Err(ZkError::new(Reason::StageMismatch))
    );
}
