// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::cell::Cell;

use buffa::{
    encoding::{Tag, WireType},
    DecodeContext, EnumValue, Message,
};
use reallyme_zk_api::{
    circuits::{
        ZkCircuitFamily as Family, ZkCircuitRef as Circuit, ZkCircuitStage as Stage,
        ZkCredentialHashAlgorithm as Lane,
    },
    common_root::{
        ZkCommonCredentialRootPersonaMode as Mode, ZkCommonCredentialRootProofSlot as Slot,
    },
    errors::{ZkError, ZkErrorReason as Reason},
};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;

use super::RawProofSource;

// The order is the protobuf discriminant order. The same roles intentionally
// reuse exact circuits, so their wrapper slot must still be part of the join.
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

fn source_coordinate(mode: Mode, slot: Slot) -> (Family, Stage) {
    let stage = match slot {
        Slot::RootAttestation => Stage::RootAttestation,
        Slot::RootStatus => Stage::RootStatus,
        Slot::Lineage0 | Slot::Lineage1 => Stage::Lineage,
        Slot::SelectedClaim0 | Slot::SelectedClaim1 => match mode {
            Mode::PrivatePersona => Stage::PrivatePersonaClaim,
            Mode::PublicPersona => Stage::PublicPersonaClaim,
        },
        Slot::Session if mode == Mode::PrivatePersona => {
            return (Family::PrivatePersonaClaimV1, Stage::Session);
        }
        Slot::Session => Stage::PublicSession,
        Slot::IssuerCredentialStatus0 | Slot::IssuerCredentialStatus1 => {
            Stage::IssuerCredentialStatus
        }
        _ => panic!("only the nine v1 slots are modeled"),
    };
    (Family::CommonCredentialRootV1, stage)
}

#[kani::proof]
fn common_root_wire_source_requires_the_exact_v1_mode_slot_and_circuit() {
    let (mode, slot): (i32, i32) = kani::any();
    let index = usize::from(kani::any::<u8>());
    kani::assume(index < Circuit::ALL.len());
    let mut circuit_ref = Circuit::ALL[index];
    circuit_ref.revision = kani::any();
    let resolution = match kani::any::<u8>() {
        0 => Ok(circuit_ref),
        1 => Err(ZkError::new(Reason::ArtifactMismatch)),
        2 => Err(ZkError::new(Reason::UnsupportedCircuit)),
        _ => Err(ZkError::new(Reason::UnknownCircuit)),
    };

    let mut resolved = false;
    let actual = RawProofSource::from_proto(EnumValue::from(mode), EnumValue::from(slot), || {
        resolved = true;
        resolution
    });
    let expected_mode = match mode {
        1 => Some(Mode::PrivatePersona),
        2 => Some(Mode::PublicPersona),
        _ => None,
    };
    let expected_slot = slot
        .checked_sub(1)
        .and_then(|value| usize::try_from(value).ok())
        .and_then(|index| SLOTS.get(index).copied());
    let expected = if let (Some(persona_mode), Some(slot)) = (expected_mode, expected_slot) {
        let (family, stage) = source_coordinate(persona_mode, slot);
        resolution.and_then(|reference| {
            if reference.family == family && reference.stage == stage && reference.revision == 1 {
                Ok(RawProofSource {
                    persona_mode,
                    slot,
                    circuit_ref: reference,
                })
            } else {
                Err(ZkError::new(Reason::StageMismatch))
            }
        })
    } else {
        Err(ZkError::new(Reason::InvalidClaimProofBundle))
    };
    assert_eq!(actual, expected);
    assert_eq!(resolved, expected_mode.is_some() && expected_slot.is_some());

    kani::cover!(actual.is_ok() && mode == 1 && slot == 7);
    kani::cover!(actual.is_ok() && mode == 2 && slot == 7);
    kani::cover!(actual.is_ok() && circuit_ref.credential_hash_algorithm == Lane::Sha256);
    kani::cover!(actual.is_ok() && circuit_ref.credential_hash_algorithm == Lane::Poseidon2);
    kani::cover!(resolved && actual == Err(ZkError::new(Reason::ArtifactMismatch)));
    kani::cover!(!resolved && slot == i32::MIN);
}

#[kani::proof]
fn common_root_nested_source_rejects_mode_role_and_lane_substitution() {
    let outer = valid_source();
    let inner = valid_source();

    let expected = outer.persona_mode == inner.persona_mode
        && outer.slot == inner.slot
        && outer.circuit_ref.credential_hash_algorithm
            == inner.circuit_ref.credential_hash_algorithm;
    let actual = outer.require_same_as(inner);
    assert_eq!(
        actual,
        if expected {
            Ok(())
        } else {
            Err(ZkError::new(Reason::StageMismatch))
        }
    );
    kani::cover!(actual.is_ok());
    kani::cover!(
        outer.circuit_ref == inner.circuit_ref
            && outer.slot == inner.slot
            && outer.persona_mode != inner.persona_mode
            && actual.is_err()
    );
    kani::cover!(
        outer.circuit_ref == inner.circuit_ref
            && outer.persona_mode == inner.persona_mode
            && outer.slot != inner.slot
            && actual.is_err()
    );
    kani::cover!(
        outer.circuit_ref.credential_hash_algorithm != inner.circuit_ref.credential_hash_algorithm
            && outer.persona_mode == inner.persona_mode
            && outer.slot == inner.slot
            && actual.is_err()
    );
}

fn valid_source() -> RawProofSource {
    let persona_mode = if kani::any() {
        Mode::PrivatePersona
    } else {
        Mode::PublicPersona
    };
    let lane = if kani::any() {
        Lane::Sha256
    } else {
        Lane::Poseidon2
    };
    let index = usize::from(kani::any::<u8>());
    kani::assume(index < SLOTS.len());
    let slot = SLOTS[index];
    let (family, stage) = source_coordinate(persona_mode, slot);
    RawProofSource {
        persona_mode,
        slot,
        circuit_ref: Circuit::new(lane, family, stage),
    }
}

#[kani::proof]
#[kani::unwind(12)]
#[kani::stub(zeroize::optimization_barrier, zeroize_model::optimization_barrier)]
fn common_root_generated_raw_fields_preserve_the_original_payload() {
    const MAX_MODEL_PAYLOAD: usize = 8;
    let payload: [u8; MAX_MODEL_PAYLOAD] = kani::any();
    let length: u8 = kani::any();
    let count = usize::from(length);
    kani::assume(count <= payload.len());
    let suffix: u8 = kani::any();
    let (mode, slot): (i32, i32) = kani::any();

    let mut wire = pb::ZkCommonCredentialRootRawPublicInputs {
        persona_mode: EnumValue::from(mode),
        slot: EnumValue::from(slot),
        circuit_ref: Default::default(),
        raw_fields: Vec::new(),
        __buffa_unknown_fields: Default::default(),
    };
    let mut frame = [0_u8; MAX_MODEL_PAYLOAD + 2];
    frame[0] = length;
    frame[1..count + 1].copy_from_slice(&payload[..count]);
    frame[count + 1] = suffix;
    let mut rest = &frame[..count + 2];
    let unknown = Cell::new(0);
    wire.merge_field(
        Tag::new(4, WireType::LengthDelimited),
        &mut rest,
        DecodeContext::new(8, &unknown),
    )
    .expect("a complete bounded field");
    assert_eq!(wire.raw_fields, payload[..count]);
    assert!(core::ptr::eq(rest, &frame[count + 1..count + 2]));
    assert_eq!(
        (wire.persona_mode.to_i32(), wire.slot.to_i32()),
        (mode, slot)
    );
    assert!(wire.circuit_ref.as_option().is_none());
    kani::cover!(count == 0);
    kani::cover!(count == MAX_MODEL_PAYLOAD);
}

#[path = "../../tests/zeroize_model.rs"]
mod zeroize_model;
