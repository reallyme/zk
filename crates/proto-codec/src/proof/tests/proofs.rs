// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::cell::Cell;

use buffa::{
    encoding::{Tag, WireType},
    DecodeContext, EnumValue, Message,
};
use reallyme_zk_api::{
    circuits::{ZkCircuitFamily as Family, ZkCircuitId as Id, ZkCircuitRef as Circuit},
    errors::{ZkError, ZkErrorReason as Reason},
    proofs::ZkProofSuite as Suite,
};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;

use super::{bind_exact_proof_source, exact_proof_circuit, require_stage_count};
use crate::domain::{circuit_id_from_proto, proof_suite_from_proto};

#[kani::proof]
fn compact_bundle_count_gate_accepts_only_four_stages() {
    let count: usize = kani::any();
    let result = require_stage_count(count);
    assert_eq!(
        result,
        match count {
            0..=3 => Err(ZkError::new(Reason::MissingStage)),
            4 => Ok(()),
            _ => Err(ZkError::new(Reason::InvalidClaimProofBundle)),
        }
    );
    kani::cover!(count == 3);
    kani::cover!(count == 4);
    kani::cover!(count == 5);
}

const NAMES: [(Family, &str); 4] = [
    (
        Family::CredentialSubjectClaimV1,
        "rm-zk-credential-subject-claim-v1",
    ),
    (
        Family::PrivatePersonaClaimV1,
        "rm-zk-private-persona-claim-v1",
    ),
    (
        Family::CommonCredentialRootV1,
        "rm-zk-common-credential-root-v1",
    ),
    (
        Family::PersonaCredentialEvidenceV1,
        "rm-zk-persona-credential-evidence-v1",
    ),
];

#[kani::proof]
fn exact_package_binds_the_typed_policy_family_to_the_original_circuit() {
    let policy_index = usize::from(kani::any::<u8>());
    kani::assume(policy_index < NAMES.len());
    let (family, _) = NAMES[policy_index];
    let policy_id = Id::ALL[policy_index];

    let circuit_index = usize::from(kani::any::<u8>());
    kani::assume(circuit_index < Circuit::ALL.len());
    let circuit = Circuit::ALL[circuit_index];

    let result = bind_exact_proof_source(policy_id, circuit);
    assert_eq!(
        result,
        if circuit.family == family {
            Ok(circuit)
        } else {
            Err(ZkError::new(Reason::StageMismatch))
        }
    );
    kani::cover!(result.is_ok() && policy_index == 0);
    kani::cover!(result.is_ok() && policy_index == 1);
    kani::cover!(result.is_ok() && policy_index == 2);
    kani::cover!(result.is_ok() && policy_index == 3);
    kani::cover!(result.is_err());
}

#[kani::proof]
fn exact_package_circuit_enum_uses_the_stable_wire_discriminants() {
    let wire_id: i32 = kani::any();
    let expected = match wire_id {
        1 => Ok(Id::CredentialSubjectClaimV1),
        2 => Ok(Id::PrivatePersonaClaimV1),
        3 => Ok(Id::CommonCredentialRootV1),
        4 => Ok(Id::PersonaCredentialEvidenceV1),
        _ => Err(ZkError::new(Reason::UnknownCircuit)),
    };
    assert_eq!(circuit_id_from_proto(EnumValue::from(wire_id)), expected);
    kani::cover!(wire_id == 0);
    kani::cover!(wire_id == 4);
}

#[kani::proof]
#[kani::unwind(40)]
fn exact_package_rejects_an_absent_or_noncanonical_name() {
    const MAX_NAME_BYTES: usize = b"rm-zk-persona-credential-evidence-v1".len() + 1;
    let name_index = usize::from(kani::any::<u8>());
    kani::assume(name_index < NAMES.len());
    let (_, name) = NAMES[name_index];
    let arbitrary: [u8; MAX_NAME_BYTES] = kani::any();
    let length = usize::from(kani::any::<u8>());
    kani::assume(length <= MAX_NAME_BYTES);
    let wire_id = i32::try_from(name_index + 1).expect("name table fits the wire enum");

    let mut matches = length == name.len();
    for (offset, &expected) in name.as_bytes().iter().enumerate() {
        matches &= arbitrary[offset] == expected;
    }
    let mut resolved = false;
    let result = exact_proof_circuit(EnumValue::from(wire_id), &arbitrary[..length], || {
        resolved = true;
        Err(ZkError::new(Reason::ArtifactMismatch))
    });
    assert_eq!(resolved, matches);
    assert_eq!(
        result,
        Err(ZkError::new(if matches {
            Reason::ArtifactMismatch
        } else {
            Reason::StageMismatch
        }))
    );
    kani::cover!(length == 0 && !resolved);
    kani::cover!(length == MAX_NAME_BYTES && !resolved);
    kani::cover!(length == name.len() && !resolved);
    kani::cover!(length == name.len() && resolved);
}

#[kani::proof]
fn exact_package_suite_conversion_preserves_every_supported_wire_discriminant() {
    let wire_value: i32 = kani::any();
    let expected = match wire_value {
        1 => Ok(Suite::BarretenbergUltraHonkKeccakZkNoIpa),
        2 => Ok(Suite::BarretenbergUltraHonkPoseidon2ZkNoIpa),
        3 => Ok(Suite::BarretenbergUltraHonkKeccakUnmaskedNoIpa),
        4 => Ok(Suite::BarretenbergUltraHonkPoseidon2UnmaskedNoIpa),
        _ => Err(ZkError::new(Reason::UnsupportedProofSuite)),
    };
    assert_eq!(
        proof_suite_from_proto(EnumValue::from(wire_value)),
        expected
    );
    kani::cover!(wire_value == 4);
    kani::cover!(wire_value < 0);
}

const PAYLOAD_BOUND: usize = 8;
const SENTINEL: u8 = 0xa5;

#[kani::proof]
#[kani::unwind(14)]
#[kani::stub(zeroize::optimization_barrier, zeroize_model::optimization_barrier)]
fn exact_package_generated_proof_field_keeps_the_original_payload() {
    let payload: [u8; PAYLOAD_BOUND] = kani::any();
    let length: u8 = kani::any();
    let count = usize::from(length);
    kani::assume(count <= payload.len());
    let mut wire = pb::ZkProofPackage::default();
    wire.circuit_id = EnumValue::from(4);
    wire.proof_suite = EnumValue::from(1);
    let mut field = [0; PAYLOAD_BOUND + 2];
    field[0] = length;
    field[1..count + 1].copy_from_slice(&payload[..count]);
    field[count + 1] = SENTINEL;
    let frame = &field[..=count + 1];
    merge_payload(&mut wire, 5, frame);

    assert_eq!(wire.proof, payload[..count]);
    assert!(wire.public_inputs.as_option().is_none());
    assert_eq!(
        (wire.circuit_id.to_i32(), wire.proof_suite.to_i32()),
        (4, 1)
    );
    kani::cover!(count == 0);
    kani::cover!(count == PAYLOAD_BOUND);
}

#[kani::proof]
#[kani::unwind(7)]
#[kani::stub(zeroize::optimization_barrier, zeroize_model::optimization_barrier)]
fn exact_package_generated_nested_inputs_keep_the_original_payload() {
    let payload: [u8; 2] = kani::any();
    let mut wire = pb::ZkProofPackage::default();
    let proof_prefix: u8 = kani::any();
    wire.proof = vec![proof_prefix];
    // Field 6 contains the four-byte canonical encoding of the nested
    // message: field 1, length 2, and the original two bytes.
    let field = [4, 0x0a, 2, payload[0], payload[1], SENTINEL];
    merge_payload(&mut wire, 6, &field);

    assert_eq!(
        wire.public_inputs
            .as_option()
            .map(|inputs| inputs.encoded.as_slice()),
        Some(payload.as_slice())
    );
    assert_eq!(wire.proof, [proof_prefix]);
    kani::cover!(payload[0] != payload[1]);
}

fn merge_payload(wire: &mut impl Message, number: u32, frame: &[u8]) {
    let unknown = Cell::new(0);
    let allocation = Cell::new(256);
    let context = DecodeContext::new(16, &unknown).with_element_memory(&allocation);
    let mut rest = frame;
    wire.merge_field(
        Tag::new(number, WireType::LengthDelimited),
        &mut rest,
        context,
    )
    .expect("bounded canonical field");
    assert!(core::ptr::eq(rest, &frame[frame.len() - 1..]));
    assert_eq!(rest, &[SENTINEL]);
}

#[path = "../../tests/zeroize_model.rs"]
mod zeroize_model;
