// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    circuits::{
        ZkCircuitFamily as Family, ZkCircuitRef as Circuit, ZkCircuitStage as Stage,
        ZkCredentialHashAlgorithm as Lane,
    },
    errors::{ZkError, ZkErrorReason as Reason},
};

use super::{expected_raw_len, raw_field_encoding, RawFieldEncoding};

struct Layout {
    family: Family,
    stage: Stage,
    fields: usize,
    u64_fields: &'static [usize],
    value_length: Option<usize>,
}

// Compiler-order v1 field positions, taken from the public Noir ABI.
// Unlisted positions encode one byte in the low end of a BN254 field.
const LAYOUTS: [Layout; 8] = [
    Layout {
        family: Family::CommonCredentialRootV1,
        stage: Stage::RootAttestation,
        fields: 258,
        u64_fields: &[96, 97],
        value_length: None,
    },
    Layout {
        family: Family::CommonCredentialRootV1,
        stage: Stage::RootStatus,
        fields: 192,
        u64_fields: &[],
        value_length: None,
    },
    Layout {
        family: Family::CommonCredentialRootV1,
        stage: Stage::Lineage,
        fields: 257,
        u64_fields: &[192],
        value_length: None,
    },
    Layout {
        family: Family::CommonCredentialRootV1,
        stage: Stage::IssuerCredentialStatus,
        fields: 292,
        u64_fields: &[160, 225, 291],
        value_length: None,
    },
    Layout {
        family: Family::CommonCredentialRootV1,
        stage: Stage::PrivatePersonaClaim,
        fields: 354,
        u64_fields: &[160],
        value_length: Some(257),
    },
    Layout {
        family: Family::CommonCredentialRootV1,
        stage: Stage::PublicPersonaClaim,
        fields: 418,
        u64_fields: &[224],
        value_length: Some(321),
    },
    Layout {
        family: Family::PrivatePersonaClaimV1,
        stage: Stage::Session,
        fields: 129,
        u64_fields: &[96],
        value_length: None,
    },
    Layout {
        family: Family::CommonCredentialRootV1,
        stage: Stage::PublicSession,
        fields: 193,
        u64_fields: &[160],
        value_length: None,
    },
];

#[kani::proof]
#[kani::unwind(50)]
fn common_root_raw_public_input_lengths_match_the_v1_compiled_layouts() {
    let reference_index = usize::from(kani::any::<u8>());
    kani::assume(reference_index < Circuit::ALL.len());
    let mut circuit_ref = Circuit::ALL[reference_index];
    circuit_ref.revision = kani::any();

    let layout = LAYOUTS
        .iter()
        .find(|layout| layout.family == circuit_ref.family && layout.stage == circuit_ref.stage);
    let result = expected_raw_len(circuit_ref);
    let expected = match layout {
        Some(layout) if circuit_ref.revision == 1 => Ok(layout.fields * 32),
        _ => Err(ZkError::new(Reason::UnsupportedCircuit)),
    };
    assert_eq!(result, expected);
    kani::cover!(result == Ok(418 * 32));
    kani::cover!(result == Ok(129 * 32));
    kani::cover!(circuit_ref.revision != 1 && layout.is_some() && result.is_err());
    kani::cover!(circuit_ref.revision == 1 && layout.is_none() && result.is_err());
}

#[kani::proof]
#[kani::unwind(5)]
fn common_root_raw_public_input_widths_match_every_compiled_position() {
    let layout_index = usize::from(kani::any::<u8>());
    kani::assume(layout_index < LAYOUTS.len());
    let layout = &LAYOUTS[layout_index];
    let lane = if kani::any() {
        Lane::Sha256
    } else {
        Lane::Poseidon2
    };
    let circuit_ref = Circuit::new(lane, layout.family, layout.stage);
    let index = usize::from(kani::any::<u16>());
    kani::assume(index < layout.fields);

    let encoding = raw_field_encoding(circuit_ref, index).expect("the ABI is supported");
    let expected_length = layout.value_length == Some(index);
    let expected_u64 = layout.u64_fields.contains(&index);
    assert_eq!(
        matches!(encoding, RawFieldEncoding::U32 { max: 64 }),
        expected_length
    );
    assert_eq!(matches!(encoding, RawFieldEncoding::U64), expected_u64);
    assert_eq!(
        matches!(encoding, RawFieldEncoding::Byte),
        !expected_length && !expected_u64
    );
    kani::cover!(expected_length && circuit_ref.stage == Stage::PrivatePersonaClaim);
    kani::cover!(expected_length && circuit_ref.stage == Stage::PublicPersonaClaim);
    kani::cover!(expected_u64 && index == 291);
}

#[kani::proof]
#[kani::unwind(35)]
fn common_root_raw_public_input_words_require_the_exact_integer_range() {
    let kind: u8 = kani::any();
    let encoding = match kind {
        0 => RawFieldEncoding::Byte,
        1 => RawFieldEncoding::U32 { max: 64 },
        _ => RawFieldEncoding::U64,
    };
    let value: [u8; 32] = kani::any();
    let high = u128::from_be_bytes(value[..16].try_into().expect("high limb"));
    let low = u128::from_be_bytes(value[16..].try_into().expect("low limb"));
    let in_range = match kind {
        0 => low <= u128::from(u8::MAX),
        1 => (1..=64).contains(&low),
        _ => low <= u128::from(u64::MAX),
    };
    let result = encoding.validate(&value);
    assert_eq!(
        result,
        if high == 0 && in_range {
            Ok(())
        } else {
            Err(ZkError::new(Reason::InvalidProofEncoding))
        }
    );
    kani::cover!(kind == 1 && low == 0 && high == 0 && result.is_err());
    kani::cover!(kind == 1 && low == 64 && result.is_ok());
    kani::cover!(kind == 1 && low == 65 && high == 0 && result.is_err());
    kani::cover!(kind == 2 && low == u128::from(u64::MAX) && result.is_ok());
    kani::cover!(kind == 0 && high == 0 && low == 256 && result.is_err());
}
