// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;

use noirc_abi::{input_parser::InputValue, AbiParameter, AbiVisibility};

use super::{
    Abi, AbiType, AdmittedAbi, FieldElement, InputMap, WitnessError, MAX_ABI_TYPE_DEPTH,
    MAX_INITIAL_FIELDS, MAX_INITIAL_VALUES, STORAGE_EXCEEDED,
};

#[test]
fn declared_width_matches_encoding_of_nested_values_and_utf8_bytes() -> Result<(), WitnessError> {
    let layout = abi(AbiType::Struct {
        path: "Inputs".to_owned(),
        fields: vec![
            ("name".to_owned(), AbiType::String { length: 2 }),
            (
                "parts".to_owned(),
                AbiType::Tuple {
                    fields: vec![
                        AbiType::Boolean,
                        AbiType::Array {
                            length: 2,
                            typ: Box::new(AbiType::Field),
                        },
                    ],
                },
            ),
        ],
    });
    let inputs = InputMap::from([(
        "input".to_owned(),
        InputValue::Struct(BTreeMap::from([
            ("name".to_owned(), InputValue::String("é".to_owned())),
            (
                "parts".to_owned(),
                InputValue::Vec(vec![
                    InputValue::Field(FieldElement::from(1_u128)),
                    InputValue::Vec(vec![
                        InputValue::Field(FieldElement::from(2_u128)),
                        InputValue::Field(FieldElement::from(3_u128)),
                    ]),
                ]),
            ),
        ])),
    )]);
    let witness = AdmittedAbi::new(&layout)?.encode(&inputs)?;
    assert_eq!(witness.fields, 5);
    assert_eq!(witness.map.into_iter().count(), 5);
    Ok(())
}

#[test]
fn abi_width_rejects_the_first_excess_field_and_nonzero_empty_elements() -> Result<(), WitnessError>
{
    let length = u32::try_from(MAX_INITIAL_FIELDS).map_err(|_| STORAGE_EXCEEDED)?;
    let layout = abi(AbiType::String { length });
    assert_eq!(AdmittedAbi::new(&layout)?.fields, MAX_INITIAL_FIELDS);
    let excessive = length.checked_add(1).ok_or(STORAGE_EXCEEDED)?;
    assert_eq!(
        AdmittedAbi::new(&abi(AbiType::String { length: excessive })).err(),
        Some(STORAGE_EXCEEDED)
    );

    let exact = u32::try_from(MAX_INITIAL_VALUES.checked_sub(1).ok_or(STORAGE_EXCEEDED)?)
        .map_err(|_| STORAGE_EXCEEDED)?;
    let empty_array = |length| {
        abi(AbiType::Array {
            length,
            typ: Box::new(AbiType::Tuple { fields: Vec::new() }),
        })
    };
    assert_eq!(AdmittedAbi::new(&empty_array(exact))?.fields, 0);
    let excessive = exact.checked_add(1).ok_or(STORAGE_EXCEEDED)?;
    assert_eq!(
        AdmittedAbi::new(&empty_array(excessive)).err(),
        Some(STORAGE_EXCEEDED)
    );
    Ok(())
}

#[test]
fn compound_abi_counts_reject_multiplication_and_depth_excesses() {
    let array = |typ, length| AbiType::Array {
        length,
        typ: Box::new(typ),
    };
    let large = abi(array(array(AbiType::Field, u32::MAX), u32::MAX));
    assert_eq!(AdmittedAbi::new(&large).err(), Some(STORAGE_EXCEEDED));

    let deep = (0..MAX_ABI_TYPE_DEPTH).fold(AbiType::Field, |typ, _| array(typ, 1));
    assert_eq!(AdmittedAbi::new(&abi(deep)).err(), Some(STORAGE_EXCEEDED));
}

fn abi(typ: AbiType) -> Abi {
    Abi {
        parameters: vec![AbiParameter {
            name: "input".to_owned(),
            typ,
            visibility: AbiVisibility::Private,
        }],
        ..Abi::default()
    }
}
