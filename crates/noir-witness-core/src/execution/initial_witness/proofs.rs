// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{InputSize, MAX_INITIAL_FIELDS, MAX_INITIAL_VALUES, STORAGE_EXCEEDED};

#[kani::proof]
fn an_array_of_empty_values_cannot_bypass_the_input_value_limit() {
    let elements: u32 = kani::any();
    let actual = InputSize {
        fields: 0,
        values: 1,
    }
    .array(usize::try_from(elements).unwrap());
    let values = u64::from(elements) + 1;
    assert_eq!(
        actual.is_ok(),
        values <= u64::try_from(MAX_INITIAL_VALUES).unwrap()
    );
    match actual {
        Ok(size) => {
            assert_eq!(size.fields, 0);
            assert_eq!(u64::try_from(size.values).unwrap(), values);
        }
        Err(error) => assert_eq!(error, STORAGE_EXCEEDED),
    }
    kani::cover!(values == u64::try_from(MAX_INITIAL_VALUES).unwrap());
    kani::cover!(elements == u32::MAX);
}

#[kani::proof]
fn repeated_abi_values_charge_both_their_field_and_value_widths() {
    let (fields, values, elements): (u8, u8, u8) = kani::any();
    kani::assume(values > 0);
    let actual = InputSize {
        fields: usize::from(fields),
        values: usize::from(values),
    }
    .array(usize::from(elements));
    let flattened = u32::from(fields) * u32::from(elements);
    let nodes = 1 + u32::from(values) * u32::from(elements);
    let fits = flattened <= u32::try_from(MAX_INITIAL_FIELDS).unwrap()
        && nodes <= u32::try_from(MAX_INITIAL_VALUES).unwrap();
    assert_eq!(actual.is_ok(), fits);
    if let Ok(size) = actual {
        assert_eq!(size.fields, usize::try_from(flattened).unwrap());
        assert_eq!(size.values, usize::try_from(nodes).unwrap());
    }
    kani::cover!(fits && flattened == u32::try_from(MAX_INITIAL_FIELDS).unwrap());
    kani::cover!(fits && nodes == u32::try_from(MAX_INITIAL_VALUES).unwrap());
    kani::cover!(!fits);
}
