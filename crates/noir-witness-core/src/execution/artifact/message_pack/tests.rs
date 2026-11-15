// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::io::Cursor;

use super::{
    check, inspect_value, CountBudget, Marker, SerializationFormat, WitnessError, INVALID_ARTIFACT,
    MAX_ARRAY_ENTRIES, MAX_MAP_ENTRIES, OVERSIZED_ARTIFACT,
};
use crate::execution::artifact::shape::MAX_COLLECTION_DEPTH;

#[test]
fn full_collection_and_first_excess_are_distinguished() -> Result<(), WitnessError> {
    for (marker, limit, values_per_entry) in [
        (Marker::Array32, MAX_ARRAY_ENTRIES, 1),
        (Marker::Map32, MAX_MAP_ENTRIES, 2),
    ] {
        let count = limit
            .checked_mul(values_per_entry)
            .ok_or(INVALID_ARTIFACT)?;
        let mut wire = collection_header(marker, limit);
        wire.extend(std::iter::repeat_n(
            Marker::Null.to_u8(),
            usize::try_from(count).map_err(|_| INVALID_ARTIFACT)?,
        ));
        check(&mut Cursor::new(wire))?;

        let excess = limit.checked_add(1).ok_or(INVALID_ARTIFACT)?;
        let header = collection_header(marker, excess);
        let expected_read = u64::try_from(header.len()).map_err(|_| INVALID_ARTIFACT)?;
        let mut cursor = Cursor::new(header);
        assert_eq!(check(&mut cursor), Err(OVERSIZED_ARTIFACT));
        assert_eq!(cursor.position(), expected_read);
    }
    Ok(())
}

#[test]
fn a_nested_declaration_cannot_borrow_value_credits() {
    // Both the array's child and the map's key and value require credits.
    let shape = [Marker::FixArray(1).to_u8(), Marker::FixMap(1).to_u8(), 0, 1];
    let mut cursor = Cursor::new(shape);
    assert_eq!(
        inspect_value(&mut cursor, 0, &mut CountBudget::new(3)),
        Ok(())
    );
    let mut cursor = Cursor::new(shape);
    assert_eq!(
        inspect_value(&mut cursor, 0, &mut CountBudget::new(2)),
        Err(OVERSIZED_ARTIFACT)
    );
    assert_eq!(cursor.position(), 2);
}

#[test]
fn nesting_counts_even_an_empty_collection() -> Result<(), WitnessError> {
    let levels = usize::try_from(
        MAX_COLLECTION_DEPTH
            .checked_sub(1)
            .ok_or(INVALID_ARTIFACT)?,
    )
    .map_err(|_| INVALID_ARTIFACT)?;
    let mut wire = vec![u8::from(SerializationFormat::MsgpackCompact)];
    wire.extend(std::iter::repeat_n(Marker::FixArray(1).to_u8(), levels));
    wire.push(Marker::FixArray(0).to_u8());
    assert_eq!(check(&mut Cursor::new(&wire)), Ok(()));

    wire.insert(1, Marker::FixArray(1).to_u8());
    assert_eq!(check(&mut Cursor::new(&wire)), Err(OVERSIZED_ARTIFACT));
    Ok(())
}

#[test]
fn scalar_payload_bytes_do_not_count_as_child_tokens() {
    let format = u8::from(SerializationFormat::MsgpackCompact);
    let complete = [
        format,
        Marker::FixArray(2).to_u8(),
        Marker::Bin8.to_u8(),
        2,
        Marker::Reserved.to_u8(),
        Marker::FixArray(15).to_u8(),
        Marker::Ext8.to_u8(),
        1,
        Marker::Reserved.to_u8(),
        b'x',
    ];
    assert_eq!(check(&mut Cursor::new(complete)), Ok(()));

    let malformed: &[&[u8]] = &[
        &[],
        &[0, 1],
        &[format, Marker::Reserved.to_u8()],
        &[format, Marker::FixMap(1).to_u8(), 0],
        &[format, Marker::Str16.to_u8(), 0],
        &[format, Marker::Str16.to_u8(), 0, 2, b'x'],
        &[format, Marker::FixExt1.to_u8(), 0],
    ];
    for wire in malformed {
        assert_eq!(check(&mut Cursor::new(wire)), Err(INVALID_ARTIFACT));
    }
}

fn collection_header(marker: Marker, entries: u32) -> Vec<u8> {
    let mut wire = vec![u8::from(SerializationFormat::MsgpackTagged), marker.to_u8()];
    wire.extend_from_slice(&entries.to_be_bytes());
    wire
}
