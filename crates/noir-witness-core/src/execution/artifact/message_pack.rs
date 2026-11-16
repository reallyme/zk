// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::io::{BufRead, Read};

use acir::SerializationFormat;
use rmp::{decode::read_marker, Marker};

use super::{
    shape::{next_collection_depth, CountBudget},
    WitnessError, INVALID_ARTIFACT, OVERSIZED_ARTIFACT,
};

// Across the pinned corpus, the largest array has 104,181 entries and a
// program contains at most 1,575,068 values. The tagged format's maps use
// schema tags, so they can have a smaller limit than opcode arrays.
const MAX_ARRAY_ENTRIES: u32 = 256 * 1024;
const MAX_MAP_ENTRIES: u32 = 4 * 1024;
const MAX_VALUES: u32 = 4 * 1024 * 1024;

pub(super) fn check(reader: &mut impl BufRead) -> Result<(), WitnessError> {
    let [prefix] = read_bytes(reader)?;
    match SerializationFormat::try_from(prefix).map_err(|_| INVALID_ARTIFACT)? {
        SerializationFormat::Msgpack
        | SerializationFormat::MsgpackCompact
        | SerializationFormat::MsgpackTagged => {
            let mut values = CountBudget::new(MAX_VALUES);
            values.charge(1)?;
            inspect_value(reader, 0, &mut values)
        }
    }
}

fn inspect_value(
    reader: &mut impl BufRead,
    parent_depth: u32,
    values: &mut CountBudget,
) -> Result<(), WitnessError> {
    let marker = read_marker(reader).map_err(|_| INVALID_ARTIFACT)?;
    match shape(marker, reader)? {
        Shape::Scalar(bytes) => skip_bytes(reader, bytes),
        Shape::Collection(kind, entries) => {
            let depth = next_collection_depth(parent_depth)?;
            let children = child_values(kind, entries)?;
            // Charge the declaration before traversing any of its values.
            // The traversal then requires the complete collection on wire.
            values.charge(children)?;
            for _ in 0..children {
                inspect_value(reader, depth, values)?;
            }
            Ok(())
        }
    }
}

#[derive(Clone, Copy)]
enum Collection {
    Array,
    Map,
}

fn child_values(kind: Collection, entries: u32) -> Result<u32, WitnessError> {
    match kind {
        Collection::Array if entries <= MAX_ARRAY_ENTRIES => Ok(entries),
        // Each map entry owns two values, including the key.
        Collection::Map if entries <= MAX_MAP_ENTRIES => {
            entries.checked_mul(2).ok_or(OVERSIZED_ARTIFACT)
        }
        _ => Err(OVERSIZED_ARTIFACT),
    }
}

enum Shape {
    Scalar(u32),
    Collection(Collection, u32),
}

fn shape(marker: Marker, reader: &mut impl Read) -> Result<Shape, WitnessError> {
    use Marker::{
        Array16, Array32, Bin16, Bin32, Bin8, Ext16, Ext32, Ext8, False, FixArray, FixExt1,
        FixExt16, FixExt2, FixExt4, FixExt8, FixMap, FixNeg, FixPos, FixStr, Map16, Map32, Null,
        Reserved, Str16, Str32, Str8, True, F32, F64, I16, I32, I64, I8, U16, U32, U64, U8,
    };
    let scalar_bytes = match marker {
        FixArray(count) => return Ok(Shape::Collection(Collection::Array, u32::from(count))),
        Array16 => return Ok(Shape::Collection(Collection::Array, read_u16(reader)?)),
        Array32 => return Ok(Shape::Collection(Collection::Array, read_u32(reader)?)),
        FixMap(count) => return Ok(Shape::Collection(Collection::Map, u32::from(count))),
        Map16 => return Ok(Shape::Collection(Collection::Map, read_u16(reader)?)),
        Map32 => return Ok(Shape::Collection(Collection::Map, read_u32(reader)?)),
        FixPos(_) | FixNeg(_) | Null | True | False => 0,
        U8 | I8 => 1,
        U16 | I16 => 2,
        F32 | U32 | I32 => 4,
        F64 | U64 | I64 => 8,
        FixStr(size) => u32::from(size),
        Bin8 | Str8 => read_u8(reader)?,
        Bin16 | Str16 => read_u16(reader)?,
        Bin32 | Str32 => read_u32(reader)?,
        FixExt1 => extension_bytes(1)?,
        FixExt2 => extension_bytes(2)?,
        FixExt4 => extension_bytes(4)?,
        FixExt8 => extension_bytes(8)?,
        FixExt16 => extension_bytes(16)?,
        Ext8 => extension_bytes(read_u8(reader)?)?,
        Ext16 => extension_bytes(read_u16(reader)?)?,
        Ext32 => extension_bytes(read_u32(reader)?)?,
        Reserved => return Err(INVALID_ARTIFACT),
    };
    Ok(Shape::Scalar(scalar_bytes))
}

fn extension_bytes(data: u32) -> Result<u32, WitnessError> {
    // The extension's type marker precedes the declared data bytes.
    data.checked_add(1).ok_or(OVERSIZED_ARTIFACT)
}

fn read_bytes<const N: usize>(reader: &mut impl Read) -> Result<[u8; N], WitnessError> {
    let mut bytes = [0; N];
    reader
        .read_exact(&mut bytes)
        .map_err(|_| INVALID_ARTIFACT)?;
    Ok(bytes)
}

fn read_u8(reader: &mut impl Read) -> Result<u32, WitnessError> {
    Ok(u32::from(u8::from_be_bytes(read_bytes(reader)?)))
}

fn read_u16(reader: &mut impl Read) -> Result<u32, WitnessError> {
    Ok(u32::from(u16::from_be_bytes(read_bytes(reader)?)))
}

fn read_u32(reader: &mut impl Read) -> Result<u32, WitnessError> {
    Ok(u32::from_be_bytes(read_bytes(reader)?))
}

fn skip_bytes(reader: &mut impl BufRead, bytes: u32) -> Result<(), WitnessError> {
    let mut remaining = usize::try_from(bytes).map_err(|_| OVERSIZED_ARTIFACT)?;
    while remaining != 0 {
        let available = reader.fill_buf().map_err(|_| INVALID_ARTIFACT)?.len();
        let consumed = available.min(remaining);
        if consumed == 0 {
            return Err(INVALID_ARTIFACT);
        }
        reader.consume(consumed);
        remaining = remaining.checked_sub(consumed).ok_or(INVALID_ARTIFACT)?;
    }
    Ok(())
}

#[cfg(kani)]
#[path = "message_pack/tests/proofs.rs"]
mod proofs;
#[cfg(test)]
mod tests;
