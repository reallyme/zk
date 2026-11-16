// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    child_values, extension_bytes, Collection, MAX_ARRAY_ENTRIES, MAX_MAP_ENTRIES,
    OVERSIZED_ARTIFACT,
};

#[kani::proof]
fn declared_collections_charge_every_child_and_enforce_their_arity() {
    let map: bool = kani::any();
    let entries: u32 = kani::any();
    let (kind, cap, children) = if map {
        (
            Collection::Map,
            MAX_MAP_ENTRIES,
            u64::from(entries) + u64::from(entries),
        )
    } else {
        (Collection::Array, MAX_ARRAY_ENTRIES, u64::from(entries))
    };
    let actual = child_values(kind, entries);
    assert_eq!(actual.is_ok(), entries <= cap);
    match actual {
        Ok(count) => assert_eq!(u64::from(count), children),
        Err(error) => assert_eq!(error, OVERSIZED_ARTIFACT),
    }
    kani::cover!(map && entries == cap && actual.is_ok());
    kani::cover!(!map && entries == cap && actual.is_ok());
    kani::cover!(map && entries > cap && actual.is_err());
    kani::cover!(!map && entries > cap && actual.is_err());
}

#[kani::proof]
fn extension_span_includes_the_type_byte_without_wraparound() {
    let bytes: u32 = kani::any();
    let expected = u32::try_from(u64::from(bytes) + 1).map_err(|_| OVERSIZED_ARTIFACT);
    assert_eq!(extension_bytes(bytes), expected);
    kani::cover!(bytes == u32::MAX && expected.is_err());
    kani::cover!(bytes == 0 && expected == Ok(1));
}
