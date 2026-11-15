// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use serde_json::Deserializer;

use super::{check, Limits, WitnessError, INVALID_ARTIFACT};
use crate::execution::artifact::{shape::MAX_COLLECTION_DEPTH, OVERSIZED_ARTIFACT};

#[test]
fn both_json_collection_types_require_an_entry_credit() {
    for source in [r#"{"a":1,"b":2}"#, "[1,2]"] {
        assert_eq!(inspect(source, 2, 3), Ok(()));
        assert_eq!(inspect(source, 1, 3), Err(OVERSIZED_ARTIFACT));
    }
}

#[test]
fn nested_collections_share_the_same_value_budget() {
    let source = r#"[{"null":null,"escaped \"[key]":true},-1,1.25,"\u005b"]"#;
    assert_eq!(inspect(source, 4, 7), Ok(()));
    assert_eq!(inspect(source, 4, 6), Err(OVERSIZED_ARTIFACT));
}

#[test]
fn nesting_is_inclusive_of_empty_collections() -> Result<(), WitnessError> {
    let depth = usize::try_from(MAX_COLLECTION_DEPTH).map_err(|_| INVALID_ARTIFACT)?;
    let source = "[".repeat(depth) + &"]".repeat(depth);
    assert_eq!(inspect(&source, 1, MAX_COLLECTION_DEPTH), Ok(()));
    let excessive = ["[", &source, "]"].concat();
    assert_eq!(inspect(&excessive, 1, u32::MAX), Err(OVERSIZED_ARTIFACT));
    Ok(())
}

#[test]
fn json_syntax_and_trailing_data_are_checked() {
    for source in ["", "[1,]", r#"{"key":}"#, "[] []"] {
        assert_eq!(inspect(source, 8, 8), Err(INVALID_ARTIFACT));
    }
    assert_eq!(inspect(" \n [] \t", 0, 1), Ok(()));
}

fn inspect(source: &str, entries: u32, values: u32) -> Result<(), WitnessError> {
    check(Deserializer::from_str(source), Limits { entries, values })
}
