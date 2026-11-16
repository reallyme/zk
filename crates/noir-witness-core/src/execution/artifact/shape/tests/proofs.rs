// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{next_collection_depth, CountBudget, MAX_COLLECTION_DEPTH, OVERSIZED_ARTIFACT};

#[kani::proof]
fn aggregate_charge_subtracts_exactly_or_preserves_credits() {
    let (remaining, count): (u32, u32) = kani::any();
    let mut budget = CountBudget::new(remaining);
    let actual = budget.charge(count);
    if count > remaining {
        assert_eq!(actual, Err(OVERSIZED_ARTIFACT));
        assert_eq!(budget.remaining, remaining);
    } else {
        assert_eq!(actual, Ok(()));
        assert_eq!(
            u64::from(budget.remaining) + u64::from(count),
            u64::from(remaining)
        );
    }
    kani::cover!(remaining == count && remaining != 0 && budget.remaining == 0 && actual.is_ok());
    kani::cover!(remaining != 0 && actual.is_err());
}

#[kani::proof]
fn collection_depth_admits_exactly_the_next_level_within_the_limit() {
    let depth: u32 = kani::any();
    let next = u64::from(depth) + 1;
    let actual = next_collection_depth(depth);
    assert_eq!(actual.is_ok(), next <= u64::from(MAX_COLLECTION_DEPTH));
    match actual {
        Ok(admitted) => assert_eq!(u64::from(admitted), next),
        Err(error) => assert_eq!(error, OVERSIZED_ARTIFACT),
    }
    kani::cover!(actual == Ok(MAX_COLLECTION_DEPTH));
    kani::cover!(depth == MAX_COLLECTION_DEPTH && actual.is_err());
}
