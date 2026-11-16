// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{admit_expanded_length, expansion_probe_limit, INVALID_ARTIFACT, OVERSIZED_ARTIFACT};

#[kani::proof]
fn artifact_probe_includes_one_extra_byte_without_wraparound() {
    let limit: u64 = kani::any();
    let expected = u64::try_from(u128::from(limit) + 1).map_err(|_| OVERSIZED_ARTIFACT);
    assert_eq!(expansion_probe_limit(limit), expected);
    kani::cover!(limit == u64::MAX && expected.is_err());
    kani::cover!(limit < u64::MAX && expected.is_ok());
}

#[kani::proof]
fn artifact_expansion_admits_exactly_nonempty_lengths_through_the_limit() {
    let (expanded, limit): (u64, u64) = kani::any();
    let actual = admit_expanded_length(expanded, limit);
    assert_eq!(actual.is_ok(), (1..=limit).contains(&expanded));
    if expanded == 0 {
        assert_eq!(actual, Err(INVALID_ARTIFACT));
    } else if expanded > limit {
        assert_eq!(actual, Err(OVERSIZED_ARTIFACT));
    }
    kani::cover!(expanded == limit && actual.is_ok());
    kani::cover!(expanded > limit && actual.is_err());
    kani::cover!(expanded == 0 && actual.is_err());
}
