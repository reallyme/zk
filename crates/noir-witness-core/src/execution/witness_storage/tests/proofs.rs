// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{FrameStorage, WitnessStorageBudget, STORAGE_EXCEEDED};

#[kani::proof]
fn admission_charges_existing_storage_and_releases_only_the_temporary_part() {
    let (used, limit, input, insertions, temporary): (u16, u16, u16, u16, u16) = kani::any();
    kani::assume(used <= limit);
    let mut budget = WitnessStorageBudget::new(usize::from(limit));
    budget.used = usize::from(used);
    let complete =
        u32::from(used) + 1 + u32::from(input) + u32::from(insertions) + u32::from(temporary);
    let reservation = budget.enter(
        usize::from(input),
        FrameStorage {
            insertions: usize::from(insertions),
            temporary: usize::from(temporary),
        },
    );
    assert_eq!(reservation.is_ok(), complete <= u32::from(limit));
    match reservation {
        Ok(token) => {
            assert_eq!(budget.used(), usize::try_from(complete).unwrap());
            assert_eq!(budget.leave(token), Ok(()));
            assert_eq!(
                budget.used(),
                usize::try_from(complete - u32::from(temporary)).unwrap()
            );
        }
        Err(error) => {
            assert_eq!(error, STORAGE_EXCEEDED);
            assert_eq!(budget.used(), usize::from(used));
        }
    }
    kani::cover!(complete == u32::from(limit) && temporary > 0);
    kani::cover!(complete == u32::from(limit) + 1);
}

#[kani::proof]
fn completed_child_witnesses_and_active_callers_count_against_a_sibling() {
    let (
        limit,
        parent_fields,
        parent_scratch,
        child_fields,
        child_scratch,
        sibling_fields,
        sibling_scratch,
    ): (u8, u8, u8, u8, u8, u8, u8) = kani::any();
    let limit = usize::from(limit);
    let mut budget = WitnessStorageBudget::new(limit);
    let parent_storage = FrameStorage {
        insertions: 0,
        temporary: usize::from(parent_scratch),
    };
    let child_storage = FrameStorage {
        insertions: 0,
        temporary: usize::from(child_scratch),
    };
    let overlap =
        2 + usize::from(parent_fields) + usize::from(parent_scratch) + usize::from(child_fields);
    kani::assume(overlap + usize::from(child_scratch) <= limit);
    let parent = budget
        .enter(usize::from(parent_fields), parent_storage)
        .unwrap();
    let child = budget
        .enter(usize::from(child_fields), child_storage)
        .unwrap();
    budget.leave(child).unwrap();
    assert_eq!(budget.used(), overlap);

    let sibling_storage = FrameStorage {
        insertions: 0,
        temporary: usize::from(sibling_scratch),
    };
    let sibling = budget.enter(usize::from(sibling_fields), sibling_storage);
    let requested = overlap + 1 + usize::from(sibling_fields) + usize::from(sibling_scratch);
    assert_eq!(sibling.is_ok(), requested <= limit);
    if let Ok(token) = sibling {
        budget.leave(token).unwrap();
        assert_eq!(budget.used(), overlap + 1 + usize::from(sibling_fields));
    } else {
        assert_eq!(budget.used(), overlap);
    }
    budget.leave(parent).unwrap();
    kani::cover!(requested == limit && child_scratch > 0);
    kani::cover!(requested > limit && requested - (1 + usize::from(child_fields)) <= limit);
}
