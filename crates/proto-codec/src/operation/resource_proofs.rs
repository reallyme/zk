// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::cell::Cell;

use buffa::{DecodeContext, DecodeError};

use super::operation_decode_options;

#[kani::proof]
#[kani::unwind(34)]
fn operation_decoder_context_enforces_the_configured_depth_and_zero_unknown_fields() {
    let options = operation_decode_options();
    assert_eq!(options.max_message_size(), 20 * 1024 * 1024);
    assert_eq!(options.element_memory_limit(), 20 * 1024 * 1024);
    assert_eq!(options.recursion_limit(), 32);
    assert_eq!(options.unknown_field_limit(), 0);

    let unknown = Cell::new(options.unknown_field_limit());
    let budget = Cell::new(options.element_memory_limit());
    let mut context =
        DecodeContext::new(options.recursion_limit(), &unknown).with_element_memory(&budget);
    for remaining in (1..=32).rev() {
        assert_eq!(context.depth(), remaining);
        assert!(matches!(
            context.register_unknown_field(),
            Err(DecodeError::UnknownFieldLimitExceeded)
        ));
        context = context.descend().expect("remaining depth permits a child");
    }
    assert_eq!(context.depth(), 0);
    assert!(matches!(
        context.register_unknown_field(),
        Err(DecodeError::UnknownFieldLimitExceeded)
    ));
    assert!(matches!(
        context.descend(),
        Err(DecodeError::RecursionLimitExceeded)
    ));
}

#[kani::proof]
fn operation_element_memory_charges_share_one_budget_across_levels() {
    let options = operation_decode_options();
    let ceiling = options.element_memory_limit();
    let unknown = Cell::new(options.unknown_field_limit());
    let budget = Cell::new(ceiling);
    let parent =
        DecodeContext::new(options.recursion_limit(), &unknown).with_element_memory(&budget);
    let child = parent
        .descend()
        .expect("operation decoder permits nested messages");
    let (outer_cost, inner_cost): (usize, usize) = kani::any();

    let remaining = assert_charge(parent, ceiling, outer_cost);
    assert_eq!(child.remaining_element_memory(), Some(remaining));
    let final_remaining = assert_charge(child, remaining, inner_cost);
    assert_eq!(parent.remaining_element_memory(), Some(final_remaining));

    kani::cover!(outer_cost == ceiling && inner_cost == 1 && final_remaining == 0);
    kani::cover!(outer_cost == 1 && inner_cost == ceiling - 1 && final_remaining == 0);
    kani::cover!(outer_cost == usize::MAX && inner_cost == 0 && final_remaining == ceiling);
}

fn assert_charge(context: DecodeContext<'_>, starting: usize, cost: usize) -> usize {
    let charged = context.register_element_memory(cost);
    let remaining = if let Some(remaining) = starting.checked_sub(cost) {
        assert!(charged.is_ok());
        remaining
    } else {
        assert!(matches!(
            charged,
            Err(DecodeError::ElementMemoryLimitExceeded)
        ));
        starting
    };
    assert_eq!(context.remaining_element_memory(), Some(remaining));
    remaining
}
