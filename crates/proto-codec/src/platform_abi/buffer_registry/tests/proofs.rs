// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::{cell::Cell, ptr};

use super::{remove_matching_buffer, ReallyMeZkPlatformBuffer};

#[kani::proof]
fn registered_allocation_is_removed_only_for_an_exact_descriptor() {
    let mut first_byte = 0;
    let mut other_byte = 0;
    let pointer = ptr::from_mut(&mut first_byte);
    let registered = ReallyMeZkPlatformBuffer {
        ptr: pointer,
        len: kani::any(),
        capacity: kani::any(),
        owner_id: kani::any(),
    };
    let address_matches: bool = kani::any();
    let supplied = ReallyMeZkPlatformBuffer {
        ptr: if address_matches {
            pointer
        } else if kani::any() {
            ptr::from_mut(&mut other_byte)
        } else {
            ptr::null_mut()
        },
        len: kani::any(),
        capacity: kani::any(),
        owner_id: kani::any(),
    };
    let owner: u64 = kani::any();
    let live = Cell::new(Some(owner));
    let result = remove_matching_buffer(registered, supplied, || {
        live.take().expect("occupied entry owns the allocation")
    });
    let length_matches = registered.len == supplied.len;
    let capacity_matches = registered.capacity == supplied.capacity;
    let id_matches = registered.owner_id == supplied.owner_id;
    let exact = address_matches && length_matches && capacity_matches && id_matches;

    assert_eq!(result, exact.then_some(owner));
    assert_eq!(live.get(), (!exact).then_some(owner));
    kani::cover!(exact);
    kani::cover!(!address_matches && length_matches && capacity_matches && id_matches);
    kani::cover!(address_matches && !length_matches && capacity_matches && id_matches);
    kani::cover!(address_matches && length_matches && !capacity_matches && id_matches);
    kani::cover!(address_matches && length_matches && capacity_matches && !id_matches);
}
