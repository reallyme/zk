// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::{cell::Cell, ptr};

use super::{
    with_operation_request, ZkErrorReason, MAX_ZK_PROTO_OPERATION_BYTES,
    REALLYME_ZK_PLATFORM_STATUS_NULL_ARGUMENT, REALLYME_ZK_PLATFORM_STATUS_REQUEST_TOO_LARGE,
};

#[kani::proof]
fn oversized_operation_never_reaches_dispatch_or_borrows_the_caller_buffer() {
    let len: usize = kani::any();
    kani::assume(len > MAX_ZK_PROTO_OPERATION_BYTES);
    let one_byte: u8 = kani::any();
    let null: bool = kani::any();
    let pointer = if null {
        ptr::null()
    } else {
        ptr::from_ref(&one_byte)
    };
    let called = Cell::new(false);
    let result = with_operation_request(pointer, len, |_| called.set(true));
    assert!(!called.get());
    assert_eq!(
        result.err().map(|err| (err.status_code, err.reason)),
        Some((
            REALLYME_ZK_PLATFORM_STATUS_REQUEST_TOO_LARGE,
            ZkErrorReason::MessageTooLarge
        ))
    );
    kani::cover!(null && len == MAX_ZK_PROTO_OPERATION_BYTES + 1);
    kani::cover!(!null && len == usize::MAX);
}

#[kani::proof]
#[kani::unwind(18)]
fn bounded_operation_handoff_is_exact_and_rejects_a_missing_buffer() {
    let backing: [u8; 16] = kani::any();
    let len = usize::from(kani::any::<u8>());
    kani::assume(len <= backing.len());
    let null: bool = kani::any();
    let pointer = if null { ptr::null() } else { backing.as_ptr() };
    let called = Cell::new(false);
    let token: u8 = kani::any();
    let result = with_operation_request(pointer, len, |borrowed| {
        assert!(!called.replace(true));
        assert_eq!(borrowed.len(), len);
        if len != 0 {
            assert!(ptr::eq(borrowed.as_ptr(), backing.as_ptr()));
            assert_eq!(borrowed, &backing[..len]);
        }
        token
    });
    if null && len != 0 {
        assert!(!called.get());
        assert_eq!(
            result.err().map(|err| (err.status_code, err.reason)),
            Some((
                REALLYME_ZK_PLATFORM_STATUS_NULL_ARGUMENT,
                ZkErrorReason::MalformedProtobuf
            ))
        );
    } else {
        assert!(called.get());
        assert_eq!(result.ok(), Some(token));
    }
    kani::cover!(null && len == 0);
    kani::cover!(null && len == 1);
    kani::cover!(!null && len == 16);
}
