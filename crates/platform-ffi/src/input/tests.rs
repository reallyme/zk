// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "native")]

use core::{cell::Cell, ptr};

use super::{
    with_operation_request, ZkErrorReason, MAX_ZK_PROTO_OPERATION_BYTES,
    REALLYME_ZK_PLATFORM_STATUS_REQUEST_TOO_LARGE,
};

#[test]
fn operation_dispatch_borrows_at_the_limit_and_skips_the_first_oversized_request() {
    let mut bytes = vec![0; MAX_ZK_PROTO_OPERATION_BYTES + 1];
    bytes[0] = 7;
    bytes[MAX_ZK_PROTO_OPERATION_BYTES - 1] = 9;
    let result = with_operation_request(bytes.as_ptr(), MAX_ZK_PROTO_OPERATION_BYTES, |request| {
        assert!(ptr::eq(request.as_ptr(), bytes.as_ptr()));
        assert_eq!(request.len(), MAX_ZK_PROTO_OPERATION_BYTES);
        assert_eq!((request.first(), request.last()), (Some(&7), Some(&9)));
    });
    assert!(result.is_ok());

    let called = Cell::new(false);
    let result = with_operation_request(bytes.as_ptr(), bytes.len(), |_| called.set(true));
    assert!(!called.get());
    assert_eq!(
        result.err().map(|err| (err.status_code, err.reason)),
        Some((
            REALLYME_ZK_PLATFORM_STATUS_REQUEST_TOO_LARGE,
            ZkErrorReason::MessageTooLarge
        ))
    );
}
