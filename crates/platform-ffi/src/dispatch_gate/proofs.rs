// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::{cell::Cell, ptr, sync::atomic::Ordering};

use reallyme_zk_api::errors::{ZkError, ZkErrorReason};

use super::{dispatch_admitted_operation, DispatchGate};

#[kani::proof]
fn context_dispatch_skips_busy_work_and_releases_after_every_return() {
    let gate = DispatchGate::new();
    let attempted_work = Cell::new(false);
    let (first_byte, retry_byte): (u8, u8) = kani::any();
    let failed: bool = kani::any();
    let expected = if failed {
        Err(ZkError::new(ZkErrorReason::MalformedProtobuf))
    } else {
        Ok(first_byte)
    };

    let first = gate.run(|| {
        let contender = gate.run(|| {
            attempted_work.set(true);
            Ok(retry_byte)
        });
        assert_eq!(
            contender.err().map(|error| error.reason()),
            Some(ZkErrorReason::BackendUnavailable)
        );
        assert!(!attempted_work.get());
        assert!(gate.0.load(Ordering::Relaxed));
        expected
    });
    assert_eq!(first, expected);
    assert!(!gate.0.load(Ordering::Relaxed));
    assert_eq!(
        gate.run(|| {
            assert!(!attempted_work.replace(true));
            Ok(retry_byte)
        }),
        Ok(retry_byte)
    );
    assert!(attempted_work.get());
    assert!(!gate.0.load(Ordering::Relaxed));
    kani::cover!(failed && first.is_err());
    kani::cover!(!failed && first.is_ok());
}

#[kani::proof]
fn rejected_operation_admission_cannot_reach_native_dispatch() {
    let buffer: [u8; 8] = kani::any();
    let length = usize::from(kani::any::<u8>());
    kani::assume(length <= buffer.len());
    let request = &buffer[..length];
    let (payload, dispatched_reply, rejected_reply): (u64, u64, u64) = kani::any();
    let rejected: bool = kani::any();
    let reason = ZkErrorReason::from_reason_code(kani::any()).ok();
    kani::assume(reason.is_some());
    let error = ZkError::new(reason.expect("the selected reason code is known"));
    let admission = if rejected { Err(error) } else { Ok(payload) };
    let dispatched = Cell::new(false);
    let encoded_failure = Cell::new(false);
    let result = dispatch_admitted_operation(
        request,
        admission,
        |bytes, operation| {
            assert!(ptr::eq(bytes, request));
            assert!(!dispatched.replace(true));
            assert_eq!(operation, payload);
            dispatched_reply
        },
        |bytes, given_error| {
            assert!(ptr::eq(bytes, request));
            assert!(!encoded_failure.replace(true));
            assert_eq!(given_error, error);
            rejected_reply
        },
    );
    assert_eq!(dispatched.get(), !rejected);
    assert_eq!(encoded_failure.get(), rejected);
    assert_eq!(
        result,
        if rejected {
            rejected_reply
        } else {
            dispatched_reply
        }
    );
    kani::cover!(rejected && error.reason() == ZkErrorReason::UntrustedIssuer);
    kani::cover!(rejected && error.reason() == ZkErrorReason::PublicKeyTooLarge);
    kani::cover!(rejected && error.reason() == ZkErrorReason::InvalidProofEncoding);
    kani::cover!(!rejected && dispatched.get());
}
