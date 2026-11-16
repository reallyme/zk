// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::sync::atomic::AtomicUsize;

use reallyme_zk_api::errors::{ZkError, ZkErrorReason};

use super::next_buffer_id;

#[kani::proof]
#[kani::unwind(3)]
fn owner_ids_never_wrap_or_repeat() {
    let initial: usize = kani::any();
    let counter = AtomicUsize::new(initial);
    let first = next_buffer_id(&counter);
    let second = next_buffer_id(&counter);
    let exhausted = Err(ZkError::new(ZkErrorReason::ResourceExhausted));
    match initial {
        0 => {
            let invalid = Err(ZkError::new(ZkErrorReason::BackendFailure));
            assert_eq!(first, invalid);
            assert_eq!(second, invalid);
            assert_eq!(counter.into_inner(), 0);
        }
        usize::MAX => {
            assert_eq!(first, exhausted);
            assert_eq!(second, exhausted);
            assert_eq!(counter.into_inner(), usize::MAX);
        }
        _ => {
            let next = initial + 1;
            assert_eq!(first, Ok(initial));
            if next == usize::MAX {
                assert_eq!(second, exhausted);
                assert_eq!(counter.into_inner(), next);
            } else {
                assert_eq!(second, Ok(next));
                assert_eq!(counter.into_inner(), next + 1);
            }
        }
    }
    kani::cover!(first.is_ok() && second.is_ok());
    kani::cover!(first.is_ok() && second == exhausted);
    kani::cover!(initial == 0);
    kani::cover!(initial == usize::MAX);
}
