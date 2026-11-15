// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::{cell::Cell, sync::atomic::Ordering};

use reallyme_zk_api::errors::{ZkError, ZkErrorReason};

use super::DispatchGate;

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
