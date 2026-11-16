// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "native")]

use std::thread;
#[cfg(panic = "unwind")]
use std::{panic, sync::atomic::Ordering};

use reallyme_zk_api::errors::{ZkError, ZkErrorReason};

use super::DispatchGate;

#[test]
fn native_contender_cannot_run_while_the_owner_holds_the_lease() -> Result<(), ZkError> {
    let gate = DispatchGate::new();
    for expected in [Ok(()), Err(ZkError::new(ZkErrorReason::MalformedProtobuf))] {
        let owner = gate.run(|| {
            let contender = thread::scope(|scope| {
                let worker = thread::Builder::new()
                    .spawn_scoped(scope, || gate.run(|| Ok(())))
                    .map_err(|_| ZkError::new(ZkErrorReason::BackendFailure))?;
                worker
                    .join()
                    .map_err(|_| ZkError::new(ZkErrorReason::BackendFailure))
            })?;
            assert_eq!(
                contender.err().map(|error| error.reason()),
                Some(ZkErrorReason::BackendUnavailable)
            );
            expected
        });
        assert_eq!(owner, expected);
        gate.run(|| Ok(()))?;
    }
    Ok(())
}

#[cfg(panic = "unwind")]
#[test]
fn native_dispatch_recovers_the_lease_at_the_unwind_boundary() -> Result<(), ZkError> {
    struct InjectedUnwind;

    let gate = DispatchGate::new();
    let interrupted = panic::catch_unwind(|| {
        gate.run::<()>(|| {
            assert!(gate.0.load(Ordering::Relaxed));
            // The FFI catch boundary sees the error after the lease drops.
            panic::resume_unwind(Box::new(InjectedUnwind));
        })
    });
    assert!(matches!(interrupted, Err(error) if error.is::<InjectedUnwind>()));
    assert!(!gate.0.load(Ordering::Relaxed));

    assert_eq!(gate.run(|| Ok(17_u8))?, 17);
    assert!(!gate.0.load(Ordering::Relaxed));
    Ok(())
}
