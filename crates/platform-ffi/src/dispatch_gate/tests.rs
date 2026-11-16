// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "native")]

use std::thread;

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
