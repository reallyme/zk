// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::sync::atomic::{AtomicBool, Ordering};
use reallyme_zk_api::errors::{ZkError, ZkErrorReason};

pub(crate) fn dispatch_admitted_operation<Operation, Reply>(
    request_bytes: &[u8],
    admission: Result<Operation, ZkError>,
    dispatch: impl FnOnce(&[u8], Operation) -> Reply,
    reject: impl FnOnce(&[u8], ZkError) -> Reply,
) -> Reply {
    match admission {
        Ok(operation) => dispatch(request_bytes, operation),
        Err(error) => reject(request_bytes, error),
    }
}

/// A context admits one operation at a time, including decoding and response encoding.
pub(crate) struct DispatchGate(AtomicBool);

impl DispatchGate {
    pub(crate) const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    pub(crate) fn run<T>(
        &self,
        dispatch: impl FnOnce() -> Result<T, ZkError>,
    ) -> Result<T, ZkError> {
        self.0
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map_err(|_| ZkError::new(ZkErrorReason::BackendUnavailable))?;
        // Keep the lease through error responses as well as success. A
        // contender returns immediately and cannot enter the decoder.
        let _lease = DispatchLease(&self.0);
        dispatch()
    }
}

struct DispatchLease<'a>(&'a AtomicBool);

impl Drop for DispatchLease<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[cfg(kani)]
#[path = "dispatch_gate/tests/proofs.rs"]
mod proofs;

#[cfg(all(feature = "native", test))]
mod tests;
