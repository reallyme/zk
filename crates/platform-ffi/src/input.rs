// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::slice;

use reallyme_zk_api::errors::ZkErrorReason;
#[cfg(feature = "native")]
use reallyme_zk_proto_codec::platform_abi::REALLYME_ZK_PLATFORM_STATUS_INVALID_CONTEXT;
use reallyme_zk_proto_codec::{
    operation::MAX_ZK_PROTO_OPERATION_BYTES,
    platform_abi::{
        REALLYME_ZK_PLATFORM_STATUS_NULL_ARGUMENT, REALLYME_ZK_PLATFORM_STATUS_REQUEST_TOO_LARGE,
    },
};

#[cfg(feature = "native")]
use crate::context::PlatformCrsMode;

#[cfg(feature = "native")]
const VERIFIER_CRS_G1_PREFIX_BYTES: usize = 64;
#[cfg(feature = "native")]
const VERIFIER_CRS_G2_BYTES: usize = 128;
#[cfg(feature = "native")]
const FULL_PROVER_CRS_G1_PREFIX_BYTES: usize = 67_108_928;

#[cfg(feature = "native")]
pub(crate) struct CrsLengths {
    pub(crate) g1_prefix: usize,
    pub(crate) g2: usize,
}

#[cfg(feature = "native")]
pub(crate) const fn crs_lengths_for_mode(mode: &PlatformCrsMode) -> CrsLengths {
    match mode {
        PlatformCrsMode::VerifierOnly => CrsLengths {
            g1_prefix: VERIFIER_CRS_G1_PREFIX_BYTES,
            g2: VERIFIER_CRS_G2_BYTES,
        },
        PlatformCrsMode::FullProver => CrsLengths {
            g1_prefix: FULL_PROVER_CRS_G1_PREFIX_BYTES,
            g2: VERIFIER_CRS_G2_BYTES,
        },
    }
}

pub(crate) struct BorrowStatus {
    pub(crate) status_code: u32,
    pub(crate) reason: ZkErrorReason,
}

pub(crate) fn with_operation_request<T>(
    ptr: *const u8,
    len: usize,
    dispatch: impl FnOnce(&[u8]) -> T,
) -> Result<T, BorrowStatus> {
    // An oversized declaration must stop before either creating a slice or
    // passing bytes into the operation decoder and verifier.
    let request = borrow_optional_slice(ptr, len, MAX_ZK_PROTO_OPERATION_BYTES)?;
    Ok(dispatch(request))
}

#[cfg(feature = "native")]
pub(crate) fn borrow_required_slice<'a>(
    ptr: *const u8,
    len: usize,
    max_len: usize,
) -> Result<&'a [u8], BorrowStatus> {
    if len == 0 {
        return Err(BorrowStatus {
            status_code: REALLYME_ZK_PLATFORM_STATUS_NULL_ARGUMENT,
            reason: ZkErrorReason::EmptyInput,
        });
    }
    borrow_optional_slice(ptr, len, max_len)
}

#[cfg(feature = "native")]
pub(crate) fn borrow_required_exact_slice<'a>(
    ptr: *const u8,
    len: usize,
    expected_len: usize,
) -> Result<&'a [u8], BorrowStatus> {
    if len == 0 {
        return Err(BorrowStatus {
            status_code: REALLYME_ZK_PLATFORM_STATUS_NULL_ARGUMENT,
            reason: ZkErrorReason::EmptyInput,
        });
    }
    if len != expected_len {
        return Err(BorrowStatus {
            status_code: REALLYME_ZK_PLATFORM_STATUS_INVALID_CONTEXT,
            reason: ZkErrorReason::ArtifactMismatch,
        });
    }
    if ptr.is_null() {
        return Err(BorrowStatus {
            status_code: REALLYME_ZK_PLATFORM_STATUS_NULL_ARGUMENT,
            reason: ZkErrorReason::MalformedProtobuf,
        });
    }
    // SAFETY: the ABI caller retains ownership of a non-null, initialized
    // buffer with exactly `len` bytes for this call's lifetime. This function
    // creates only an immutable borrow, so it does not alias mutable Rust state.
    Ok(unsafe { slice::from_raw_parts(ptr, len) })
}

fn borrow_optional_slice<'a>(
    ptr: *const u8,
    len: usize,
    max_len: usize,
) -> Result<&'a [u8], BorrowStatus> {
    if len > max_len {
        return Err(BorrowStatus {
            status_code: REALLYME_ZK_PLATFORM_STATUS_REQUEST_TOO_LARGE,
            reason: ZkErrorReason::MessageTooLarge,
        });
    }
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(BorrowStatus {
            status_code: REALLYME_ZK_PLATFORM_STATUS_NULL_ARGUMENT,
            reason: ZkErrorReason::MalformedProtobuf,
        });
    }
    // SAFETY: the ABI caller retains ownership of a non-null, initialized
    // buffer with `len` bytes for this call's lifetime. `len` has been bounded
    // by `max_len`, and this function creates only an immutable borrow.
    Ok(unsafe { slice::from_raw_parts(ptr, len) })
}

#[cfg(kani)]
#[path = "input/tests/proofs.rs"]
mod proofs;

#[cfg(all(test, feature = "native"))]
mod tests {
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
        let result =
            with_operation_request(bytes.as_ptr(), MAX_ZK_PROTO_OPERATION_BYTES, |request| {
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
}
