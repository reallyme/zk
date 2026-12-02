// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! C ABI primitives for canonical platform provider exchanges.
//!
//! This module exposes only strict `reallyme.zk.v1.ZkProviderOperation*`
//! protobuf exchange helpers and typed numeric statuses. Proving backends stay
//! injected behind the API/backend boundary; raw upstream BBAPI MessagePack
//! never crosses this ABI.

#![allow(unsafe_code)]

use std::{
    panic, ptr, slice,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex, OnceLock,
    },
};

use reallyme_zk_api::errors::{ZkError, ZkErrorReason};
use zeroize::Zeroizing;

use crate::{operation::MAX_ZK_PROTO_OPERATION_BYTES, result::encode_operation_failure_response};

mod buffer_registry;

use buffer_registry::BufferRegistry;

#[cfg(kani)]
#[path = "platform_abi/tests/proofs.rs"]
mod proofs;

include!("platform_abi/status_codes.rs");

/// C-compatible owned byte buffer returned by the ReallyMe platform ABI.
///
/// Callers must treat all fields as opaque and release a non-null buffer
/// exactly once with `reallyme_zk_platform_buffer_destroy`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ReallyMeZkPlatformBuffer {
    /// Pointer to the first byte of the allocation, or null for no buffer.
    pub ptr: *mut u8,
    /// Number of initialized bytes.
    pub len: usize,
    /// Rust allocation capacity required for exact destruction.
    pub capacity: usize,
    /// Opaque registered owner id required for exact destruction.
    pub owner_id: usize,
}

impl ReallyMeZkPlatformBuffer {
    const fn empty() -> Self {
        Self {
            ptr: ptr::null_mut(),
            len: 0,
            capacity: 0,
            owner_id: 0,
        }
    }
}

static BUFFER_REGISTRY: OnceLock<Mutex<BufferRegistry>> = OnceLock::new();
static NEXT_BUFFER_ID: AtomicUsize = AtomicUsize::new(1);

/// C-compatible status without an output payload.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ReallyMeZkPlatformStatus {
    /// ABI status code from `REALLYME_ZK_PLATFORM_STATUS_*`.
    pub status_code: u32,
    /// Stable `reallyme.zk.v1.ZkErrorReason` code for failure statuses.
    pub error_reason_code: u32,
}

impl ReallyMeZkPlatformStatus {
    const fn ok() -> Self {
        Self {
            status_code: REALLYME_ZK_PLATFORM_STATUS_OK,
            error_reason_code: 0,
        }
    }

    const fn failed(status_code: u32, reason: ZkErrorReason) -> Self {
        Self {
            status_code,
            error_reason_code: reason.reason_code(),
        }
    }
}

/// C-compatible result that may carry one owned output buffer.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ReallyMeZkPlatformResult {
    /// ABI status code from `REALLYME_ZK_PLATFORM_STATUS_*`.
    pub status_code: u32,
    /// Stable `reallyme.zk.v1.ZkErrorReason` code for failure statuses.
    pub error_reason_code: u32,
    /// Owned output bytes when `status_code` is OK.
    pub output: ReallyMeZkPlatformBuffer,
}

impl ReallyMeZkPlatformResult {
    const fn ok(output: ReallyMeZkPlatformBuffer) -> Self {
        Self {
            status_code: REALLYME_ZK_PLATFORM_STATUS_OK,
            error_reason_code: 0,
            output,
        }
    }

    const fn failed(status_code: u32, reason: ZkErrorReason) -> Self {
        Self {
            status_code,
            error_reason_code: reason.reason_code(),
            output: ReallyMeZkPlatformBuffer::empty(),
        }
    }
}

/// Encodes a canonical typed provider failure response for platform callers.
///
/// # Safety
///
/// If `request_len` is non-zero, `request_ptr` must reference at least
/// `request_len` initialized bytes for the duration of the call. Returned
/// non-null buffers must be released exactly once with
/// `reallyme_zk_platform_buffer_destroy`.
#[no_mangle]
pub unsafe extern "C" fn reallyme_zk_platform_encode_failure_response(
    request_ptr: *const u8,
    request_len: usize,
    error_reason_code: u32,
) -> ReallyMeZkPlatformResult {
    match panic::catch_unwind(|| {
        encode_failure_response_impl(request_ptr, request_len, error_reason_code)
    }) {
        Ok(result) => result,
        Err(_) => ReallyMeZkPlatformResult::failed(
            REALLYME_ZK_PLATFORM_STATUS_INTERNAL_PANIC,
            ZkErrorReason::BackendFailure,
        ),
    }
}

fn encode_failure_response_impl(
    request_ptr: *const u8,
    request_len: usize,
    error_reason_code: u32,
) -> ReallyMeZkPlatformResult {
    if request_len > MAX_ZK_PROTO_OPERATION_BYTES {
        return ReallyMeZkPlatformResult::failed(
            REALLYME_ZK_PLATFORM_STATUS_REQUEST_TOO_LARGE,
            ZkErrorReason::MessageTooLarge,
        );
    }
    let request = if request_len == 0 {
        &[]
    } else if request_ptr.is_null() {
        return ReallyMeZkPlatformResult::failed(
            REALLYME_ZK_PLATFORM_STATUS_NULL_ARGUMENT,
            ZkErrorReason::MalformedProtobuf,
        );
    } else {
        // SAFETY: the public ABI contract requires `request_ptr` to reference
        // `request_len` initialized bytes. The length has already been checked
        // against the fixed protobuf operation bound before creating a slice.
        unsafe { slice::from_raw_parts(request_ptr, request_len) }
    };

    let reason = match ZkErrorReason::from_reason_code(error_reason_code) {
        Ok(reason) => reason,
        Err(_) => {
            return ReallyMeZkPlatformResult::failed(
                REALLYME_ZK_PLATFORM_STATUS_INVALID_ERROR_REASON,
                ZkErrorReason::MalformedProtobuf,
            );
        }
    };

    match encode_operation_failure_response(request, ZkError::new(reason)) {
        Ok(mut encoded) => {
            let mut bytes = Vec::new();
            core::mem::swap(&mut *encoded, &mut bytes);
            match owned_buffer_from_vec(bytes) {
                Ok(buffer) => ReallyMeZkPlatformResult::ok(buffer),
                Err(error) => ReallyMeZkPlatformResult::failed(
                    REALLYME_ZK_PLATFORM_STATUS_ENCODE_FAILURE,
                    error.reason(),
                ),
            }
        }
        Err(error) => ReallyMeZkPlatformResult::failed(
            REALLYME_ZK_PLATFORM_STATUS_ENCODE_FAILURE,
            error.reason(),
        ),
    }
}

/// Registers a Rust-owned vector for exact C ABI destruction.
///
/// The returned descriptor may be copied by C callers, so ownership is tracked
/// by an opaque id in this module rather than trusting `ptr/len/capacity`
/// alone when the buffer is destroyed.
pub fn owned_buffer_from_vec(bytes: Vec<u8>) -> Result<ReallyMeZkPlatformBuffer, ZkError> {
    let bytes = Zeroizing::new(bytes);
    if bytes.is_empty() {
        return Ok(ReallyMeZkPlatformBuffer::empty());
    }

    let owner_id = next_buffer_id(&NEXT_BUFFER_ID)?;
    let mut registry = buffer_registry()
        .lock()
        .map_err(|_| ZkError::new(ZkErrorReason::BackendFailure))?;
    registry.register(owner_id, bytes)
}

fn buffer_registry() -> &'static Mutex<BufferRegistry> {
    BUFFER_REGISTRY.get_or_init(|| Mutex::new(BufferRegistry::default()))
}

fn next_buffer_id(counter: &AtomicUsize) -> Result<usize, ZkError> {
    loop {
        let current = counter.load(Ordering::Relaxed);
        if current == 0 {
            return Err(ZkError::new(ZkErrorReason::BackendFailure));
        }
        let next = current
            .checked_add(1)
            .ok_or(ZkError::new(ZkErrorReason::ResourceExhausted))?;
        if counter
            .compare_exchange(current, next, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            return Ok(current);
        }
    }
}

/// Zeroizes and releases a buffer returned by the ReallyMe platform ABI.
///
/// # Safety
///
/// End all access to the buffer's bytes before calling this function. Copied
/// descriptors share the same owner id and the first successful call releases
/// that owner. An invalid descriptor returns a status without accessing bytes.
#[no_mangle]
pub unsafe extern "C" fn reallyme_zk_platform_buffer_destroy(
    buffer: ReallyMeZkPlatformBuffer,
) -> ReallyMeZkPlatformStatus {
    match panic::catch_unwind(|| destroy_buffer_impl(buffer)) {
        Ok(status) => status,
        Err(_) => ReallyMeZkPlatformStatus::failed(
            REALLYME_ZK_PLATFORM_STATUS_INTERNAL_PANIC,
            ZkErrorReason::BackendFailure,
        ),
    }
}

fn destroy_buffer_impl(buffer: ReallyMeZkPlatformBuffer) -> ReallyMeZkPlatformStatus {
    if buffer.ptr.is_null() {
        if buffer.len == 0 && buffer.capacity == 0 && buffer.owner_id == 0 {
            return ReallyMeZkPlatformStatus::ok();
        }
        return ReallyMeZkPlatformStatus::failed(
            REALLYME_ZK_PLATFORM_STATUS_INVALID_BUFFER,
            ZkErrorReason::BackendFailure,
        );
    }
    if buffer.len > buffer.capacity {
        return ReallyMeZkPlatformStatus::failed(
            REALLYME_ZK_PLATFORM_STATUS_INVALID_BUFFER,
            ZkErrorReason::BackendFailure,
        );
    }
    if buffer.owner_id == 0 {
        return ReallyMeZkPlatformStatus::failed(
            REALLYME_ZK_PLATFORM_STATUS_INVALID_BUFFER,
            ZkErrorReason::BackendFailure,
        );
    }
    let mut registry = match buffer_registry().lock() {
        Ok(registry) => registry,
        Err(_) => {
            return ReallyMeZkPlatformStatus::failed(
                REALLYME_ZK_PLATFORM_STATUS_INVALID_BUFFER,
                ZkErrorReason::BackendFailure,
            );
        }
    };
    let bytes = match registry.take(buffer) {
        Some(bytes) => bytes,
        None => {
            return ReallyMeZkPlatformStatus::failed(
                REALLYME_ZK_PLATFORM_STATUS_INVALID_BUFFER,
                ZkErrorReason::BackendFailure,
            );
        }
    };
    // The lock protects removal. Erasing the detached owner can take time
    // proportional to its capacity and needs no access to the registry.
    drop(registry);
    drop(bytes);
    ReallyMeZkPlatformStatus::ok()
}

/// Validates a complete canonical exchange without trusting a provider callback.
///
/// # Safety
/// Each non-empty pointer must reference its stated initialized byte length
/// for this call. Inputs are borrowed, never retained or logged.
#[no_mangle]
pub unsafe extern "C" fn reallyme_zk_platform_validate_exchange(
    request_ptr: *const u8,
    request_len: usize,
    response_ptr: *const u8,
    response_len: usize,
) -> ReallyMeZkPlatformStatus {
    match panic::catch_unwind(|| {
        // SAFETY: both borrowed input lifetimes end before this ABI call returns.
        let request = match unsafe { borrow_exchange_bytes(request_ptr, request_len) } {
            Ok(bytes) => bytes,
            Err(status) => return status,
        };
        // SAFETY: the response has the same caller-owned lifetime as the request.
        let response = match unsafe { borrow_exchange_bytes(response_ptr, response_len) } {
            Ok(bytes) => bytes,
            Err(status) => return status,
        };
        match crate::exchange::validate_operation_request(request)
            .and_then(|_| crate::exchange::validate_operation_exchange(request, response))
        {
            Ok(()) => ReallyMeZkPlatformStatus::ok(),
            Err(error) => ReallyMeZkPlatformStatus::failed(
                REALLYME_ZK_PLATFORM_STATUS_INVALID_BUFFER,
                error.reason(),
            ),
        }
    }) {
        Ok(status) => status,
        Err(_) => ReallyMeZkPlatformStatus::failed(
            REALLYME_ZK_PLATFORM_STATUS_INTERNAL_PANIC,
            ZkErrorReason::BackendFailure,
        ),
    }
}

unsafe fn borrow_exchange_bytes<'a>(
    pointer: *const u8,
    length: usize,
) -> Result<&'a [u8], ReallyMeZkPlatformStatus> {
    if length > MAX_ZK_PROTO_OPERATION_BYTES {
        return Err(ReallyMeZkPlatformStatus::failed(
            REALLYME_ZK_PLATFORM_STATUS_REQUEST_TOO_LARGE,
            ZkErrorReason::MessageTooLarge,
        ));
    }
    if length == 0 {
        return Ok(&[]);
    }
    if pointer.is_null() {
        return Err(ReallyMeZkPlatformStatus::failed(
            REALLYME_ZK_PLATFORM_STATUS_NULL_ARGUMENT,
            ZkErrorReason::MalformedProtobuf,
        ));
    }
    // SAFETY: the exported function requires the initialized input to remain
    // readable during the call; the slice cannot escape that synchronous call.
    Ok(unsafe { slice::from_raw_parts(pointer, length) })
}

/// Validates a canonical request before any injected transport can observe it.
///
/// # Safety
/// A non-empty pointer must reference its stated initialized byte length for
/// this call. The input is borrowed, never retained or logged.
#[no_mangle]
pub unsafe extern "C" fn reallyme_zk_platform_validate_request(
    request_ptr: *const u8,
    request_len: usize,
) -> ReallyMeZkPlatformStatus {
    match panic::catch_unwind(|| {
        // SAFETY: the caller keeps the initialized input alive until this call returns.
        let request = match unsafe { borrow_exchange_bytes(request_ptr, request_len) } {
            Ok(bytes) => bytes,
            Err(status) => return status,
        };
        match crate::exchange::validate_operation_request(request) {
            Ok(_) => ReallyMeZkPlatformStatus::ok(),
            Err(error) => ReallyMeZkPlatformStatus::failed(
                REALLYME_ZK_PLATFORM_STATUS_INVALID_BUFFER,
                error.reason(),
            ),
        }
    }) {
        Ok(status) => status,
        Err(_) => ReallyMeZkPlatformStatus::failed(
            REALLYME_ZK_PLATFORM_STATUS_INTERNAL_PANIC,
            ZkErrorReason::BackendFailure,
        ),
    }
}
