// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Observe one native ABI allocation while its deallocator still owns it.

#![allow(unsafe_code)]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    ptr,
    sync::atomic::{AtomicPtr, AtomicUsize, Ordering},
};

use reallyme_zk_api::errors::ZkError;
use reallyme_zk_proto_codec::platform_abi::{
    owned_buffer_from_vec, reallyme_zk_platform_buffer_destroy, ReallyMeZkPlatformBuffer,
    REALLYME_ZK_PLATFORM_STATUS_INVALID_BUFFER, REALLYME_ZK_PLATFORM_STATUS_OK,
};

const CAPACITY: usize = 64;
const RESPONSE_LENGTH: usize = 17;
const PATTERN: u8 = 0xa5;

static WATCHED: AtomicPtr<u8> = AtomicPtr::new(ptr::null_mut());
static ERASED_LENGTH: AtomicUsize = AtomicUsize::new(0);

struct InspectingAllocator;

// SAFETY: allocation and deallocation use the same underlying System
// allocator and layout. The observer reads initialized bytes only for the
// allocation installed by the test, before forwarding its deallocation.
unsafe impl GlobalAlloc for InspectingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller supplied a valid layout to this allocator.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, allocation: *mut u8, layout: Layout) {
        if WATCHED
            .compare_exchange(
                allocation,
                ptr::null_mut(),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            // SAFETY: the test initializes the allocation's full capacity
            // before registering it. The callback still owns that allocation
            // with the supplied layout and there are no concurrent byte accesses.
            let bytes = unsafe { std::slice::from_raw_parts(allocation, layout.size()) };
            if bytes.iter().all(|&byte| byte == 0) {
                ERASED_LENGTH.store(bytes.len(), Ordering::Release);
            }
        }
        // SAFETY: the allocation and layout are those supplied by the caller.
        unsafe { System.dealloc(allocation, layout) };
    }
}

#[global_allocator]
static ALLOCATOR: InspectingAllocator = InspectingAllocator;

#[test]
fn native_destruction_erases_the_entire_response_capacity_before_deallocation(
) -> Result<(), ZkError> {
    let mut bytes = Vec::with_capacity(CAPACITY);
    let capacity = bytes.capacity();
    bytes.resize(capacity, PATTERN);
    bytes.truncate(RESPONSE_LENGTH);
    let buffer = owned_buffer_from_vec(bytes)?;
    assert_eq!(buffer.len, RESPONSE_LENGTH);
    assert_eq!(buffer.capacity, capacity);
    WATCHED.store(buffer.ptr, Ordering::Release);

    let invalid = ReallyMeZkPlatformBuffer {
        len: RESPONSE_LENGTH - 1,
        ..buffer
    };
    // SAFETY: the descriptor refers to the registered allocation and no
    // caller is accessing its bytes. The length mismatch must retain it.
    let rejected = unsafe { reallyme_zk_platform_buffer_destroy(invalid) };
    assert_eq!(
        rejected.status_code,
        REALLYME_ZK_PLATFORM_STATUS_INVALID_BUFFER
    );
    assert_eq!(WATCHED.load(Ordering::Acquire), buffer.ptr);
    assert_eq!(ERASED_LENGTH.load(Ordering::Acquire), 0);

    // SAFETY: this is the original descriptor and all access has ended.
    let destroyed = unsafe { reallyme_zk_platform_buffer_destroy(buffer) };
    assert_eq!(destroyed.status_code, REALLYME_ZK_PLATFORM_STATUS_OK);
    assert!(WATCHED.load(Ordering::Acquire).is_null());
    assert_eq!(ERASED_LENGTH.load(Ordering::Acquire), capacity);
    Ok(())
}
