// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::cell::Cell;

use super::{verify_command, BbapiCircuitVerifyCommand, ZkError, ZkErrorReason};

mod admission;

const RESPONSE_PREFIX: &[u8] = b"\x92\xb5CircuitVerifyResponse\x81\xa8verified";
const RESPONSE_LEN: usize = RESPONSE_PREFIX.len() + 1;
const MSGPACK_TRUE: u8 = 0xc3;
const MSGPACK_FALSE: u8 = 0xc2;

#[kani::proof]
#[kani::unwind(36)]
#[kani::stub(zeroize::optimization_barrier, zeroize_model::optimization_barrier)]
fn verify_call_requires_admitted_command_and_ready_crs() {
    let command_bytes: [u8; 4] = kani::any();
    let command_available: bool = kani::any();
    let crs: Crs = kani::any();
    let transport_fails: bool = kani::any();
    let result_byte: u8 = kani::any();
    let response_len = usize::from(kani::any::<u8>());
    kani::assume(response_len <= RESPONSE_LEN + 1);
    let mut response_bytes = [0; RESPONSE_LEN + 1];
    response_bytes[..RESPONSE_PREFIX.len()].copy_from_slice(RESPONSE_PREFIX);
    response_bytes[RESPONSE_PREFIX.len()] = result_byte;
    response_bytes[RESPONSE_LEN] = kani::any();
    let command = if command_available {
        Ok(BbapiCircuitVerifyCommand::modeled(command_bytes.to_vec()))
    } else {
        Err(ZkError::new(ZkErrorReason::ArtifactMismatch))
    };
    // The owner remains live inside verify_command after it is moved there.
    let original = command.as_ref().ok().map(|value| value.as_bytes().as_ptr());
    let attempted_lock = Cell::new(false);
    let lock_held = Cell::new(false);
    let transport_called = Cell::new(false);
    let response_read = Cell::new(false);
    let result = verify_command(
        command,
        || {
            assert!(!attempted_lock.replace(true));
            crs.admit()?;
            assert!(!lock_held.replace(true));
            Ok(Guard(&lock_held))
        },
        |sent| {
            assert!(lock_held.get());
            assert!(!transport_called.replace(true));
            assert_eq!(sent, command_bytes);
            assert_eq!(Some(sent.as_ptr()), original);
            if transport_fails {
                return Err(ZkError::new(ZkErrorReason::ResourceExhausted));
            }
            Ok(Response {
                bytes: &response_bytes[..response_len],
                lock_held: &lock_held,
                read: &response_read,
            })
        },
    )
    .map_err(|error| error.reason());
    let called = command_available && crs.admit().is_ok();
    let read = called && !transport_fails;
    let expected = if !command_available {
        Err(ZkErrorReason::ArtifactMismatch)
    } else if let Err(error) = crs.admit() {
        Err(error.reason())
    } else if transport_fails {
        Err(ZkErrorReason::ResourceExhausted)
    } else if response_len == RESPONSE_LEN && result_byte == MSGPACK_TRUE {
        Ok(())
    } else if response_len == RESPONSE_LEN && result_byte == MSGPACK_FALSE {
        Err(ZkErrorReason::InvalidProof)
    } else if response_len == 0 {
        Err(ZkErrorReason::EmptyInput)
    } else {
        Err(ZkErrorReason::BackendFailure)
    };
    assert_eq!(result, expected);
    assert_eq!(attempted_lock.get(), command_available);
    assert_eq!(transport_called.get(), called);
    assert_eq!(response_read.get(), read);
    assert!(!lock_held.get());
    kani::cover!(result.is_ok());
    kani::cover!(result == Err(ZkErrorReason::InvalidProof));
    kani::cover!(result == Err(ZkErrorReason::BackendUnavailable) && !called);
    kani::cover!(called && transport_fails);
}

#[derive(Clone, Copy, kani::Arbitrary)]
enum Crs {
    Ready,
    Uninitialized,
    Poisoned,
}

impl Crs {
    fn admit(self) -> Result<(), ZkError> {
        match self {
            Self::Ready => Ok(()),
            Self::Uninitialized => Err(ZkError::new(ZkErrorReason::BackendUnavailable)),
            Self::Poisoned => Err(ZkError::new(ZkErrorReason::BackendFailure)),
        }
    }
}

struct Guard<'a>(&'a Cell<bool>);

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        assert!(self.0.replace(false));
    }
}

struct Response<'a> {
    bytes: &'a [u8],
    lock_held: &'a Cell<bool>,
    read: &'a Cell<bool>,
}

impl AsRef<[u8]> for Response<'_> {
    fn as_ref(&self) -> &[u8] {
        assert!(self.lock_held.get());
        assert!(!self.read.replace(true));
        self.bytes
    }
}

#[path = "../../../tests/zeroize_model.rs"]
mod zeroize_model;
