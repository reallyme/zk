// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::errors::ZkErrorReason;

use super::decode_circuit_verify_response;

// Exact MessagePack framing for ["CircuitVerifyResponse", {"verified": ...}].
const PREFIX: &[u8] = b"\x92\xb5CircuitVerifyResponse\x81\xa8verified";
const RESPONSE_LEN: usize = PREFIX.len() + 1;
const FALSE: u8 = 0xc2;
const TRUE: u8 = 0xc3;

#[kani::proof]
#[kani::unwind(35)]
fn circuit_verify_requires_exact_success_response() {
    // Keep the schema framing fixed and vary the returned result byte,
    // truncation, and an appended byte. Structural mutations of the
    // MessagePack framing are exercised by the response unit tests.
    let mut bytes = [0; RESPONSE_LEN + 1];
    bytes[..PREFIX.len()].copy_from_slice(PREFIX);
    let result_byte: u8 = kani::any();
    bytes[PREFIX.len()] = result_byte;
    bytes[RESPONSE_LEN] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= bytes.len());
    let result = decode_circuit_verify_response(&bytes[..len]).map_err(|error| error.reason());
    assert_eq!(result.is_ok(), len == RESPONSE_LEN && result_byte == TRUE);
    if len == RESPONSE_LEN && result_byte == FALSE {
        assert_eq!(result, Err(ZkErrorReason::InvalidProof));
    }
    kani::cover!(result.is_ok());
    kani::cover!(result == Err(ZkErrorReason::InvalidProof));
}
