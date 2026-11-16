// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::errors::ZkErrorReason;

use super::require_proof_count;

#[kani::proof]
fn common_root_count_gate_accepts_only_nine_slots() {
    const REQUIRED: usize = 9;
    let count: usize = kani::any();
    let result = require_proof_count(count);
    assert_eq!(result.is_ok(), count == REQUIRED);
    let expected_error = if count < REQUIRED {
        Some(ZkErrorReason::MissingStage)
    } else if count > REQUIRED {
        Some(ZkErrorReason::InvalidClaimProofBundle)
    } else {
        None
    };
    assert_eq!(result.err().map(|error| error.reason()), expected_error);
    kani::cover!(count == REQUIRED);
    kani::cover!(count == REQUIRED - 1);
    kani::cover!(count == REQUIRED + 1);
}
