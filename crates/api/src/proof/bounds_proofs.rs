// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::errors::ZkErrorReason;

use super::{ZkProofBytes, MAX_PROOF_BYTES};

#[kani::proof]
fn proof_length_gate_matches_the_inclusive_nonempty_range() {
    let length: usize = kani::any();
    let result = ZkProofBytes::validate_length(length);
    assert_eq!(result.is_ok(), (1..=MAX_PROOF_BYTES).contains(&length));
    if length == 0 {
        assert_eq!(
            result.err().map(|error| error.reason()),
            Some(ZkErrorReason::EmptyInput)
        );
    }
    if length > MAX_PROOF_BYTES {
        assert_eq!(
            result.err().map(|error| error.reason()),
            Some(ZkErrorReason::ProofTooLarge)
        );
    }
    kani::cover!(length == MAX_PROOF_BYTES && result.is_ok());
    kani::cover!(length == MAX_PROOF_BYTES + 1 && result.is_err());
}
