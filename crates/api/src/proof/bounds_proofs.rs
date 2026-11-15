// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    errors::ZkErrorReason,
    proofs::{ZkPublicInputs, MAX_PUBLIC_INPUT_BYTES},
};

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

#[kani::proof]
fn compact_public_input_length_gate_matches_the_inclusive_nonempty_range() {
    let length: usize = kani::any();
    let result = ZkPublicInputs::validate_length(length);
    let reason = result.err().map(|error| error.reason());
    assert_eq!(
        reason,
        match length {
            0 => Some(ZkErrorReason::EmptyInput),
            1..=MAX_PUBLIC_INPUT_BYTES => None,
            _ => Some(ZkErrorReason::PublicInputsTooLarge),
        },
    );
    kani::cover!(length == MAX_PUBLIC_INPUT_BYTES && result.is_ok());
    kani::cover!(length == MAX_PUBLIC_INPUT_BYTES + 1 && result.is_err());
}
