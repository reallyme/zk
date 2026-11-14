// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::errors::ZkErrorReason;

use super::{validate_presentation_expiry, MAX_PRESENTATION_LIFETIME_SECONDS};

#[kani::proof]
fn bundle_expiry_enforces_a_strict_bounded_lifetime() {
    let expiry: u64 = kani::any();
    let now: u64 = kani::any();

    // The request constructor checks the trusted clock for zero before calling
    // this helper. The arithmetic property itself holds for all u64 pairs.
    let remaining = i128::from(expiry) - i128::from(now);
    let expected = if remaining <= 0 {
        Err(ZkErrorReason::PresentationExpired)
    } else if remaining > i128::from(MAX_PRESENTATION_LIFETIME_SECONDS) {
        Err(ZkErrorReason::PresentationExpiryTooFar)
    } else {
        Ok(())
    };

    assert_eq!(
        validate_presentation_expiry(expiry, now).map_err(|error| error.reason()),
        expected
    );
}
