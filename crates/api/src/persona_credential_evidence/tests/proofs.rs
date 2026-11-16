// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    ZkPersonaCredentialEvidenceValidityWindow as Window,
    ZkPersonaCredentialEvidenceValidityWindowReason as Reason,
};

#[kani::proof]
fn prepared_window_requires_strict_bounds_and_issuer_containment() {
    let start: u64 = kani::any();
    let end: u64 = kani::any();
    let issuer_start: u64 = kani::any();
    let issuer_end: u64 = kani::any();
    let now: u64 = kani::any();
    let constructed = Window::try_new(start, end).map_err(|error| error.reason());
    assert_eq!(constructed.is_ok(), start < end);
    let Ok(window) = constructed else {
        assert_eq!(constructed, Err(Reason::InvalidInterval));
        return;
    };
    assert_eq!(window.valid_from_unix(), start);
    assert_eq!(window.valid_until_unix(), end);
    let issuer = window
        .validate_issuer_bounds(issuer_start, issuer_end)
        .map_err(|error| error.reason());
    let contained = issuer_start <= start && end <= issuer_end;
    assert_eq!(
        issuer,
        if issuer_start >= issuer_end {
            Err(Reason::InvalidInterval)
        } else if contained {
            Ok(())
        } else {
            Err(Reason::OutsideIssuerValidity)
        }
    );
    let current = window.validate_at(now).map_err(|error| error.reason());
    assert_eq!(
        current,
        if (start..end).contains(&now) {
            Ok(())
        } else {
            Err(Reason::NotCurrent)
        }
    );
    if issuer.is_ok() && current.is_ok() {
        assert!((issuer_start..issuer_end).contains(&now));
    }
    kani::cover!(start == issuer_start && end == issuer_end && now == start && current.is_ok());
    kani::cover!(end == u64::MAX && now == end && current == Err(Reason::NotCurrent));
    kani::cover!(issuer == Err(Reason::OutsideIssuerValidity));
}
