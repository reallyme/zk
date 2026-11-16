// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::claim_bundle::MAX_PRESENTATION_LIFETIME_SECONDS;

use super::super::check_expiry;
use super::{
    arbitrary_mode, check_common_credential_root_v1_joins,
    fields::{inputs, Model},
    ZkErrorReason,
};

#[kani::proof]
fn common_root_expiry_lifetime_has_exact_unsigned_boundaries() {
    let request: u64 = kani::any();
    let expiry: u64 = kani::any();
    let latest = u128::from(request) + u128::from(MAX_PRESENTATION_LIFETIME_SECONDS);
    let expected = if expiry <= request {
        Err(ZkErrorReason::PresentationExpired)
    } else if u128::from(expiry) > latest {
        Err(ZkErrorReason::PresentationExpiryTooFar)
    } else {
        Ok(())
    };
    let result = check_expiry(expiry, request).map_err(|error| error.reason());
    assert_eq!(result, expected);
    kani::cover!(result.is_ok() && expiry == u64::MAX && u128::from(expiry) == latest);
    kani::cover!(result == Err(ZkErrorReason::PresentationExpired) && expiry == request);
    kani::cover!(
        result == Err(ZkErrorReason::PresentationExpiryTooFar) && u128::from(expiry) == latest + 1
    );
}

#[kani::proof]
#[kani::unwind(35)]
#[kani::stub(super::super::Fields::new, super::fields::new_with_times)]
#[kani::stub(super::super::Fields::bytes32, super::fields::bytes32)]
#[kani::stub(super::super::check_claim_value, super::fields::check_value)]
#[kani::stub(super::super::Fields::key, super::fields::key)]
#[kani::stub(super::super::Fields::u64, super::fields::timed_u64_at)]
#[kani::stub(super::super::Fields::byte, super::fields::byte)]
fn common_root_expiry_join_requires_one_live_time_for_all_slots() {
    let model = Model::new(arbitrary_mode(), true);
    let expiries: [u64; 8] = kani::any();
    let [attestation, lineage0, lineage1, claim0, claim1, session, status0, status1] = expiries;
    let attestation_request: u64 = kani::any();
    let request: u64 = kani::any();
    let now: u64 = kani::any();
    let [checked0, checked1]: [u64; 2] = kani::any();
    let max_age: u64 = kani::any();
    let mut policy = model.policy();
    policy.request_time_unix = request;
    policy.status_validation_time_unix = now;
    policy.status_validation_max_age_seconds = max_age;

    // All non-time fields join. Keep the modeled credential and session
    // bindings fixed so a changed expiry can only be detected by a time check.
    let rows = model.encode_with_times(
        [
            attestation,
            0,
            lineage0,
            lineage1,
            claim0,
            claim1,
            session,
            status0,
            status1,
        ],
        [attestation_request, 0, 0, 0, 0, 0, 0, checked0, checked1],
    );
    let result = check_common_credential_root_v1_joins(inputs(&rows), policy)
        .map_err(|error| error.reason());

    let request_matches = request != 0 && request == attestation_request && request <= now;
    let within_lifetime =
        u128::from(session) <= u128::from(request) + u128::from(MAX_PRESENTATION_LIFETIME_SECONDS);
    let coherent = expiries.into_iter().all(|expiry| expiry == session);
    let current_statuses = [checked0, checked1].into_iter().all(|checked| {
        request <= checked
            && checked <= now
            && u128::from(now) <= u128::from(checked) + u128::from(max_age)
    });
    assert_eq!(
        result.is_ok(),
        request_matches && within_lifetime && coherent && current_statuses && now < session
    );

    kani::cover!(result.is_ok() && session == u64::MAX);
    kani::cover!(
        request_matches
            && within_lifetime
            && coherent
            && current_statuses
            && now == session
            && session > request
            && result == Err(ZkErrorReason::PresentationExpired)
    );
    kani::cover!(
        request_matches
            && within_lifetime
            && current_statuses
            && now < session
            && [attestation, lineage0, lineage1, claim0, status0, status1]
                .into_iter()
                .all(|expiry| expiry == session)
            && claim1 != session
            && result == Err(ZkErrorReason::BindingMismatch)
    );
}
