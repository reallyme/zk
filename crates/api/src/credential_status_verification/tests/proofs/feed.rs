// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    errors::{ZkError, ZkErrorReason as Reason},
    issuer_status::{ZkIssuerStatusFeed as Feed, ZkIssuerStatusPurpose as Purpose},
    keys::ZkIssuerPublicKey,
};

use super::super::ZkIssuerCredentialStatusStatement as Statement;

const ISSUER: ZkIssuerPublicKey = ZkIssuerPublicKey {
    x: [1; 32],
    y: [2; 32],
};
const PROOF_AGE_SECONDS: u128 = 300;

#[kani::proof]
#[kani::unwind(35)]
fn issuer_status_proof_time_requires_every_timestamp_to_be_in_the_inclusive_window() {
    let (checked_at, now): (u64, u64) = kani::any();
    let statement = Statement::from_parts(ISSUER, 0, [0; 32], feed(), checked_at);
    let result = statement.validate_authenticated_feed(&feed(), now, Purpose::Revocation);

    let earliest = u128::from(checked_at);
    let latest = earliest + PROOF_AGE_SECONDS;
    let accepted = checked_at != 0 && (earliest..=latest).contains(&u128::from(now));
    assert_eq!(
        result,
        if accepted {
            Ok(())
        } else {
            Err(ZkError::new(Reason::PresentationExpired))
        }
    );
    kani::cover!(result.is_ok() && u128::from(now) == latest);
    kani::cover!(result.is_err() && u128::from(now) == latest + 1);
    kani::cover!(result.is_ok() && now == u64::MAX && checked_at == u64::MAX);
    kani::cover!(result.is_err() && now < checked_at);
    kani::cover!(result.is_err() && checked_at == 0 && now == 0);
}

#[kani::proof]
#[kani::unwind(35)]
fn authenticated_feed_must_match_every_claimed_field_and_policy_purpose() {
    let claimed = arbitrary_feed();
    let current = arbitrary_feed();
    let required_purpose = purpose();

    let root_matches = claimed.root == current.root;
    let list_matches = claimed.list_id == current.list_id;
    let location_matches = claimed.url_hash == current.url_hash;
    let length_matches = claimed.length == current.length;
    let purpose_matches = claimed.purpose == current.purpose && claimed.purpose == required_purpose;
    let expected =
        root_matches && list_matches && location_matches && length_matches && purpose_matches;
    let statement = Statement::from_parts(ISSUER, 0, [0; 32], claimed, 1);
    let result = statement.validate_authenticated_feed(&current, 1, required_purpose);
    assert_eq!(
        result,
        if expected {
            Ok(())
        } else {
            Err(ZkError::new(Reason::BindingMismatch))
        }
    );
    kani::cover!(result.is_ok() && required_purpose == Purpose::Suspension);
    kani::cover!(
        !root_matches
            && list_matches
            && location_matches
            && length_matches
            && purpose_matches
            && result.is_err()
    );
    kani::cover!(
        root_matches
            && !list_matches
            && location_matches
            && length_matches
            && purpose_matches
            && result.is_err()
    );
    kani::cover!(
        root_matches
            && list_matches
            && !location_matches
            && length_matches
            && purpose_matches
            && result.is_err()
    );
    kani::cover!(
        root_matches
            && list_matches
            && location_matches
            && !length_matches
            && purpose_matches
            && result.is_err()
    );
    kani::cover!(
        root_matches
            && list_matches
            && location_matches
            && length_matches
            && !purpose_matches
            && result.is_err()
    );
    kani::cover!(!root_matches && !list_matches && !location_matches && result.is_err());
}

fn arbitrary_feed() -> Feed {
    Feed {
        root: kani::any(),
        length: kani::any(),
        list_id: kani::any(),
        url_hash: kani::any(),
        purpose: purpose(),
    }
}

fn feed() -> Feed {
    Feed {
        root: [3; 32],
        length: 4,
        list_id: [5; 32],
        url_hash: [6; 32],
        purpose: Purpose::Revocation,
    }
}

fn purpose() -> Purpose {
    if kani::any() {
        Purpose::Revocation
    } else {
        Purpose::Suspension
    }
}
