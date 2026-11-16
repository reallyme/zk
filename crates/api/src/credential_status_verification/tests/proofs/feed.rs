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
    let (original, substitute): ([u8; 32], [u8; 32]) = kani::any();
    let candidate_field: u8 = kani::any();
    kani::assume(candidate_field < 3);
    let mut claimed = feed();
    let mut current = feed();
    match candidate_field {
        0 => {
            claimed.root = original;
            current.root = substitute;
        }
        1 => {
            claimed.list_id = original;
            current.list_id = substitute;
        }
        _ => {
            claimed.url_hash = original;
            current.url_hash = substitute;
        }
    }
    let (claimed_length, reported_length): (u64, u64) = kani::any();
    claimed.length = claimed_length;
    current.length = reported_length;
    claimed.purpose = purpose();
    current.purpose = purpose();
    let required_purpose = purpose();

    let expected = original == substitute
        && claimed_length == reported_length
        && claimed.purpose == current.purpose
        && claimed.purpose == required_purpose;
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
    kani::cover!(original != substitute && result.is_err() && candidate_field == 0);
    kani::cover!(original != substitute && result.is_err() && candidate_field == 1);
    kani::cover!(original != substitute && result.is_err() && candidate_field == 2);
    kani::cover!(original == substitute && claimed_length != reported_length && result.is_err());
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
