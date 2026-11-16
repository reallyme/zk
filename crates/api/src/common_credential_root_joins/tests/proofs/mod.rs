// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    check_common_credential_root_v1_joins, check_issuer_status_time,
    ZkCommonCredentialRootPersonaMode as Mode, ZkErrorReason,
};

mod expiry;
mod fields;

use fields::{inputs, Model, Slot, REQUEST_FIELDS, SNAPSHOT_MASK};

#[kani::proof]
#[kani::unwind(35)]
#[kani::stub(super::Fields::new, fields::new)]
#[kani::stub(super::Fields::bytes32, fields::bytes32)]
#[kani::stub(super::check_claim_value, fields::check_value)]
#[kani::stub(super::Fields::key, fields::key)]
#[kani::stub(super::Fields::u64, fields::u64_at)]
#[kani::stub(super::Fields::byte, fields::byte)]
fn foreign_request_is_rejected_for_every_nonempty_subset_of_nine_slots() {
    let mut model = Model::new(arbitrary_mode(), true);
    let foreign: [bool; 9] = kani::any();
    let different_request_field: u8 = kani::any();
    kani::assume((1..=REQUEST_FIELDS).contains(&different_request_field));
    for (slot, from_foreign_request) in Slot::ALL.into_iter().zip(foreign) {
        if from_foreign_request {
            model.row(slot).request = different_request_field;
        }
    }
    let result = check_common_credential_root_v1_joins(inputs(&model.encode()), model.policy());
    let mixed = foreign.into_iter().any(|replaced| replaced);
    assert_eq!(
        result.map_err(|error| error.reason()),
        if mixed {
            Err(ZkErrorReason::BindingMismatch)
        } else {
            Ok(())
        }
    );
    kani::cover!(result.is_ok());
    kani::cover!(foreign[8] && !foreign[..8].contains(&true) && result.is_err());
}

#[kani::proof]
#[kani::unwind(35)]
#[kani::stub(super::Fields::new, fields::new)]
#[kani::stub(super::Fields::bytes32, fields::bytes32)]
#[kani::stub(super::check_claim_value, fields::check_value)]
#[kani::stub(super::Fields::key, fields::key)]
#[kani::stub(super::Fields::u64, fields::u64_at)]
#[kani::stub(super::Fields::byte, fields::byte)]
fn credential_roles_require_coherent_distinct_triples_and_ordered_policy() {
    let distinguish_claims = kani::any();
    let mut model = Model::new(arbitrary_mode(), distinguish_claims);
    // Same subject, issuer, and status policy for both credentials. Each stream can
    // come from either credential, with no assumption that swaps occur in pairs.
    let lineage: [bool; 2] = kani::any();
    let claim: [bool; 2] = kani::any();
    let status: [bool; 2] = kani::any();
    for role in 0..2 {
        model.row(Slot::LINEAGE[role]).role = u8::from(lineage[role]);
        model.row(Slot::CLAIM[role]).role = u8::from(claim[role]);
        model.row(Slot::ISSUER_STATUS[role]).role = u8::from(status[role]);
    }
    let result = check_common_credential_root_v1_joins(inputs(&model.encode()), model.policy());
    let coherent = lineage == claim && claim == status;
    let distinct = lineage[0] != lineage[1];
    let ordered = !claim[0] && claim[1];
    assert_eq!(
        result.is_ok(),
        coherent && distinct && (!distinguish_claims || ordered)
    );
    kani::cover!(distinguish_claims && result.is_ok());
    kani::cover!(coherent && distinct && !ordered && distinguish_claims && result.is_err());
    kani::cover!(coherent && distinct && !ordered && !distinguish_claims && result.is_ok());
    kani::cover!(!coherent && distinct && result.is_err());
}

#[kani::proof]
#[kani::unwind(35)]
#[kani::stub(super::Fields::new, fields::new)]
#[kani::stub(super::Fields::bytes32, fields::bytes32)]
#[kani::stub(super::check_claim_value, fields::check_value)]
#[kani::stub(super::Fields::key, fields::key)]
#[kani::stub(super::Fields::u64, fields::u64_at)]
#[kani::stub(super::Fields::byte, fields::byte)]
fn verifier_owned_snapshot_rejects_a_different_root_or_list_descriptor() {
    let mut model = Model::new(arbitrary_mode(), true);
    let proved_active_root: bool = kani::any();
    let trusted_active_root: bool = kani::any();
    let proved_issuers: [u8; 2] = kani::any();
    let trusted_issuers: [u8; 2] = kani::any();
    for selected in proved_issuers.into_iter().chain(trusted_issuers) {
        kani::assume(selected & !SNAPSHOT_MASK == 0);
    }
    model.row(Slot::Status).snapshot = u8::from(proved_active_root);
    for (slot, snapshot) in Slot::ISSUER_STATUS.into_iter().zip(proved_issuers) {
        model.row(slot).snapshot = snapshot;
    }
    let policy = model.policy_with_snapshots(trusted_active_root, trusted_issuers);
    let result = check_common_credential_root_v1_joins(inputs(&model.encode()), policy);
    let matching = proved_active_root == trusted_active_root && proved_issuers == trusted_issuers;
    assert_eq!(
        result.map_err(|error| error.reason()),
        if matching {
            Ok(())
        } else {
            Err(ZkErrorReason::BindingMismatch)
        }
    );
    kani::cover!(trusted_active_root && trusted_issuers == [SNAPSHOT_MASK; 2] && result.is_ok());
    kani::cover!(
        proved_active_root != trusted_active_root
            && proved_issuers == trusted_issuers
            && result.is_err()
    );
    kani::cover!(
        proved_active_root == trusted_active_root
            && proved_issuers[0] != proved_issuers[1]
            && trusted_issuers == [proved_issuers[1], proved_issuers[0]]
            && result.is_err()
    );
    kani::cover!(
        proved_active_root == trusted_active_root
            && proved_issuers[0] == trusted_issuers[0]
            && proved_issuers[1] == 0
            && trusted_issuers[1] == SNAPSHOT_MASK
            && result.is_err()
    );
}

#[kani::proof]
fn issuer_status_time_is_in_the_request_window_and_within_maximum_age() {
    let checked_at: u64 = kani::any();
    let expiry: u64 = kani::any();
    let request: u64 = kani::any();
    let verifier: u64 = kani::any();
    let max_age: u64 = kani::any();
    let age = i128::from(verifier) - i128::from(checked_at);
    let expected =
        request <= checked_at && checked_at < expiry && (0..=i128::from(max_age)).contains(&age);
    let result = check_issuer_status_time(checked_at, expiry, request, verifier, max_age);
    assert_eq!(
        result.map_err(|error| error.reason()),
        if expected {
            Ok(())
        } else {
            Err(ZkErrorReason::PresentationExpired)
        }
    );
    kani::cover!(result.is_ok());
    kani::cover!(checked_at > verifier && result.is_err());
}

fn arbitrary_mode() -> Mode {
    if kani::any() {
        Mode::PrivatePersona
    } else {
        Mode::PublicPersona
    }
}
