// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::{
    mem::ManuallyDrop,
    ptr::null_mut,
    sync::atomic::{AtomicPtr, AtomicUsize, Ordering::Relaxed},
};

use buffa::EnumValue;
use reallyme_zk_api::issuer_status::ZkIssuerStatusPurpose;

use super::{
    issuer_status_feed_from_proto, issuer_status_field, pb, trusted_issuers_from_proto,
    validate_trusted_issuer_count, ZkError, ZkErrorReason, ISSUER_STATUS_FIELD_BYTES,
    MAX_TRUSTED_ISSUERS,
};

const ISSUER_LIMIT: usize = 64;
const LIST_LIMIT: u64 = 1_000_000;
const FIELD_WIDTH: usize = 32;
const FIELD_COUNT: usize = 3;
const INVALID_FEED: ZkErrorReason = ZkErrorReason::InvalidProofEncoding;

#[kani::proof]
fn status_policy_issuer_count_accepts_only_one_through_sixty_four() {
    assert_eq!(MAX_TRUSTED_ISSUERS, ISSUER_LIMIT);
    let count: usize = kani::any();
    let expected = match count {
        0 => Some(ZkErrorReason::UntrustedIssuer),
        1..=ISSUER_LIMIT => None,
        _ => Some(ZkErrorReason::PublicKeyTooLarge),
    };
    assert_eq!(reason(validate_trusted_issuer_count(count)), expected);
    kani::cover!(count == 0);
    kani::cover!(count == ISSUER_LIMIT);
    kani::cover!(count == ISSUER_LIMIT + 1);
    kani::cover!(count == usize::MAX);
}

#[kani::proof]
fn status_policy_rejects_invalid_issuer_count_before_any_key_conversion() {
    let count: usize = kani::any();
    kani::assume(count == 0 || count > ISSUER_LIMIT);
    let expected = if count == 0 {
        ZkErrorReason::UntrustedIssuer
    } else {
        ZkErrorReason::PublicKeyTooLarge
    };
    assert_eq!(
        reason(trusted_issuers_from_proto(UnreadIssuerList { count })),
        Some(expected)
    );
    kani::cover!(count == 0);
    kani::cover!(count == ISSUER_LIMIT + 1);
    kani::cover!(count == usize::MAX);
}

#[kani::proof]
#[kani::unwind(36)]
fn status_policy_field_admission_requires_exact_nonzero_bytes() {
    assert_eq!(ISSUER_STATUS_FIELD_BYTES, FIELD_WIDTH);
    let bytes: [u8; FIELD_WIDTH + 1] = kani::any();
    let length = usize::from(kani::any::<u8>());
    kani::assume(length <= bytes.len());
    let input = &bytes[..length];
    let valid = length == FIELD_WIDTH && input.iter().any(|&byte| byte != 0);
    match issuer_status_field(input) {
        Ok(field) => {
            assert!(valid);
            let index = usize::from(kani::any::<u8>());
            kani::assume(index < FIELD_WIDTH);
            assert_eq!(field[index], input[index]);
        }
        Err(error) => {
            assert!(!valid);
            assert_eq!(error.reason(), INVALID_FEED);
        }
    }
    kani::cover!(valid && bytes[FIELD_WIDTH - 1] != 0);
    kani::cover!(!valid && length == FIELD_WIDTH);
    kani::cover!(length == FIELD_WIDTH + 1);
}

static FIELD_SOURCE: [AtomicPtr<u8>; FIELD_COUNT] =
    [const { AtomicPtr::new(null_mut()) }; FIELD_COUNT];
static FIELD_CALLS: AtomicUsize = AtomicUsize::new(0);

#[kani::proof]
#[kani::unwind(6)]
#[kani::stub(super::issuer_status_field, observe_status_field)]
#[kani::stub(<super::ZkIssuerStatusFeed as core::ops::Drop>::drop, skip_feed_erasure)]
fn status_policy_feed_admission_uses_exact_fields_length_and_purpose() {
    assert_eq!(super::MAX_ISSUER_STATUS_LENGTH, LIST_LIMIT);
    let labels: [u8; FIELD_COUNT] = kani::any();
    let [root, list_id, url_hash] = labels;
    let length: u64 = kani::any();
    let purpose: i32 = kani::any();
    // This harness exercises the borrowed conversion. Generated message
    // erasure and destruction belong to the caller's ownership boundary.
    let input = ManuallyDrop::new(pb::ZkCommonCredentialRootIssuerStatusExpectation {
        root: symbolic_field(root),
        length,
        list_id: symbolic_field(list_id),
        url_hash: symbolic_field(url_hash),
        purpose: EnumValue::from(purpose),
        __buffa_unknown_fields: Default::default(),
    });
    for (observed, original) in
        FIELD_SOURCE
            .iter()
            .zip([&input.root, &input.list_id, &input.url_hash])
    {
        observed.store(original.as_ptr().cast_mut(), Relaxed);
    }

    let result = issuer_status_feed_from_proto(&input);
    let expected_calls = if root == 0 {
        1
    } else if list_id == 0 {
        2
    } else {
        FIELD_COUNT
    };
    assert_eq!(FIELD_CALLS.load(Relaxed), expected_calls);
    let valid = root != 0
        && list_id != 0
        && url_hash != 0
        && (1..=LIST_LIMIT).contains(&length)
        && matches!(purpose, 1 | 2);
    match result {
        Ok(feed) => {
            assert!(valid);
            let index = usize::from(kani::any::<u8>());
            kani::assume(index < FIELD_WIDTH);
            assert_eq!(feed.root[index], root);
            assert_eq!(feed.list_id[index], list_id);
            assert_eq!(feed.url_hash[index], url_hash);
            assert_eq!(feed.length, length);
            assert_eq!(
                feed.purpose,
                if purpose == 1 {
                    ZkIssuerStatusPurpose::Revocation
                } else {
                    ZkIssuerStatusPurpose::Suspension
                }
            );
        }
        Err(error) => {
            assert!(!valid);
            assert_eq!(error.reason(), INVALID_FEED);
        }
    }
    kani::cover!(valid && length == 1 && purpose == 1);
    kani::cover!(valid && length == LIST_LIMIT && purpose == 2);
    kani::cover!(!valid && length == LIST_LIMIT + 1);
    kani::cover!(!valid && purpose == i32::MAX);
}

fn symbolic_field(label: u8) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(1);
    bytes.push(label);
    bytes
}

fn reason<T>(result: Result<T, ZkError>) -> Option<ZkErrorReason> {
    result.err().map(|error| error.reason())
}

struct UnreadIssuerList {
    count: usize,
}

impl Iterator for UnreadIssuerList {
    type Item = pb::ZkP256PublicKey;

    fn next(&mut self) -> Option<Self::Item> {
        panic!("an invalid issuer count must never reach key iteration");
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.count, Some(self.count))
    }
}

impl ExactSizeIterator for UnreadIssuerList {}

#[allow(dead_code, reason = "Kani calls this through the stub annotation")]
fn observe_status_field(bytes: &[u8]) -> Result<[u8; FIELD_WIDTH], ZkError> {
    // The independently checked byte gate is represented by its result.
    // Observe the actual borrowed buffer to catch reordered or aliased fields.
    let call = FIELD_CALLS.fetch_add(1, Relaxed);
    assert!(call < FIELD_COUNT);
    assert_eq!(FIELD_SOURCE[call].load(Relaxed), bytes.as_ptr().cast_mut());
    assert_eq!(bytes.len(), 1);
    let label = bytes[0];
    if label == 0 {
        Err(ZkError::new(INVALID_FEED))
    } else {
        Ok([label; FIELD_WIDTH])
    }
}

#[allow(dead_code, reason = "Kani calls this through the stub annotation")]
fn skip_feed_erasure(_: &mut super::ZkIssuerStatusFeed) {}
