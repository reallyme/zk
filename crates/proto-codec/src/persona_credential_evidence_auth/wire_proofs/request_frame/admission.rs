// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::{
    ptr,
    sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicU8, AtomicUsize, Ordering::Relaxed},
};

use super::super::{
    decode_persona_credential_evidence_verifier_request, Protocol, Reason, Request, ResponseMode,
    REQUEST_INTERVAL_START, RESPONSE_MODES,
};
use super::TIMESTAMP_BYTES;

static PREFIX: AtomicPtr<u8> = AtomicPtr::new(ptr::null_mut());
static SUFFIX: AtomicPtr<u8> = AtomicPtr::new(ptr::null_mut());
static SUFFIX_LEN: AtomicUsize = AtomicUsize::new(0);
static SUFFIX_VALID: AtomicBool = AtomicBool::new(false);
static ISSUED: AtomicU64 = AtomicU64::new(0);
static EXPIRES: AtomicU64 = AtomicU64::new(0);
static PARSE_CALLS: AtomicU8 = AtomicU8::new(0);

#[kani::proof]
#[kani::unwind(9)]
#[kani::stub(super::super::super::request_frame::timestamps, model_suffix)]
#[kani::stub(Request::from_canonical_prefix, model_prefix)]
#[kani::stub(
    super::super::super::rejected_request_encoding,
    super::super::holder_frame::model_rejection_diagnostics
)]
#[kani::stub(
    super::super::super::validate_nonzero,
    super::super::holder_frame::model_nonzero_digest
)]
#[kani::stub(<Request as core::ops::Drop>::drop, super::super::drop_request_after_write)]
fn request_admission_composes_the_original_frame_with_the_live_policy() {
    let data: [u8; REQUEST_INTERVAL_START + TIMESTAMP_BYTES] = kani::any();
    let suffix_len = usize::from(kani::any::<u8>());
    kani::assume(suffix_len <= TIMESTAMP_BYTES);
    let original = &data[..REQUEST_INTERVAL_START + suffix_len];
    let suffix_valid: bool = kani::any();
    let (issued, expires): (u64, u64) = kani::any();
    let prefix_valid = data[0] != 0;
    let direct = data[1] & 1 == 0;
    let response = RESPONSE_MODES[usize::from(data[2] % 7)];

    PREFIX.store(original.as_ptr().cast_mut(), Relaxed);
    SUFFIX.store(
        original[REQUEST_INTERVAL_START..].as_ptr().cast_mut(),
        Relaxed,
    );
    SUFFIX_LEN.store(suffix_len, Relaxed);
    SUFFIX_VALID.store(suffix_valid, Relaxed);
    ISSUED.store(issued, Relaxed);
    EXPIRES.store(expires, Relaxed);
    PARSE_CALLS.store(0, Relaxed);
    let result = decode_persona_credential_evidence_verifier_request(original);

    if !suffix_valid || !prefix_valid {
        assert!(result.is_err());
    } else {
        let rejection = if issued >= expires {
            Some(Reason::InvalidInterval)
        } else if data[3] & 0x3f != 0 || direct != (response == ResponseMode::Direct) {
            Some(Reason::InvalidField)
        } else {
            None
        };
        assert_eq!(result.as_ref().err().map(|error| error.reason()), rejection);
        if let Ok(request) = result {
            assert_eq!(request.protocol == Protocol::ReallyMeDirect, direct);
            assert_eq!(request.issued_at_unix, issued);
            assert_eq!(request.expires_at_unix, expires);
            assert_eq!(request.response_mode, response);
        }
        kani::cover!(rejection.is_none() && direct);
        kani::cover!(rejection.is_none() && !direct);
        kani::cover!(rejection == Some(Reason::InvalidInterval));
        kani::cover!(rejection == Some(Reason::InvalidField) && data[3] & 0x3f == 0);
        kani::cover!(rejection == Some(Reason::InvalidField) && data[3] & 0x3f == 32);
    }
    assert_eq!(PARSE_CALLS.load(Relaxed), if suffix_valid { 2 } else { 1 });
    kani::cover!(!suffix_valid);
    kani::cover!(suffix_valid && !prefix_valid);
}

// The suffix and prefix proofs establish both parser contracts. Here their
// outcomes vary independently so the public entry point must handle each one.
#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
fn model_suffix(bytes: &[u8]) -> Option<(u64, u64)> {
    assert_eq!(PARSE_CALLS.swap(1, Relaxed), 0);
    assert_eq!(bytes.len(), SUFFIX_LEN.load(Relaxed));
    assert!(ptr::eq(bytes.as_ptr(), SUFFIX.load(Relaxed).cast_const()));
    SUFFIX_VALID
        .load(Relaxed)
        .then(|| (ISSUED.load(Relaxed), EXPIRES.load(Relaxed)))
}

#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
fn model_prefix(
    prefix: &[u8; REQUEST_INTERVAL_START],
    issued: u64,
    expires: u64,
) -> Option<Request> {
    assert_eq!(PARSE_CALLS.swap(2, Relaxed), 1);
    assert!(ptr::eq(prefix.as_ptr(), PREFIX.load(Relaxed).cast_const()));
    assert_eq!(
        (issued, expires),
        (ISSUED.load(Relaxed), EXPIRES.load(Relaxed))
    );
    if prefix[0] == 0 {
        return None;
    }
    let mask = prefix[3];
    Some(Request {
        protocol: if prefix[1] & 1 == 0 {
            Protocol::ReallyMeDirect
        } else {
            Protocol::OpenId4Vp
        },
        response_mode: RESPONSE_MODES[usize::from(prefix[2] % 7)],
        nonce: [u8::from(mask & 1 == 0); 32],
        audience_sha256: [u8::from(mask & 2 == 0); 32],
        transaction_data_sha256: [u8::from(mask & 4 == 0); 32],
        requested_claims_sha256: [u8::from(mask & 8 == 0); 32],
        verifier_policy_sha256: [u8::from(mask & 16 == 0); 32],
        transport_context_sha256: [u8::from(mask & 32 == 0); 32],
        issued_at_unix: issued,
        expires_at_unix: expires,
    })
}
