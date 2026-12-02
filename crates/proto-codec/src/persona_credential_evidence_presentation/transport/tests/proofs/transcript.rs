// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::{
    ptr,
    sync::atomic::{AtomicPtr, AtomicU8, Ordering::Relaxed},
};

use reallyme_zk_artifacts::Digest32;

use crate::persona_credential_evidence_auth::ZkPersonaCredentialEvidencePresentationAuth as Auth;

use super::super::bind_exact_request;
use super::{
    request_fixture, AuthError, Mode, Reason, Request, Zeroizing,
    ZkPersonaCredentialEvidenceAuthReason,
};

const WIRE_BYTES: usize = 4;
const SHORT_WIRE_BYTES: usize = WIRE_BYTES - 1;
const EVIDENCE: &[u8] = &[0xd1, 0x18];
const STATUS: &[u8] = &[0xa2, 0x63, 0x7e];
static ENCODINGS: AtomicU8 = AtomicU8::new(0);
static REQUEST_HASHES: AtomicU8 = AtomicU8::new(0);
static MATCHED_START: AtomicPtr<u8> = AtomicPtr::new(ptr::null_mut());

#[kani::proof]
#[kani::unwind(8)]
#[kani::stub(Request::encode, encode_request)]
#[kani::stub(<Request as core::ops::Drop>::drop, super::drop_request)]
#[kani::stub(zeroize::optimization_barrier, zeroize_model::optimization_barrier)]
fn preserves_matched_request_owner() {
    ENCODINGS.store(0, Relaxed);
    let bytes: [u8; WIRE_BYTES] = kani::any();
    let supplied: [u8; WIRE_BYTES] = kani::any();
    let (present, short, supplied_short, encode_fails): (bool, bool, bool, bool) = kani::any();
    let mut request = request_fixture(0x11);
    request.nonce[..WIRE_BYTES].copy_from_slice(&bytes);
    request.issued_at_unix = u64::from(short);
    request.expires_at_unix = u64::from(encode_fails) + 2;
    let length = if short { SHORT_WIRE_BYTES } else { WIRE_BYTES };
    let supplied_length = if supplied_short {
        SHORT_WIRE_BYTES
    } else {
        WIRE_BYTES
    };
    let expected = &bytes[..length];
    let given = &supplied[..supplied_length];
    let accepted = bind_exact_request(&request, present.then_some(given));
    let rejection = if encode_fails {
        Some(Reason::RequestRejected)
    } else if !present {
        Some(Reason::InvalidEncoding)
    } else if given != expected {
        Some(Reason::PolicyMismatch)
    } else {
        None
    };
    assert_eq!(
        accepted.as_ref().err().map(|failure| failure.reason()),
        rejection
    );
    if let Ok(transcript) = accepted {
        assert!(core::ptr::eq(transcript.authenticated(), &request));
        assert!(core::ptr::eq(transcript.as_bytes(), given));
    }
    assert_eq!(ENCODINGS.load(Relaxed), 1);
    kani::cover!(rejection.is_none() && length == WIRE_BYTES);
    kani::cover!(rejection == Some(Reason::PolicyMismatch) && length == supplied_length);
    kani::cover!(rejection == Some(Reason::PolicyMismatch) && length != supplied_length);
    kani::cover!(rejection == Some(Reason::RequestRejected));
    kani::cover!(rejection == Some(Reason::InvalidEncoding));
}

#[kani::proof]
#[kani::unwind(12)]
#[kani::stub(Request::encode, encode_request)]
#[kani::stub(<Request as core::ops::Drop>::drop, super::drop_request)]
#[kani::stub(<Auth as core::ops::Drop>::drop, drop_auth)]
#[kani::stub(
    crate::persona_credential_evidence_auth::signing_digest,
    request_signing_digest
)]
#[kani::stub(Digest32::sha256, model_digest)]
#[kani::stub(zeroize::optimization_barrier, zeroize_model::optimization_barrier)]
fn signs_matched_request_bytes() {
    ENCODINGS.store(0, Relaxed);
    REQUEST_HASHES.store(0, Relaxed);
    let bytes: [u8; WIRE_BYTES] = kani::any();
    let mut request = request_fixture(0x11);
    request.nonce[..WIRE_BYTES].copy_from_slice(&bytes);
    let mode = if kani::any() {
        Mode::PublicPersonaV1
    } else {
        Mode::PrivatePersonaOneTimeV1
    };
    // Admission of an equal encoding and rejection of different shapes are
    // proved separately. This proof follows the admitted owner to the hash.
    let matched = &bytes[..SHORT_WIRE_BYTES];
    MATCHED_START.store(matched.as_ptr().cast_mut(), Relaxed);
    let transcript = bind_exact_request(&request, Some(matched)).expect("encodings agree");
    let auth = Auth::from_verified_transcript(mode, EVIDENCE, STATUS, &transcript)
        .expect("bounded modeled signing succeeds");
    assert_eq!(auth.mode, mode);
    // A symbolic position checks every digest byte without replaying the
    // standard library's full byte-comparison loop for each modeled hash.
    let position = usize::from(kani::any::<u8>());
    kani::assume(position < auth.verifier_request_sha256.len());
    assert_eq!(
        auth.verifier_request_sha256[position],
        model_digest(matched).as_bytes()[position]
    );
    assert_eq!(
        auth.evidence_proof_set_sha256[position],
        model_digest(EVIDENCE).as_bytes()[position]
    );
    assert_eq!(
        auth.current_state_sha256[position],
        model_digest(STATUS).as_bytes()[position]
    );
    assert_eq!(ENCODINGS.load(Relaxed), 1);
    assert_eq!(REQUEST_HASHES.load(Relaxed), 1);
    kani::cover!(auth.mode == Mode::PublicPersonaV1);
    kani::cover!(auth.mode == Mode::PrivatePersonaOneTimeV1);
}

#[allow(dead_code, reason = "Erasure happens after these modeled assertions")]
fn drop_auth(_: &mut Auth) {}

#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
fn encode_request(request: &Request) -> Result<Zeroizing<Vec<u8>>, AuthError> {
    assert_eq!(ENCODINGS.fetch_add(1, Relaxed), 0);
    if request.expires_at_unix == 3 {
        return Err(AuthError::modeled(
            ZkPersonaCredentialEvidenceAuthReason::InvalidEncoding,
        ));
    }
    let length = if request.issued_at_unix == 1 {
        SHORT_WIRE_BYTES
    } else {
        WIRE_BYTES
    };
    Ok(Zeroizing::new(request.nonce[..length].to_vec()))
}

#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
fn request_signing_digest(domain: &[u8; 8], encoded: &[u8]) -> Result<Digest32, AuthError> {
    assert_eq!(domain, b"RMPREQ1\0");
    assert_eq!(REQUEST_HASHES.fetch_add(1, Relaxed), 0);
    assert_eq!(encoded.len(), SHORT_WIRE_BYTES);
    assert!(ptr::eq(
        encoded.as_ptr(),
        MATCHED_START.load(Relaxed).cast_const()
    ));
    Ok(model_digest(encoded))
}

// SHA-256 is the cryptographic boundary. Preserve contents and length
// injectively on the bounded fixture inputs so the solver sees any change.
fn model_digest(bytes: &[u8]) -> Digest32 {
    assert!(bytes.len() <= WIRE_BYTES);
    let mut digest = [0; 32];
    digest[0] = u8::try_from(bytes.len()).expect("fixture length fits");
    digest[1..=bytes.len()].copy_from_slice(bytes);
    Digest32::from_bytes(digest)
}

#[path = "../../../../tests/zeroize_model.rs"]
mod zeroize_model;
