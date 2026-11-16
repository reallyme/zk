// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::{
    ptr,
    sync::atomic::{AtomicPtr, AtomicU8, AtomicUsize, Ordering::Relaxed},
};

use reallyme_zk_artifacts::Digest32;

use super::super::{
    CanonicalPreparedRequest, ZkPersonaCredentialEvidenceAuthError,
    ZkPersonaCredentialEvidenceRequestProtocol, ZkPersonaCredentialEvidenceResponseMode,
    ZkPersonaCredentialEvidenceVerifierRequest as Request, REQUEST_WIRE_LIMIT,
};

static ORIGINAL: AtomicPtr<u8> = AtomicPtr::new(ptr::null_mut());
static ORIGINAL_LEN: AtomicUsize = AtomicUsize::new(0);
static HASHES: AtomicU8 = AtomicU8::new(0);
static HASH_BYTE: AtomicU8 = AtomicU8::new(0);

#[kani::proof]
#[kani::unwind(5)]
#[kani::stub(super::super::signing_digest, observe_request_hash)]
#[kani::stub(<Request as core::ops::Drop>::drop, super::super::wire_proofs::drop_request_after_write)]
fn admitted_request_hash_preserves_the_original_address_and_length() {
    let request = Request {
        protocol: ZkPersonaCredentialEvidenceRequestProtocol::ReallyMeDirect,
        response_mode: ZkPersonaCredentialEvidenceResponseMode::Direct,
        nonce: [1; 32],
        audience_sha256: [2; 32],
        transaction_data_sha256: [3; 32],
        requested_claims_sha256: [4; 32],
        verifier_policy_sha256: [5; 32],
        transport_context_sha256: [6; 32],
        issued_at_unix: 0,
        expires_at_unix: 1,
    };
    let data: [u8; REQUEST_WIRE_LIMIT] = kani::any();
    let length = usize::from(kani::any::<u16>());
    kani::assume(length <= data.len());
    let original = &data[..length];
    ORIGINAL.store(original.as_ptr().cast_mut(), Relaxed);
    ORIGINAL_LEN.store(length, Relaxed);
    HASHES.store(0, Relaxed);
    let byte: u8 = kani::any();
    HASH_BYTE.store(byte, Relaxed);

    // The match proof establishes which slice this type may carry. The hash
    // handoff must preserve any slice the matcher returns.
    let transcript = CanonicalPreparedRequest {
        authenticated: &request,
        encoded: original,
    };
    let digest = transcript.digest().expect("the modeled hash succeeds");
    assert_eq!(digest.as_bytes()[0], byte);
    assert_eq!(HASHES.load(Relaxed), 1);
    kani::cover!(length == 210);
    kani::cover!(length == 230);
    kani::cover!(length == REQUEST_WIRE_LIMIT);
}

#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
fn observe_request_hash(
    domain: &[u8; 8],
    input: &[u8],
) -> Result<Digest32, ZkPersonaCredentialEvidenceAuthError> {
    assert_eq!(HASHES.swap(1, Relaxed), 0);
    assert_eq!(
        u64::from_ne_bytes(*domain),
        u64::from_ne_bytes(*b"RMPREQ1\0")
    );
    assert_eq!(input.len(), ORIGINAL_LEN.load(Relaxed));
    assert!(ptr::eq(input.as_ptr(), ORIGINAL.load(Relaxed).cast_const()));
    Ok(Digest32::from_bytes([HASH_BYTE.load(Relaxed); 32]))
}
