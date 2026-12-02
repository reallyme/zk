// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::{
    ptr,
    sync::atomic::{AtomicBool, AtomicPtr, AtomicU8, Ordering::Relaxed},
};

use buffa::MessageField;
use crypto_p256::P256Sha256Digest;
use reallyme_zk_artifacts::Digest32;
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;

use super::super::{AdmittedHolderAuthentication, ZkPersonaCredentialEvidenceAuthError as Error};
use super::{
    assert_generated_byte, digest_byte, Auth, Mode, Reason, AUTH_DIGESTS_START, AUTH_WIRE_BYTES,
};

const DIGEST_BYTES: usize = 32;

#[kani::proof]
#[kani::unwind(38)]
#[kani::stub(zeroize::optimization_barrier, super::model_zeroize_barrier)]
fn nested_holder_writer_preserves_the_payload() {
    let private: bool = kani::any();
    let mode_id = if private { 2 } else { 1 };
    let mode = if private {
        Mode::PrivatePersonaOneTimeV1
    } else {
        Mode::PublicPersonaV1
    };
    let digests: [[u8; DIGEST_BYTES]; 3] = kani::any();
    let [evidence, status, request] = digests;
    let auth = Auth {
        mode,
        evidence_proof_set_sha256: evidence,
        current_state_sha256: status,
        verifier_request_sha256: request,
    };
    let mut outer = pb::ZkPersonaCredentialEvidencePresentation::default();
    outer.auth = MessageField::some(auth.to_wire());
    const HEADER: [u8; 2] = [0x52, 104];
    const ENCODED_BYTES: usize = HEADER.len() + AUTH_WIRE_BYTES;
    let position = usize::from(kani::any::<u8>());
    kani::assume(position < ENCODED_BYTES);
    let expected = match position {
        0..2 => HEADER[position],
        2..4 => [0x08, mode_id][position - HEADER.len()],
        _ => digest_byte(
            [0x12, 0x1a, 0x22],
            &digests,
            position - HEADER.len() - AUTH_DIGESTS_START,
        ),
    };
    assert_generated_byte(&outer, position, ENCODED_BYTES, expected);
    kani::cover!(private && position == 3);
    kani::cover!(!private && position == ENCODED_BYTES - 1);
}

const HOLDER_X: [u8; DIGEST_BYTES] = [11; DIGEST_BYTES];
const HOLDER_Y: [u8; DIGEST_BYTES] = [12; DIGEST_BYTES];
const SIGNATURE: [u8; 64] = [0xd9; 64];
const DER: [u8; 2] = [0x30, 0xd9];
static ORIGINAL_START: AtomicPtr<u8> = AtomicPtr::new(ptr::null_mut());
static PREHASH_BYTE: AtomicU8 = AtomicU8::new(0);
static CHECKS: AtomicU8 = AtomicU8::new(0);
static ACCEPT_FRAME: AtomicBool = AtomicBool::new(false);
static ACCEPT_SIGNATURE: AtomicBool = AtomicBool::new(false);

#[kani::proof]
#[kani::unwind(5)]
#[kani::stub(
    super::super::decode_persona_credential_evidence_presentation_auth,
    model_frame_admission
)]
#[kani::stub(super::super::holder_signature_der, model_der)]
#[kani::stub(super::super::signing_digest, model_framed_hash)]
#[kani::stub(super::super::verify_holder_prehash, model_verify)]
#[kani::stub(<Auth as core::ops::Drop>::drop, super::drop_holder_after_observation)]
#[kani::stub(<P256Sha256Digest as core::ops::Drop>::drop, drop_prehash_after_observation)]
fn holder_wire_drives_prehash() {
    let payload: [u8; AUTH_WIRE_BYTES] = kani::any();
    let accepted: bool = kani::any();
    ACCEPT_FRAME.store(accepted, Relaxed);
    ORIGINAL_START.store(payload.as_ptr().cast_mut(), Relaxed);
    PREHASH_BYTE.store(kani::any(), Relaxed);
    CHECKS.store(0, Relaxed);
    let signature_succeeds: bool = kani::any();
    ACCEPT_SIGNATURE.store(signature_succeeds, Relaxed);
    let admitted = AdmittedHolderAuthentication::decode(&payload);
    assert_eq!(admitted.is_ok(), accepted);
    if let Ok(auth) = &admitted {
        assert!(core::ptr::eq(auth.encoded, payload.as_slice()));
    }
    let result =
        admitted.and_then(|auth| auth.verify_holder_signature(&HOLDER_X, &HOLDER_Y, &SIGNATURE));
    assert_eq!(result.is_ok(), accepted && signature_succeeds);
    if accepted && !signature_succeeds {
        assert_eq!(
            result.err().map(Error::reason),
            Some(Reason::InvalidSignature)
        );
    }
    assert_eq!(CHECKS.load(Relaxed), if accepted { 4 } else { 1 });
    kani::cover!(!accepted);
    kani::cover!(accepted && signature_succeeds);
    kani::cover!(accepted && !signature_succeeds);
}

// The frame proof checks which bytes the decoder accepts and projects.
// The signing adapter must keep the original bytes for every decoder outcome.
#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
fn model_frame_admission(encoded: &[u8]) -> Result<Auth, Error> {
    assert_eq!(CHECKS.swap(1, Relaxed), 0);
    assert_original_frame(encoded);
    if !ACCEPT_FRAME.load(Relaxed) {
        return Err(super::holder_frame::model_rejection_diagnostics(encoded));
    }
    Ok(Auth {
        mode: if kani::any() {
            Mode::PublicPersonaV1
        } else {
            Mode::PrivatePersonaOneTimeV1
        },
        evidence_proof_set_sha256: kani::any(),
        current_state_sha256: kani::any(),
        verifier_request_sha256: kani::any(),
    })
}

#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
fn model_der(raw: &[u8; 64]) -> Result<Vec<u8>, Error> {
    assert_eq!(CHECKS.swap(2, Relaxed), 1);
    assert_eq!(raw[0], SIGNATURE[0]);
    Ok(DER.to_vec())
}

#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
fn model_framed_hash(domain: &[u8; 8], encoded: &[u8]) -> Result<Digest32, Error> {
    assert_eq!(CHECKS.swap(3, Relaxed), 2);
    assert_eq!(
        u64::from_ne_bytes(*domain),
        u64::from_ne_bytes(*b"RMPAUTH1")
    );
    assert_original_frame(encoded);
    Ok(Digest32::from_bytes(
        [PREHASH_BYTE.load(Relaxed); DIGEST_BYTES],
    ))
}

#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
fn model_verify(signature: &[u8], prehash: &P256Sha256Digest, key: &[u8]) -> Result<(), Error> {
    assert_eq!(CHECKS.swap(4, Relaxed), 3);
    assert_eq!(signature, DER);
    assert_eq!(prehash.as_bytes()[0], PREHASH_BYTE.load(Relaxed));
    assert_eq!(key.len(), 65);
    assert_eq!([key[0], key[1], key[33]], [0x04, HOLDER_X[0], HOLDER_Y[0]]);
    if ACCEPT_SIGNATURE.load(Relaxed) {
        Ok(())
    } else {
        Err(Error::modeled(Reason::InvalidSignature))
    }
}

fn assert_original_frame(encoded: &[u8]) {
    assert_eq!(encoded.len(), AUTH_WIRE_BYTES);
    assert!(ptr::eq(
        encoded.as_ptr(),
        ORIGINAL_START.load(Relaxed).cast_const()
    ));
}

#[allow(
    dead_code,
    reason = "Erasure after prehash observation is outside the proof scope"
)]
fn drop_prehash_after_observation(_: &mut P256Sha256Digest) {}
