// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::sync::atomic::{AtomicBool, AtomicU8, Ordering::Relaxed};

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

const MODEL_BYTES: usize = 4;
const HOLDER_X: [u8; DIGEST_BYTES] = [11; DIGEST_BYTES];
const HOLDER_Y: [u8; DIGEST_BYTES] = [12; DIGEST_BYTES];
const SIGNATURE: [u8; 64] = [0xd9; 64];
const DER: [u8; 2] = [0x30, 0xd9];
static POSITION: AtomicU8 = AtomicU8::new(0);
static ORIGINAL_BYTE: AtomicU8 = AtomicU8::new(0);
static CHECKS: AtomicU8 = AtomicU8::new(0);
static ACCEPT_SIGNATURE: AtomicBool = AtomicBool::new(false);

#[kani::proof]
#[kani::unwind(38)]
#[kani::stub(
    super::super::decode_persona_credential_evidence_presentation_auth,
    model_decode
)]
#[kani::stub(super::super::holder_signature_der, model_der)]
#[kani::stub(super::super::signing_digest, model_framed_hash)]
#[kani::stub(super::super::verify_holder_prehash, model_verify)]
#[kani::stub(<Auth as core::ops::Drop>::drop, drop_auth)]
fn holder_wire_drives_prehash() {
    let payload: [u8; MODEL_BYTES] = kani::any();
    let position: u8 = kani::any();
    kani::assume(usize::from(position) < payload.len());
    POSITION.store(position, Relaxed);
    ORIGINAL_BYTE.store(payload[usize::from(position)], Relaxed);
    CHECKS.store(0, Relaxed);
    let signature_succeeds: bool = kani::any();
    ACCEPT_SIGNATURE.store(signature_succeeds, Relaxed);
    let admitted = AdmittedHolderAuthentication::decode(&payload);
    if let Ok(auth) = &admitted {
        assert!(core::ptr::eq(auth.encoded, payload.as_slice()));
    }
    let rejected = payload[0] == 0;
    let result =
        admitted.and_then(|auth| auth.verify_holder_signature(&HOLDER_X, &HOLDER_Y, &SIGNATURE));
    assert_eq!(
        result.err().map(Error::reason),
        if rejected {
            Some(Reason::InvalidEncoding)
        } else if !signature_succeeds {
            Some(Reason::InvalidSignature)
        } else {
            None
        }
    );
    assert_eq!(CHECKS.load(Relaxed), if rejected { 1 } else { 4 });
    kani::cover!(rejected);
    kani::cover!(!rejected && signature_succeeds);
    kani::cover!(!rejected && !signature_succeeds);
}

#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
fn model_decode(input: &[u8]) -> Result<Auth, Error> {
    assert_eq!(CHECKS.swap(1, Relaxed), 0);
    assert_eq!(input.len(), MODEL_BYTES);
    assert_eq!(
        input[usize::from(POSITION.load(Relaxed))],
        ORIGINAL_BYTE.load(Relaxed)
    );
    if input[0] == 0 {
        return Err(Error::modeled(Reason::InvalidEncoding));
    }
    Ok(Auth {
        mode: Mode::PrivatePersonaOneTimeV1,
        evidence_proof_set_sha256: [1; DIGEST_BYTES],
        current_state_sha256: [2; DIGEST_BYTES],
        verifier_request_sha256: [3; DIGEST_BYTES],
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
    assert_eq!(domain, b"RMPAUTH1");
    assert_eq!(encoded.len(), MODEL_BYTES);
    let byte = encoded[usize::from(POSITION.load(Relaxed))];
    assert_eq!(byte, ORIGINAL_BYTE.load(Relaxed));
    Ok(Digest32::from_bytes([byte; DIGEST_BYTES]))
}

#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
fn model_verify(signature: &[u8], prehash: &P256Sha256Digest, key: &[u8]) -> Result<(), Error> {
    assert_eq!(CHECKS.swap(4, Relaxed), 3);
    assert_eq!(signature, DER);
    assert_eq!(prehash.as_bytes()[0], ORIGINAL_BYTE.load(Relaxed));
    assert_eq!(key.len(), 65);
    assert_eq!([key[0], key[1], key[33]], [0x04, HOLDER_X[0], HOLDER_Y[0]]);
    if ACCEPT_SIGNATURE.load(Relaxed) {
        Ok(())
    } else {
        Err(Error::modeled(Reason::InvalidSignature))
    }
}

#[allow(dead_code, reason = "Erasure happens after the modeled assertions")]
fn drop_auth(_: &mut Auth) {}
