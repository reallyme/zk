// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::sync::atomic::{AtomicU8, Ordering::Relaxed};

use super::{
    Digest32, ZkPersonaCredentialEvidenceAuthError as Error,
    ZkPersonaCredentialEvidenceAuthReason as Reason, ZkPersonaCredentialEvidenceMode as Mode,
    ZkPersonaCredentialEvidencePresentationAuth as Auth,
    ZkPersonaCredentialEvidenceRequestProtocol as Protocol,
    ZkPersonaCredentialEvidenceResponseMode as ResponseMode,
    ZkPersonaCredentialEvidenceVerifierRequest as Request, DIGEST_BYTES,
};
use crypto_p256::{P256Sha256Digest, P256_ECDSA_JOSE_SIGNATURE_LEN};

const TRANSCODE: u8 = 1;
const DIGEST: u8 = 2;
const VERIFY: u8 = 3;
const DER_TAG: u8 = 0x30;
const TRANSCODE_OK: u8 = 1;
const DIGEST_OK: u8 = 2;
const VERIFY_OK: u8 = 4;
static STEP: AtomicU8 = AtomicU8::new(0);
static OUTCOMES: AtomicU8 = AtomicU8::new(0);
static FIELD_INDEX: AtomicU8 = AtomicU8::new(0);
static SIGNATURE_INDEX: AtomicU8 = AtomicU8::new(0);
static EXPECTED_X: AtomicU8 = AtomicU8::new(0);
static EXPECTED_Y: AtomicU8 = AtomicU8::new(0);
static EXPECTED_DIGEST: AtomicU8 = AtomicU8::new(0);
static EXPECTED_SIGNATURE: AtomicU8 = AtomicU8::new(0);

const RESPONSE_MODES: [ResponseMode; 7] = [
    ResponseMode::Direct,
    ResponseMode::DirectPost,
    ResponseMode::DirectPostJwt,
    ResponseMode::Fragment,
    ResponseMode::FormPost,
    ResponseMode::DcApi,
    ResponseMode::DcApiJwt,
];

#[kani::proof]
#[kani::unwind(34)]
#[kani::stub(<Request as core::ops::Drop>::drop, drop_request)]
fn request_requires_current_interval_and_complete_binding() {
    let [nonce, audience, transaction, claims, policy, transport]: [[u8; DIGEST_BYTES]; 6] =
        kani::any();
    let direct: bool = kani::any();
    let response = usize::from(kani::any::<u8>());
    kani::assume(response < RESPONSE_MODES.len());
    let (issued, expires, now): (u64, u64, u64) = kani::any();
    let request = Request {
        protocol: if direct {
            Protocol::ReallyMeDirect
        } else {
            Protocol::OpenId4Vp
        },
        response_mode: RESPONSE_MODES[response],
        nonce,
        audience_sha256: audience,
        transaction_data_sha256: transaction,
        requested_claims_sha256: claims,
        verifier_policy_sha256: policy,
        transport_context_sha256: transport,
        issued_at_unix: issued,
        expires_at_unix: expires,
    };
    let result = request.validate_at(now).map_err(Error::reason);
    let complete =
        ![nonce, audience, transaction, claims, policy, transport].contains(&[0; DIGEST_BYTES]);
    let protocol_matches = direct == (RESPONSE_MODES[response] == ResponseMode::Direct);
    let expected = if issued >= expires {
        Err(Reason::InvalidInterval)
    } else if !(complete && protocol_matches) {
        Err(Reason::InvalidField)
    } else if !(issued..expires).contains(&now) {
        Err(Reason::NotCurrent)
    } else {
        Ok(())
    };
    assert_eq!(result, expected);
    kani::cover!(issued == now && result.is_ok());
    kani::cover!(expires == now && result == Err(Reason::NotCurrent));
}

#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
fn drop_request(_: &mut Request) {}

#[kani::proof]
#[kani::unwind(65)]
#[kani::stub(super::holder_signature_der, model_der)]
#[kani::stub(Auth::signing_digest, model_digest)]
#[kani::stub(super::verify_holder_prehash, model_verify)]
fn exact_holder_key_and_prehash() {
    let (x, y, digest) =
        kani::any::<([u8; DIGEST_BYTES], [u8; DIGEST_BYTES], [u8; DIGEST_BYTES])>();
    let signature: [u8; P256_ECDSA_JOSE_SIGNATURE_LEN] = kani::any();
    let field_index: u8 = kani::any();
    let signature_index: u8 = kani::any();
    let outcomes: u8 = kani::any();
    kani::assume(usize::from(field_index) < DIGEST_BYTES);
    kani::assume(usize::from(signature_index) < P256_ECDSA_JOSE_SIGNATURE_LEN);
    STEP.store(0, Relaxed);
    FIELD_INDEX.store(field_index, Relaxed);
    SIGNATURE_INDEX.store(signature_index, Relaxed);
    EXPECTED_X.store(x[usize::from(field_index)], Relaxed);
    EXPECTED_Y.store(y[usize::from(field_index)], Relaxed);
    EXPECTED_DIGEST.store(digest[usize::from(field_index)], Relaxed);
    EXPECTED_SIGNATURE.store(signature[usize::from(signature_index)], Relaxed);
    OUTCOMES.store(outcomes, Relaxed);

    let auth = Auth {
        mode: if kani::any() {
            Mode::PublicPersonaV1
        } else {
            Mode::PrivatePersonaOneTimeV1
        },
        evidence_proof_set_sha256: [11; DIGEST_BYTES],
        current_state_sha256: [12; DIGEST_BYTES],
        verifier_request_sha256: digest,
    };
    let result = auth
        .verify_holder_signature(&x, &y, &signature)
        .map_err(Error::reason);
    let (expected, step) = if outcomes & TRANSCODE_OK == 0 {
        (Err(Reason::InvalidSignature), TRANSCODE)
    } else if outcomes & DIGEST_OK == 0 {
        (Err(Reason::InvalidEncoding), DIGEST)
    } else if outcomes & VERIFY_OK == 0 {
        (Err(Reason::InvalidSignature), VERIFY)
    } else {
        (Ok(()), VERIFY)
    };
    assert_eq!(result, expected);
    assert_eq!(STEP.load(Relaxed), step);
    kani::cover!(result.is_ok());
    kani::cover!(step == DIGEST && result.is_err());
    kani::cover!(step == VERIFY && result.is_err());
}

#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
fn model_der(signature: &[u8; P256_ECDSA_JOSE_SIGNATURE_LEN]) -> Result<Vec<u8>, Error> {
    assert_eq!(STEP.swap(TRANSCODE, Relaxed), 0);
    let sampled = signature[usize::from(SIGNATURE_INDEX.load(Relaxed))];
    assert_eq!(sampled, EXPECTED_SIGNATURE.load(Relaxed));
    if OUTCOMES.load(Relaxed) & TRANSCODE_OK != 0 {
        Ok(vec![DER_TAG, sampled])
    } else {
        Err(Error::modeled(Reason::InvalidSignature))
    }
}

#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
fn model_digest(auth: &Auth) -> Result<Digest32, Error> {
    assert_eq!(STEP.swap(DIGEST, Relaxed), TRANSCODE);
    assert_eq!(auth.evidence_proof_set_sha256, [11; DIGEST_BYTES]);
    assert_eq!(auth.current_state_sha256, [12; DIGEST_BYTES]);
    if OUTCOMES.load(Relaxed) & DIGEST_OK != 0 {
        Ok(Digest32::from_bytes(auth.verifier_request_sha256))
    } else {
        Err(Error::modeled(Reason::InvalidEncoding))
    }
}

#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
fn model_verify(signature_der: &[u8], digest: &P256Sha256Digest, key: &[u8]) -> Result<(), Error> {
    assert_eq!(STEP.swap(VERIFY, Relaxed), DIGEST);
    assert_eq!(signature_der, &[DER_TAG, EXPECTED_SIGNATURE.load(Relaxed)]);
    assert_eq!(key.len(), 65);
    assert_eq!(key[0], 0x04);
    let i = usize::from(FIELD_INDEX.load(Relaxed));
    assert_eq!(key[1..33][i], EXPECTED_X.load(Relaxed));
    assert_eq!(key[33..65][i], EXPECTED_Y.load(Relaxed));
    assert_eq!(digest.as_bytes()[i], EXPECTED_DIGEST.load(Relaxed));
    if OUTCOMES.load(Relaxed) & VERIFY_OK != 0 {
        Ok(())
    } else {
        Err(Error::modeled(Reason::InvalidSignature))
    }
}
