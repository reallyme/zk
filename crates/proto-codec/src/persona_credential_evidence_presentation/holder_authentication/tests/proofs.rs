// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::sync::atomic::{AtomicU8, Ordering};

use crate::persona_credential_evidence_auth::{
    CanonicalPreparedRequest, ZkPersonaCredentialEvidenceAuthError as AuthError,
    ZkPersonaCredentialEvidenceAuthReason, ZkPersonaCredentialEvidenceRequestProtocol as Protocol,
    ZkPersonaCredentialEvidenceResponseMode as ResponseMode,
    ZkPersonaCredentialEvidenceVerifierRequest as Request,
};
use zeroize::Zeroizing;

use super::{
    AdmittedHolderAuthentication, VerifiedPackages, ZkPersonaCredentialEvidenceHolderPublicKey,
    ZkPersonaCredentialEvidenceMode as Mode, ZkPersonaCredentialEvidencePresentationAuth as Auth,
    ZkPersonaCredentialEvidencePresentationReason as Reason,
    ZkPersonaCredentialEvidenceReplayChallenge as Challenge,
    ZkPersonaCredentialEvidenceReplayError as ReplayError,
    ZkPersonaCredentialEvidenceReplayStore as ReplayStore, HOLDER_SIGNATURE_BYTES,
};

const HASH_BYTES: usize = 32;
const EVIDENCE_CHANGED: u8 = 1;
const STATUS_CHANGED: u8 = 2;
const REQUEST_CHANGED: u8 = 4;
const MODE_CHANGED: u8 = 8;
const ALL_CHANGED: u8 = EVIDENCE_CHANGED | STATUS_CHANGED | REQUEST_CHANGED | MODE_CHANGED;
const INITIAL: u8 = 0;
const PACKAGES: u8 = 1;
const SIGNATURE: u8 = 2;
const CONSUMPTION: u8 = 3;
const SIGNATURE_TAIL_BYTE: u8 = 19;

// Each harness models one sequential verifier invocation. The atomic stores
// only record which boundary was called and in what order.
static TRACE: AtomicU8 = AtomicU8::new(INITIAL);

#[kani::proof]
#[kani::unwind(66)]
#[kani::stub(Request::encode, model_canonical_request)]
#[kani::stub(Auth::from_verified_transcript, model_package_digests)]
#[kani::stub(
    AdmittedHolderAuthentication::verify_holder_signature,
    model_live_signature
)]
#[kani::stub(zeroize::optimization_barrier, zeroize_model::optimization_barrier)]
fn holder_auth_precedes_replay() {
    TRACE.store(INITIAL, Ordering::Relaxed);
    let mode = if kani::any() {
        Mode::PublicPersonaV1
    } else {
        Mode::PrivatePersonaOneTimeV1
    };
    let (evidence, status, request_digest) =
        kani::any::<([u8; HASH_BYTES], [u8; HASH_BYTES], [u8; HASH_BYTES])>();
    let request = request_for(mode, evidence, status, request_digest);
    let supplied = [request.nonce[0]];
    let transcript = request
        .canonical_transcript(Some(&supplied))
        .expect("modeled request encoder succeeds");
    let changes: u8 = kani::any();
    kani::assume(changes <= ALL_CHANGED);
    let position = usize::from(kani::any::<u8>());
    kani::assume(position < HASH_BYTES);
    let auth =
        AdmittedHolderAuthentication::modeled(signed_auth(mode, &request, changes, position));
    let packages = VerifiedPackages {
        mode,
        evidence: &evidence,
        current_state: &status,
        request: &transcript,
        holder_key: holder_key(mode),
    };
    let signature_len = usize::from(kani::any::<u8>());
    let mut raw_signature = [SIGNATURE_TAIL_BYTE; HOLDER_SIGNATURE_BYTES + 1];
    kani::assume(signature_len <= raw_signature.len());
    let signature_succeeds: bool = kani::any();
    raw_signature[0] = u8::from(signature_succeeds);
    let replay = ReplayModel {
        request: &request,
        now: kani::any(),
        outcome: kani::any(),
    };

    let result = packages
        .authenticate_and_consume(&auth, &raw_signature[..signature_len], &replay, replay.now)
        .map_err(|error| error.reason());
    let checks_signature = changes == 0 && signature_len == HOLDER_SIGNATURE_BYTES;
    let authentic = checks_signature && signature_succeeds;
    let valid_challenge = request.nonce != [0; HASH_BYTES]
        && request.audience_sha256 != [0; HASH_BYTES]
        && request.expires_at_unix != 0;
    let expected = if !authentic {
        Err(Reason::HolderAuthenticationFailed)
    } else if !valid_challenge {
        Err(Reason::RequestRejected)
    } else {
        replay.outcome.presentation_result()
    };
    assert_eq!(result, expected);
    assert_eq!(
        TRACE.load(Ordering::Relaxed),
        if authentic && valid_challenge {
            CONSUMPTION
        } else if checks_signature {
            SIGNATURE
        } else {
            PACKAGES
        }
    );
    kani::cover!(result.is_ok() && mode == Mode::PublicPersonaV1);
    kani::cover!(result.is_ok() && mode == Mode::PrivatePersonaOneTimeV1);
    kani::cover!(changes == STATUS_CHANGED && signature_succeeds && !checks_signature);
    kani::cover!(authentic && result == Err(Reason::NonceReplay));
    kani::cover!(authentic && result == Err(Reason::ReplayStoreUnavailable));
}

fn request_for(
    mode: Mode,
    evidence: [u8; HASH_BYTES],
    status: [u8; HASH_BYTES],
    digest: [u8; HASH_BYTES],
) -> Request {
    let protocol = if mode == Mode::PublicPersonaV1 {
        Protocol::ReallyMeDirect
    } else {
        Protocol::OpenId4Vp
    };
    Request {
        protocol,
        response_mode: if protocol == Protocol::ReallyMeDirect {
            ResponseMode::Direct
        } else {
            ResponseMode::DirectPost
        },
        nonce: kani::any(),
        audience_sha256: kani::any(),
        transaction_data_sha256: [13; HASH_BYTES],
        requested_claims_sha256: evidence,
        verifier_policy_sha256: status,
        transport_context_sha256: digest,
        issued_at_unix: 29,
        expires_at_unix: kani::any(),
    }
}

fn signed_auth(mode: Mode, request: &Request, changes: u8, position: usize) -> Auth {
    let mut auth = Auth {
        mode: if changes & MODE_CHANGED == 0 {
            mode
        } else if mode == Mode::PublicPersonaV1 {
            Mode::PrivatePersonaOneTimeV1
        } else {
            Mode::PublicPersonaV1
        },
        evidence_proof_set_sha256: request.requested_claims_sha256,
        current_state_sha256: request.verifier_policy_sha256,
        verifier_request_sha256: request.transport_context_sha256,
    };
    auth.evidence_proof_set_sha256[position] ^= u8::from(changes & EVIDENCE_CHANGED != 0);
    auth.current_state_sha256[position] ^= u8::from(changes & STATUS_CHANGED != 0);
    auth.verifier_request_sha256[position] ^= u8::from(changes & REQUEST_CHANGED != 0);
    auth
}

const fn holder_key(mode: Mode) -> ZkPersonaCredentialEvidenceHolderPublicKey {
    match mode {
        Mode::PublicPersonaV1 => ZkPersonaCredentialEvidenceHolderPublicKey {
            x: [7; HASH_BYTES],
            y: [8; HASH_BYTES],
        },
        Mode::PrivatePersonaOneTimeV1 => ZkPersonaCredentialEvidenceHolderPublicKey {
            x: [9; HASH_BYTES],
            y: [10; HASH_BYTES],
        },
    }
}

#[derive(Clone, Copy, kani::Arbitrary)]
enum StoreOutcome {
    Consumed,
    Replay,
    Invalid,
    Unavailable,
}

impl StoreOutcome {
    const fn presentation_result(self) -> Result<(), Reason> {
        match self {
            Self::Consumed => Ok(()),
            Self::Replay => Err(Reason::NonceReplay),
            Self::Invalid => Err(Reason::RequestRejected),
            Self::Unavailable => Err(Reason::ReplayStoreUnavailable),
        }
    }
}

struct ReplayModel<'a> {
    request: &'a Request,
    now: u64,
    outcome: StoreOutcome,
}

impl ReplayStore for ReplayModel<'_> {
    fn consume(&self, challenge: &Challenge, now_unix: u64) -> Result<(), ReplayError> {
        assert_eq!(TRACE.swap(CONSUMPTION, Ordering::Relaxed), SIGNATURE);
        assert_eq!(challenge.nonce(), &self.request.nonce);
        assert_eq!(challenge.audience_sha256(), &self.request.audience_sha256);
        assert_eq!(challenge.expires_at_unix(), self.request.expires_at_unix);
        assert_eq!(now_unix, self.now);
        match self.outcome {
            StoreOutcome::Consumed => Ok(()),
            StoreOutcome::Replay => Err(ReplayError::already_consumed()),
            StoreOutcome::Invalid => Err(ReplayError::invalid_challenge()),
            StoreOutcome::Unavailable => Err(ReplayError::store_unavailable()),
        }
    }
}

// The model uses separable 32-byte stand-ins for the three digests and checks
// their sources before returning them. Production still compares every byte
// of all three digests and the mode in require_same_transcript.
#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
fn model_package_digests(
    mode: Mode,
    evidence: &[u8],
    current_state: &[u8],
    transcript: &CanonicalPreparedRequest<'_>,
) -> Result<Auth, AuthError> {
    assert_eq!(TRACE.swap(PACKAGES, Ordering::Relaxed), INITIAL);
    let request = transcript.authenticated();
    assert_eq!(transcript.as_bytes(), &[request.nonce[0]]);
    assert_eq!(
        mode == Mode::PublicPersonaV1,
        request.protocol == Protocol::ReallyMeDirect
    );
    assert_eq!(evidence, &request.requested_claims_sha256);
    assert_eq!(current_state, &request.verifier_policy_sha256);
    assert_eq!(request.issued_at_unix, 29);
    Ok(Auth {
        mode,
        evidence_proof_set_sha256: request.requested_claims_sha256,
        current_state_sha256: request.verifier_policy_sha256,
        verifier_request_sha256: request.transport_context_sha256,
    })
}

#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
fn model_canonical_request(request: &Request) -> Result<Zeroizing<Vec<u8>>, AuthError> {
    Ok(Zeroizing::new(vec![request.nonce[0]]))
}

#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
// Keep the lifetime early-bound to match the modeled receiver's impl.
fn model_live_signature<'a: 'a>(
    auth: &AdmittedHolderAuthentication<'a>,
    holder_x: &[u8; HASH_BYTES],
    holder_y: &[u8; HASH_BYTES],
    raw: &[u8; HOLDER_SIGNATURE_BYTES],
) -> Result<(), AuthError> {
    assert_eq!(TRACE.swap(SIGNATURE, Ordering::Relaxed), PACKAGES);
    let expected = holder_key(auth.decoded().mode);
    assert_eq!(holder_x, &expected.x);
    assert_eq!(holder_y, &expected.y);
    assert_eq!(raw[1..], [SIGNATURE_TAIL_BYTE; HOLDER_SIGNATURE_BYTES - 1]);
    match raw[0] {
        1 => Ok(()),
        0 => Err(AuthError::modeled(
            ZkPersonaCredentialEvidenceAuthReason::InvalidSignature,
        )),
        other => {
            assert!(other < 2);
            Err(AuthError::modeled(
                ZkPersonaCredentialEvidenceAuthReason::InvalidSignature,
            ))
        }
    }
}

#[path = "../../../tests/zeroize_model.rs"]
mod zeroize_model;
