// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::sync::atomic::{AtomicUsize, Ordering};

use crate::{
    artifacts::ZkArtifactSetIdentity,
    circuits::{
        ZkCircuitFamily as Family, ZkCircuitRef as Circuit, ZkCircuitStage as Stage,
        ZkCredentialHashAlgorithm as Lane,
    },
    claim_bundle::{
        ZkClaimProofBundleKind as Kind, ZkClaimedStatement,
        ZkPresentationBoundClaimBundleVerification as ClaimEvidence,
        ZkPresentationBoundClaimStatement,
    },
    common_root::ZkCommonCredentialRootRawPublicInputs as RawInputs,
    errors::{ZkError, ZkErrorReason as Reason},
    issuer_status::{
        ZkIssuerStatusFeed as Feed, ZkIssuerStatusListPointer as Pointer,
        ZkIssuerStatusPurpose as Purpose,
    },
    keys::{ZkIssuerPublicKey, ZkPersonaPublicKey},
    proofs::{ZkProofBytes, ZkProofSuite},
    public_inputs::{HASH_BYTES, VALUE_BYTES},
};

use super::super::{
    verify_status_for_claim, ZkIssuerCredentialStatusProof as Proof,
    ZkIssuerCredentialStatusStatement as StatusStatement, ZkIssuerCredentialStatusVerifier,
    ZkIssuerStatusAuthority,
};

const NOW: u64 = 1_000;
const EXPIRY: u64 = 1_060;
const ISSUER: ZkIssuerPublicKey = ZkIssuerPublicKey {
    x: [0x11; 32],
    y: [0x12; 32],
};
const BINDING: [u8; 32] = [0x31; 32];

const BAD_ABI: u8 = 1;
const FOREIGN_CREDENTIAL: u8 = 2;
const SUSPENSION: u8 = 4;
const STALE: u8 = 8;

#[kani::proof]
#[kani::unwind(7)]
#[kani::stub(
    crate::common_credential_root::raw_public_inputs::validation::validate_raw_public_inputs,
    model_small_raw_owner
)]
#[kani::stub(RawInputs::issuer_credential_status_statement, model_status_statement)]
#[kani::stub(StatusStatement::validate_claim_binding, model_claim_binding)]
#[kani::stub(
    StatusStatement::validate_authenticated_feed,
    model_authenticated_feed_validation
)]
#[kani::stub(<StatusStatement as core::ops::Drop>::drop, skip_status_erasure)]
#[kani::stub(<Feed as core::ops::Drop>::drop, skip_feed_erasure)]
#[kani::stub(<Pointer as core::ops::Drop>::drop, skip_pointer_erasure)]
#[kani::stub(<ZkClaimedStatement as core::ops::Drop>::drop, skip_claim_erasure)]
#[kani::stub(<ZkPresentationBoundClaimStatement as core::ops::Drop>::drop, skip_statement_erasure)]
fn status_acceptance_requires_all_proofs_the_exact_credential_and_authenticated_feed() {
    let lane = if kani::any() {
        Lane::Sha256
    } else {
        Lane::Poseidon2
    };
    let kind = if kani::any() {
        Kind::CredentialSubjectClaimV1
    } else {
        Kind::PrivatePersonaClaimV1
    };
    let suite = ZkProofSuite::PRODUCTION;
    let failed_stage = kani::any::<u8>();
    let persona = kani::any::<bool>().then(|| ZkPersonaPublicKey {
        x: kani::any(),
        y: kani::any(),
    });
    let claim_name: [u8; HASH_BYTES] = kani::any();
    let claim_value: [u8; VALUE_BYTES] = kani::any();
    let session_link: [u8; HASH_BYTES] = kani::any();
    // The four-stage provider's success contract requires each stage. Its
    // concrete iteration and exact artifact checks have their own proofs.
    let claim_result = if failed_stage < 4 {
        Err(ZkError::new(Reason::InvalidProof))
    } else {
        Ok(claim_evidence(
            kind,
            persona,
            claim_name,
            claim_value,
            session_link,
        ))
    };
    let raw: u8 = kani::any();
    let proof_payload: [u8; 2] = kani::any();
    let reference = Circuit::new(
        lane,
        Family::CommonCredentialRootV1,
        Stage::IssuerCredentialStatus,
    );
    let identity = ZkArtifactSetIdentity::from_bytes([0x71; 32]);
    let status = Proof::try_from_parts(
        suite,
        identity,
        ZkProofBytes::try_copy_from_slice(&proof_payload).expect("bounded proof"),
        RawInputs::try_copy_from_slice(reference, &[raw]).expect("separately checked ABI"),
    )
    .expect("the exact fifth source and identity are valid");
    let backend_ok: bool = kani::any();
    let authority_ok: bool = kani::any();
    let feed_matches: bool = kani::any();
    let purpose = if kani::any() {
        Purpose::Revocation
    } else {
        Purpose::Suspension
    };
    let backend = StatusBackend {
        original: &status,
        accepted: backend_ok,
        calls: AtomicUsize::new(0),
    };
    let authority = Authority {
        calls: AtomicUsize::new(0),
        backend_calls: &backend.calls,
        purpose,
        authorized: authority_ok,
        matches: feed_matches,
    };

    let actual = verify_status_for_claim(claim_result, &backend, &status, &authority, purpose, NOW);
    let passed_proofs = failed_stage >= 4 && backend_ok;
    let correct_request =
        raw & (BAD_ABI | FOREIGN_CREDENTIAL) == 0 && status_purpose(raw) == purpose;
    assert_eq!(
        backend.calls.load(Ordering::Relaxed),
        usize::from(failed_stage >= 4)
    );
    assert_eq!(
        authority.calls.load(Ordering::Relaxed),
        usize::from(passed_proofs && correct_request)
    );
    let expected = if !passed_proofs {
        Some(Reason::InvalidProof)
    } else if raw & BAD_ABI != 0 {
        Some(Reason::InvalidProofEncoding)
    } else if !correct_request {
        Some(Reason::BindingMismatch)
    } else if !authority_ok {
        Some(Reason::UntrustedIssuer)
    } else if raw & STALE != 0 {
        Some(Reason::PresentationExpired)
    } else if !feed_matches {
        Some(Reason::BindingMismatch)
    } else {
        None
    };
    assert_eq!(actual.as_ref().err().map(|error| error.reason()), expected);
    if let Ok(result) = actual {
        assert_eq!(result.bundle_kind(), kind);
        assert_eq!(result.proof_suite(), suite);
        assert_eq!(result.status_purpose(), purpose);
        let verified = result.statement();
        assert_issuer(verified.issuer());
        let verified_persona = verified.persona();
        assert_eq!(verified_persona.is_some(), persona.is_some());
        if let (Some(verified), Some(expected)) = (verified_persona, persona) {
            assert_word(&verified.x, &expected.x);
            assert_word(&verified.y, &expected.y);
        }
        assert_word(&verified.credential_binding(), &BINDING);
        assert_word(&verified.claim_name_hash(), &claim_name);
        assert_eq!(verified.presentation_expiry_unix(), EXPIRY);
        let value = verified.claim_value();
        assert_eq!(value.len(), claim_value.len());
        let index = usize::from(kani::any::<u8>());
        kani::assume(index < claim_value.len());
        assert_eq!(value[index], claim_value[index]);
        assert_word(&verified.session_link_commitment(), &session_link);
    }
    kani::cover!(
        expected.is_none() && lane == Lane::Sha256 && kind == Kind::CredentialSubjectClaimV1
    );
    kani::cover!(
        expected.is_none() && lane == Lane::Poseidon2 && kind == Kind::PrivatePersonaClaimV1
    );
    kani::cover!(expected.is_none() && persona.is_some());
    kani::cover!(expected.is_none() && persona.is_none());
    kani::cover!(
        failed_stage == 3 && backend_ok && authority_ok && expected == Some(Reason::InvalidProof)
    );
    kani::cover!(passed_proofs && correct_request && !authority_ok);
    kani::cover!(passed_proofs && correct_request && authority_ok && raw & STALE != 0);
    kani::cover!(
        passed_proofs && correct_request && authority_ok && raw & STALE == 0 && !feed_matches
    );
    // The contents and destination of both original payloads were checked at
    // dispatch. The two synthetic allocations have no sensitive contents.
    core::mem::forget(status);
}

fn claim_evidence(
    kind: Kind,
    persona: Option<ZkPersonaPublicKey>,
    name: [u8; HASH_BYTES],
    value: [u8; VALUE_BYTES],
    session_link: [u8; HASH_BYTES],
) -> ClaimEvidence {
    let length = u32::try_from(value.len()).expect("full disclosed value has bounded length");
    let statement =
        ZkClaimedStatement::try_from_parts(ISSUER, persona, BINDING, name, value, length, EXPIRY)
            .expect("the four-proof model returns a typed statement");
    ClaimEvidence::from_verified(
        kind,
        4,
        ZkProofSuite::PRODUCTION,
        ZkPresentationBoundClaimStatement::from_claimed(statement, session_link),
    )
}

struct StatusBackend<'a> {
    original: &'a Proof,
    accepted: bool,
    calls: AtomicUsize,
}

impl ZkIssuerCredentialStatusVerifier for StatusBackend<'_> {
    fn verify_issuer_credential_status(&self, proof: &Proof) -> Result<(), ZkError> {
        assert_eq!(self.calls.fetch_add(1, Ordering::Relaxed), 0);
        assert!(core::ptr::eq(proof, self.original));
        assert!(core::ptr::eq(
            proof.public_inputs(),
            self.original.public_inputs()
        ));
        assert!(core::ptr::eq(
            proof.proof_bytes(),
            self.original.proof_bytes()
        ));
        if self.accepted {
            Ok(())
        } else {
            Err(ZkError::new(Reason::InvalidProof))
        }
    }
}

struct Authority<'a> {
    calls: AtomicUsize,
    backend_calls: &'a AtomicUsize,
    purpose: Purpose,
    authorized: bool,
    matches: bool,
}

impl ZkIssuerStatusAuthority for Authority<'_> {
    fn current_feed_for_issuer(
        &self,
        issuer: &ZkIssuerPublicKey,
        pointer: &Pointer,
        now: u64,
    ) -> Result<Feed, ZkError> {
        assert_eq!(self.calls.fetch_add(1, Ordering::Relaxed), 0);
        assert_eq!(self.backend_calls.load(Ordering::Relaxed), 1);
        assert_issuer(*issuer);
        assert_eq!(pointer.purpose, self.purpose);
        assert_word(&pointer.list_id, &[0x42; 32]);
        assert_word(&pointer.url_hash, &[0x43; 32]);
        assert_eq!(now, NOW);
        if !self.authorized {
            return Err(ZkError::new(Reason::UntrustedIssuer));
        }
        Ok(feed(self.purpose, self.matches))
    }
}

fn feed(purpose: Purpose, same_root: bool) -> Feed {
    Feed {
        root: if same_root { [0x41; 32] } else { [0x99; 32] },
        length: 256,
        list_id: [0x42; 32],
        url_hash: [0x43; 32],
        purpose,
    }
}

fn status_purpose(raw: u8) -> Purpose {
    if raw & SUSPENSION == 0 {
        Purpose::Revocation
    } else {
        Purpose::Suspension
    }
}

#[allow(
    dead_code,
    reason = "Kani resolves the model through the stub attribute"
)]
fn model_small_raw_owner(_: Circuit, bytes: &[u8]) -> Result<(), ZkError> {
    assert_eq!(bytes.len(), 1);
    Ok(())
}

#[allow(
    dead_code,
    reason = "Kani resolves the model through the stub attribute"
)]
fn model_status_statement(inputs: &RawInputs) -> Result<StatusStatement, ZkError> {
    assert_eq!(inputs.as_bytes().len(), 1);
    let raw = inputs.as_bytes()[0];
    if raw & BAD_ABI != 0 {
        return Err(ZkError::new(Reason::InvalidProofEncoding));
    }
    Ok(StatusStatement::from_parts(
        ISSUER,
        EXPIRY,
        if raw & FOREIGN_CREDENTIAL == 0 {
            BINDING
        } else {
            [0x55; 32]
        },
        feed(status_purpose(raw), true),
        if raw & STALE == 0 { NOW } else { 1 },
    ))
}

#[allow(
    dead_code,
    reason = "Kani resolves the model through the stub attribute"
)]
fn model_authenticated_feed_validation(
    status: &StatusStatement,
    current: &Feed,
    now: u64,
    purpose: Purpose,
) -> Result<(), ZkError> {
    // The separate feed proofs cover the time arithmetic and all comparisons.
    // Here the verifier must pass the same policy and the authority's feed.
    assert_eq!(now, NOW);
    assert_eq!(status.status_feed.purpose, purpose);
    assert_eq!(current.purpose, purpose);
    assert_eq!(current.length, 256);
    assert_word(&current.list_id, &[0x42; 32]);
    assert_word(&current.url_hash, &[0x43; 32]);
    let root_byte = current.root[0];
    assert!(matches!(root_byte, 0x41 | 0x99));
    assert_word(&current.root, &[root_byte; 32]);
    if status.status_validation_time_unix == 1 {
        return Err(ZkError::new(Reason::PresentationExpired));
    }
    assert_eq!(status.status_validation_time_unix, NOW);
    if root_byte == 0x99 {
        return Err(ZkError::new(Reason::BindingMismatch));
    }
    Ok(())
}

#[allow(
    dead_code,
    reason = "Kani resolves the model through the stub attribute"
)]
fn model_claim_binding(
    status: &StatusStatement,
    issuer: ZkIssuerPublicKey,
    expiry: u64,
    binding: &[u8; 32],
) -> Result<(), ZkError> {
    // The exact issuer, expiry and digest predicate is checked independently.
    assert_issuer(issuer);
    assert_eq!(expiry, EXPIRY);
    assert_word(binding, &BINDING);
    assert_issuer(status.issuer);
    assert_eq!(status.expiry_unix, EXPIRY);
    match status.credential_binding[0] {
        0x31 => Ok(()),
        0x55 => Err(ZkError::new(Reason::BindingMismatch)),
        _ => panic!("unexpected modeled status credential"),
    }
}

fn assert_issuer(issuer: ZkIssuerPublicKey) {
    assert_word(&issuer.x, &ISSUER.x);
    assert_word(&issuer.y, &ISSUER.y);
}

fn assert_word(actual: &[u8; 32], expected: &[u8; 32]) {
    // An arbitrary index checks every position without unwinding memcmp.
    let index = usize::from(kani::any::<u8>()) % actual.len();
    assert_eq!(actual[index], expected[index]);
}

// These fixture owners are released after the modeled decision and carry
// only synthetic bytes. The proof concerns acceptance and dispatch.
#[allow(dead_code, reason = "Kani models erasure after the last use")]
fn skip_status_erasure(_: &mut StatusStatement) {}
#[allow(dead_code, reason = "Kani models erasure after the last use")]
fn skip_feed_erasure(_: &mut Feed) {}
#[allow(dead_code, reason = "Kani models erasure after the last use")]
fn skip_pointer_erasure(_: &mut Pointer) {}
#[allow(dead_code, reason = "Kani models erasure after the last use")]
fn skip_claim_erasure(_: &mut ZkClaimedStatement) {}
#[allow(dead_code, reason = "Kani models erasure after the last use")]
fn skip_statement_erasure(_: &mut ZkPresentationBoundClaimStatement) {}
