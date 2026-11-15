// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::sync::atomic::{AtomicBool, AtomicU8, Ordering::Relaxed};

use crate::{
    circuits::ZkCredentialHashAlgorithm as Lane,
    claim_bundle::{ZkClaimProofBundleKind as BundleKind, ZkClaimProofBundleStage as Stage},
    common_root::ZkCommonCredentialRootProofSlot as Slot,
    errors::{ZkError, ZkErrorReason},
};

use super::{
    common_credential_root_poseidon2_persona_session_authorization as poseidon_authorization,
    common_credential_root_poseidon2_persona_session_binding as poseidon_binding,
    common_credential_root_poseidon2_subject_persona_link as poseidon_link,
    common_credential_root_sha256_persona_session_authorization as sha_authorization,
    common_credential_root_sha256_persona_session_binding as sha_binding,
    common_credential_root_sha256_subject_persona_link as sha_link,
    ZkCommonCredentialRootPersonaMode as Mode, ZkCommonCredentialRootRequestJoinContext as Request,
    ZkCommonCredentialRootSubjectPublicKey as Key,
    PRIVATE_PERSONA_AUTHORIZATION_DOMAIN, PRIVATE_PERSONA_SESSION_BINDING_DOMAIN,
    PUBLIC_PERSONA_AUTHORIZATION_DOMAIN, PUBLIC_PERSONA_SESSION_BINDING_DOMAIN,
    SUBJECT_PERSONA_LINK_DOMAIN,
};

#[kani::proof]
#[kani::unwind(40)]
#[kani::stub(super::sha256_digest, observe_sha256)]
#[kani::stub(super::poseidon2_digest, observe_poseidon2)]
fn both_subject_persona_link_hashes_receive_the_exact_compressed_key() {
    let key = arbitrary_key();
    let parity = key.y[31] % 2;
    let case = expect_hash(38, |position| match position {
        0..5 => b"LINK1"[position],
        5 => 2 + parity,
        _ => key.x[position - 6],
    });
    let actual = if case.poseidon {
        poseidon_link(key)
    } else {
        Ok(sha_link(key))
    };
    case.check(actual);
    kani::cover!(!case.poseidon && parity == 0 && case.position == 5);
    kani::cover!(case.poseidon && parity == 1 && case.position == 37);
    kani::cover!(case.poseidon && case.fail);
}

#[kani::proof]
#[kani::unwind(6)]
#[kani::stub(super::sha256_digest, observe_sha256)]
#[kani::stub(super::poseidon2_digest, observe_poseidon2)]
fn both_persona_authorization_hashes_receive_the_exact_mode_and_request() {
    let (mode, private) = arbitrary_mode();
    let request = arbitrary_request();
    let expiry: u64 = kani::any();
    let tag = if private { b"PERS2" } else { b"PERS1" };
    let case = expect_hash(109, |position| match position {
        0..5 => tag[position],
        5..37 => request.challenge[position - 5],
        37..69 => request.audience_hash[position - 37],
        69..101 => request.transaction_data_hash[position - 69],
        _ => expiry.to_be_bytes()[position - 101],
    });
    let actual = if case.poseidon {
        poseidon_authorization(mode, request, expiry)
    } else {
        Ok(sha_authorization(mode, request, expiry))
    };
    case.check(actual);
    kani::cover!(!case.poseidon && private && case.position == 4);
    kani::cover!(case.poseidon && !private && case.position == 108 && expiry == u64::MAX);
    kani::cover!(case.poseidon && case.fail);
}

#[kani::proof]
#[kani::unwind(176)]
#[kani::stub(super::sha256_digest, observe_sha256)]
#[kani::stub(super::poseidon2_digest, observe_poseidon2)]
fn both_persona_binding_hashes_receive_the_exact_mode_key_and_request() {
    let (mode, private) = arbitrary_mode();
    let key = arbitrary_key();
    let request = arbitrary_request();
    let expiry: u64 = kani::any();
    let tag = if private { b"PSESB2" } else { b"PSESB1" };
    let case = expect_hash(174, |position| match position {
        0..6 => tag[position],
        6..38 => key.x[position - 6],
        38..70 => key.y[position - 38],
        70..102 => request.challenge[position - 70],
        102..134 => request.audience_hash[position - 102],
        134..166 => request.transaction_data_hash[position - 134],
        _ => expiry.to_be_bytes()[position - 166],
    });
    let actual = if case.poseidon {
        poseidon_binding(mode, key, request, expiry)
    } else {
        Ok(sha_binding(mode, key, request, expiry))
    };
    case.check(actual);
    kani::cover!(!case.poseidon && !private && case.position == 5);
    kani::cover!(case.poseidon && private && case.position == 173 && expiry == u64::MAX);
    kani::cover!(case.poseidon && case.fail);
}

#[kani::proof]
#[kani::unwind(10)]
fn reviewed_persona_domains_separate_distinct_transcript_purposes() {
    // The shared private session and subject link each have one logical
    // purpose across their consumers. The circuit checks pin their bytes.
    let domains: [&[u8]; 12] = [
        PUBLIC_PERSONA_AUTHORIZATION_DOMAIN,
        PRIVATE_PERSONA_AUTHORIZATION_DOMAIN,
        PUBLIC_PERSONA_SESSION_BINDING_DOMAIN,
        PRIVATE_PERSONA_SESSION_BINDING_DOMAIN,
        SUBJECT_PERSONA_LINK_DOMAIN,
        b"SESS1",
        b"SESSB1",
        b"PKAUTH1",
        b"PRECB2",
        b"CREDB1",
        b"RMPREQ1\0",
        b"RMPAUTH1",
    ];
    let (left, right) = kani::any::<(u8, u8)>();
    let (left, right) = (usize::from(left), usize::from(right));
    kani::assume(left < right && right < domains.len());
    assert!(!domains[left].starts_with(domains[right]));
    assert!(!domains[right].starts_with(domains[left]));
}

#[kani::proof]
#[kani::unwind(50)]
fn common_root_and_baseline_share_only_the_exact_private_session() {
    let (mode, private) = arbitrary_mode();
    let baseline = if kani::any() {
        BundleKind::PrivatePersonaClaimV1
    } else {
        BundleKind::CredentialSubjectClaimV1
    };
    let (slot_index, stage_index) = kani::any::<(u8, u8)>();
    let (slot_index, stage_index) = (usize::from(slot_index), usize::from(stage_index));
    kani::assume(slot_index < Slot::ALL.len() && stage_index < Stage::ALL.len());
    let (slot, stage) = (Slot::ALL[slot_index], Stage::ALL[stage_index]);
    let (root_lane, baseline_lane) = (arbitrary_lane(), arbitrary_lane());

    let root_ref = mode.source_ref(root_lane, slot);
    let baseline_ref = baseline.source_ref(baseline_lane, stage);
    let private_session = private
        && baseline == BundleKind::PrivatePersonaClaimV1
        && slot == Slot::Session
        && stage == Stage::Session;
    assert_eq!(
        root_ref == baseline_ref,
        private_session && root_lane == baseline_lane
    );
    if root_ref == baseline_ref {
        assert_eq!(
            mode.nargo_package_name(root_lane, slot),
            Ok(baseline.nargo_package_name(stage))
        );
    }
    kani::cover!(private_session && root_lane == Lane::Sha256 && root_ref == baseline_ref);
    kani::cover!(private_session && root_lane == Lane::Poseidon2 && root_ref == baseline_ref);
    kani::cover!(private_session && root_lane != baseline_lane);
}

fn arbitrary_lane() -> Lane {
    if kani::any() {
        Lane::Sha256
    } else {
        Lane::Poseidon2
    }
}

fn arbitrary_mode() -> (Mode, bool) {
    let private: bool = kani::any();
    let mode = if private {
        Mode::PrivatePersona
    } else {
        Mode::PublicPersona
    };
    (mode, private)
}

fn arbitrary_key() -> Key {
    Key {
        x: kani::any(),
        y: kani::any(),
    }
}

fn arbitrary_request() -> Request {
    Request {
        challenge: kani::any(),
        audience_hash: kani::any(),
        transaction_data_hash: kani::any(),
    }
}

static EXPECTED_LENGTH: AtomicU8 = AtomicU8::new(0);
static POSITION: AtomicU8 = AtomicU8::new(0);
static BYTE: AtomicU8 = AtomicU8::new(0);
static OUTPUT_POSITION: AtomicU8 = AtomicU8::new(0);
static OBSERVED_OUTPUT: AtomicU8 = AtomicU8::new(0);
static POSEIDON: AtomicBool = AtomicBool::new(false);
static FAIL: AtomicBool = AtomicBool::new(false);
static CALLED: AtomicBool = AtomicBool::new(false);

struct HashCase {
    position: usize,
    poseidon: bool,
    fail: bool,
    output_position: u8,
}

impl HashCase {
    fn check(&self, actual: Result<[u8; 32], ZkError>) {
        assert!(CALLED.load(Relaxed));
        if self.poseidon && self.fail {
            assert_eq!(actual, Err(ZkError::new(ZkErrorReason::BackendFailure)));
        } else {
            let actual = actual.expect("successful hash returns its digest");
            assert_eq!(
                actual[usize::from(self.output_position)],
                OBSERVED_OUTPUT.load(Relaxed)
            );
        }
    }
}

fn expect_hash(length: u8, expected_byte: impl FnOnce(usize) -> u8) -> HashCase {
    let position: u8 = kani::any();
    kani::assume(position < length);
    let output_position: u8 = kani::any();
    kani::assume(output_position < 32);
    let case = HashCase {
        position: usize::from(position),
        poseidon: kani::any(),
        fail: kani::any(),
        output_position,
    };
    EXPECTED_LENGTH.store(length, Relaxed);
    POSITION.store(position, Relaxed);
    BYTE.store(expected_byte(case.position), Relaxed);
    OUTPUT_POSITION.store(case.output_position, Relaxed);
    POSEIDON.store(case.poseidon, Relaxed);
    FAIL.store(case.fail, Relaxed);
    CALLED.store(false, Relaxed);
    case
}

#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
fn observe_sha256(issued: &[u8]) -> [u8; 32] {
    observe(issued, false)
}

#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
fn observe_poseidon2(issued: &[u8]) -> Result<[u8; 32], ZkError> {
    let output = observe(issued, true);
    if FAIL.load(Relaxed) {
        return Err(ZkError::new(ZkErrorReason::BackendFailure));
    }
    Ok(output)
}

fn observe(issued: &[u8], poseidon: bool) -> [u8; 32] {
    assert!(!CALLED.swap(true, Relaxed));
    assert_eq!(poseidon, POSEIDON.load(Relaxed));
    assert_eq!(issued.len(), usize::from(EXPECTED_LENGTH.load(Relaxed)));
    assert_eq!(
        issued[usize::from(POSITION.load(Relaxed))],
        BYTE.load(Relaxed)
    );
    let output: [u8; 32] = kani::any();
    OBSERVED_OUTPUT.store(output[usize::from(OUTPUT_POSITION.load(Relaxed))], Relaxed);
    output
}
