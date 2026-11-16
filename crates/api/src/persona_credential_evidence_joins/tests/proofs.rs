// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    check_persona_credential_evidence_v1_joins, ZkCredentialHashAlgorithm as Lane,
    ZkIssuerPublicKey, ZkPersonaCredentialEvidenceHolderPublicKey,
    ZkPersonaCredentialEvidenceJoinReason as Reason, ZkPersonaCredentialEvidenceStageJoin,
    ZkPersonaCredentialEvidenceValidityWindow, ZkProofSuite,
};

const START: u64 = 100;
const END: u64 = 200;

fn stage(lane: Lane) -> ZkPersonaCredentialEvidenceStageJoin {
    ZkPersonaCredentialEvidenceStageJoin {
        credential_hash_algorithm: lane,
        proof_suite: ZkProofSuite::PRODUCTION,
        issuer_key: ZkIssuerPublicKey {
            x: [1; 32],
            y: [2; 32],
        },
        holder_key: ZkPersonaCredentialEvidenceHolderPublicKey {
            x: [3; 32],
            y: [4; 32],
        },
        token_nonce: [5; 32],
        credential_binding: [6; 32],
        proof_window: ZkPersonaCredentialEvidenceValidityWindow::try_new(START, END)
            .expect("fixture uses a valid proof interval"),
    }
}

#[kani::proof]
#[kani::unwind(34)]
fn prepared_join_requires_one_exact_token_in_both_hash_lanes() {
    let (lane, other_lane) = if kani::any() {
        (Lane::Sha256, Lane::Poseidon2)
    } else {
        (Lane::Poseidon2, Lane::Sha256)
    };
    let changed: [bool; 10] = kani::any();
    let [hash, suite, issuer_x, issuer_y, holder_x, holder_y, nonce, credential, start, end] =
        changed;
    let position: usize = kani::any();
    kani::assume(position < 32);
    let claim = stage(lane);
    let mut other = stage(if hash { other_lane } else { lane });
    if suite {
        other.proof_suite = ZkProofSuite::BarretenbergUltraHonkPoseidon2ZkNoIpa;
    }
    other.issuer_key.x[position] ^= u8::from(issuer_x);
    other.issuer_key.y[position] ^= u8::from(issuer_y);
    other.holder_key.x[position] ^= u8::from(holder_x);
    other.holder_key.y[position] ^= u8::from(holder_y);
    other.token_nonce[position] ^= u8::from(nonce);
    other.credential_binding[position] ^= u8::from(credential);
    other.proof_window = ZkPersonaCredentialEvidenceValidityWindow::try_new(
        START + u64::from(start),
        END + u64::from(end),
    )
    .expect("alternate window remains valid");
    let now: u64 = kani::any();
    let expected = if changed.contains(&true) {
        Err(Reason::Mismatch)
    } else if (START..END).contains(&now) {
        Ok(())
    } else {
        Err(Reason::NotCurrent)
    };
    let actual = check_persona_credential_evidence_v1_joins(&claim, &other, now)
        .map_err(|error| error.reason());
    assert_eq!(actual, expected);
    kani::cover!(actual.is_ok() && lane == Lane::Sha256);
    kani::cover!(actual.is_ok() && lane == Lane::Poseidon2);
    kani::cover!(actual == Err(Reason::Mismatch) && position == 31);
    kani::cover!(actual == Err(Reason::NotCurrent) && now == END);
}

#[kani::proof]
#[kani::unwind(34)]
fn prepared_join_rejects_unmasked_and_reserved_values_on_either_side() {
    let position = kani::any::<bool>();
    let unmasked = kani::any::<bool>();
    let reserved = kani::any::<[bool; 3]>();
    let mut claim = stage(Lane::Sha256);
    let mut other = stage(Lane::Sha256);
    let target = if position { &mut claim } else { &mut other };
    if unmasked {
        target.proof_suite = ZkProofSuite::BarretenbergUltraHonkKeccakUnmaskedNoIpa;
    }
    if reserved[0] {
        target.token_nonce = [0; 32];
    }
    if reserved[1] {
        target.credential_binding = [0; 32];
    }
    if reserved[2] {
        target.holder_key.x = [0; 32];
        target.holder_key.y = [0; 32];
    }
    let actual = check_persona_credential_evidence_v1_joins(&claim, &other, START)
        .map_err(|error| error.reason());
    assert_eq!(
        actual,
        if unmasked {
            Err(Reason::UnsupportedSuite)
        } else if reserved.contains(&true) {
            Err(Reason::InvalidInput)
        } else {
            Ok(())
        }
    );
    kani::cover!(position && actual == Err(Reason::InvalidInput));
    kani::cover!(!position && actual == Err(Reason::UnsupportedSuite));
    kani::cover!(actual.is_ok());
}
