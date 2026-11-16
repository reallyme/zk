// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    circuits::ZkCredentialHashAlgorithm,
    claim_bundle::{ZkClaimProofBundleKind, ZkClaimProofBundleStage},
    proofs::ZkProofSuite,
};

mod authorization;
mod fixtures;
mod stage_chain;

fn arbitrary_profile() -> ZkClaimProofBundleKind {
    if kani::any() {
        ZkClaimProofBundleKind::CredentialSubjectClaimV1
    } else {
        ZkClaimProofBundleKind::PrivatePersonaClaimV1
    }
}

fn arbitrary_lane() -> ZkCredentialHashAlgorithm {
    if kani::any() {
        ZkCredentialHashAlgorithm::Poseidon2
    } else {
        ZkCredentialHashAlgorithm::Sha256
    }
}

fn arbitrary_stage() -> ZkClaimProofBundleStage {
    if kani::any() {
        if kani::any() {
            ZkClaimProofBundleStage::Session
        } else {
            ZkClaimProofBundleStage::CredentialEnvelope
        }
    } else if kani::any() {
        ZkClaimProofBundleStage::CredentialRoot
    } else {
        ZkClaimProofBundleStage::Claim
    }
}

fn arbitrary_suite() -> ZkProofSuite {
    if kani::any() {
        if kani::any() {
            ZkProofSuite::BarretenbergUltraHonkKeccakZkNoIpa
        } else {
            ZkProofSuite::BarretenbergUltraHonkPoseidon2ZkNoIpa
        }
    } else if kani::any() {
        ZkProofSuite::BarretenbergUltraHonkKeccakUnmaskedNoIpa
    } else {
        ZkProofSuite::BarretenbergUltraHonkPoseidon2UnmaskedNoIpa
    }
}

// Digest computation is the cryptographic boundary of the policy proofs.
// Pins are compared as full 32-byte values. Give each fixture key distinct
// digest bytes with a reversible encoding for inputs up to the fixture size.
#[allow(dead_code, reason = "Kani resolves this function from stub attributes")]
fn model_sha256(bytes: &[u8]) -> reallyme_zk_artifacts::Digest32 {
    let mut digest = [0; 32];
    assert!(bytes.len() <= 2);
    digest[0] = u8::try_from(bytes.len()).expect("fixture key length fits in a byte");
    digest[1..=bytes.len()].copy_from_slice(bytes);
    reallyme_zk_artifacts::Digest32::from_bytes(digest)
}
