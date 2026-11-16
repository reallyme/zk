// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    circuits::{
        ZkCircuitFamily as Family, ZkCircuitRef as Circuit, ZkCircuitStage as Stage,
        ZkCredentialHashAlgorithm as Lane,
    },
    errors::ZkErrorReason as Reason,
    persona_evidence::ZkPersonaCredentialEvidenceMode as Mode,
    proofs::ZkProofSuite as Suite,
};

use super::{require_source_slots, SourceMetadata};

const APPROVED_SUITE: Suite = Suite::BarretenbergUltraHonkKeccakZkNoIpa;

fn arbitrary_mode() -> Mode {
    if kani::any() {
        Mode::PublicPersonaV1
    } else {
        Mode::PrivatePersonaOneTimeV1
    }
}

fn arbitrary_source() -> SourceMetadata {
    let (circuit_index, suite_index): (usize, usize) = kani::any();
    kani::assume(circuit_index < Circuit::ALL.len() && suite_index < Suite::ALL.len());
    let mut circuit_ref = Circuit::ALL[circuit_index];
    circuit_ref.revision = kani::any();
    SourceMetadata {
        mode: arbitrary_mode(),
        circuit_ref,
        suite: Suite::ALL[suite_index],
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn prepared_proof_set_requires_exact_source_metadata_in_all_four_slots() {
    let mode = arbitrary_mode();
    let lane = if kani::any() {
        Lane::Sha256
    } else {
        Lane::Poseidon2
    };
    let [issuer, root, validity, claim] = [
        arbitrary_source(),
        arbitrary_source(),
        arbitrary_source(),
        arbitrary_source(),
    ];
    let claim_stage = if mode == Mode::PublicPersonaV1 {
        Stage::EvidencePublicClaim
    } else {
        Stage::EvidencePrivateClaim
    };
    let errors = [
        slot_error(issuer, Stage::EvidenceIssuerEnvelope, mode, lane),
        slot_error(root, Stage::EvidenceClaimRoot, mode, lane),
        slot_error(validity, Stage::EvidenceSignedValidity, mode, lane),
        slot_error(claim, claim_stage, mode, lane),
    ];

    let result = require_source_slots(mode, lane, [issuer, root, validity, claim]);
    assert_eq!(
        result.err().map(|error| error.reason()),
        errors.into_iter().flatten().next()
    );
    kani::cover!(result.is_ok() && lane == Lane::Sha256);
    kani::cover!(result.is_ok() && lane == Lane::Poseidon2);
    kani::cover!(errors == [Some(Reason::StageMismatch), None, None, None]);
    kani::cover!(errors == [None, Some(Reason::StageMismatch), None, None]);
    kani::cover!(errors == [None, None, Some(Reason::StageMismatch), None]);
    kani::cover!(errors == [None, None, None, Some(Reason::UnsupportedProofSuite)]);
}

fn slot_error(source: SourceMetadata, stage: Stage, mode: Mode, lane: Lane) -> Option<Reason> {
    if source.suite != APPROVED_SUITE {
        Some(Reason::UnsupportedProofSuite)
    } else if source.mode != mode
        || source.circuit_ref.family != Family::PersonaCredentialEvidenceV1
        || source.circuit_ref.stage != stage
        || source.circuit_ref.credential_hash_algorithm != lane
        || source.circuit_ref.revision != 1
    {
        Some(Reason::StageMismatch)
    } else {
        None
    }
}
