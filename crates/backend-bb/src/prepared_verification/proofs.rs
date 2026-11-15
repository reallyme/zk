// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    artifacts::ZkArtifactSetIdentity,
    circuits::ZkCredentialHashAlgorithm as Lane,
    errors::ZkErrorReason,
    persona_evidence::{
        ZkPersonaCredentialEvidenceMode as Mode,
        ZkPersonaCredentialEvidenceRawPublicInputs as Inputs,
        ZkPersonaCredentialEvidenceSourceStage as Stage,
    },
    proofs::ZkProofBytes,
};

use super::{verify_prepared_stage_with, ZkPersonaCredentialEvidenceStageProof, ZkProofSuite};

#[kani::proof]
#[kani::unwind(48)]
#[kani::stub(
    reallyme_zk_api::persona_credential_evidence_public_inputs::validate,
    model_raw_inputs
)]
fn prepared_stage_rejects_wrong_length_before_resolving_artifacts() {
    let lane = if kani::any() {
        Lane::Sha256
    } else {
        Lane::Poseidon2
    };
    let (mode, claim) = if kani::any() {
        (Mode::PublicPersonaV1, Stage::PublicClaim)
    } else {
        (Mode::PrivatePersonaOneTimeV1, Stage::PrivateClaim)
    };
    let stages = [
        Stage::IssuerEnvelope,
        Stage::ClaimRoot,
        Stage::SignedValidity,
        claim,
        Stage::CurrentState,
    ];
    let index: usize = kani::any();
    kani::assume(index < stages.len());
    let stage = stages[index];
    let proof = ZkPersonaCredentialEvidenceStageProof::try_from_parts(
        mode,
        ZkProofSuite::PRODUCTION,
        ZkArtifactSetIdentity::from_bytes([1; 32]),
        ZkProofBytes::try_copy_from_slice(&[kani::any()]).expect("bounded synthetic proof"),
        Inputs::try_copy_from_slice(stage.source_ref(lane), &[1]).expect("modeled public inputs"),
    )
    .expect("the fixture satisfies the proof package contract");
    let result = verify_prepared_stage_with(
        &proof,
        |_, _| unreachable!("invalid length must skip artifact resolution"),
        |_, _| unreachable!("invalid length must skip linked verification"),
    );
    assert_eq!(
        result.err().map(|error| error.reason()),
        Some(ZkErrorReason::InvalidProofEncoding)
    );
    kani::cover!(lane == Lane::Sha256 && mode == Mode::PublicPersonaV1);
    kani::cover!(lane == Lane::Poseidon2 && mode == Mode::PrivatePersonaOneTimeV1);
    kani::cover!(stage == Stage::CurrentState);
    // The harness exercises borrowing and dispatch. The owned buffers are erased separately.
    core::mem::forget(proof);
}

#[allow(dead_code, reason = "Kani resolves the model from the stub attribute")]
fn model_raw_inputs(_: Stage, raw: &[u8]) -> Result<(), reallyme_zk_api::errors::ZkError> {
    assert_eq!(raw, &[1]);
    Ok(())
}
