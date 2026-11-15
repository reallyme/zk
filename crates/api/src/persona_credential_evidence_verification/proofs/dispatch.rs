// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::sync::atomic::{AtomicUsize, Ordering};

use super::super::{
    verify_required_stages, ZkPersonaCredentialEvidenceMode as Mode,
    ZkPersonaCredentialEvidenceStageProof as Proof, ZkPersonaCredentialEvidenceStageVerifier,
    ZkPersonaCredentialEvidenceVerifyRequest, ZkProofBytes, ZkProofSuite,
};
use super::{
    Authority, Stage, ZkCredentialHashAlgorithm as Lane, ZkError, ZkErrorReason,
    ZkPersonaCredentialEvidenceRawPublicInputs as Inputs, ISSUER,
};
use crate::artifacts::ZkArtifactSetIdentity;

#[kani::proof]
#[kani::unwind(48)]
#[kani::stub(
    crate::persona_credential_evidence_public_inputs::validate,
    admitted_stage_inputs
)]
fn prepared_verification_requires_each_of_the_five_original_stage_proofs() {
    let lane = if kani::any() {
        Lane::Sha256
    } else {
        Lane::Poseidon2
    };
    let (mode, selected) = if kani::any() {
        (Mode::PublicPersonaV1, Stage::PublicClaim)
    } else {
        (Mode::PrivatePersonaOneTimeV1, Stage::PrivateClaim)
    };
    let suite = ZkProofSuite::PRODUCTION;
    let stages = [
        Stage::IssuerEnvelope,
        Stage::ClaimRoot,
        Stage::SignedValidity,
        selected,
        Stage::CurrentState,
    ];
    let proofs = [
        make_proof(mode, lane, stages[0], 1),
        make_proof(mode, lane, stages[1], 2),
        make_proof(mode, lane, stages[2], 3),
        make_proof(mode, lane, stages[3], 4),
        make_proof(mode, lane, stages[4], 5),
    ];
    let authority = Authority {
        queried: false.into(),
        rejects: false,
        position: 0,
        feed_mask: 0,
        now: 100,
    };
    let request = ZkPersonaCredentialEvidenceVerifyRequest::try_new(
        mode,
        lane,
        suite,
        &proofs[0],
        &proofs[1],
        &proofs[2],
        &proofs[3],
        &proofs[4],
        &[ISSUER],
        &authority,
        &[1; 32],
        &[1],
        100,
    )
    .expect("fixture request uses the expected profile and all stages");
    let rejected: [bool; 5] = kani::any();
    let verifier = Verifier {
        calls: 0.into(),
        proofs: &proofs,
        rejected,
    };
    let result = verify_required_stages(&verifier, &request);
    let first_rejection = rejected.iter().position(|rejected| *rejected);
    assert_eq!(result.is_ok(), first_rejection.is_none());
    assert_eq!(
        verifier.calls.load(Ordering::Relaxed),
        first_rejection.map_or(5, |position| position + 1)
    );
    if first_rejection.is_some() {
        assert_eq!(
            result.err().map(|error| error.reason()),
            Some(ZkErrorReason::InvalidProof)
        );
    }
    kani::cover!(result.is_ok() && mode == Mode::PublicPersonaV1 && lane == Lane::Sha256);
    kani::cover!(
        result.is_ok() && mode == Mode::PrivatePersonaOneTimeV1 && lane == Lane::Poseidon2
    );
    kani::cover!(first_rejection == Some(4));
}

fn make_proof(mode: Mode, lane: Lane, stage: Stage, sample: u8) -> Proof {
    Proof::try_from_parts(
        mode,
        ZkProofSuite::PRODUCTION,
        ZkArtifactSetIdentity::from_bytes([sample; 32]),
        ZkProofBytes::try_copy_from_slice(&[sample]).expect("fixture proof is bounded"),
        Inputs::try_copy_from_slice(stage.source_ref(lane), &[sample])
            .expect("fixture public fields are supplied by the model"),
    )
    .expect("fixture proof has the expected stage and mode")
}

struct Verifier<'a> {
    calls: AtomicUsize,
    proofs: &'a [Proof; 5],
    rejected: [bool; 5],
}

impl ZkPersonaCredentialEvidenceStageVerifier for Verifier<'_> {
    fn verify_persona_credential_evidence_stage_proof(&self, proof: &Proof) -> Result<(), ZkError> {
        let position = self.calls.fetch_add(1, Ordering::Relaxed);
        assert!(position < self.proofs.len());
        assert!(core::ptr::eq(proof, &self.proofs[position]));
        if self.rejected[position] {
            return Err(ZkError::new(ZkErrorReason::InvalidProof));
        }
        Ok(())
    }
}

#[allow(dead_code, reason = "Kani resolves the model from the stub attribute")]
fn admitted_stage_inputs(_: Stage, bytes: &[u8]) -> Result<(), ZkError> {
    assert_eq!(bytes.len(), 1);
    Ok(())
}
