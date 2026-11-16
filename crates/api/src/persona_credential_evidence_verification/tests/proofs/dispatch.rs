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
use crate::circuits::{ZkCircuitRef, ZkCircuitStage};

#[kani::proof]
#[kani::unwind(36)]
#[kani::stub(
    crate::persona_credential_evidence_public_inputs::stage_from_ref,
    admitted_stage
)]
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
    let preflight_rejection: usize = kani::any();
    kani::assume(preflight_rejection <= proofs.len());
    let verifier = Verifier {
        calls: 0.into(),
        preflight_calls: 0.into(),
        preflight_rejection,
        proofs: &proofs,
        rejected,
    };
    let result = verify_required_stages(&verifier, &request);
    let first_rejection = rejected.iter().position(|rejected| *rejected);
    if preflight_rejection < proofs.len() {
        assert_eq!(
            verifier.preflight_calls.load(Ordering::Relaxed),
            preflight_rejection + 1
        );
        assert_eq!(verifier.calls.load(Ordering::Relaxed), 0);
        assert_eq!(
            result.err().map(|error| error.reason()),
            Some(ZkErrorReason::InvalidProofEncoding)
        );
    } else {
        assert_eq!(
            verifier.preflight_calls.load(Ordering::Relaxed),
            proofs.len()
        );
        assert_eq!(
            verifier.calls.load(Ordering::Relaxed),
            first_rejection.map_or(proofs.len(), |position| position + 1)
        );
        assert_eq!(
            result.err().map(|error| error.reason()),
            first_rejection.map(|_| ZkErrorReason::InvalidProof)
        );
    }
    kani::cover!(result.is_ok() && mode == Mode::PublicPersonaV1 && lane == Lane::Sha256);
    kani::cover!(
        result.is_ok() && mode == Mode::PrivatePersonaOneTimeV1 && lane == Lane::Poseidon2
    );
    kani::cover!(preflight_rejection == proofs.len() && first_rejection == Some(4));
    kani::cover!(preflight_rejection == 4 && verifier.calls.load(Ordering::Relaxed) == 0);
    // Setup models already-admitted stage owners. Erasure after dispatch is
    // independent of their ordering and is exercised by the owner tests.
    core::mem::forget(proofs);
}

#[kani::proof]
#[kani::unwind(36)]
#[kani::stub(
    crate::persona_credential_evidence_public_inputs::stage_from_ref,
    admitted_stage
)]
#[kani::stub(
    crate::persona_credential_evidence_public_inputs::validate,
    admitted_stage_inputs
)]
fn prepared_request_requires_its_mode_for_every_stage() {
    let lane = if kani::any() {
        Lane::Sha256
    } else {
        Lane::Poseidon2
    };
    let (mode, other_mode, selected, other_selected) = if kani::any() {
        (
            Mode::PublicPersonaV1,
            Mode::PrivatePersonaOneTimeV1,
            Stage::PublicClaim,
            Stage::PrivateClaim,
        )
    } else {
        (
            Mode::PrivatePersonaOneTimeV1,
            Mode::PublicPersonaV1,
            Stage::PrivateClaim,
            Stage::PublicClaim,
        )
    };
    let stages = [
        Stage::IssuerEnvelope,
        Stage::ClaimRoot,
        Stage::SignedValidity,
        selected,
        Stage::CurrentState,
    ];
    let position = usize::from(kani::any::<u8>());
    kani::assume(position < stages.len());
    let substitute: bool = kani::any();
    let original = stages.map(|stage| make_proof(mode, lane, stage, 1));
    let other_stage = if stages[position] == selected {
        other_selected
    } else {
        stages[position]
    };
    // The modeled public bytes, suite, and proof bytes agree. For shared
    // stages only the declared mode changes; the selected claim also has
    // its own source reference for that mode.
    let other = make_proof(other_mode, lane, other_stage, 1);
    let mut proofs = original.each_ref();
    if substitute {
        proofs[position] = &other;
    }
    let [envelope, root, validity, claim, status] = proofs;
    let authority = Authority {
        queried: false.into(),
        rejects: false,
        position: 0,
        feed_mask: 0,
        now: 100,
    };
    let result = ZkPersonaCredentialEvidenceVerifyRequest::try_new(
        mode,
        lane,
        ZkProofSuite::PRODUCTION,
        envelope,
        root,
        validity,
        claim,
        status,
        &[ISSUER],
        &authority,
        &[1; 32],
        &[1],
        100,
    )
    .map(|_| ())
    .map_err(|error| error.reason());
    let expected = if substitute {
        Err(ZkErrorReason::StageMismatch)
    } else {
        Ok(())
    };
    assert_eq!(result, expected);
    kani::cover!(result.is_ok() && mode == Mode::PublicPersonaV1 && lane == Lane::Sha256);
    kani::cover!(
        result.is_ok() && mode == Mode::PrivatePersonaOneTimeV1 && lane == Lane::Poseidon2
    );
    kani::cover!(
        substitute && other_stage == other_selected,
        "selected claim"
    );
    kani::cover!(
        substitute && other_stage == Stage::CurrentState,
        "shared stage"
    );
    // These owners represent already-admitted field streams. Erasure is
    // checked at the buffer owner boundary.
    core::mem::forget((original, other));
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
    preflight_calls: AtomicUsize,
    preflight_rejection: usize,
    proofs: &'a [Proof; 5],
    rejected: [bool; 5],
}

impl ZkPersonaCredentialEvidenceStageVerifier for Verifier<'_> {
    fn preflight_persona_credential_evidence_stage(&self, proof: &Proof) -> Result<(), ZkError> {
        let position = self.preflight_calls.fetch_add(1, Ordering::Relaxed);
        assert!(position < self.proofs.len());
        assert!(core::ptr::eq(proof, &self.proofs[position]));
        assert_eq!(self.calls.load(Ordering::Relaxed), 0);
        if position == self.preflight_rejection {
            return Err(ZkError::new(ZkErrorReason::InvalidProofEncoding));
        }
        Ok(())
    }

    fn verify_persona_credential_evidence_stage_proof(&self, proof: &Proof) -> Result<(), ZkError> {
        assert_eq!(
            self.preflight_calls.load(Ordering::Relaxed),
            self.proofs.len()
        );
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
fn admitted_stage(reference: ZkCircuitRef) -> Result<Stage, ZkError> {
    let stage = match reference.stage {
        ZkCircuitStage::EvidenceIssuerEnvelope => Stage::IssuerEnvelope,
        ZkCircuitStage::EvidenceClaimRoot => Stage::ClaimRoot,
        ZkCircuitStage::EvidenceSignedValidity => Stage::SignedValidity,
        ZkCircuitStage::EvidencePublicClaim => Stage::PublicClaim,
        ZkCircuitStage::EvidencePrivateClaim => Stage::PrivateClaim,
        ZkCircuitStage::EvidenceCurrentState => Stage::CurrentState,
        _ => return Err(ZkError::new(ZkErrorReason::UnsupportedCircuit)),
    };
    assert_eq!(
        reference,
        stage.source_ref(reference.credential_hash_algorithm)
    );
    Ok(stage)
}

#[allow(dead_code, reason = "Kani resolves the model from the stub attribute")]
fn admitted_stage_inputs(_: Stage, bytes: &[u8]) -> Result<(), ZkError> {
    assert_eq!(bytes.len(), 1);
    Ok(())
}
