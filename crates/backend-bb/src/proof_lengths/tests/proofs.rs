// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    claim_bundle::{ZkClaimProofBundleKind as Profile, ZkClaimProofBundleStage as Stage},
    common_root::{
        ZkCommonCredentialRootPersonaMode as Mode, ZkCommonCredentialRootProofSlot as Slot,
    },
    persona_evidence::ZkPersonaCredentialEvidenceSourceStage as PreparedStage,
};

use super::{
    validate_bundle_lengths, validate_expected_proof_len, ZkCircuitRef, ZkCircuitStage,
    ZkCredentialHashAlgorithm as Lane, ZkErrorReason,
};

#[kani::proof]
fn diagnostic_bundle4_admits_only_the_pinned_length() {
    let (lane, profile, expected) = match (kani::any::<bool>(), kani::any::<bool>()) {
        (true, true) => (Lane::Sha256, Profile::CredentialSubjectClaimV1, 9_920),
        (true, false) => (Lane::Sha256, Profile::PrivatePersonaClaimV1, 10_304),
        (false, true) => (Lane::Poseidon2, Profile::CredentialSubjectClaimV1, 9_920),
        (false, false) => (Lane::Poseidon2, Profile::PrivatePersonaClaimV1, 9_920),
    };
    let circuit = ZkCircuitRef::new(lane, profile.family(), ZkCircuitStage::ClaimBundle4);
    let length: usize = kani::any();
    let result = validate_expected_proof_len(circuit, length);
    assert_eq!(
        result.err().map(|error| error.reason()),
        (length != expected).then_some(ZkErrorReason::InvalidProofEncoding)
    );
    kani::cover!(
        result.is_ok() && lane == Lane::Sha256 && profile == Profile::PrivatePersonaClaimV1
    );
    kani::cover!(result.is_err() && expected == 9_920 && length == 10_304);
}

#[kani::proof]
fn pinned_common_root_proof_lengths_apply_to_every_slot_and_lane() {
    let lane = if kani::any() {
        Lane::Sha256
    } else {
        Lane::Poseidon2
    };
    let mode = if kani::any() {
        Mode::PrivatePersona
    } else {
        Mode::PublicPersona
    };
    let index: usize = kani::any();
    kani::assume(index < Slot::ALL.len());
    let slot = Slot::ALL[index];
    let length: usize = kani::any();
    let required = match (slot, lane) {
        (Slot::Session, Lane::Poseidon2) => 8_768,
        (Slot::Session | Slot::RootAttestation, _) => 9_152,
        _ => 9_536,
    };
    let result = validate_expected_proof_len(mode.source_ref(lane, slot), length);
    assert_eq!(
        result.err().map(|error| error.reason()),
        (length != required).then_some(ZkErrorReason::InvalidProofEncoding)
    );
    kani::cover!(length == required && mode == Mode::PublicPersona && lane == Lane::Sha256);
    kani::cover!(length == required && mode == Mode::PrivatePersona && lane == Lane::Poseidon2);
    kani::cover!(required.checked_add(1) == Some(length) && result.is_err());
}

#[kani::proof]
#[kani::unwind(6)]
fn compact_and_status_qualified_preflights_require_every_exact_length() {
    let (lane, profile) = match (kani::any::<bool>(), kani::any::<bool>()) {
        (true, true) => (Lane::Sha256, Profile::CredentialSubjectClaimV1),
        (true, false) => (Lane::Sha256, Profile::PrivatePersonaClaimV1),
        (false, true) => (Lane::Poseidon2, Profile::CredentialSubjectClaimV1),
        (false, false) => (Lane::Poseidon2, Profile::PrivatePersonaClaimV1),
    };
    let required = match (lane, profile) {
        (Lane::Sha256, _) => [9_152, 8_768, 9_152, 9_536, 9_536],
        (Lane::Poseidon2, Profile::CredentialSubjectClaimV1) => [8_768, 8_768, 8_768, 9_152, 9_536],
        (Lane::Poseidon2, _) => [8_768, 8_768, 8_768, 9_536, 9_536],
        _ => unreachable!("the harness selects only production hash lanes"),
    };
    let actual: [usize; 5] = kani::any();
    let [session, envelope, root, claim, status] = actual;
    let stages = [
        (profile.source_ref(lane, Stage::Session), session),
        (
            profile.source_ref(lane, Stage::CredentialEnvelope),
            envelope,
        ),
        (profile.source_ref(lane, Stage::CredentialRoot), root),
        (profile.source_ref(lane, Stage::Claim), claim),
    ];
    let status_ref = Mode::PrivatePersona.source_ref(lane, Slot::IssuerCredentialStatus0);
    let compact_result = validate_bundle_lengths(stages.into_iter());
    let result = validate_bundle_lengths(stages.into_iter().chain([(status_ref, status)]));
    let [required_session, required_envelope, required_root, required_claim, required_status] =
        required;
    let compact_lengths_match = session == required_session
        && envelope == required_envelope
        && root == required_root
        && claim == required_claim;
    assert_eq!(
        compact_result.err().map(|error| error.reason()),
        (!compact_lengths_match).then_some(ZkErrorReason::InvalidProofEncoding)
    );
    assert_eq!(
        result.err().map(|error| error.reason()),
        (!compact_lengths_match || status != required_status)
            .then_some(ZkErrorReason::InvalidProofEncoding)
    );
    kani::cover!(
        result.is_ok() && lane == Lane::Sha256 && profile == Profile::CredentialSubjectClaimV1
    );
    kani::cover!(
        result.is_ok() && lane == Lane::Sha256 && profile == Profile::PrivatePersonaClaimV1
    );
    kani::cover!(
        result.is_ok() && lane == Lane::Poseidon2 && profile == Profile::CredentialSubjectClaimV1
    );
    kani::cover!(
        result.is_ok() && lane == Lane::Poseidon2 && profile == Profile::PrivatePersonaClaimV1
    );
    kani::cover!(compact_lengths_match && status != required_status && result.is_err());
}

#[kani::proof]
fn prepared_proof_lengths_match_the_exact_stage_in_both_lanes() {
    let lane = if kani::any() {
        Lane::Sha256
    } else {
        Lane::Poseidon2
    };
    let stages = [
        (PreparedStage::IssuerEnvelope, 9_152),
        (PreparedStage::ClaimRoot, 9_152),
        (PreparedStage::SignedValidity, 9_152),
        (PreparedStage::PublicClaim, 9_536),
        (PreparedStage::PrivateClaim, 9_536),
        (PreparedStage::CurrentState, 9_536),
    ];
    let index: usize = kani::any();
    kani::assume(index < stages.len());
    let (stage, expected) = stages[index];
    let length: usize = kani::any();
    let result = validate_expected_proof_len(stage.source_ref(lane), length);
    assert_eq!(
        result.err().map(|error| error.reason()),
        (length != expected).then_some(ZkErrorReason::InvalidProofEncoding)
    );
    kani::cover!(result.is_ok() && lane == Lane::Sha256);
    kani::cover!(result.is_ok() && lane == Lane::Poseidon2);
    kani::cover!(result.is_err() && length == 9_152 && expected == 9_536);
}
