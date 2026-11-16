// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::FieldElement;
use noirc_abi::input_parser::InputValue;
use reallyme_zk_api::common_root::{
    check_common_credential_root_v1_joins, ZkCommonCredentialRootPublicInputs,
};

use super::{
    exchange, reference_error, remove_commitment, ClaimAcirError, HashLane, Policy, Presentation,
    Reason, Slot, Streams, ZkCommonCredentialRootVerificationReport, ZkErrorReason, ZkProofSuite,
    BASE_EXPIRY, COMMON_CREDENTIAL_ROOT_V1_PROOF_COUNT, EXPECTED_PROOF_COUNT,
};

const fn slot_mask(slot: Slot) -> u16 {
    1 << slot.index()
}

const ALL_SLOTS: u16 = (1 << COMMON_CREDENTIAL_ROOT_V1_PROOF_COUNT) - 1;
const EXPIRY_SLOTS: u16 = ALL_SLOTS ^ slot_mask(Slot::RootStatus);
const FIRST_ROLE: u16 = slot_mask(Slot::Lineage0)
    | slot_mask(Slot::SelectedClaim0)
    | slot_mask(Slot::IssuerCredentialStatus0);
const SECOND_ROLE: u16 = slot_mask(Slot::Lineage1)
    | slot_mask(Slot::SelectedClaim1)
    | slot_mask(Slot::IssuerCredentialStatus1);

pub(in crate::reference_witnesses::common_root::paired) fn check(
    lane: HashLane,
    original: &Presentation,
    shorter: &Presentation,
    shorter_expiry: u64,
    policy: Policy<'_>,
) -> Result<(), ClaimAcirError> {
    let original = original.slots();
    let shorter = shorter.slots();
    check_public_fields(original, shorter, shorter_expiry)?;
    let report = ZkCommonCredentialRootVerificationReport {
        persona_mode: policy.persona_mode,
        verified_proof_count: EXPECTED_PROOF_COUNT,
        proof_suite: ZkProofSuite::PRODUCTION,
    };

    // At request time both expiries are independently valid. Root status
    // exposes no expiry, so choosing its identical alternate stream adds no
    // case. Exhaust the choices for the other eight streams.
    for replaced in 0..=ALL_SLOTS {
        if replaced & slot_mask(Slot::RootStatus) != 0 {
            continue;
        }
        let mut mixed = original;
        for &slot in Slot::ALL {
            if replaced & slot_mask(slot) != 0 {
                let index = usize::from(slot.index());
                mixed[index] = shorter[index];
            }
        }
        let expected = if matches!(replaced, 0 | EXPIRY_SLOTS) {
            Ok(())
        } else {
            Err(ZkErrorReason::BindingMismatch)
        };
        assert_eq!(
            check_common_credential_root_v1_joins(join_inputs(mixed), policy)
                .map_err(|error| error.reason()),
            expected,
            "{lane:?} {:?}, replaced slots {replaced:#011b}",
            policy.persona_mode,
        );

        // Exercise the complete canonical exchange for uniform selection,
        // each isolated slot in either direction, and either coherent role.
        let changed = replaced.count_ones();
        let unchanged = (EXPIRY_SLOTS ^ replaced).count_ones();
        if expected.is_ok()
            || changed == 1
            || unchanged == 1
            || matches!(replaced, FIRST_ROLE | SECOND_ROLE)
        {
            let outcome = exchange(lane, mixed, policy)
                .map_err(reference_error)?
                .outcome;
            assert_eq!(
                outcome,
                expected.map(|()| report),
                "{lane:?} {:?}, replaced slots {replaced:#011b}",
                policy.persona_mode,
            );
        }
    }
    check_clock_boundary(lane, original, shorter, shorter_expiry, policy, report)
}

fn join_inputs(streams: Streams<'_>) -> ZkCommonCredentialRootPublicInputs<'_> {
    let [attestation, status, lineage0, lineage1, claim0, claim1, session, issuer0, issuer1] =
        streams.map(|witness| witness.raw.as_slice());
    ZkCommonCredentialRootPublicInputs {
        attestation,
        status,
        lineage: [lineage0, lineage1],
        selected_claim: [claim0, claim1],
        session,
        issuer_credential_status: [issuer0, issuer1],
    }
}

fn check_public_fields(
    original: Streams<'_>,
    shorter: Streams<'_>,
    shorter_expiry: u64,
) -> Result<(), ClaimAcirError> {
    let mismatch = ClaimAcirError(Reason::CommonRootReferenceMismatch);
    for (&slot, (original, shorter)) in Slot::ALL.iter().zip(original.into_iter().zip(shorter)) {
        let (expiry, commitments): (&[&str], &[&[&str]]) = match slot {
            Slot::RootStatus => {
                assert!(original.raw == shorter.raw);
                continue;
            }
            Slot::RootAttestation => (&["presentation_expiry_unix"], &[]),
            Slot::Lineage0 | Slot::Lineage1 => {
                (&["slot", "expiry_unix"], &[&["slot", "credential_binding"]])
            }
            Slot::SelectedClaim0 | Slot::SelectedClaim1 => (
                &["expiry_unix"],
                &[&["session_binding"], &["credential_binding"]],
            ),
            Slot::Session => (&["expiry_unix"], &[&["session_binding"]]),
            Slot::IssuerCredentialStatus0 | Slot::IssuerCredentialStatus1 => (
                &["slot", "presentation_expiry"],
                &[&["slot", "credential_binding"]],
            ),
            _ => return Err(mismatch),
        };
        let mut original = original.inputs.clone();
        let mut shorter = shorter.inputs.clone();
        for (fields, expected) in [(&mut original, BASE_EXPIRY), (&mut shorter, shorter_expiry)] {
            let observed = remove_commitment(fields, expiry).ok_or(mismatch)?;
            assert_eq!(
                observed,
                InputValue::Field(FieldElement::from(expected)),
                "{slot:?}"
            );
        }
        for commitment in commitments {
            let original = remove_commitment(&mut original, commitment).ok_or(mismatch)?;
            let shorter = remove_commitment(&mut shorter, commitment).ok_or(mismatch)?;
            assert!(
                original != shorter,
                "{slot:?} must bind the selected expiry"
            );
        }
        assert!(
            original == shorter,
            "{slot:?} changed an unrelated public field"
        );
    }
    Ok(())
}

fn check_clock_boundary(
    lane: HashLane,
    original: Streams<'_>,
    shorter: Streams<'_>,
    shorter_expiry: u64,
    policy: Policy<'_>,
    report: ZkCommonCredentialRootVerificationReport,
) -> Result<(), ClaimAcirError> {
    let mismatch = ClaimAcirError(Reason::CommonRootReferenceMismatch);
    let before = shorter_expiry.checked_sub(1).ok_or(mismatch)?;
    // Keep status age permissive so only the exclusive presentation expiry
    // can reject the coherent proof sets at these verifier times.
    let maximum_age = BASE_EXPIRY
        .checked_sub(policy.request_time_unix)
        .ok_or(mismatch)?;
    for now in [before, shorter_expiry, BASE_EXPIRY] {
        let policy = Policy {
            status_validation_time_unix: now,
            status_validation_max_age_seconds: maximum_age,
            ..policy
        };
        for (streams, expiry) in [(original, BASE_EXPIRY), (shorter, shorter_expiry)] {
            let expected = if now < expiry {
                Ok(report)
            } else {
                Err(ZkErrorReason::PresentationExpired)
            };
            let outcome = exchange(lane, streams, policy)
                .map_err(reference_error)?
                .outcome;
            assert_eq!(
                outcome, expected,
                "{lane:?} {:?}, verifier time {now}, expiry {expiry}",
                policy.persona_mode
            );
        }
    }
    Ok(())
}
