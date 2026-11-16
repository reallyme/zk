// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::common_root::ZkCommonCredentialRootJoinPolicy;

use super::{
    remove_commitment, verification_exchange, ClaimAcirError, HashLane, Mode, Presentation, Reason,
    Slot,
};

pub(super) fn check(
    lane: HashLane,
    original: &Presentation,
    salt_only: &Presentation,
    fresh: &Presentation,
    original_policy: ZkCommonCredentialRootJoinPolicy<'_>,
    fresh_policy: ZkCommonCredentialRootJoinPolicy<'_>,
) -> Result<(), ClaimAcirError> {
    compare_public_fields(original, salt_only, original_policy.persona_mode, false)?;
    compare_public_fields(original, fresh, original_policy.persona_mode, true)?;
    verification_exchange::check(
        lane,
        original,
        salt_only,
        fresh,
        original_policy,
        fresh_policy,
    )
}

fn compare_public_fields(
    original: &Presentation,
    changed: &Presentation,
    mode: Mode,
    fresh_challenge: bool,
) -> Result<(), ClaimAcirError> {
    let mismatch = ClaimAcirError(Reason::CommonRootReferenceMismatch);
    for (&slot, (left, right)) in Slot::ALL
        .iter()
        .zip(original.slots().into_iter().zip(changed.slots()))
    {
        let mut left = left.inputs.clone();
        let mut right = right.inputs.clone();
        let salted: &[&[&str]] = match slot {
            Slot::RootAttestation | Slot::RootStatus => &[&["root_join"], &["attestation_join"]],
            Slot::Lineage0 | Slot::Lineage1 => &[&["root_join"], &["slot", "subject_join"]],
            Slot::SelectedClaim0 | Slot::SelectedClaim1 => &[&["subject_join"]],
            _ => &[],
        };
        let request_bound: &[&[&str]] = match slot {
            Slot::RootAttestation | Slot::RootStatus => &[],
            Slot::Lineage0
            | Slot::Lineage1
            | Slot::IssuerCredentialStatus0
            | Slot::IssuerCredentialStatus1 => &[&["slot", "credential_binding"]],
            Slot::SelectedClaim0 | Slot::SelectedClaim1 => {
                &[&["credential_binding"], &["session_binding"]]
            }
            Slot::Session => &[&["session_binding"]],
            _ => return Err(mismatch),
        };
        let mut expected_changes = salted.to_vec();
        if fresh_challenge {
            expected_changes.push(&["challenge"]);
            expected_changes.extend_from_slice(request_bound);
        }
        for path in expected_changes {
            let original = remove_commitment(&mut left, path).ok_or(mismatch)?;
            let changed = remove_commitment(&mut right, path).ok_or(mismatch)?;
            assert!(original != changed, "{slot:?} {path:?} should change");
        }
        assert!(left == right, "unexpected change in {slot:?} public inputs");
        if matches!(
            slot,
            Slot::SelectedClaim0 | Slot::SelectedClaim1 | Slot::Session
        ) {
            let public = mode == Mode::PublicPersona;
            for coordinate in ["pk_persona_x", "pk_persona_y"] {
                assert_eq!(
                    left.contains_key(coordinate),
                    public,
                    "{slot:?} {coordinate}"
                );
            }
        }
    }
    Ok(())
}
