// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    artifacts::ZkArtifactSetIdentity,
    common_root::{
        verify_common_credential_root_with, ZkCommonCredentialRootJoinPolicy,
        ZkCommonCredentialRootProof, ZkCommonCredentialRootRawPublicInputs,
        ZkCommonCredentialRootVerification, ZkCommonCredentialRootVerifier,
        ZkCommonCredentialRootVerifyRequest,
    },
    errors::{ZkError, ZkErrorReason},
    proofs::{ZkProofBytes, ZkProofSuite, ZkSessionBinding},
};

use super::{
    algorithm, remove_commitment, ClaimAcirError, HashLane, Mode, Presentation, Reason, Slot,
    BASE_EXPIRY,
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
    let baseline = verify(lane, original, original_policy)?;
    assert_eq!(baseline, verify(lane, salt_only, original_policy)?);
    assert_eq!(baseline, verify(lane, fresh, fresh_policy)?);
    assert_eq!(baseline.0.persona_mode(), original_policy.persona_mode);
    assert_eq!(
        usize::from(baseline.0.verified_proof_count()),
        Slot::ALL.len()
    );
    assert_eq!(baseline.0.proof_suite(), ZkProofSuite::PRODUCTION);
    Ok(())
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

fn verify(
    lane: HashLane,
    presentation: &Presentation,
    policy: ZkCommonCredentialRootJoinPolicy<'_>,
) -> Result<(ZkCommonCredentialRootVerification, String), ClaimAcirError> {
    let mismatch = ClaimAcirError(Reason::CommonRootReferenceMismatch);
    let proofs = Slot::ALL
        .iter()
        .zip(presentation.slots())
        .map(|(&slot, witness)| {
            let reference = policy.persona_mode.source_ref(algorithm(lane), slot);
            ZkCommonCredentialRootProof::try_from_parts(
                policy.persona_mode,
                slot,
                ZkProofSuite::PRODUCTION,
                ZkArtifactSetIdentity::from_bytes([1; 32]),
                ZkProofBytes::try_copy_from_slice(&[1])?,
                ZkCommonCredentialRootRawPublicInputs::try_copy_from_slice(
                    reference,
                    &witness.raw,
                )?,
            )
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| mismatch)?;
    let verify_policy = |policy: ZkCommonCredentialRootJoinPolicy<'_>| {
        let request = ZkCommonCredentialRootVerifyRequest::try_new(
            policy.persona_mode,
            algorithm(lane),
            ZkProofSuite::PRODUCTION,
            ZkSessionBinding {
                nonce_hash: policy.challenge,
                audience_hash: policy.audience_hash,
                transaction_data_hash: Some(policy.transaction_data_hash),
            },
            &proofs,
            policy,
        )?;
        let diagnostics = format!("{request:?} {:?}", request.proofs());
        let result = verify_common_credential_root_with(&SolvedStages(&proofs), request);
        Ok::<_, ZkError>((result, diagnostics))
    };
    let (verified, diagnostics) = verify_policy(policy).map_err(|_| mismatch)?;
    assert!(diagnostics.contains(r#"join_policy: "<redacted>""#));
    assert_eq!(
        diagnostics.matches(r#"bytes: "<redacted>""#).count(),
        Slot::ALL.len()
    );
    let verified = verified.map_err(|_| mismatch)?;

    let mut wrong_feed = policy;
    wrong_feed.issuer_status[0].root[0] ^= 1;
    let expired = ZkCommonCredentialRootJoinPolicy {
        status_validation_time_unix: BASE_EXPIRY,
        ..policy
    };
    for (changed_policy, expected) in [
        (wrong_feed, ZkErrorReason::BindingMismatch),
        (expired, ZkErrorReason::PresentationExpired),
    ] {
        let (changed, rejected_diagnostics) =
            verify_policy(changed_policy).map_err(|_| mismatch)?;
        assert_eq!(changed.err().map(|error| error.reason()), Some(expected));
        assert_eq!(diagnostics, rejected_diagnostics);
    }
    Ok((verified, diagnostics))
}

// Verify the handoff of the original solved streams. The linked release
// checks separately exercise cryptographic proof generation and verification.
struct SolvedStages<'a>(&'a [ZkCommonCredentialRootProof]);

impl ZkCommonCredentialRootVerifier for SolvedStages<'_> {
    fn verify_common_credential_root_evidence(
        &self,
        request: &ZkCommonCredentialRootVerifyRequest<'_>,
    ) -> Result<(), ZkError> {
        if core::ptr::eq(self.0, request.proofs()) {
            Ok(())
        } else {
            Err(ZkError::new(ZkErrorReason::InvalidProof))
        }
    }
}
