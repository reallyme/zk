// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;

use noirc_abi::input_parser::InputValue;
use reallyme_zk_api::{
    common_root::{
        check_common_credential_root_v1_joins, ZkCommonCredentialRootClaimExpectation,
        ZkCommonCredentialRootJoinPolicy, ZkCommonCredentialRootPersonaMode as Mode,
        ZkCommonCredentialRootProofSlot as Slot, ZkCommonCredentialRootPublicInputs,
        ZkCommonCredentialRootRawPublicInputs,
    },
    errors::ZkErrorReason,
    issuer_status::ZkIssuerStatusPurpose,
    keys::{ZkAttestationPublicKey, ZkIssuerPublicKey},
    proofs::ZkSessionBinding,
};

use super::{
    active_set, algorithm, attestation, claim, coordinates, hash, issuer_status, key, lineage,
    session, ClaimAcirError, DigestBytes, HashLane, PublicWitness, Reason, Request, SigningKey,
    BASE_EXPIRY, BASE_REQUEST, DIGEST_BYTES,
};
use issuer_status::{CaptureTiming, StatusComparisons, StatusCoverage};

#[path = "observations.rs"]
mod observations;
#[path = "verification_exchange.rs"]
mod verification_exchange;

const FRESH_REQUEST: Request = Request {
    challenge: [0xa7; DIGEST_BYTES],
    join_salt: &[0xa8; DIGEST_BYTES],
};

const ROTATED_SALT: Request = Request {
    challenge: BASE_REQUEST.challenge,
    join_salt: FRESH_REQUEST.join_salt,
};

const AT_REQUEST: CaptureTiming = CaptureTiming {
    expiry: BASE_EXPIRY,
    coverage: StatusCoverage::AtRequest,
};
const FULL_COVERAGE: CaptureTiming = CaptureTiming {
    coverage: StatusCoverage::SnapshotAndTimeBoundaries,
    ..AT_REQUEST
};

struct Role {
    issuer: SigningKey,
    subject: SigningKey,
    name: &'static [u8],
    value: &'static [u8],
    leaf_index: usize,
    status_length: u64,
    status_index: u64,
    purpose: ZkIssuerStatusPurpose,
}

impl Role {
    fn expectation(
        &self,
    ) -> Result<ZkCommonCredentialRootClaimExpectation<'static>, ClaimAcirError> {
        let [x, y] = coordinates(&self.issuer)?;
        Ok(ZkCommonCredentialRootClaimExpectation {
            issuer: ZkIssuerPublicKey { x, y },
            claim_name_hash: hash(HashLane::Sha256, &[self.name])?,
            value: self.value,
        })
    }
}

#[test]
#[ignore = "requires pinned Noir artifacts; run scripts/check-claim-acir.sh with common-root"]
fn common_root_acir_relates_full_presentations_across_hash_lanes() -> Result<(), ClaimAcirError> {
    let authority = key(31)?;
    let [x, y] = coordinates(&authority)?;
    let persona = key(17)?;
    let roles = [
        Role {
            issuer: key(11)?,
            subject: key(13)?,
            name: b"reference.membership",
            value: b"confirmed",
            leaf_index: 7,
            status_length: 256,
            status_index: 17,
            purpose: ZkIssuerStatusPurpose::Revocation,
        },
        Role {
            issuer: key(19)?,
            subject: key(23)?,
            name: b"reference.clearance",
            value: &[0x00, 0xfc, 0x20, 0x45],
            leaf_index: 58,
            status_length: 263,
            status_index: 262,
            purpose: ZkIssuerStatusPurpose::Suspension,
        },
    ];
    let [first, second] = &roles;
    let claim_policy = [first.expectation()?, second.expectation()?];
    let status_policy = [
        issuer_status::expectation(first.status_length, first.status_index, first.purpose)?,
        issuer_status::expectation(second.status_length, second.status_index, second.purpose)?,
    ];

    for mode in Mode::ALL.iter().copied() {
        let capture = |lane, request, timing| {
            Presentation::capture(lane, mode, &authority, &persona, &roles, request, timing)
        };
        let sha = capture(HashLane::Sha256, BASE_REQUEST, FULL_COVERAGE)?;
        let poseidon = capture(HashLane::Poseidon2, BASE_REQUEST, FULL_COVERAGE)?;
        compare_lanes(&sha, &poseidon)?;

        // The policy contains the known fixture data. The active-set root
        // was calculated by the independent tree builder before solving.
        let request = BASE_REQUEST.context();
        let policy = ZkCommonCredentialRootJoinPolicy {
            challenge: request.challenge,
            audience_hash: request.audience_hash,
            transaction_data_hash: request.transaction_data_hash,
            request_time_unix: attestation::REQUEST_TIME,
            status_validation_time_unix: attestation::REQUEST_TIME,
            status_validation_max_age_seconds: 60,
            attestation_signer: ZkAttestationPublicKey { x, y },
            assurance_policy_id: attestation::POLICY,
            status_root: sha.status.root(),
            claims: claim_policy,
            issuer_status: status_policy,
            persona_mode: mode,
        };
        for (lane, original) in [(HashLane::Sha256, &sha), (HashLane::Poseidon2, &poseidon)] {
            original.check(lane, policy)?;
            let salt_only = capture(lane, ROTATED_SALT, AT_REQUEST)?;
            let fresh = capture(lane, FRESH_REQUEST, AT_REQUEST)?;
            let fresh_policy = ZkCommonCredentialRootJoinPolicy {
                challenge: FRESH_REQUEST.challenge,
                ..policy
            };
            observations::check(lane, original, &salt_only, &fresh, policy, fresh_policy)?;

            let shorter_expiry = BASE_EXPIRY
                .checked_sub(1)
                .ok_or(ClaimAcirError(Reason::CommonRootReferenceMismatch))?;
            let shorter = capture(
                lane,
                BASE_REQUEST,
                CaptureTiming {
                    expiry: shorter_expiry,
                    ..AT_REQUEST
                },
            )?;
            verification_exchange::expiry_substitutions::check(
                lane,
                original,
                &shorter,
                shorter_expiry,
                policy,
            )?;
        }
    }
    Ok(())
}

struct Presentation {
    attestation: PublicWitness,
    status: active_set::ActiveSetWitness,
    alternate_status: Option<active_set::ActiveSetWitness>,
    lineage: [PublicWitness; 2],
    claim: [PublicWitness; 2],
    session: PublicWitness,
    issuer_status: [issuer_status::StatusWitnesses; 2],
}

impl Presentation {
    fn capture(
        lane: HashLane,
        mode: Mode,
        authority: &SigningKey,
        persona: &SigningKey,
        roles: &[Role; 2],
        request: Request,
        timing: CaptureTiming,
    ) -> Result<Self, ClaimAcirError> {
        let (attestation, id) = attestation::capture(lane, authority, request, timing.expiry)?;
        let (status, alternate_status) = active_set::capture(
            lane,
            id,
            request,
            matches!(timing.coverage, StatusCoverage::SnapshotAndTimeBoundaries),
        )?;
        let [first, second] = roles;
        let (first_lineage, first_claim, first_status) =
            capture_role(lane, mode, persona, first, request, timing)?;
        let (second_lineage, second_claim, second_status) =
            capture_role(lane, mode, persona, second, request, timing)?;
        let binding = session::binding(lane, mode, &coordinates(persona)?, timing.expiry, request)?;
        let session = session::check(lane, mode, persona, timing.expiry, binding, request)?;
        Ok(Self {
            attestation,
            status,
            alternate_status,
            lineage: [first_lineage, second_lineage],
            claim: [first_claim, second_claim],
            session,
            issuer_status: [first_status, second_status],
        })
    }

    fn slots(&self) -> [&PublicWitness; 9] {
        [
            &self.attestation,
            &self.status.witness,
            &self.lineage[0],
            &self.lineage[1],
            &self.claim[0],
            &self.claim[1],
            &self.session,
            &self.issuer_status[0].at_request,
            &self.issuer_status[1].at_request,
        ]
    }

    fn check(
        &self,
        lane: HashLane,
        policy: ZkCommonCredentialRootJoinPolicy<'_>,
    ) -> Result<(), ClaimAcirError> {
        let mismatch = ClaimAcirError(Reason::CommonRootReferenceMismatch);
        let binding = ZkSessionBinding {
            nonce_hash: policy.challenge,
            audience_hash: policy.audience_hash,
            transaction_data_hash: Some(policy.transaction_data_hash),
        };
        for (&slot, observed) in Slot::ALL.iter().zip(self.slots()) {
            let circuit = policy.persona_mode.source_ref(algorithm(lane), slot);
            let inputs = ZkCommonCredentialRootRawPublicInputs::try_copy_from_slice(
                circuit,
                observed.raw.as_slice(),
            )
            .map_err(|_| mismatch)?;
            inputs
                .validate_session_binding(binding)
                .map_err(|_| mismatch)?;
        }
        let raw = self.inputs(
            self.issuer_status
                .each_ref()
                .map(|status| &status.at_request),
        );
        check_common_credential_root_v1_joins(raw, policy).map_err(|_| mismatch)?;

        let mut other_request = policy;
        other_request.challenge[0] ^= 1;
        let mut other_order = policy;
        other_order.claims.swap(0, 1);
        other_order.issuer_status.swap(0, 1);
        for (changed, reason) in [
            (other_request, ZkErrorReason::BindingMismatch),
            (other_order, ZkErrorReason::UntrustedIssuer),
        ] {
            assert_eq!(
                check_common_credential_root_v1_joins(raw, changed)
                    .err()
                    .map(|error| error.reason()),
                Some(reason),
                "{lane:?} {:?}",
                policy.persona_mode,
            );
        }
        self.check_status_windows(lane, policy)
    }

    fn status_comparisons(&self) -> Result<[&StatusComparisons; 2], ClaimAcirError> {
        let [first, second] = &self.issuer_status;
        let mismatch = ClaimAcirError(Reason::CommonRootReferenceMismatch);
        Ok([
            first.comparisons.as_ref().ok_or(mismatch)?,
            second.comparisons.as_ref().ok_or(mismatch)?,
        ])
    }

    fn inputs<'a>(
        &'a self,
        issuer_status: [&'a PublicWitness; 2],
    ) -> ZkCommonCredentialRootPublicInputs<'a> {
        ZkCommonCredentialRootPublicInputs {
            attestation: &self.attestation.raw,
            status: &self.status.witness.raw,
            lineage: self
                .lineage
                .each_ref()
                .map(|witness| witness.raw.as_slice()),
            selected_claim: self.claim.each_ref().map(|witness| witness.raw.as_slice()),
            session: &self.session.raw,
            issuer_credential_status: issuer_status.map(|witness| witness.raw.as_slice()),
        }
    }

    fn check_status_windows(
        &self,
        lane: HashLane,
        policy: ZkCommonCredentialRootJoinPolicy<'_>,
    ) -> Result<(), ClaimAcirError> {
        let mismatch = ClaimAcirError(Reason::CommonRootReferenceMismatch);
        let request = policy.request_time_unix;
        let max_age = policy.status_validation_max_age_seconds;
        let before_request = request.checked_sub(1).ok_or(mismatch)?;
        let last_fresh = request.checked_add(max_age).ok_or(mismatch)?;
        let first_stale = last_fresh.checked_add(1).ok_or(mismatch)?;
        let last_tick = BASE_EXPIRY.checked_sub(1).ok_or(mismatch)?;
        let initial = self
            .issuer_status
            .each_ref()
            .map(|status| &status.at_request);
        let comparisons = self.status_comparisons()?;
        let check_at = |statuses, time, maximum_age| {
            let policy = ZkCommonCredentialRootJoinPolicy {
                status_validation_time_unix: time,
                status_validation_max_age_seconds: maximum_age,
                ..policy
            };
            check_common_credential_root_v1_joins(self.inputs(statuses), policy)
                .map_err(|error| error.reason())
        };
        let expired = Err(ZkErrorReason::PresentationExpired);
        for (role, slot) in [Slot::IssuerCredentialStatus0, Slot::IssuerCredentialStatus1]
            .into_iter()
            .enumerate()
        {
            let status = comparisons[role];
            let circuit = policy.persona_mode.source_ref(algorithm(lane), slot);
            for (witness, checked_at) in [
                (&status.before_request, before_request),
                (initial[role], request),
                (&status.refreshed, issuer_status::REFRESH_TIME),
                (&status.at_expiry, BASE_EXPIRY),
            ] {
                let decoded = ZkCommonCredentialRootRawPublicInputs::try_copy_from_slice(
                    circuit,
                    witness.raw.as_slice(),
                )
                .map_err(|_| mismatch)?;
                assert_eq!(
                    decoded
                        .issuer_status_validation_time_unix()
                        .map_err(|_| mismatch)?,
                    checked_at
                );
            }

            // Keep the other eight compiled streams intact. Both role
            // orders must enforce the same freshness window independently.
            let mut at_slot = initial;
            at_slot[role] = &status.before_request;
            assert_eq!(check_at(at_slot, request, max_age), expired);

            at_slot[role] = &status.refreshed;
            assert_eq!(check_at(at_slot, request, max_age), expired);
            assert_eq!(
                check_at(at_slot, issuer_status::REFRESH_TIME, max_age),
                Ok(())
            );
            assert_eq!(check_at(at_slot, last_fresh, max_age), Ok(()));
            assert_eq!(check_at(at_slot, first_stale, max_age), expired);

            at_slot[role] = &status.at_expiry;
            assert_eq!(check_at(at_slot, last_tick, u64::MAX), expired);
            assert_eq!(check_at(at_slot, BASE_EXPIRY, u64::MAX), expired);
        }
        let both_refreshed = comparisons.map(|status| &status.refreshed);
        assert_eq!(check_at(both_refreshed, first_stale, max_age), Ok(()));
        assert_eq!(check_at(initial, last_tick, u64::MAX), Ok(()));
        assert_eq!(check_at(initial, BASE_EXPIRY, u64::MAX), expired);
        Ok(())
    }
}

fn capture_role(
    lane: HashLane,
    mode: Mode,
    persona: &SigningKey,
    role: &Role,
    request: Request,
    timing: CaptureTiming,
) -> Result<(PublicWitness, PublicWitness, issuer_status::StatusWitnesses), ClaimAcirError> {
    let selected = claim::Selected::from_value(lane, role.name, role.value, role.leaf_index)?;
    let (credential, path, lineage) = lineage::capture(
        lane,
        &role.issuer,
        coordinates(&role.subject)?,
        selected.leaf(),
        request,
        timing.expiry,
    )?;
    let claim = claim::capture(
        &claim::Case {
            lane,
            mode,
            expiry: timing.expiry,
            subject: &role.subject,
            persona,
            request,
        },
        &credential,
        &selected,
        path,
    )?;
    let status = issuer_status::capture(
        lane,
        &credential,
        role.status_length,
        role.status_index,
        role.purpose,
        request,
        timing,
    )?;
    Ok((lineage, claim, status))
}

fn compare_lanes(sha: &Presentation, poseidon: &Presentation) -> Result<(), ClaimAcirError> {
    let mismatch = ClaimAcirError(Reason::CommonRootReferenceMismatch);
    for (&slot, (left, right)) in Slot::ALL
        .iter()
        .zip(sha.slots().into_iter().zip(poseidon.slots()))
    {
        let mut left = left.inputs.clone();
        let mut right = right.inputs.clone();
        let commitments: &[&[&str]] = match slot {
            Slot::RootAttestation | Slot::RootStatus => &[],
            Slot::Lineage0
            | Slot::Lineage1
            | Slot::IssuerCredentialStatus0
            | Slot::IssuerCredentialStatus1 => &[&["slot", "credential_binding"]],
            Slot::SelectedClaim0 | Slot::SelectedClaim1 => {
                &[&["session_binding"], &["credential_binding"]]
            }
            Slot::Session => &[&["session_binding"]],
            _ => return Err(mismatch),
        };
        for field in commitments {
            let sha = remove_commitment(&mut left, field).ok_or(mismatch)?;
            let poseidon = remove_commitment(&mut right, field).ok_or(mismatch)?;
            assert!(
                sha != poseidon,
                "the matched fixture has distinct {slot:?} commitments"
            );
        }
        assert!(
            left == right,
            "{slot:?} lane-independent public fields must agree"
        );
    }
    Ok(())
}

fn remove_commitment(
    fields: &mut BTreeMap<String, InputValue>,
    path: &[&str],
) -> Option<InputValue> {
    match path {
        [name] => fields.remove(*name),
        [group, name] => match fields.get_mut(*group)? {
            InputValue::Struct(values) => values.remove(*name),
            _ => None,
        },
        _ => None,
    }
}
