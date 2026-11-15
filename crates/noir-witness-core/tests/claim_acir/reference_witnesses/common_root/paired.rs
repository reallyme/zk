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
    session, ClaimAcirError, DigestBytes, HashLane, PublicWitness, Reason, SigningKey, AUDIENCE,
    BASE_EXPIRY, CHALLENGE, TRANSACTION,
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
        let sha = Presentation::capture(HashLane::Sha256, mode, &authority, &persona, &roles)?;
        let poseidon =
            Presentation::capture(HashLane::Poseidon2, mode, &authority, &persona, &roles)?;
        compare_lanes(&sha, &poseidon)?;

        // The policy contains the known fixture data. The active-set root
        // was calculated by the independent tree builder before solving.
        let policy = ZkCommonCredentialRootJoinPolicy {
            challenge: CHALLENGE,
            audience_hash: AUDIENCE,
            transaction_data_hash: TRANSACTION,
            request_time_unix: attestation::REQUEST_TIME,
            status_validation_time_unix: attestation::REQUEST_TIME,
            status_validation_max_age_seconds: 60,
            attestation_signer: ZkAttestationPublicKey { x, y },
            assurance_policy_id: attestation::POLICY,
            status_root: sha.status_root,
            claims: claim_policy,
            issuer_status: status_policy,
            persona_mode: mode,
        };
        sha.check(HashLane::Sha256, policy)?;
        poseidon.check(HashLane::Poseidon2, policy)?;
    }
    Ok(())
}

struct Presentation {
    attestation: PublicWitness,
    status: PublicWitness,
    status_root: DigestBytes,
    lineage: [PublicWitness; 2],
    claim: [PublicWitness; 2],
    session: PublicWitness,
    issuer_status: [PublicWitness; 2],
}

impl Presentation {
    fn capture(
        lane: HashLane,
        mode: Mode,
        authority: &SigningKey,
        persona: &SigningKey,
        roles: &[Role; 2],
    ) -> Result<Self, ClaimAcirError> {
        let (attestation, id) = attestation::capture(lane, authority)?;
        let (status, status_root) = active_set::capture(lane, id)?;
        let [first, second] = roles;
        let (first_lineage, first_claim, first_status) = capture_role(lane, mode, persona, first)?;
        let (second_lineage, second_claim, second_status) =
            capture_role(lane, mode, persona, second)?;
        let binding = session::binding(lane, mode, &coordinates(persona)?, BASE_EXPIRY)?;
        let session = session::check(lane, mode, persona, BASE_EXPIRY, binding)?;
        Ok(Self {
            attestation,
            status,
            status_root,
            lineage: [first_lineage, second_lineage],
            claim: [first_claim, second_claim],
            session,
            issuer_status: [first_status, second_status],
        })
    }

    fn slots(&self) -> [&PublicWitness; 9] {
        [
            &self.attestation,
            &self.status,
            &self.lineage[0],
            &self.lineage[1],
            &self.claim[0],
            &self.claim[1],
            &self.session,
            &self.issuer_status[0],
            &self.issuer_status[1],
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
        let raw = ZkCommonCredentialRootPublicInputs {
            attestation: &self.attestation.raw,
            status: &self.status.raw,
            lineage: self
                .lineage
                .each_ref()
                .map(|witness| witness.raw.as_slice()),
            selected_claim: self.claim.each_ref().map(|witness| witness.raw.as_slice()),
            session: &self.session.raw,
            issuer_credential_status: self
                .issuer_status
                .each_ref()
                .map(|witness| witness.raw.as_slice()),
        };
        check_common_credential_root_v1_joins(raw, policy).map_err(|_| mismatch)?;

        let mut other_request = policy;
        other_request.challenge[0] ^= 1;
        let mut other_snapshot = policy;
        other_snapshot.issuer_status[1].root[0] ^= 1;
        let mut other_order = policy;
        other_order.claims.swap(0, 1);
        other_order.issuer_status.swap(0, 1);
        for (changed, reason) in [
            (other_request, ZkErrorReason::BindingMismatch),
            (other_snapshot, ZkErrorReason::BindingMismatch),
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
        Ok(())
    }
}

fn capture_role(
    lane: HashLane,
    mode: Mode,
    persona: &SigningKey,
    role: &Role,
) -> Result<(PublicWitness, PublicWitness, PublicWitness), ClaimAcirError> {
    let selected = claim::Selected::from_value(lane, role.name, role.value, role.leaf_index)?;
    let (credential, path, lineage) = lineage::capture(
        lane,
        &role.issuer,
        coordinates(&role.subject)?,
        selected.leaf(),
    )?;
    let claim = claim::capture(
        lane,
        mode,
        &credential,
        &role.subject,
        persona,
        &selected,
        path,
    )?;
    let status = issuer_status::capture(
        lane,
        &credential,
        role.status_length,
        role.status_index,
        role.purpose,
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
