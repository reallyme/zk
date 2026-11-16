// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::sync::atomic::{AtomicBool, Ordering};

use reallyme_zk_api::{
    artifacts::ZkArtifactSetIdentity,
    circuits::{ZkCircuitFamily, ZkCircuitRef, ZkCircuitStage},
    claim_bundle::{
        verify_status_qualified_claim_proof_bundle_with, ZkClaimProofBundleKind,
        ZkPresentationBoundClaimBundleVerifyRequest,
        ZkStatusQualifiedClaimProofBundleVerifyRequest,
    },
    common_root::{
        ZkCommonCredentialRootRawPublicInputs, ZkCommonCredentialRootRequestJoinContext,
    },
    errors::{ZkError, ZkErrorReason},
    issuer_status::{
        ZkIssuerCredentialStatusProof, ZkIssuerCredentialStatusVerifier, ZkIssuerStatusAuthority,
        ZkIssuerStatusFeed, ZkIssuerStatusListPointer, ZkIssuerStatusPurpose,
    },
    keys::ZkIssuerPublicKey,
    proofs::{ZkProofBytes, ZkProofSuite},
};

use crate::reference_witnesses::{
    common_root::issuer_status as status, status_tree::StatusOpening,
};

use super::{
    algorithm, api_error, coordinates, fixture::ENVELOPE, fixture_error, hash, key,
    verification::CapturedWitnessVerifier, Claim, ClaimAcirError, HashLane, Keys, Presentation,
    Program, Programs, PublicWitness, Reference, BINDING, ISSUED_CLAIMS,
    REQUEST_WITHOUT_TRANSACTION_DATA,
};

const CLOCK: u64 = 1_900;
const EXPIRY: u64 = 2_000;
const FRESHNESS_LIMIT: u64 = 300;
const STATUS_LENGTH: u64 = 264;
const STATUS_INDEX: u64 = 0;
const OTHER_STATUS_INDEX: u64 = 257;
const STATUS_PURPOSE: ZkIssuerStatusPurpose = ZkIssuerStatusPurpose::Revocation;

#[test]
#[ignore = "requires pinned Noir artifacts; run scripts/check-claim-acir.sh with status-qualified-paired"]
fn status_qualified_paired_acir_checks_join_and_feed_policy() -> Result<(), ClaimAcirError> {
    let keys = Keys {
        issuer: key(37)?,
        subject: key(41)?,
        persona: key(43)?,
    };
    let [x, y] = coordinates(&keys.issuer)?;
    let issuer = ZkIssuerPublicKey { x, y };

    // Both credentials are clear in this list. The next snapshot changes an
    // unrelated bit, so both roots admit a genuinely valid status opening.
    let mut encoded = [u8::MAX; 33];
    *encoded.first_mut().ok_or_else(fixture_error)? = 0xfe;
    *encoded.last_mut().ok_or_else(fixture_error)? = 0xfd;
    let opening = StatusOpening::from_bytes(&encoded, STATUS_LENGTH, STATUS_INDEX)?;
    let other_opening = StatusOpening::from_bytes(&encoded, STATUS_LENGTH, OTHER_STATUS_INDEX)?;
    opening.compare_wallet(&encoded, STATUS_LENGTH, STATUS_INDEX)?;
    other_opening.compare_wallet(&encoded, STATUS_LENGTH, OTHER_STATUS_INDEX)?;
    assert_eq!(opening.root, other_opening.root);
    *encoded.first_mut().ok_or_else(fixture_error)? = 0xfc;
    let changed_opening = StatusOpening::from_bytes(&encoded, STATUS_LENGTH, STATUS_INDEX)?;
    changed_opening.compare_wallet(&encoded, STATUS_LENGTH, STATUS_INDEX)?;
    assert_ne!(opening.root, changed_opening.root);

    let mut fresh = BINDING;
    fresh.nonce_hash[0] ^= 1;
    let [short, full] = &ISSUED_CLAIMS;
    let current = feed(&opening);
    let changed = feed(&changed_opening);
    for lane in [HashLane::Sha256, HashLane::Poseidon2] {
        let status_program = status::load(lane)?;
        let solve_status = |reference: &Reference, time, opening: &StatusOpening, index| {
            solve(
                &status_program,
                lane,
                &keys,
                reference,
                time,
                opening,
                index,
            )
        };
        for &kind in ZkClaimProofBundleKind::ALL {
            let programs = Programs::load(lane, kind)?;
            let original = Reference::new(lane, kind, &keys, short, EXPIRY, BINDING)?;
            let other = Reference::new(lane, kind, &keys, full, EXPIRY, BINDING)?;
            let renewed = Reference::new(lane, kind, &keys, short, EXPIRY, fresh)?;
            let absent = Reference::new(
                lane,
                kind,
                &keys,
                short,
                EXPIRY,
                REQUEST_WITHOUT_TRANSACTION_DATA,
            )?;
            let presentation = programs.capture(&original)?;
            let other_presentation = programs.capture(&other)?;
            let renewed_presentation = programs.capture(&renewed)?;
            let without_transaction = programs.capture(&absent)?;

            let latest = solve_status(&original, CLOCK, &opening, STATUS_INDEX)?;
            let foreign = solve_status(&other, CLOCK, &other_opening, OTHER_STATUS_INDEX)?;
            let renewed_status = solve_status(&renewed, CLOCK, &opening, STATUS_INDEX)?;
            let changed_status = solve_status(&original, CLOCK, &changed_opening, STATUS_INDEX)?;
            let status_without_transaction = solve_status(&absent, CLOCK, &opening, STATUS_INDEX)?;

            let issued_claim = (&presentation, short);
            let second_claim = (&other_presentation, full);
            let renewed_claim = (&renewed_presentation, short);
            let absent_claim = (&without_transaction, short);
            for ((claim, disclosed), proof, active_feed, expected) in [
                (issued_claim, &latest, &current, Outcome::Accepted),
                (second_claim, &foreign, &current, Outcome::Accepted),
                (renewed_claim, &renewed_status, &current, Outcome::Accepted),
                (
                    issued_claim,
                    &renewed_status,
                    &current,
                    Outcome::WrongRequest,
                ),
                (renewed_claim, &latest, &current, Outcome::WrongRequest),
                (issued_claim, &foreign, &current, Outcome::WrongCredential),
                (second_claim, &latest, &current, Outcome::WrongCredential),
                (issued_claim, &latest, &changed, Outcome::WrongFeed),
                (issued_claim, &changed_status, &current, Outcome::WrongFeed),
                (issued_claim, &changed_status, &changed, Outcome::Accepted),
                (
                    absent_claim,
                    &status_without_transaction,
                    &current,
                    Outcome::Accepted,
                ),
                (absent_claim, &latest, &current, Outcome::WrongRequest),
                (
                    issued_claim,
                    &status_without_transaction,
                    &current,
                    Outcome::WrongRequest,
                ),
            ] {
                check(claim, disclosed, proof, issuer, active_feed, expected)?;
            }
            for (time, expected) in [
                (CLOCK - FRESHNESS_LIMIT, Outcome::Accepted),
                (CLOCK - FRESHNESS_LIMIT - 1, Outcome::Expired),
                (CLOCK + 1, Outcome::Expired),
            ] {
                let proof = solve_status(&original, time, &opening, STATUS_INDEX)?;
                check(&presentation, short, &proof, issuer, &current, expected)?;
            }
        }
    }
    Ok(())
}

fn feed(opening: &StatusOpening) -> ZkIssuerStatusFeed {
    ZkIssuerStatusFeed {
        root: opening.root,
        length: STATUS_LENGTH,
        list_id: status::LIST_ID,
        url_hash: status::LIST_URL,
        purpose: STATUS_PURPOSE,
    }
}

struct SolvedStatus {
    witness: PublicWitness,
    proof: ZkIssuerCredentialStatusProof,
}

fn solve(
    program: &Program,
    lane: HashLane,
    keys: &Keys,
    reference: &Reference,
    proof_time: u64,
    opening: &StatusOpening,
    index: u64,
) -> Result<SolvedStatus, ClaimAcirError> {
    let witness = status::capture_presentation_status(
        program,
        lane,
        status::IssuedCredential {
            issuer: &keys.issuer,
            envelope: &ENVELOPE,
            claims_root: &reference.root,
        },
        ZkCommonCredentialRootRequestJoinContext {
            challenge: reference.request.nonce_hash,
            audience_hash: reference.request.audience_hash,
            transaction_data_hash: reference.transaction_hash,
        },
        status::Session {
            valid_from: 1,
            valid_until: EXPIRY + 1,
            verifier_now: proof_time,
            expiry: reference.expiry,
        },
        status::ListOpening {
            opening,
            length: STATUS_LENGTH,
            index,
            purpose: STATUS_PURPOSE.wire_value(),
        },
    )?;
    let circuit = ZkCircuitRef::new(
        algorithm(lane),
        ZkCircuitFamily::CommonCredentialRootV1,
        ZkCircuitStage::IssuerCredentialStatus,
    );
    // Use the actual solved field stream at the production ABI. The witness
    // fixture models proof bytes and the linked verdict at the injected edge.
    let public =
        ZkCommonCredentialRootRawPublicInputs::try_from_bytes(circuit, witness.raw.to_vec())
            .map_err(api_error)?;
    let proof = ZkIssuerCredentialStatusProof::try_from_parts(
        ZkProofSuite::PRODUCTION,
        ZkArtifactSetIdentity::from_bytes([1; 32]),
        ZkProofBytes::try_from_bytes(vec![1]).map_err(api_error)?,
        public,
    )
    .map_err(api_error)?;
    Ok(SolvedStatus { witness, proof })
}

#[derive(Clone, Copy, Debug)]
enum Outcome {
    Accepted,
    WrongRequest,
    WrongCredential,
    WrongFeed,
    Expired,
}

fn check(
    presentation: &Presentation,
    disclosed: &Claim<'_>,
    solved: &SolvedStatus,
    issuer: ZkIssuerPublicKey,
    active: &ZkIssuerStatusFeed,
    expected: Outcome,
) -> Result<(), ClaimAcirError> {
    let bundle = presentation
        .bundle(presentation.request, None)
        .map_err(api_error)?;
    let issuers = [issuer];
    let claim = ZkPresentationBoundClaimBundleVerifyRequest::try_new(
        &bundle,
        ZkProofSuite::PRODUCTION,
        presentation.request,
        &issuers,
        CLOCK,
    )
    .map_err(api_error)?;
    let claim_verifier = CapturedWitnessVerifier::new(presentation, claim);
    let trace = StatusVerifier {
        claim_verifier: &claim_verifier,
        status: solved,
        issuer,
        feed: active,
        verified: AtomicBool::new(false),
        looked_up: AtomicBool::new(false),
    };
    let result = ZkStatusQualifiedClaimProofBundleVerifyRequest::try_new(
        claim,
        &solved.proof,
        &trace,
        STATUS_PURPOSE,
    )
    .and_then(|request| {
        verify_status_qualified_claim_proof_bundle_with(&claim_verifier, &trace, request)
    });
    let (proofs, lookup, failure) = match expected {
        Outcome::Accepted => (true, true, None),
        Outcome::WrongRequest => (false, false, Some(ZkErrorReason::BindingMismatch)),
        Outcome::WrongCredential => (true, false, Some(ZkErrorReason::BindingMismatch)),
        Outcome::WrongFeed => (true, true, Some(ZkErrorReason::BindingMismatch)),
        Outcome::Expired => (true, true, Some(ZkErrorReason::PresentationExpired)),
    };
    assert_eq!(
        result.as_ref().err().map(|error| error.reason()),
        failure,
        "{expected:?}"
    );
    assert_eq!(claim_verifier.was_called(), proofs);
    assert_eq!(trace.verified.load(Ordering::Relaxed), proofs);
    assert_eq!(trace.looked_up.load(Ordering::Relaxed), lookup);
    if let Ok(verified) = result {
        assert_eq!(verified.proof_suite(), ZkProofSuite::PRODUCTION);
        assert_eq!(verified.bundle_kind(), presentation.kind);
        assert_eq!(verified.status_purpose(), STATUS_PURPOSE);
        let statement = verified.statement();
        assert_eq!(statement.issuer(), issuer);
        assert!(statement.persona().is_none());
        assert_eq!(
            statement.claim_name_hash(),
            hash(HashLane::Sha256, &[disclosed.name])?
        );
        assert!(statement.claim_value() == disclosed.prefix);
        assert_eq!(
            statement.credential_binding(),
            presentation.credential_binding
        );
        assert_eq!(
            statement.session_link_commitment(),
            presentation.session_binding
        );
        assert_eq!(statement.presentation_expiry_unix(), presentation.expiry);
    }
    Ok(())
}

struct StatusVerifier<'a> {
    claim_verifier: &'a CapturedWitnessVerifier<'a>,
    status: &'a SolvedStatus,
    issuer: ZkIssuerPublicKey,
    feed: &'a ZkIssuerStatusFeed,
    verified: AtomicBool,
    looked_up: AtomicBool,
}

impl ZkIssuerCredentialStatusVerifier for StatusVerifier<'_> {
    fn verify_issuer_credential_status(
        &self,
        proof: &ZkIssuerCredentialStatusProof,
    ) -> Result<(), ZkError> {
        assert!(self.claim_verifier.was_called());
        assert!(!self.verified.swap(true, Ordering::Relaxed));
        assert!(core::ptr::eq(proof, &self.status.proof));
        assert!(proof.public_inputs().as_bytes() == self.status.witness.raw.as_slice());
        Ok(())
    }
}

impl ZkIssuerStatusAuthority for StatusVerifier<'_> {
    fn current_feed_for_issuer(
        &self,
        issuer: &ZkIssuerPublicKey,
        pointer: &ZkIssuerStatusListPointer,
        clock: u64,
    ) -> Result<ZkIssuerStatusFeed, ZkError> {
        assert!(self.verified.load(Ordering::Relaxed));
        assert!(!self.looked_up.swap(true, Ordering::Relaxed));
        assert_eq!(*issuer, self.issuer);
        assert_eq!(clock, CLOCK);
        assert_eq!(pointer.list_id, self.feed.list_id);
        assert_eq!(pointer.url_hash, self.feed.url_hash);
        assert_eq!(pointer.purpose, self.feed.purpose);
        Ok(ZkIssuerStatusFeed { ..*self.feed })
    }
}
