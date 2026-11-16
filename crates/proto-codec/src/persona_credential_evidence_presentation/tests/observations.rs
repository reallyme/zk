// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::sync::atomic::{AtomicUsize, Ordering};
use std::{collections::BTreeSet, sync::Mutex};

use buffa::Message;
use reallyme_zk_api::{
    circuits::ZkCredentialHashAlgorithm as Lane,
    errors::{ZkError, ZkErrorReason},
    issuer_status::{ZkIssuerStatusAuthority, ZkIssuerStatusFeed, ZkIssuerStatusListPointer},
    keys::ZkIssuerPublicKey,
    persona_evidence::{
        ZkPersonaCredentialEvidenceMode as Mode, ZkPersonaCredentialEvidenceStageJoin,
        ZkPersonaCredentialEvidenceSubjectPublicKey,
    },
    proofs::ZkProofSuite,
};

use super::{
    fixture_status_feed, persona_credential_evidence_stage_proof_from_proto,
    verify_persona_credential_evidence_presentation_with, CountingVerifier, DistinctNonces,
    Fixture, IssuanceRecord,
};

const LANES: [Lane; 2] = [Lane::Sha256, Lane::Poseidon2];

#[test]
fn private_observers_see_the_shared_feed_and_can_match_shared_issuance_records(
) -> Result<(), ZkError> {
    let original = IssuanceRecord::ORIGINAL;
    let other = IssuanceRecord {
        envelope_hash: [21; 32],
        claims_root: [22; 32],
        subject_key: ZkPersonaCredentialEvidenceSubjectPublicKey {
            x: [23; 32],
            y: [24; 32],
        },
    };
    for lane in LANES {
        let mode = Mode::PrivatePersonaOneTimeV1;
        let mut first_fixture =
            Fixture::new_for_credential(mode, 7, lane, &original, fixture_status_feed());
        let mut second_fixture =
            Fixture::new_for_credential(mode, 8, lane, &original, fixture_status_feed());
        let mut other_fixture =
            Fixture::new_for_credential(mode, 8, lane, &other, fixture_status_feed());
        first_fixture.sign_fresh_request([50; 32]);
        second_fixture.sign_fresh_request([51; 32]);
        other_fixture.sign_fresh_request([51; 32]);

        let replay = DistinctNonces(Mutex::new(BTreeSet::new()));
        let first = observe(&first_fixture, &replay)?;
        let second = observe(&second_fixture, &replay)?;
        // The second request in the other world uses the same visible token
        // context. The independently issued credential changes the binding.
        let alternate = observe(&other_fixture, &DistinctNonces(Mutex::new(BTreeSet::new())))?;
        assert!(first.join.holder_key != second.join.holder_key);
        assert_ne!(first.join.token_nonce, second.join.token_nonce);
        assert_ne!(
            first.join.credential_binding,
            second.join.credential_binding
        );
        assert!(first.lookup == second.lookup && second.lookup == alternate.lookup);
        assert!(first.feed == second.feed && second.feed == alternate.feed);
        assert!(second.join.holder_key == alternate.join.holder_key);
        assert_eq!(second.join.token_nonce, alternate.join.token_nonce);
        assert!(second.join.proof_window == alternate.join.proof_window);
        assert_ne!(
            second.join.credential_binding,
            alternate.join.credential_binding
        );

        assert!(matches_record(&original, &first.join)? && !matches_record(&other, &first.join)?);
        assert!(matches_record(&original, &second.join)? && !matches_record(&other, &second.join)?);
        assert!(
            matches_record(&other, &alternate.join)?
                && !matches_record(&original, &alternate.join)?
        );

        let mut individual_feed = fixture_status_feed();
        individual_feed.list_id = [29; 32];
        let mut individual = Fixture::new_for_credential(mode, 8, lane, &other, individual_feed);
        individual.sign_fresh_request([51; 32]);
        let individual = observe(&individual, &DistinctNonces(Mutex::new(BTreeSet::new())))?;
        assert_eq!(
            alternate.join.credential_binding,
            individual.join.credential_binding
        );
        assert_ne!(
            alternate.lookup.pointer.list_id,
            individual.lookup.pointer.list_id
        );
        assert_eq!(individual.lookup.pointer.list_id, individual.feed.list_id);
    }
    Ok(())
}

#[test]
fn public_observers_see_the_same_holder_key_across_fresh_requests() -> Result<(), ZkError> {
    for lane in LANES {
        let mut fixture = Fixture::new_for_token_and_lane(Mode::PublicPersonaV1, 7, lane);
        let replay = DistinctNonces(Mutex::new(BTreeSet::new()));
        fixture.sign_fresh_request([60; 32]);
        let first = observe(&fixture, &replay)?;
        fixture.sign_fresh_request([61; 32]);
        let second = observe(&fixture, &replay)?;
        assert!(first.join.holder_key == second.join.holder_key);
        assert_eq!(first.join.token_nonce, second.join.token_nonce);
        assert_eq!(
            first.join.credential_binding,
            second.join.credential_binding
        );
        assert!(first.lookup == second.lookup);
    }
    Ok(())
}

fn matches_record(
    record: &IssuanceRecord,
    join: &ZkPersonaCredentialEvidenceStageJoin,
) -> Result<bool, ZkError> {
    let binding = record.binding_for_token(
        join.credential_hash_algorithm,
        join.issuer_key,
        join.holder_key,
        join.token_nonce,
        join.proof_window,
    )?;
    Ok(binding == join.credential_binding)
}

struct Observation {
    join: ZkPersonaCredentialEvidenceStageJoin,
    feed: ZkIssuerStatusFeed,
    lookup: StatusLookup,
}

fn observe(fixture: &Fixture, replay: &DistinctNonces) -> Result<Observation, ZkError> {
    let authority = ObservedAuthority {
        fixture,
        lookup: Mutex::new(None),
    };
    let verifier = CountingVerifier {
        calls: AtomicUsize::new(0),
        reject: false,
    };
    let accepted = verify_persona_credential_evidence_presentation_with(
        &verifier,
        replay,
        &fixture.presentation.encode_to_vec(),
        &fixture.request,
        super::ZkPersonaCredentialEvidencePresentationPolicy {
            status_authority: &authority,
            ..fixture.policy()
        },
    )
    .expect("the production presentation boundary accepts the fixture");
    assert_eq!(verifier.calls.load(Ordering::Relaxed), 5);
    let selected = persona_credential_evidence_stage_proof_from_proto(
        fixture
            .presentation
            .selected_claim
            .as_option()
            .expect("selected claim is present")
            .clone(),
    )?;
    let current = persona_credential_evidence_stage_proof_from_proto(
        fixture
            .presentation
            .current_state
            .as_option()
            .expect("current state is present")
            .clone(),
    )?;
    let exported = accepted.evidence();
    assert_eq!(exported.proof_suite(), ZkProofSuite::PRODUCTION);
    let join = selected.public_inputs().join(exported.proof_suite())?;
    let feed = current.public_inputs().status_feed()?;
    assert!(exported.holder_key() == join.holder_key);
    assert!(exported.proof_window() == join.proof_window);
    assert_eq!(exported.mode(), fixture.mode);
    assert_eq!(exported.credential_hash_algorithm(), fixture.lane);
    let lookup = authority
        .lookup
        .into_inner()
        .expect("test mutex is available")
        .expect("status was looked up");
    assert!(lookup.issuer == join.issuer_key);
    assert!(lookup.pointer == current.public_inputs().status_list_pointer()?);
    assert_eq!(lookup.time, fixture.policy().now_unix);
    Ok(Observation { join, feed, lookup })
}

#[derive(PartialEq, Eq)]
struct StatusLookup {
    issuer: ZkIssuerPublicKey,
    pointer: ZkIssuerStatusListPointer,
    time: u64,
}

struct ObservedAuthority<'a> {
    fixture: &'a Fixture,
    lookup: Mutex<Option<StatusLookup>>,
}

impl ZkIssuerStatusAuthority for ObservedAuthority<'_> {
    fn current_feed_for_issuer(
        &self,
        issuer: &ZkIssuerPublicKey,
        pointer: &ZkIssuerStatusListPointer,
        time: u64,
    ) -> Result<ZkIssuerStatusFeed, ZkError> {
        let failure = ZkError::new(ZkErrorReason::BackendFailure);
        let mut slot = self.lookup.lock().map_err(|_| failure)?;
        if slot.is_some() {
            return Err(failure);
        }
        *slot = Some(StatusLookup {
            issuer: *issuer,
            pointer: ZkIssuerStatusListPointer {
                list_id: pointer.list_id,
                url_hash: pointer.url_hash,
                purpose: pointer.purpose,
            },
            time,
        });
        self.fixture.current_feed_for_issuer(issuer, pointer, time)
    }
}
