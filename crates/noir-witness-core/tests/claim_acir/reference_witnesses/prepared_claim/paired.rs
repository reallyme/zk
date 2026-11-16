// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicUsize, Ordering},
};

use noirc_abi::input_parser::InputValue;
use reallyme_zk_api::{
    artifacts::ZkArtifactSetIdentity,
    errors::{ZkError, ZkErrorReason},
    issuer_status::{ZkIssuerStatusAuthority, ZkIssuerStatusFeed, ZkIssuerStatusListPointer},
    keys::ZkIssuerPublicKey,
    persona_evidence::{
        verify_persona_credential_evidence_with, ZkPersonaCredentialEvidenceHolderPublicKey,
        ZkPersonaCredentialEvidenceMode as Mode, ZkPersonaCredentialEvidenceRawPublicInputs,
        ZkPersonaCredentialEvidenceSourceStage as Stage,
        ZkPersonaCredentialEvidenceStageProof as Proof, ZkPersonaCredentialEvidenceStageVerifier,
        ZkPersonaCredentialEvidenceValidityWindow, ZkPersonaCredentialEvidenceVerifyRequest,
        ZkVerifiedPersonaCredentialEvidence,
    },
    proofs::{ZkProofBytes, ZkProofSuite},
};

use super::super::{
    prepared::{algorithm, coordinates, Binding, PublicWitness},
    prepared_status::{capture_for_credential, StatusWitnesses},
    SHA256_TRANSITION,
};
use super::{
    fixture::CLAIM_NAME, generate_claim, key, Authorization, ClaimAcirError, ClaimStatement,
    DigestBytes, HashLane, IssuerSubject, Opening, Program, Reason, NONCE, PUBLIC_INPUTS, WINDOW,
};

#[path = "issuer_edges.rs"]
mod issuer_edges;
#[path = "live_authentication.rs"]
mod live_authentication;

const REQUEST_TIME: u64 = WINDOW[0];
const CLAIM_LENGTH: usize = SHA256_TRANSITION + 1;
const CLAIM_INDEX: usize = 42;
const STAGE_COUNT: usize = 5;
const SELECTED_CLAIM: usize = 3;
const STATUS: usize = STAGE_COUNT - 1;
const FIXTURE_ARTIFACT: ZkArtifactSetIdentity = ZkArtifactSetIdentity::from_bytes([1; 32]);

#[test]
#[ignore = "requires pinned Noir artifacts; run scripts/check-claim-acir.sh with prepared"]
fn prepared_evidence_acir_relates_complete_presentations_across_hash_lanes(
) -> Result<(), ClaimAcirError> {
    let keys = IssuerSubject::new()?;
    let [x, y] = coordinates(keys.issuer())?;
    let issuer = ZkIssuerPublicKey { x, y };
    let persona = key(17)?;
    let one_time_holder = key(23)?;
    for (mode, authorization, holder) in [
        (
            Mode::PublicPersonaV1,
            Authorization::Public { persona: &persona },
            &persona,
        ),
        (
            Mode::PrivatePersonaOneTimeV1,
            Authorization::Private {
                persona: &persona,
                holder: &one_time_holder,
            },
            &one_time_holder,
        ),
    ] {
        let [x, y] = coordinates(holder)?;
        let expected_holder = ZkPersonaCredentialEvidenceHolderPublicKey { x, y };
        let sha = Presentation::capture(HashLane::Sha256, mode, &keys, authorization, NONCE)?;
        let poseidon =
            Presentation::capture(HashLane::Poseidon2, mode, &keys, authorization, NONCE)?;
        sha.compare_lanes(&poseidon)?;
        let mut other_nonce = NONCE;
        other_nonce[0] ^= 1;
        for (original, foreign) in [(&sha, &poseidon), (&poseidon, &sha)] {
            let other =
                Presentation::capture(original.lane, mode, &keys, authorization, other_nonce)?;
            original.check(issuer, expected_holder, foreign, &other)?;
            live_authentication::check(original, &other, issuer, holder, expected_holder)?;
            if mode == Mode::PrivatePersonaOneTimeV1 {
                let public = Presentation::capture(
                    original.lane,
                    Mode::PublicPersonaV1,
                    &keys,
                    Authorization::Public { persona: holder },
                    NONCE,
                )?;
                original.check_other_mode(&public, issuer)?;
                public.check_other_mode(original, issuer)?;
            }
        }
    }
    Ok(())
}

struct Presentation {
    mode: Mode,
    lane: HashLane,
    witnesses: [PublicWitness; STAGE_COUNT],
    other_snapshot: PublicWitness,
    feed: ZkIssuerStatusFeed,
}

impl Presentation {
    fn capture(
        lane: HashLane,
        mode: Mode,
        keys: &IssuerSubject,
        authorization: Authorization<'_>,
        nonce: DigestBytes,
    ) -> Result<Self, ClaimAcirError> {
        let opening = Opening::new(lane, CLAIM_LENGTH, CLAIM_INDEX)?;
        let statement = ClaimStatement::new(lane, keys, authorization, &opening, nonce, WINDOW)?;
        statement.compare_wallet(lane)?;
        let (public, private) = statement.parts();
        let context = Binding {
            issuer: &[public.issuer_x, public.issuer_y],
            envelope: &private.envelope_hash,
            root: &private.claims_root,
            subject: &[private.subject_x, private.subject_y],
            holder: &[public.holder_x, public.holder_y],
            nonce: &nonce,
            window: WINDOW,
        };
        let (envelope, root) = issuer_edges::capture(lane, keys.issuer(), &context, &statement)?;
        let StatusWitnesses {
            validity,
            current,
            other_snapshot,
            feed,
        } = capture_for_credential(lane, keys.issuer(), &context)?;
        let (stage, name) = match mode {
            Mode::PublicPersonaV1 => (Stage::PublicClaim, "public_claim"),
            Mode::PrivatePersonaOneTimeV1 => (Stage::PrivateClaim, "private_claim"),
        };
        let program = Program::load(lane, stage, name, &PUBLIC_INPUTS)?;
        let index = statement.index();
        let expected = statement.table()?;
        let claim = program.capture(
            generate_claim(program.json()?, &statement.into_inputs()),
            &expected,
            index,
        )?;
        Ok(Self {
            mode,
            lane,
            witnesses: [envelope, root, validity, claim, current],
            other_snapshot,
            feed,
        })
    }

    fn compare_lanes(&self, other: &Self) -> Result<(), ClaimAcirError> {
        let mismatch = ClaimAcirError(Reason::PreparedReferencePublicProjectionMismatch);
        assert!(self.feed == other.feed);
        for ((stage, a), b) in self
            .stages()
            .into_iter()
            .zip(&self.witnesses)
            .zip(&other.witnesses)
        {
            let mut left = a.inputs.clone();
            let mut right = b.inputs.clone();
            let remove_binding = |fields: &mut BTreeMap<String, InputValue>| {
                match stage {
                    Stage::SignedValidity | Stage::CurrentState => match fields.get_mut("slot") {
                        Some(InputValue::Struct(slot)) => slot.remove("credential_binding"),
                        _ => None,
                    },
                    _ => fields.remove("credential_binding"),
                }
                .ok_or(mismatch)
            };
            assert!(
                remove_binding(&mut left)? != remove_binding(&mut right)?,
                "{stage:?} fixture binding differs across lanes"
            );
            assert!(left == right, "{stage:?} lane-independent ABI fields");
        }
        Ok(())
    }

    fn stages(&self) -> [Stage; STAGE_COUNT] {
        let claim = match self.mode {
            Mode::PublicPersonaV1 => Stage::PublicClaim,
            Mode::PrivatePersonaOneTimeV1 => Stage::PrivateClaim,
        };
        [
            Stage::IssuerEnvelope,
            Stage::ClaimRoot,
            Stage::SignedValidity,
            claim,
            Stage::CurrentState,
        ]
    }

    fn proofs(&self) -> Result<[Proof; STAGE_COUNT], ZkError> {
        let [issuer_stage, root_stage, validity_stage, claim_stage, status_stage] = self.stages();
        let [issuer, root, validity, claim, status] = &self.witnesses;
        Ok([
            self.proof(issuer_stage, issuer)?,
            self.proof(root_stage, root)?,
            self.proof(validity_stage, validity)?,
            self.proof(claim_stage, claim)?,
            self.proof(status_stage, status)?,
        ])
    }

    fn proof(&self, stage: Stage, witness: &PublicWitness) -> Result<Proof, ZkError> {
        let raw = ZkPersonaCredentialEvidenceRawPublicInputs::try_copy_from_slice(
            stage.source_ref(algorithm(self.lane)),
            &witness.raw,
        )?;
        // Raw fields are the output of a checked ACIR witness. The verifier
        // injection below models cryptographic success for that exact owner.
        Proof::try_from_parts(
            self.mode,
            ZkProofSuite::PRODUCTION,
            FIXTURE_ARTIFACT,
            ZkProofBytes::try_copy_from_slice(&[1])?,
            raw,
        )
    }

    fn check(
        &self,
        issuer: ZkIssuerPublicKey,
        holder: ZkPersonaCredentialEvidenceHolderPublicKey,
        foreign: &Self,
        other_token: &Self,
    ) -> Result<(), ClaimAcirError> {
        let original = self.proofs().map_err(api_error)?;
        let foreign = foreign.proofs().map_err(api_error)?;
        let other_token = other_token.proofs().map_err(api_error)?;
        let other_snapshot = self
            .proof(Stage::CurrentState, &self.other_snapshot)
            .map_err(api_error)?;
        let authority = ExpectedStatus {
            issuer,
            feed: &self.feed,
        };
        let correct = original.each_ref();
        let expected_value: Vec<_> = (1..=u8::MAX).take(CLAIM_LENGTH).collect();
        let verify = |proofs, time| self.verify(proofs, &authority, &expected_value, time);
        let result = verify(correct, REQUEST_TIME).map_err(api_error)?;
        assert!(result.holder_key() == holder);
        assert_eq!(result.mode(), self.mode);
        assert_eq!(result.credential_hash_algorithm(), algorithm(self.lane));
        assert_eq!(result.proof_suite(), ZkProofSuite::PRODUCTION);
        assert_eq!(
            result.proof_window(),
            ZkPersonaCredentialEvidenceValidityWindow::try_new(WINDOW[0], WINDOW[1])
                .map_err(|_| ClaimAcirError(Reason::PreparedReferenceInputsMismatch))?
        );

        for (index, stage) in self.stages().into_iter().enumerate() {
            let mut mixed = correct;
            mixed[index] = &foreign[index];
            assert_eq!(
                rejection(verify(mixed, REQUEST_TIME)),
                Some(ZkErrorReason::StageMismatch),
                "foreign lane in {stage:?}"
            );
            mixed[index] = &other_token[index];
            assert_eq!(
                rejection(verify(mixed, REQUEST_TIME)),
                Some(ZkErrorReason::BindingMismatch),
                "foreign token in {stage:?}"
            );
        }
        let mut mixed = correct;
        mixed[STATUS] = &other_snapshot;
        assert_eq!(
            rejection(verify(mixed, REQUEST_TIME)),
            Some(ZkErrorReason::BindingMismatch)
        );
        assert_eq!(
            rejection(verify(correct, WINDOW[1])),
            Some(ZkErrorReason::BindingMismatch)
        );
        Ok(())
    }

    fn check_other_mode(
        &self,
        other: &Self,
        issuer: ZkIssuerPublicKey,
    ) -> Result<(), ClaimAcirError> {
        assert_ne!(self.mode, other.mode);
        assert!(self.feed == other.feed);
        for (left, right) in self.witnesses.iter().zip(&other.witnesses) {
            assert!(left.raw.as_slice() == right.raw.as_slice());
        }
        let original = self.proofs().map_err(api_error)?;
        let other = other.proofs().map_err(api_error)?;
        let authority = ExpectedStatus {
            issuer,
            feed: &self.feed,
        };
        let value: Vec<_> = (1..=u8::MAX).take(CLAIM_LENGTH).collect();
        let verify = |proofs| self.verify(proofs, &authority, &value, REQUEST_TIME);
        let correct = original.each_ref();
        assert_eq!(verify(correct).map_err(api_error)?.mode(), self.mode);
        for (index, stage) in self.stages().into_iter().enumerate() {
            let mut mixed = correct;
            mixed[index] = &other[index];
            assert_eq!(
                rejection(verify(mixed)),
                Some(ZkErrorReason::StageMismatch),
                "foreign proof mode in {stage:?}"
            );
        }

        // Changing only the declared mode cannot change the source circuit
        // that proves the otherwise identical public claim.
        let foreign_claim = &other[SELECTED_CLAIM];
        let foreign_inputs = foreign_claim.public_inputs();
        let raw = ZkPersonaCredentialEvidenceRawPublicInputs::try_copy_from_slice(
            foreign_inputs.circuit_ref(),
            foreign_inputs.as_bytes(),
        )
        .map_err(api_error)?;
        let relabeled = Proof::try_from_parts(
            self.mode,
            foreign_claim.proof_suite(),
            foreign_claim.artifact_set_identity_sha256(),
            ZkProofBytes::try_copy_from_slice(foreign_claim.proof_bytes().as_bytes())
                .map_err(api_error)?,
            raw,
        );
        assert_eq!(
            relabeled.err().map(|error| error.reason()),
            Some(ZkErrorReason::StageMismatch)
        );
        Ok(())
    }

    fn verify(
        &self,
        proofs: [&Proof; STAGE_COUNT],
        authority: &ExpectedStatus<'_>,
        claim_value: &[u8],
        request_time: u64,
    ) -> Result<ZkVerifiedPersonaCredentialEvidence, ZkError> {
        let [issuer, root, validity, claim, status] = proofs;
        let trusted_issuers = [authority.issuer];
        let request = ZkPersonaCredentialEvidenceVerifyRequest::try_new(
            self.mode,
            algorithm(self.lane),
            ZkProofSuite::PRODUCTION,
            issuer,
            root,
            validity,
            claim,
            status,
            &trusted_issuers,
            authority,
            &CLAIM_NAME,
            claim_value,
            request_time,
        )?;
        let backend = CompiledStages {
            proofs,
            count: AtomicUsize::new(0),
        };
        let result = verify_persona_credential_evidence_with(&backend, request);
        assert_eq!(backend.count.load(Ordering::Relaxed), STAGE_COUNT);
        result
    }
}

struct CompiledStages<'a> {
    proofs: [&'a Proof; STAGE_COUNT],
    count: AtomicUsize,
}

impl ZkPersonaCredentialEvidenceStageVerifier for CompiledStages<'_> {
    fn verify_persona_credential_evidence_stage_proof(&self, proof: &Proof) -> Result<(), ZkError> {
        let index = self.count.fetch_add(1, Ordering::Relaxed);
        if self
            .proofs
            .get(index)
            .is_some_and(|owner| std::ptr::eq(*owner, proof))
        {
            Ok(())
        } else {
            Err(ZkError::new(ZkErrorReason::InvalidProof))
        }
    }
}

struct ExpectedStatus<'a> {
    issuer: ZkIssuerPublicKey,
    feed: &'a ZkIssuerStatusFeed,
}

impl ZkIssuerStatusAuthority for ExpectedStatus<'_> {
    fn current_feed_for_issuer(
        &self,
        issuer: &ZkIssuerPublicKey,
        pointer: &ZkIssuerStatusListPointer,
        _time: u64,
    ) -> Result<ZkIssuerStatusFeed, ZkError> {
        let feed = self.feed;
        if *issuer != self.issuer
            || pointer.list_id != feed.list_id
            || pointer.url_hash != feed.url_hash
            || pointer.purpose != feed.purpose
        {
            return Err(ZkError::new(ZkErrorReason::BindingMismatch));
        }
        Ok(ZkIssuerStatusFeed {
            root: feed.root,
            length: feed.length,
            list_id: feed.list_id,
            url_hash: feed.url_hash,
            purpose: feed.purpose,
        })
    }
}

fn rejection(
    result: Result<ZkVerifiedPersonaCredentialEvidence, ZkError>,
) -> Option<ZkErrorReason> {
    result.err().map(|error| error.reason())
}

fn api_error(error: ZkError) -> ClaimAcirError {
    ClaimAcirError(Reason::PreparedPresentationRejected(error.reason()))
}
