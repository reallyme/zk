// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    fixture_error, hash,
    prepared::{algorithm, coordinates, key, opposite_key, sign, Program, PublicWitness},
    value, ClaimAcirError, DigestBytes, HashLane, Reason, LEAVES, MAX_VALUE,
};
use reallyme_zk_api::{
    artifacts::ZkArtifactManifestDigest,
    claim_bundle::{
        ZkClaimProofBundle, ZkClaimProofBundleKind as Kind, ZkClaimProofBundleStage as Stage,
        ZkClaimProofBundleStageProof,
    },
    errors::{ZkError, ZkErrorReason},
    keys::ZkIssuerPublicKey,
    proofs::{ZkProof, ZkProofSuite, ZkSessionBinding},
};
use reallyme_zk_backend_bb::BarretenbergPublicInputCodec;

#[path = "baseline/fixture.rs"]
mod fixture;
#[path = "baseline/observations.rs"]
mod observations;
#[path = "baseline/status_qualified.rs"]
mod status_qualified;
#[path = "baseline/verification.rs"]
mod verification;

use fixture::{Claim, Keys, Reference};

const BINDING: ZkSessionBinding = ZkSessionBinding {
    nonce_hash: [0x34; 32],
    audience_hash: [0x68; 32],
    transaction_data_hash: Some(TRANSACTION),
};
const TRANSACTION: DigestBytes = [0x9b; 32];
const REQUEST_WITHOUT_TRANSACTION_DATA: ZkSessionBinding = ZkSessionBinding {
    transaction_data_hash: None,
    ..BINDING
};
const EXPIRY: u64 = 0xf1e2_d3c4_b5a6_9788;
const FIRST_CLOCK: u64 = 1;
const FIRST_LIVE_EXPIRY: u64 = FIRST_CLOCK + 1;
const REFERENCE_STAGES: [Stage; 4] = [
    Stage::Session,
    Stage::CredentialEnvelope,
    Stage::CredentialRoot,
    Stage::Claim,
];
const SESSION_FIELDS: &[&str] = &[
    "challenge",
    "audience_hash",
    "transaction_data_hash",
    "expiry_unix",
    "session_binding",
];
const ENVELOPE_FIELDS: &[&str] = &[
    "pk_issuer_x",
    "pk_issuer_y",
    "challenge",
    "audience_hash",
    "transaction_data_hash",
    "expiry_unix",
    "envelope_binding",
];
const ROOT_FIELDS: &[&str] = &[
    "pk_issuer_x",
    "pk_issuer_y",
    "challenge",
    "audience_hash",
    "transaction_data_hash",
    "expiry_unix",
    "envelope_binding",
    "credential_binding",
];
const ISSUED_CLAIMS: [Claim<'static>; 2] = [
    Claim {
        name: b"reference.short",
        prefix: b"\x00",
        index: 0,
    },
    Claim {
        name: b"reference.full",
        prefix: &[0xe7; MAX_VALUE],
        index: LEAVES - 1,
    },
];

#[test]
#[ignore = "requires pinned Noir artifacts; run scripts/check-claim-acir.sh with baseline-paired"]
fn baseline_paired_acir_agrees_across_hash_lanes() -> Result<(), ClaimAcirError> {
    let keys = Keys {
        issuer: key(37)?,
        subject: key(41)?,
        persona: key(43)?,
    };
    let [x, y] = coordinates(&keys.issuer)?;
    let issuer = ZkIssuerPublicKey { x, y };
    for &kind in Kind::ALL {
        let sha = Programs::load(HashLane::Sha256, kind)?;
        let poseidon = Programs::load(HashLane::Poseidon2, kind)?;
        let capture = |programs: &Programs, claim: &Claim<'_>, expiry| {
            let reference = Reference::new(programs.lane, kind, &keys, claim, expiry, BINDING)?;
            programs.capture(&reference)
        };
        let [short, full] = &ISSUED_CLAIMS;
        let sha_short = capture(&sha, short, EXPIRY)?;
        let sha_full = capture(&sha, full, EXPIRY)?;
        let poseidon_short = capture(&poseidon, short, EXPIRY)?;
        let poseidon_full = capture(&poseidon, full, EXPIRY)?;
        if kind == Kind::CredentialSubjectClaimV1 {
            sha.check_subject_session_domains(&keys, short)?;
            poseidon.check_subject_session_domains(&keys, short)?;
        }
        for (left, right, claim) in [
            (&sha_short, &poseidon_short, short),
            (&sha_full, &poseidon_full, full),
        ] {
            left.compare(right, Variation::HashLane)?;
            let name = hash(HashLane::Sha256, &[claim.name])?;
            verification::check_statement(left, issuer, name, claim.prefix)?;
            verification::check_statement(right, issuer, name, claim.prefix)?;
        }
        sha_short.reject_substitutions(&poseidon_short, &sha_full);
        poseidon_short.reject_substitutions(&sha_short, &poseidon_full);

        let name = hash(HashLane::Sha256, &[short.name])?;
        let absent_sha = Reference::new(
            HashLane::Sha256,
            kind,
            &keys,
            short,
            EXPIRY,
            REQUEST_WITHOUT_TRANSACTION_DATA,
        )?;
        let absent_poseidon = Reference::new(
            HashLane::Poseidon2,
            kind,
            &keys,
            short,
            EXPIRY,
            REQUEST_WITHOUT_TRANSACTION_DATA,
        )?;
        assert_eq!(
            absent_sha.transaction_hash,
            absent_poseidon.transaction_hash
        );
        let without_sha = sha.capture(&absent_sha)?;
        let without_poseidon = poseidon.capture(&absent_poseidon)?;
        without_sha.compare(&without_poseidon, Variation::HashLane)?;
        for (provided, omitted) in [
            (&sha_short, &without_sha),
            (&poseidon_short, &without_poseidon),
        ] {
            provided.compare(omitted, Variation::TransactionData)?;
            observations::check_pair(provided, omitted, issuer, name, short.prefix)?;
            provided.reject_context_substitutions(omitted, "absent transaction data");
            omitted.reject_context_substitutions(provided, "supplied transaction data");
            verification::reject_request(omitted, BINDING, issuer)?;
            verification::reject_request(provided, omitted.request, issuer)?;
            for digest in [absent_sha.transaction_hash, [0; 32]] {
                verification::reject_request(
                    omitted,
                    ZkSessionBinding {
                        transaction_data_hash: Some(digest),
                        ..omitted.request
                    },
                    issuer,
                )?;
            }
        }
        for expiry in [0, FIRST_LIVE_EXPIRY, u64::MAX] {
            let left = capture(&sha, short, expiry)?;
            let right = capture(&poseidon, short, expiry)?;
            left.compare(&right, Variation::HashLane)?;
            for (boundary, original) in [(&left, &sha_short), (&right, &poseidon_short)] {
                verification::check_statement(boundary, issuer, name, short.prefix)?;
                original.reject_context_substitutions(boundary, "other expiry");
            }
        }
        let mut new_request = BINDING;
        new_request.nonce_hash[0] ^= 1;
        for (programs, original) in [(&sha, &sha_short), (&poseidon, &poseidon_short)] {
            let next = Reference::new(programs.lane, kind, &keys, short, EXPIRY, new_request)?;
            let fresh = programs.capture(&next)?;
            original.compare(&fresh, Variation::Challenge)?;
            observations::check_pair(original, &fresh, issuer, name, short.prefix)?;
            original.reject_context_substitutions(&fresh, "fresh challenge");
        }
        if kind == Kind::PrivatePersonaClaimV1 {
            let alternate = Keys {
                issuer: keys.issuer.clone(),
                subject: keys.subject.clone(),
                persona: key(47)?,
            };
            let same_x = Keys {
                issuer: keys.issuer.clone(),
                subject: keys.subject.clone(),
                persona: opposite_key(&keys.subject)?,
            };
            for (programs, original) in [(&sha, &sha_short), (&poseidon, &poseidon_short)] {
                let next = Reference::new(programs.lane, kind, &alternate, short, EXPIRY, BINDING)?;
                let other_persona = programs.capture(&next)?;
                original.compare(&other_persona, Variation::Persona)?;
                observations::check_pair(original, &other_persona, issuer, name, short.prefix)?;
                let alias = Reference::new(programs.lane, kind, &same_x, short, EXPIRY, BINDING)?;
                programs.stage(Stage::Claim)?.reject(
                    &alias.expected(kind, Stage::Claim)?,
                    "valid link to a persona with the subject x coordinate",
                )?;
            }
        }
    }
    Ok(())
}

struct Programs {
    kind: Kind,
    lane: HashLane,
    programs: Vec<Program>,
}

impl Programs {
    fn load(lane: HashLane, kind: Kind) -> Result<Self, ClaimAcirError> {
        assert_eq!(Stage::ALL, &REFERENCE_STAGES);
        let programs = Stage::ALL
            .iter()
            .map(|&stage| {
                let fields = match stage {
                    Stage::Session => SESSION_FIELDS,
                    Stage::CredentialEnvelope => ENVELOPE_FIELDS,
                    Stage::CredentialRoot => ROOT_FIELDS,
                    Stage::Claim => &super::PUBLIC_INPUTS,
                    _ => return Err(fixture_error()),
                };
                let source = format!("families/{}/{}", kind.as_str(), stage.as_str());
                let compiled = format!("target/{}.json", kind.nargo_package_name(stage));
                Program::load_compiled(lane, stage.source_stage(), &source, &compiled, fields)
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            kind,
            lane,
            programs,
        })
    }

    fn capture(&self, reference: &Reference) -> Result<Presentation, ClaimAcirError> {
        let stages = Stage::ALL
            .iter()
            .zip(&self.programs)
            .map(|(&stage, program)| {
                let expected = reference.expected(self.kind, stage)?;
                let witness = reference.solve(program, self.kind, stage)?;
                program.capture(witness, &expected, u64::from(reference.index))
            })
            .collect::<Result<_, _>>()?;
        Ok(Presentation {
            kind: self.kind,
            lane: self.lane,
            stages,
            expiry: reference.expiry,
            request: reference.request,
            session_binding: reference.session_binding,
            credential_binding: reference.credential_binding,
        })
    }

    fn stage(&self, stage: Stage) -> Result<&Program, ClaimAcirError> {
        Stage::ALL
            .iter()
            .zip(&self.programs)
            .find_map(|(candidate, program)| (*candidate == stage).then_some(program))
            .ok_or_else(fixture_error)
    }

    fn check_subject_session_domains(
        &self,
        keys: &Keys,
        claim: &Claim<'_>,
    ) -> Result<(), ClaimAcirError> {
        let session = self.stage(Stage::Session)?;
        let reference = Reference::new(self.lane, self.kind, keys, claim, EXPIRY, BINDING)?;
        let expected = reference.expected(self.kind, Stage::Session)?;
        let [x, y] = coordinates(&keys.subject)?;
        let expiry = EXPIRY.to_be_bytes();
        let nonce = &BINDING.nonce_hash;
        let audience = &BINDING.audience_hash;

        // Use the subject's own signing key for both persona domains. Keep
        // the genuine binding in the signature case and vice versa.
        for (signature_domain, binding_domain) in [(b"PERS1", b"PSESB1"), (b"PERS2", b"PSESB2")] {
            let digest = hash(
                self.lane,
                &[signature_domain, nonce, audience, &TRANSACTION, &expiry],
            )?;
            let signature = sign(&keys.subject, &digest)?;
            let mut signature_case = expected.clone();
            *signature_case
                .get_mut("subject_sig")
                .ok_or_else(fixture_error)? = value(signature.as_slice())?;
            session.reject(
                &signature_case,
                "persona authorization in a credential-subject session",
            )?;

            let binding = hash(
                self.lane,
                &[
                    binding_domain,
                    &x,
                    &y,
                    nonce,
                    audience,
                    &TRANSACTION,
                    &expiry,
                ],
            )?;
            let mut binding_case = expected.clone();
            *binding_case
                .get_mut("session_binding")
                .ok_or_else(fixture_error)? = value(binding)?;
            session.reject(
                &binding_case,
                "persona commitment in a credential-subject session",
            )?;
        }
        Ok(())
    }
}

struct Presentation {
    kind: Kind,
    lane: HashLane,
    stages: Vec<PublicWitness>,
    expiry: u64,
    request: ZkSessionBinding,
    session_binding: DigestBytes,
    credential_binding: DigestBytes,
}

impl Presentation {
    fn compare(&self, other: &Self, variation: Variation) -> Result<(), ClaimAcirError> {
        for ((&stage, left), right) in Stage::ALL.iter().zip(&self.stages).zip(&other.stages) {
            let commitments: &[&str] = match (variation, stage) {
                (_, Stage::Session) | (Variation::Persona, Stage::Claim) => &["session_binding"],
                (Variation::Persona, Stage::CredentialEnvelope | Stage::CredentialRoot) => &[],
                (_, Stage::CredentialEnvelope) => &["envelope_binding"],
                (_, Stage::CredentialRoot) => &["envelope_binding", "credential_binding"],
                (_, Stage::Claim) => &["session_binding", "credential_binding"],
                _ => return Err(fixture_error()),
            };
            let mut left = left.inputs.clone();
            let mut right = right.inputs.clone();
            let request_field = match variation {
                Variation::Challenge => Some("challenge"),
                Variation::TransactionData => Some("transaction_data_hash"),
                Variation::HashLane | Variation::Persona => None,
            };
            for name in commitments.iter().copied().chain(request_field) {
                let a = left.remove(name).ok_or_else(fixture_error)?;
                let b = right.remove(name).ok_or_else(fixture_error)?;
                assert!(
                    a != b,
                    "{stage:?} {name} is distinct in this paired fixture"
                );
            }
            assert!(
                left == right,
                "public inputs outside the expected changes for {stage:?}"
            );
        }
        Ok(())
    }

    fn bundle(
        &self,
        binding: ZkSessionBinding,
        replace: Option<(Stage, &Self)>,
    ) -> Result<ZkClaimProofBundle, ZkError> {
        let stages = Stage::ALL
            .iter()
            .map(|&stage| match replace {
                Some((replaced, other)) if stage == replaced => other.stage_proof(stage),
                _ => self.stage_proof(stage),
            })
            .collect::<Result<_, _>>()?;
        ZkClaimProofBundle::try_from_stage_proofs(self.kind, binding, stages)
    }

    fn stage_proof(&self, stage: Stage) -> Result<ZkClaimProofBundleStageProof, ZkError> {
        let circuit = self.kind.source_ref(algorithm(self.lane), stage);
        let witness = self
            .stages
            .get(usize::from(stage.index()))
            .ok_or(ZkError::new(ZkErrorReason::MissingStage))?;
        let inputs = BarretenbergPublicInputCodec::decode(circuit, &witness.raw)?;
        // The constructor exercises the production decoder and joins. The
        // solved ACIR witnesses supply the public fields, and this separate
        // structural check makes no cryptographic verification claim.
        let proof = ZkProof::try_from_exact_parts(
            self.kind.circuit_id(),
            circuit,
            ZkProofSuite::PRODUCTION,
            ZkArtifactManifestDigest::from_bytes([1; 32]),
            vec![1],
            inputs,
        )?;
        ZkClaimProofBundleStageProof::try_from_parts(self.kind, stage, proof)
    }

    fn reject_substitutions(&self, other_lane: &Self, other_credential: &Self) {
        for &stage in Stage::ALL {
            assert_eq!(
                self.bundle(BINDING, Some((stage, other_lane)))
                    .err()
                    .map(|error| error.reason()),
                Some(ZkErrorReason::ArtifactMismatch),
                "foreign lane in {stage:?}"
            );
        }
        for stage in [Stage::CredentialRoot, Stage::Claim] {
            assert_eq!(
                self.bundle(BINDING, Some((stage, other_credential)))
                    .err()
                    .map(|error| error.reason()),
                Some(ZkErrorReason::BindingMismatch),
                "foreign credential in {stage:?}"
            );
        }
        let mut other_request = BINDING;
        other_request.nonce_hash[0] ^= 1;
        assert_eq!(
            self.bundle(other_request, None)
                .err()
                .map(|error| error.reason()),
            Some(ZkErrorReason::BindingMismatch)
        );
    }

    fn reject_context_substitutions(&self, other: &Self, reason: &str) {
        // Each alternate stage has its own solved witness for the same
        // issued credential with a different request context or expiry.
        for &stage in Stage::ALL {
            assert_eq!(
                self.bundle(self.request, Some((stage, other)))
                    .err()
                    .map(|error| error.reason()),
                Some(ZkErrorReason::BindingMismatch),
                "{reason} in {stage:?}"
            );
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Variation {
    HashLane,
    Challenge,
    Persona,
    TransactionData,
}

fn api_error(error: ZkError) -> ClaimAcirError {
    ClaimAcirError(Reason::BaselineReferenceRejected(error.reason()))
}
