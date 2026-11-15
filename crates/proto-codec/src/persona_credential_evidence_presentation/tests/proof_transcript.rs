// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{DecodeOptions, Message};
use reallyme_zk_api::proofs::MAX_PROOF_BYTES;
use reallyme_zk_artifacts::Digest32;
use zeroize::Zeroizing;

use super::{
    pb,
    request_transcript::{append_field, digest},
    verify_persona_credential_evidence_presentation_with, AtomicBool, AtomicUsize,
    CountingVerifier, Fixture, FixtureSigner, OnceNonce, Ordering, OriginalStages,
    ZkCredentialHashAlgorithm as Lane, ZkPersonaCredentialEvidenceHolderSigner,
    ZkPersonaCredentialEvidenceMode as Mode, ZkPersonaCredentialEvidencePresentationAuth,
    ZkPersonaCredentialEvidencePresentationError as Error,
    ZkPersonaCredentialEvidencePresentationReason as Reason,
};

const FIRST_STAGE: u8 = 4;
const CREDENTIAL_COUNT: usize = 4;
const STAGE_COUNT: usize = 5;
type Payloads = [Zeroizing<Vec<u8>>; STAGE_COUNT];

#[test]
fn independently_signed_outer_envelopes_reach_both_consumers_exactly() {
    for mode in [Mode::PublicPersonaV1, Mode::PrivatePersonaOneTimeV1] {
        for lane in [Lane::Sha256, Lane::Poseidon2] {
            let mut fixture = Fixture::new_for_token_and_lane(mode, 7, lane);
            if lane == Lane::Poseidon2 && mode == Mode::PrivatePersonaOneTimeV1 {
                // Exercise the complete five-envelope cap with typed mock
                // proofs. Authentic holder signatures still bind the bytes.
                let wire = &mut fixture.presentation;
                for (index, field) in [
                    &mut wire.issuer_envelope,
                    &mut wire.claim_root,
                    &mut wire.signed_validity,
                    &mut wire.selected_claim,
                    &mut wire.current_state,
                ]
                .into_iter()
                .enumerate()
                {
                    field.as_option_mut().expect("fixture stage").proof =
                        vec![u8::try_from(index + 17).expect("fixture byte"); MAX_PROOF_BYTES];
                }
            }
            check_signed_envelopes(&fixture, mode, lane);
        }
    }
}

fn check_signed_envelopes(fixture: &Fixture, mode: Mode, lane: Lane) {
    let template = &fixture.presentation;
    let verifier = OriginalStages::from_wire(template);
    let packages = verifier.packages;
    let payloads = packages.map(|package| Zeroizing::new(package.encode_to_vec()));
    let mut credential = Zeroizing::new(Vec::new());
    for (field, package) in (1..=4).zip(&payloads[..CREDENTIAL_COUNT]) {
        append_field(&mut credential, field, package);
    }
    let request = fixture.request.encode().expect("canonical fixture request");
    let auth = ZkPersonaCredentialEvidencePresentationAuth {
        mode,
        evidence_proof_set_sha256: *Digest32::sha256(&credential).as_bytes(),
        current_state_sha256: *Digest32::sha256(&payloads[CREDENTIAL_COUNT]).as_bytes(),
        verifier_request_sha256: *digest(b"RMPREQ1\0", &request).as_bytes(),
    };
    let auth = auth.encode().expect("canonical fixture authentication");
    let signature = FixtureSigner(fixture.holder_secret)
        .sign_digest(digest(b"RMPAUTH1", &auth).as_bytes())
        .expect("holder signs the independent transcript");
    let wire = |fields: &Payloads| outer_bytes(template, fields, &request, &auth, &signature);
    let nonce = OnceNonce(AtomicBool::new(false));
    let accepted = verify_persona_credential_evidence_presentation_with(
        &verifier,
        &nonce,
        &wire(&payloads),
        &fixture.request,
        fixture.policy(),
    )
    .expect("original envelopes verify and authenticate");
    assert_eq!(accepted.evidence().mode(), mode);
    assert_eq!(accepted.evidence().credential_hash_algorithm(), lane);
    assert_eq!(verifier.calls.load(Ordering::Relaxed), STAGE_COUNT);
    assert!(nonce.0.load(Ordering::SeqCst));

    for (slot, package) in packages.into_iter().enumerate() {
        let mut changed = payloads.clone();
        let mut changed_proof = package.clone();
        changed_proof.proof[0] ^= 1;
        changed[slot] = Zeroizing::new(changed_proof.encode_to_vec());

        let mut alias = payloads.clone();
        // Repeat the original mode with an otherwise exact envelope.
        // Ordinary protobuf merges it to the same generated owner.
        alias[slot].extend_from_slice(&payloads[slot][..2]);
        let decoded_alias: pb::ZkPersonaCredentialEvidenceStageProof = DecodeOptions::new()
            .decode_from_slice(&alias[slot])
            .expect("alias decodes under ordinary protobuf");
        assert!(decoded_alias == *package);
        for (candidate, expected, calls) in [
            (&changed, Reason::HolderAuthenticationFailed, STAGE_COUNT),
            (&alias, Reason::InvalidEncoding, 0),
        ] {
            let nonce = OnceNonce(AtomicBool::new(false));
            let verifier = CountingVerifier {
                calls: AtomicUsize::new(0),
                reject: false,
            };
            assert_eq!(
                verify_persona_credential_evidence_presentation_with(
                    &verifier,
                    &nonce,
                    &wire(candidate),
                    &fixture.request,
                    fixture.policy(),
                )
                .err()
                .map(Error::reason),
                Some(expected),
            );
            assert_eq!(verifier.calls.load(Ordering::Relaxed), calls);
            assert!(!nonce.0.load(Ordering::SeqCst));
        }
    }
}

fn outer_bytes(
    header: &pb::ZkPersonaCredentialEvidencePresentation,
    payloads: &Payloads,
    request: &[u8],
    auth: &[u8],
    signature: &[u8],
) -> Zeroizing<Vec<u8>> {
    let ordinal = |value| u8::try_from(value).expect("fixture ordinal is a one-byte varint");
    let mut bytes = Zeroizing::new(vec![
        0x08,
        ordinal(header.mode.to_i32()),
        0x10,
        ordinal(header.credential_hash_algorithm.to_i32()),
        0x18,
        ordinal(header.proof_suite.to_i32()),
    ]);
    for (field, payload) in (FIRST_STAGE..=8).zip(payloads) {
        append_field(&mut bytes, field, payload);
    }
    append_field(&mut bytes, 9, request);
    append_field(&mut bytes, 10, auth);
    append_field(&mut bytes, 11, signature);
    bytes
}
