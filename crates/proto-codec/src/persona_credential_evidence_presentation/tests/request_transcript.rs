// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{encoding::encode_varint, DecodeOptions, Message, MessageField};
use reallyme_zk_artifacts::Digest32;
use zeroize::Zeroizing;

use super::{
    decode_persona_credential_evidence_verifier_request, pb,
    verify_persona_credential_evidence_presentation_with, AtomicBool, AtomicUsize,
    CountingVerifier, Fixture, FixtureSigner, OnceNonce, Ordering,
    ZkCredentialHashAlgorithm as Lane, ZkPersonaCredentialEvidenceHolderSigner,
    ZkPersonaCredentialEvidenceMode as Mode, ZkPersonaCredentialEvidencePresentationError as Error,
    ZkPersonaCredentialEvidencePresentationReason as Reason,
    ZkPersonaCredentialEvidenceRequestProtocol as Protocol,
    ZkPersonaCredentialEvidenceResponseMode as ResponseMode,
};

#[test]
fn signature_binds_the_exact_canonical_request_under_real_p256() {
    for (mode, lane) in [
        (Mode::PublicPersonaV1, Lane::Sha256),
        (Mode::PublicPersonaV1, Lane::Poseidon2),
        (Mode::PrivatePersonaOneTimeV1, Lane::Sha256),
        (Mode::PrivatePersonaOneTimeV1, Lane::Poseidon2),
    ] {
        let mut fixture = Fixture::new_for_token_and_lane(mode, 7, lane);
        for (protocol, response, start, end) in [
            (Protocol::ReallyMeDirect, ResponseMode::Direct, 0, 200),
            (
                Protocol::OpenId4Vp,
                ResponseMode::DirectPostJwt,
                100,
                u64::MAX,
            ),
        ] {
            fixture.request.protocol = protocol;
            fixture.request.response_mode = response;
            fixture.request.issued_at_unix = start;
            fixture.request.expires_at_unix = end;
            let canonical = fixture.request.encode().expect("encode live request");
            let trusted = decode_persona_credential_evidence_verifier_request(&canonical)
                .expect("decode live request");
            set_request(&mut fixture.presentation, &canonical);

            // Sign directly from the received canonical bytes. Using the
            // production digest helpers here could preserve a shared error.
            let request_digest = digest(b"RMPREQ1\0", &canonical);
            let auth = fixture
                .presentation
                .auth
                .as_option_mut()
                .expect("authentication field exists");
            auth.verifier_request_sha256 = request_digest.as_bytes().to_vec();
            let auth = Zeroizing::new(auth.encode_to_vec());
            let prehash = digest(b"RMPAUTH1", &auth);
            fixture.presentation.holder_signature_p256_raw = FixtureSigner(fixture.holder_secret)
                .sign_digest(prehash.as_bytes())
                .expect("sign exact canonical authentication")
                .to_vec();

            let original = Zeroizing::new(fixture.presentation.encode_to_vec());
            let verifier = CountingVerifier {
                calls: AtomicUsize::new(0),
                reject: false,
            };
            let nonce = OnceNonce(AtomicBool::new(false));
            let accepted = verify_persona_credential_evidence_presentation_with(
                &verifier,
                &nonce,
                &original,
                &trusted,
                fixture.policy(),
            )
            .expect("authentic canonical request verifies");
            assert_eq!(accepted.evidence().mode(), mode);
            assert_eq!(accepted.evidence().credential_hash_algorithm(), lane);
            assert_eq!(verifier.calls.load(Ordering::Relaxed), 5);
            assert!(nonce.0.load(Ordering::SeqCst));

            // Supply a different authenticated request and a byte-exact
            // presentation field for it. The old signature must still fail.
            let mut replacement = trusted;
            replacement.verifier_policy_sha256[31] ^= 1;
            let changed = replacement
                .encode()
                .expect("replacement request is canonical");
            set_request(&mut fixture.presentation, &changed);
            let mismatched = Zeroizing::new(fixture.presentation.encode_to_vec());
            let nonce = OnceNonce(AtomicBool::new(false));
            assert_eq!(
                verify_persona_credential_evidence_presentation_with(
                    &verifier,
                    &nonce,
                    &mismatched,
                    &replacement,
                    fixture.policy(),
                )
                .err()
                .map(Error::reason),
                Some(Reason::HolderAuthenticationFailed),
            );
            assert_eq!(verifier.calls.load(Ordering::Relaxed), 10);
            assert!(!nonce.0.load(Ordering::SeqCst));
        }
    }
}

#[test]
fn noncanonical_nested_request_or_authentication_never_reaches_proof_verification() {
    let fixture = Fixture::new_for_token_and_lane(Mode::PrivatePersonaOneTimeV1, 7, Lane::Sha256);
    let mut prefix = fixture.presentation.clone();
    let request = Zeroizing::new(
        prefix
            .verifier_request
            .take()
            .expect("request exists")
            .encode_to_vec(),
    );
    let auth = Zeroizing::new(
        prefix
            .auth
            .take()
            .expect("authentication exists")
            .encode_to_vec(),
    );
    let signature = Zeroizing::new(core::mem::take(&mut prefix.holder_signature_p256_raw));
    let prefix = Zeroizing::new(prefix.encode_to_vec());
    let represent = |request: &[u8], auth: &[u8]| {
        let mut bytes = Zeroizing::new(prefix.to_vec());
        append_field(&mut bytes, 9, request);
        append_field(&mut bytes, 10, auth);
        append_field(&mut bytes, 11, &signature);
        bytes
    };
    assert_eq!(
        represent(&request, &auth).as_slice(),
        fixture.presentation.encode_to_vec()
    );

    // These inner aliases decode to the same owners with ordinary protobuf
    // merging. The outer field order and all enclosing lengths are correct.
    let duplicate_request_header = Zeroizing::new([request.as_slice(), &request[..2]].concat());
    let duplicate_auth_header = Zeroizing::new([auth.as_slice(), &auth[..2]].concat());
    let verifier = CountingVerifier {
        calls: AtomicUsize::new(0),
        reject: false,
    };
    let nonce = OnceNonce(AtomicBool::new(false));
    for bytes in [
        represent(&duplicate_request_header, &auth),
        represent(&request, &duplicate_auth_header),
    ] {
        let alias = DecodeOptions::new()
            .decode_from_slice::<pb::ZkPersonaCredentialEvidencePresentation>(&bytes)
            .expect("ordinary protobuf accepts the equivalent nested owner");
        assert_eq!(
            Zeroizing::new(alias.encode_to_vec()).as_slice(),
            represent(&request, &auth).as_slice()
        );
        assert_eq!(
            verify_persona_credential_evidence_presentation_with(
                &verifier,
                &nonce,
                &bytes,
                &fixture.request,
                fixture.policy(),
            )
            .err()
            .map(Error::reason),
            Some(Reason::InvalidEncoding),
        );
    }
    assert_eq!(verifier.calls.load(Ordering::Relaxed), 0);
    assert!(!nonce.0.load(Ordering::SeqCst));
}

fn set_request(presentation: &mut pb::ZkPersonaCredentialEvidencePresentation, bytes: &[u8]) {
    presentation.verifier_request = MessageField::some(
        DecodeOptions::new()
            .decode_from_slice(bytes)
            .expect("embed canonical verifier request"),
    );
}

pub(super) fn digest(domain: &[u8], encoded: &[u8]) -> Digest32 {
    Digest32::sha256(&Zeroizing::new([domain, encoded].concat()))
}

pub(super) fn append_field(bytes: &mut Vec<u8>, field: u8, contents: &[u8]) {
    bytes.push((field << 3) | 2);
    encode_varint(
        u64::try_from(contents.len()).expect("fixture field fits"),
        bytes,
    );
    bytes.extend_from_slice(contents);
}
