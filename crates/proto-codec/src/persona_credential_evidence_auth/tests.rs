// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![expect(
    clippy::unwrap_used,
    reason = "focused tests fail directly on unexpected Result and Option values"
)]

use super::{
    decode_persona_credential_evidence_presentation_auth,
    decode_persona_credential_evidence_verifier_request, ZkPersonaCredentialEvidenceAuthReason,
    ZkPersonaCredentialEvidenceMode, ZkPersonaCredentialEvidencePresentationAuth,
    ZkPersonaCredentialEvidenceRequestProtocol, ZkPersonaCredentialEvidenceResponseMode,
    ZkPersonaCredentialEvidenceVerifierRequest,
};
use buffa::{encoding::Tag, DecodeContext, EnumValue, Message};
use reallyme_zk_artifacts::Digest32;
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;
#[cfg(any(feature = "native", feature = "wasm"))]
use zeroize::Zeroizing;

fn request() -> ZkPersonaCredentialEvidenceVerifierRequest {
    ZkPersonaCredentialEvidenceVerifierRequest {
        protocol: ZkPersonaCredentialEvidenceRequestProtocol::OpenId4Vp,
        response_mode: ZkPersonaCredentialEvidenceResponseMode::DirectPostJwt,
        nonce: [1; 32],
        audience_sha256: [2; 32],
        transaction_data_sha256: [3; 32],
        requested_claims_sha256: [4; 32],
        verifier_policy_sha256: [5; 32],
        transport_context_sha256: [6; 32],
        issued_at_unix: 100,
        expires_at_unix: 200,
    }
}

#[test]
fn canonical_request_roundtrip_and_exclusive_expiry() {
    let request = request();
    let wire = request.encode().unwrap();
    let decoded = decode_persona_credential_evidence_verifier_request(&wire).unwrap();
    assert_eq!(decoded.digest().unwrap(), request.digest().unwrap());
    assert!(decoded.validate_at(100).is_ok());
    assert!(decoded.validate_at(199).is_ok());
    assert_eq!(
        decoded.validate_at(200).unwrap_err().reason(),
        ZkPersonaCredentialEvidenceAuthReason::NotCurrent
    );
    assert_eq!(
        decoded.validate_at(99).unwrap_err().reason(),
        ZkPersonaCredentialEvidenceAuthReason::NotCurrent
    );
}

#[test]
fn request_timestamps_roundtrip_across_each_varint_width() {
    // These are the first values at each width transition, including the
    // tenth byte which holds only the most significant bit of a u64.
    for shift in (7..=63).step_by(7) {
        let first = 1_u64 << shift;
        let mut candidate = request();
        candidate.issued_at_unix = first - 1;
        candidate.expires_at_unix = first;
        let wire = candidate.encode().unwrap();
        let decoded = decode_persona_credential_evidence_verifier_request(&wire).unwrap();
        assert_eq!(decoded.issued_at_unix, first - 1);
        assert_eq!(decoded.expires_at_unix, first);
        assert_eq!(decoded.encode().unwrap().as_slice(), wire.as_slice());
    }
    for (issued, expires, expected_size) in [(0, 1, 210), (u64::MAX - 1, u64::MAX, 230)] {
        let mut candidate = request();
        candidate.issued_at_unix = issued;
        candidate.expires_at_unix = expires;
        let wire = candidate.encode().unwrap();
        assert_eq!(wire.len(), expected_size);
        let decoded = decode_persona_credential_evidence_verifier_request(&wire).unwrap();
        assert_eq!(decoded.issued_at_unix, issued);
        assert_eq!(decoded.expires_at_unix, expires);
        assert_eq!(decoded.encode().unwrap().as_slice(), wire.as_slice());
    }
}

#[test]
fn request_roundtrips_every_ordered_pair_of_timestamp_widths() {
    let first_at_width = |width: u32| 1_u64 << (7 * (width - 1));
    for expiry_width in 1_u32..=10 {
        for issued_width in 0_u32..=expiry_width {
            let mut candidate = request();
            candidate.issued_at_unix = if issued_width == 0 {
                0
            } else {
                first_at_width(issued_width)
            };
            candidate.expires_at_unix = first_at_width(expiry_width);
            if issued_width == expiry_width {
                candidate.expires_at_unix += 1;
            }
            let wire = candidate.encode().unwrap();
            let decoded = decode_persona_credential_evidence_verifier_request(&wire).unwrap();
            assert_eq!(decoded.issued_at_unix, candidate.issued_at_unix);
            assert_eq!(decoded.expires_at_unix, candidate.expires_at_unix);
            assert_eq!(decoded.encode().unwrap().as_slice(), wire.as_slice());
        }
    }
}

#[test]
fn fixed_request_decoder_matches_generated_parser_on_wire_and_typed_errors() {
    const FRAMING_POSITIONS: [usize; 16] = [
        0, 1, 2, 3, 4, 5, 38, 39, 72, 73, 106, 107, 140, 141, 174, 175,
    ];
    for (issued, expires) in [(0, 1), (127, 128), (u64::MAX - 1, u64::MAX)] {
        let mut request = request();
        request.issued_at_unix = issued;
        request.expires_at_unix = expires;
        if issued == 0 {
            request.protocol = ZkPersonaCredentialEvidenceRequestProtocol::ReallyMeDirect;
            request.response_mode = ZkPersonaCredentialEvidenceResponseMode::Direct;
        }
        let encoded = request.encode().unwrap();
        for end in 0..=encoded.len() {
            assert_same_request_decoders(&encoded[..end]);
        }
        for position in FRAMING_POSITIONS
            .into_iter()
            .chain(super::request_frame::PREFIX_BYTES..encoded.len())
        {
            let mut modified = encoded.to_vec();
            for byte in 0..=u8::MAX {
                modified[position] = byte;
                assert_same_request_decoders(&modified);
            }
        }
        for offset in [6, 40, 74, 108, 142, 176] {
            let mut modified = encoded.to_vec();
            modified[offset] ^= u8::MAX;
            assert_same_request_decoders(&modified);
        }

        for width in [0, 31, 33, 80] {
            let mut wire = request.to_wire();
            wire.transport_context_sha256 = vec![6; width];
            assert_same_request_decoders(&wire.try_encode_to_vec().unwrap());
        }
        for value in [0, 3, 128, i32::MAX, i32::MIN] {
            let mut wire = request.to_wire();
            wire.protocol = value.into();
            assert_same_request_decoders(&wire.try_encode_to_vec().unwrap());
        }
    }
}

fn assert_same_request_decoders(encoded: &[u8]) {
    let generated = super::decode_canonical::<pb::ZkPersonaCredentialEvidenceVerifierRequestV1>(
        encoded,
        super::REQUEST_WIRE_LIMIT,
    )
    .and_then(|wire| {
        let request = ZkPersonaCredentialEvidenceVerifierRequest::from_wire(&wire)?;
        super::validate_request(&request)?;
        Ok(request)
    });
    let fixed = decode_persona_credential_evidence_verifier_request(encoded);
    assert_eq!(
        fixed.as_ref().err().map(|error| error.reason()),
        generated.as_ref().err().map(|error| error.reason())
    );
    if let (Ok(fixed), Ok(generated)) = (fixed, generated) {
        assert_eq!(fixed.encode().unwrap().as_slice(), encoded);
        assert_eq!(generated.encode().unwrap().as_slice(), encoded);
    }
}

#[test]
fn request_distinguishes_invalid_timestamp_frames_from_invalid_intervals() {
    use ZkPersonaCredentialEvidenceAuthReason::{InvalidEncoding, InvalidInterval};

    let encoded = request().encode().unwrap();
    let prefix = &encoded[..super::request_frame::PREFIX_BYTES];
    let mut overflow = [0xff; 11];
    overflow[0] = 0x50;
    overflow[10] = 2;
    let mut unterminated = overflow;
    unterminated[10] = 0x80;
    for (suffix, expected) in [
        (&[][..], InvalidInterval),
        (&[0x48, 0x01], InvalidInterval),
        (&[0x48, 0x01, 0x50, 0x01], InvalidInterval),
        (&[0x48, 0x00, 0x50, 0x01], InvalidEncoding),
        (&[0x50, 0x00], InvalidEncoding),
        (&[0x50, 0x81, 0x00], InvalidEncoding),
        (&[0x50, 0x80], InvalidEncoding),
        (&[0x50, 0x01, 0x48, 0x01], InvalidEncoding),
        (&[0x48, 0x01, 0x48, 0x01, 0x50, 0x02], InvalidEncoding),
        (&[0x50, 0x01, 0x58, 0x01], InvalidEncoding),
        (&overflow, InvalidEncoding),
        (&unterminated, InvalidEncoding),
    ] {
        let modified = [prefix, suffix].concat();
        assert_same_request_decoders(&modified);
        assert_eq!(
            decode_persona_credential_evidence_verifier_request(&modified)
                .err()
                .unwrap()
                .reason(),
            expected,
        );
    }
}

#[cfg(any(feature = "native", feature = "wasm"))]
#[test]
fn matched_request_hashes_the_supplied_maximum_frame() {
    let mut request = request();
    request.issued_at_unix = u64::MAX - 1;
    request.expires_at_unix = u64::MAX;
    let supplied = request.encode().unwrap();
    assert_eq!(supplied.len(), super::request_frame::MAX_FRAME_BYTES);
    let transcript = request.canonical_transcript(Some(&supplied)).unwrap();
    assert!(core::ptr::eq(transcript.authenticated(), &request));
    assert!(core::ptr::eq(transcript.as_bytes(), supplied.as_slice()));
    let framed = Zeroizing::new([b"RMPREQ1\0".as_slice(), supplied.as_slice()].concat());
    assert_eq!(transcript.digest().unwrap(), Digest32::sha256(&framed));
}

#[test]
fn generated_outer_parser_keeps_complete_nested_owners_and_the_original_suffix() {
    use core::cell::Cell;

    for (issued, expires) in [(0, 1), (u64::MAX - 1, u64::MAX)] {
        let mut request = request();
        request.issued_at_unix = issued;
        request.expires_at_unix = expires;
        let request_bytes = request.encode().unwrap();
        let request_length = u8::try_from(request_bytes.len()).unwrap();
        let request_field = [&[0x4a, request_length, 1][..], request_bytes.as_slice()].concat();

        for mode in [
            ZkPersonaCredentialEvidenceMode::PublicPersonaV1,
            ZkPersonaCredentialEvidenceMode::PrivatePersonaOneTimeV1,
        ] {
            let auth = ZkPersonaCredentialEvidencePresentationAuth {
                mode,
                evidence_proof_set_sha256: [7; 32],
                current_state_sha256: [8; 32],
                verifier_request_sha256: [9; 32],
            };
            let auth_bytes = auth.encode().unwrap();
            assert_eq!(auth_bytes.len(), 104);
            let auth_field = [&[0x52, 104][..], auth_bytes.as_slice()].concat();
            let suffix: [u8; 4] = [0x5a, 2, 0xab, 0xcd];
            let encoded = [request_field.as_slice(), auth_field.as_slice(), &suffix].concat();
            let auth_end = encoded.len().checked_sub(suffix.len()).unwrap();
            let unknown = Cell::new(0);
            let memory = Cell::new(encoded.len());
            let context = DecodeContext::new(4, &unknown).with_element_memory(&memory);
            let mut wire = pb::ZkPersonaCredentialEvidencePresentation::default();
            let mut remaining = encoded.as_slice();

            let request_tag = Tag::decode(&mut remaining).unwrap();
            assert_eq!(request_tag.field_number(), 9);
            wire.merge_field(request_tag, &mut remaining, context)
                .unwrap();
            assert!(core::ptr::eq(remaining, &encoded[request_field.len()..]));
            assert!(wire.verifier_request.as_option() == Some(&request.to_wire()));
            assert!(!wire.auth.is_set());

            let auth_tag = Tag::decode(&mut remaining).unwrap();
            assert_eq!(auth_tag.field_number(), 10);
            wire.merge_field(auth_tag, &mut remaining, context).unwrap();
            assert!(core::ptr::eq(remaining, &encoded[auth_end..]));
            assert!(wire.auth.as_option() == Some(&auth.to_wire()));
            assert!(wire.verifier_request.as_option() == Some(&request.to_wire()));

            wire.merge(&mut remaining, context).unwrap();
            assert!(remaining.is_empty());
            assert_eq!(wire.try_encode_to_vec().unwrap(), encoded);
        }
    }
}

#[test]
fn signing_digests_use_the_exact_domains_and_wire_field_order() {
    let mut candidate = request();
    candidate.issued_at_unix = 0;
    candidate.expires_at_unix = 128;
    let mut wire = vec![0x08, 0x02, 0x10, 0x03];
    for (tag, value) in [0x1a, 0x22, 0x2a, 0x32, 0x3a, 0x42].into_iter().zip(1..=6) {
        wire.extend_from_slice(&[tag, 32]);
        wire.extend_from_slice(&[value; 32]);
    }
    wire.extend_from_slice(&[0x50, 0x80, 0x01]);
    assert_eq!(candidate.encode().unwrap().as_slice(), wire);
    let request_preimage = [b"RMPREQ1\0".as_slice(), &wire].concat();
    assert_eq!(
        candidate.digest().unwrap().as_bytes(),
        Digest32::sha256(&request_preimage).as_bytes()
    );

    let auth = ZkPersonaCredentialEvidencePresentationAuth {
        mode: ZkPersonaCredentialEvidenceMode::PrivatePersonaOneTimeV1,
        evidence_proof_set_sha256: [7; 32],
        current_state_sha256: [8; 32],
        verifier_request_sha256: [9; 32],
    };
    let mut wire = vec![0x08, 0x02];
    for (tag, value) in [0x12, 0x1a, 0x22].into_iter().zip(7..=9) {
        wire.extend_from_slice(&[tag, 32]);
        wire.extend_from_slice(&[value; 32]);
    }
    assert_eq!(auth.encode().unwrap().as_slice(), wire);
    let auth_preimage = [b"RMPAUTH1".as_slice(), &wire].concat();
    assert_eq!(
        auth.signing_digest().unwrap().as_bytes(),
        Digest32::sha256(&auth_preimage).as_bytes()
    );
}

#[test]
fn request_and_authentication_reject_equivalent_noncanonical_wire_bytes() {
    let mut candidate = request();
    candidate.issued_at_unix = 0;
    candidate.expires_at_unix = 1;
    let request_wire = candidate.encode().unwrap();
    let (request_prefix, expiry) = request_wire.split_at(208);
    assert_eq!(expiry, &[0x50, 0x01]);
    for wire in [
        [request_prefix, &[0x48, 0x00, 0x50, 0x01]].concat(), // Explicit default.
        [request_prefix, &[0x50, 0x81, 0x00]].concat(),       // Extra varint group.
        [request_prefix, &[0x50, 0x01, 0x50, 0x01]].concat(), // Duplicate expiry.
        [expiry, request_prefix].concat(),                    // Same-length reordering.
    ] {
        let failure = decode_persona_credential_evidence_verifier_request(&wire)
            .err()
            .unwrap();
        assert_eq!(
            failure.reason(),
            ZkPersonaCredentialEvidenceAuthReason::InvalidEncoding
        );
    }

    let auth = ZkPersonaCredentialEvidencePresentationAuth {
        mode: ZkPersonaCredentialEvidenceMode::PublicPersonaV1,
        evidence_proof_set_sha256: [1; 32],
        current_state_sha256: [2; 32],
        verifier_request_sha256: [3; 32],
    };
    let auth_wire = auth.encode().unwrap();
    let (mode, digests) = auth_wire.split_at(2);
    assert_eq!(mode, &[0x08, 0x01]);
    for wire in [
        [digests, mode].concat(), // Reordered mode.
        [mode, mode, digests].concat(),
        [&[0x08, 0x81, 0x00][..], digests].concat(),
        [auth_wire.as_slice(), &[0x28, 0x01]].concat(), // Unknown field.
    ] {
        let failure = decode_persona_credential_evidence_presentation_auth(&wire)
            .err()
            .unwrap();
        assert_eq!(
            failure.reason(),
            ZkPersonaCredentialEvidenceAuthReason::InvalidEncoding
        );
    }
}

#[test]
fn fixed_holder_decoder_matches_generated_parser_on_wire_and_typed_errors() {
    // A signed v1 transcript uses one mode byte followed by three 32-byte fields.
    // Exercise every possible value at each framing byte, including the mode.
    const FRAMING_POSITIONS: [usize; 8] = [0, 1, 2, 3, 36, 37, 70, 71];
    for mode in [
        ZkPersonaCredentialEvidenceMode::PublicPersonaV1,
        ZkPersonaCredentialEvidenceMode::PrivatePersonaOneTimeV1,
    ] {
        let auth = ZkPersonaCredentialEvidencePresentationAuth {
            mode,
            evidence_proof_set_sha256: [1; 32],
            current_state_sha256: [2; 32],
            verifier_request_sha256: [3; 32],
        };
        let encoded = auth.encode().unwrap();
        for end in 0..=encoded.len() {
            assert_same_holder_decoders(&encoded[..end]);
        }
        for position in FRAMING_POSITIONS {
            let mut candidate = encoded.to_vec();
            for byte in 0..=u8::MAX {
                candidate[position] = byte;
                assert_same_holder_decoders(&candidate);
            }
        }
        for position in (0..encoded.len()).filter(|index| !FRAMING_POSITIONS.contains(index)) {
            let mut candidate = encoded.to_vec();
            candidate[position] ^= u8::MAX;
            assert_same_holder_decoders(&candidate);
        }

        let mut candidate = encoded.to_vec();
        candidate.resize(super::AUTH_WIRE_LIMIT, 0);
        assert_same_holder_decoders(&candidate);
        candidate.push(0);
        assert_same_holder_decoders(&candidate);

        // Generated serialization keeps these variable-width fields canonical.
        // The typed projection must still reject unsupported digest widths.
        for width in [0, 31, 33] {
            let mut wire = auth.to_wire();
            wire.current_state_sha256 = vec![2; width];
            assert_same_holder_decoders(&wire.try_encode_to_vec().unwrap());
        }
        for mode_id in [0, 3, 128, i32::MAX, i32::MIN] {
            let mut wire = auth.to_wire();
            wire.mode_id = mode_id.into();
            assert_same_holder_decoders(&wire.try_encode_to_vec().unwrap());
        }
    }
}

fn assert_same_holder_decoders(encoded: &[u8]) {
    let owned = super::decode_canonical::<pb::ZkPersonaCredentialEvidencePresentationAuthV1>(
        encoded,
        super::AUTH_WIRE_LIMIT,
    )
    .and_then(|wire| {
        let auth = ZkPersonaCredentialEvidencePresentationAuth::from_wire(&wire)?;
        auth.validate()?;
        Ok(auth)
    });
    let fixed = decode_persona_credential_evidence_presentation_auth(encoded);
    assert_eq!(
        owned.as_ref().err().map(|error| error.reason()),
        fixed.as_ref().err().map(|error| error.reason())
    );
    if let (Ok(owned), Ok(fixed)) = (owned, fixed) {
        fixed.require_same_transcript(&owned).unwrap();
    }
}

#[test]
fn canonical_zero_digests_fail_typed_admission() {
    // Buffa still writes the full field when the digest bytes are all zero.
    // The application must reject those canonical bytes at the typed boundary.
    let request_wire = request().encode().unwrap();
    for start in [6, 40, 74, 108, 142, 176] {
        let mut changed = request_wire.to_vec();
        changed[start..start + 32].fill(0);
        assert_eq!(
            decode_persona_credential_evidence_verifier_request(&changed)
                .err()
                .unwrap()
                .reason(),
            ZkPersonaCredentialEvidenceAuthReason::InvalidField
        );
    }
    let auth = ZkPersonaCredentialEvidencePresentationAuth {
        mode: ZkPersonaCredentialEvidenceMode::PublicPersonaV1,
        evidence_proof_set_sha256: [1; 32],
        current_state_sha256: [2; 32],
        verifier_request_sha256: [3; 32],
    };
    let auth_wire = auth.encode().unwrap();
    for start in [4, 38, 72] {
        let mut changed = auth_wire.to_vec();
        changed[start..start + 32].fill(0);
        assert_eq!(
            decode_persona_credential_evidence_presentation_auth(&changed)
                .err()
                .unwrap()
                .reason(),
            ZkPersonaCredentialEvidenceAuthReason::InvalidField
        );
    }
}

#[test]
fn every_openid4vp_response_mode_has_a_distinct_authenticated_transcript() {
    let mut digests = std::collections::BTreeSet::new();
    for mode in [
        ZkPersonaCredentialEvidenceResponseMode::DirectPost,
        ZkPersonaCredentialEvidenceResponseMode::DirectPostJwt,
        ZkPersonaCredentialEvidenceResponseMode::Fragment,
        ZkPersonaCredentialEvidenceResponseMode::FormPost,
        ZkPersonaCredentialEvidenceResponseMode::DcApi,
        ZkPersonaCredentialEvidenceResponseMode::DcApiJwt,
    ] {
        let mut candidate = request();
        candidate.response_mode = mode;
        let wire = candidate.encode().unwrap();
        let decoded = decode_persona_credential_evidence_verifier_request(&wire).unwrap();
        assert_eq!(decoded.response_mode, mode);
        assert!(digests.insert(*decoded.digest().unwrap().as_bytes()));
    }
    let mut invalid = request();
    invalid.protocol = ZkPersonaCredentialEvidenceRequestProtocol::ReallyMeDirect;
    invalid.response_mode = ZkPersonaCredentialEvidenceResponseMode::DcApi;
    assert_eq!(
        invalid.encode().unwrap_err().reason(),
        ZkPersonaCredentialEvidenceAuthReason::InvalidField
    );
}

#[test]
fn request_rejects_malformed_fields_and_protocol_confusion() {
    let mut changed = request();
    changed.nonce = [0; 32];
    assert_eq!(
        changed.encode().unwrap_err().reason(),
        ZkPersonaCredentialEvidenceAuthReason::InvalidField
    );
    let mut changed = request();
    changed.expires_at_unix = changed.issued_at_unix;
    assert_eq!(
        changed.encode().unwrap_err().reason(),
        ZkPersonaCredentialEvidenceAuthReason::InvalidInterval
    );
    let mut changed = request();
    changed.protocol = ZkPersonaCredentialEvidenceRequestProtocol::ReallyMeDirect;
    assert_eq!(
        changed.encode().unwrap_err().reason(),
        ZkPersonaCredentialEvidenceAuthReason::InvalidField
    );
    let mut wire = request().encode().unwrap().to_vec();
    wire.extend_from_slice(&[0x98, 0x06, 0x01]);
    assert_eq!(
        decode_persona_credential_evidence_verifier_request(&wire)
            .err()
            .unwrap()
            .reason(),
        ZkPersonaCredentialEvidenceAuthReason::InvalidEncoding
    );
    let mut protobuf = pb::ZkPersonaCredentialEvidenceVerifierRequestV1::default();
    protobuf.nonce = vec![1; 31];
    protobuf.protocol =
        EnumValue::from(pb::ZkPersonaCredentialEvidenceRequestProtocol::ZK_PERSONA_CREDENTIAL_EVIDENCE_REQUEST_PROTOCOL_OPENID4VP_V1);
    protobuf.response_mode =
        EnumValue::from(pb::ZkPersonaCredentialEvidenceResponseMode::ZK_PERSONA_CREDENTIAL_EVIDENCE_RESPONSE_MODE_DIRECT_POST);
    assert_eq!(
        decode_persona_credential_evidence_verifier_request(&protobuf.encode_to_vec())
            .err()
            .unwrap()
            .reason(),
        ZkPersonaCredentialEvidenceAuthReason::InvalidField
    );
}

#[test]
fn every_request_component_changes_the_digest() {
    let original = request();
    let digest = original.digest().unwrap();
    let mut variants = Vec::new();
    let mut changed = request();
    changed.nonce[0] ^= 1;
    variants.push(changed);
    let mut changed = request();
    changed.audience_sha256[0] ^= 1;
    variants.push(changed);
    let mut changed = request();
    changed.transaction_data_sha256[0] ^= 1;
    variants.push(changed);
    let mut changed = request();
    changed.requested_claims_sha256[0] ^= 1;
    variants.push(changed);
    let mut changed = request();
    changed.verifier_policy_sha256[0] ^= 1;
    variants.push(changed);
    let mut changed = request();
    changed.transport_context_sha256[0] ^= 1;
    variants.push(changed);
    let mut changed = request();
    changed.issued_at_unix += 1;
    variants.push(changed);
    let mut changed = request();
    changed.expires_at_unix += 1;
    variants.push(changed);
    let mut changed = request();
    changed.response_mode = ZkPersonaCredentialEvidenceResponseMode::DirectPost;
    variants.push(changed);
    for changed in variants {
        assert_ne!(changed.digest().unwrap(), digest);
    }
    let mut direct = request();
    direct.protocol = ZkPersonaCredentialEvidenceRequestProtocol::ReallyMeDirect;
    direct.response_mode = ZkPersonaCredentialEvidenceResponseMode::Direct;
    assert_ne!(direct.digest().unwrap(), digest);
}

#[test]
fn authentication_binds_both_packages_request_and_profile() {
    let request = request();
    let auth = ZkPersonaCredentialEvidencePresentationAuth::from_canonical_packages(
        ZkPersonaCredentialEvidenceMode::PrivatePersonaOneTimeV1,
        b"prepared proof",
        b"signed current status",
        &request,
    )
    .unwrap();
    let wire = auth.encode().unwrap();
    let decoded = decode_persona_credential_evidence_presentation_auth(&wire).unwrap();
    assert_eq!(
        decoded.signing_digest().unwrap(),
        auth.signing_digest().unwrap()
    );
    assert!(decoded
        .validate_verified_packages(
            ZkPersonaCredentialEvidenceMode::PrivatePersonaOneTimeV1,
            b"prepared proof",
            b"signed current status",
            &request,
        )
        .is_ok());
    for (mode, prepared, status) in [
        (
            ZkPersonaCredentialEvidenceMode::PublicPersonaV1,
            b"prepared proof".as_slice(),
            b"signed current status".as_slice(),
        ),
        (
            ZkPersonaCredentialEvidenceMode::PrivatePersonaOneTimeV1,
            b"changed proof".as_slice(),
            b"signed current status".as_slice(),
        ),
        (
            ZkPersonaCredentialEvidenceMode::PrivatePersonaOneTimeV1,
            b"prepared proof".as_slice(),
            b"stale current status".as_slice(),
        ),
    ] {
        assert_eq!(
            decoded
                .validate_verified_packages(mode, prepared, status, &request)
                .unwrap_err()
                .reason(),
            ZkPersonaCredentialEvidenceAuthReason::BindingMismatch
        );
    }
    let mut different_request = request;
    different_request.nonce[0] ^= 1;
    assert_eq!(
        decoded
            .validate_verified_packages(
                ZkPersonaCredentialEvidenceMode::PrivatePersonaOneTimeV1,
                b"prepared proof",
                b"signed current status",
                &different_request,
            )
            .unwrap_err()
            .reason(),
        ZkPersonaCredentialEvidenceAuthReason::BindingMismatch
    );
    let mut protobuf = pb::ZkPersonaCredentialEvidencePresentationAuthV1::default();
    protobuf.mode_id = EnumValue::from(99);
    protobuf.evidence_proof_set_sha256 = vec![1; 32];
    protobuf.current_state_sha256 = vec![2; 32];
    protobuf.verifier_request_sha256 = vec![3; 32];
    assert_eq!(
        decode_persona_credential_evidence_presentation_auth(&protobuf.encode_to_vec())
            .err()
            .unwrap()
            .reason(),
        ZkPersonaCredentialEvidenceAuthReason::InvalidField
    );
}

#[cfg(any(feature = "native", feature = "wasm"))]
#[test]
fn holder_signature_accepts_only_exact_authenticated_packages_and_key() {
    let secret = Zeroizing::new([7_u8; 32]);
    let (compressed, _) = crypto_p256::generate_p256_keypair_from_secret_key(&secret).unwrap();
    let public_key = crypto_p256::decompress_public_key(&compressed).unwrap();
    let holder_x: [u8; 32] = public_key[1..33].try_into().unwrap();
    let holder_y: [u8; 32] = public_key[33..65].try_into().unwrap();
    let request = request();
    let auth = ZkPersonaCredentialEvidencePresentationAuth::from_canonical_packages(
        ZkPersonaCredentialEvidenceMode::PrivatePersonaOneTimeV1,
        b"prepared proof",
        b"current status",
        &request,
    )
    .unwrap();
    let digest = auth.signing_digest().unwrap();
    let digest = crypto_p256::P256Sha256Digest::new(*digest.as_bytes());
    let der = crypto_p256::sign_p256_sha256_digest_low_s_der(secret.as_slice(), &digest).unwrap();
    let raw = crypto_p256::p256_ecdsa_der_to_jose_signature(&der).unwrap();
    assert!(auth
        .verify_holder_signature(&holder_x, &holder_y, &raw)
        .is_ok());

    let changed_auth = ZkPersonaCredentialEvidencePresentationAuth::from_canonical_packages(
        ZkPersonaCredentialEvidenceMode::PrivatePersonaOneTimeV1,
        b"prepared proof",
        b"new current status",
        &request,
    )
    .unwrap();
    assert_eq!(
        changed_auth
            .verify_holder_signature(&holder_x, &holder_y, &raw)
            .unwrap_err()
            .reason(),
        ZkPersonaCredentialEvidenceAuthReason::InvalidSignature
    );
    let mut wrong_key = holder_x;
    wrong_key[0] ^= 1;
    assert_eq!(
        auth.verify_holder_signature(&wrong_key, &holder_y, &raw)
            .unwrap_err()
            .reason(),
        ZkPersonaCredentialEvidenceAuthReason::InvalidSignature
    );
    let mut wrong_sig = raw;
    wrong_sig[0] ^= 1;
    assert_eq!(
        auth.verify_holder_signature(&holder_x, &holder_y, &wrong_sig)
            .unwrap_err()
            .reason(),
        ZkPersonaCredentialEvidenceAuthReason::InvalidSignature
    );
}
