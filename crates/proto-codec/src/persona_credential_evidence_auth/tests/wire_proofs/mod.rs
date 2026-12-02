// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{EncodeSink, Message, MessageField, SizeCache};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1::{
    ZkPersonaCredentialEvidencePresentation,
    ZkPersonaCredentialEvidencePresentationAuthV1 as AuthWire,
    ZkPersonaCredentialEvidenceVerifierRequestV1 as RequestWire,
};

use super::{
    decode_persona_credential_evidence_presentation_auth,
    decode_persona_credential_evidence_verifier_request,
    ZkPersonaCredentialEvidenceAuthReason as Reason, ZkPersonaCredentialEvidenceMode as Mode,
    ZkPersonaCredentialEvidencePresentationAuth as Auth,
    ZkPersonaCredentialEvidenceRequestProtocol as Protocol,
    ZkPersonaCredentialEvidenceResponseMode as ResponseMode,
    ZkPersonaCredentialEvidenceVerifierRequest as Request,
};

mod decoder;

mod composition;

mod holder_frame;

mod parse_primitives;

mod merge_step;

mod owner;

mod request_frame;

#[cfg(any(feature = "native", feature = "wasm"))]
mod admitted;

const REQUEST_DIGESTS_START: usize = 4;
const REQUEST_INTERVAL_START: usize = 208;
const AUTH_DIGESTS_START: usize = 2;
const AUTH_WIRE_BYTES: usize = 104;
const DIGEST_FIELD_BYTES: usize = 34;
const RESPONSE_MODES: [ResponseMode; 7] = [
    ResponseMode::Direct,
    ResponseMode::DirectPost,
    ResponseMode::DirectPostJwt,
    ResponseMode::Fragment,
    ResponseMode::FormPost,
    ResponseMode::DcApi,
    ResponseMode::DcApiJwt,
];

#[kani::proof]
#[kani::unwind(3)]
fn canonical_codec_rejects_the_first_oversized_message() {
    let request: [u8; 257] = kani::any();
    let authentication: [u8; 129] = kani::any();
    assert_eq!(
        decode_persona_credential_evidence_verifier_request(&request)
            .err()
            .map(|err| err.reason()),
        Some(Reason::InvalidEncoding)
    );
    assert_eq!(
        decode_persona_credential_evidence_presentation_auth(&authentication)
            .err()
            .map(|err| err.reason()),
        Some(Reason::InvalidEncoding)
    );
}

#[kani::proof]
#[kani::unwind(36)]
#[kani::stub(zeroize::optimization_barrier, model_zeroize_barrier)]
fn typed_request_fields_round_trip_through_the_generated_message() {
    let direct: bool = kani::any();
    let mode = usize::from(kani::any::<u8>());
    kani::assume(mode < RESPONSE_MODES.len());
    let digests: [[u8; 32]; 6] = kani::any();
    let [nonce, audience, transaction, claims, policy, transport] = digests;
    let request = Request {
        protocol: if direct {
            Protocol::ReallyMeDirect
        } else {
            Protocol::OpenId4Vp
        },
        response_mode: RESPONSE_MODES[mode],
        nonce,
        audience_sha256: audience,
        transaction_data_sha256: transaction,
        requested_claims_sha256: claims,
        verifier_policy_sha256: policy,
        transport_context_sha256: transport,
        issued_at_unix: kani::any(),
        expires_at_unix: kani::any(),
    };
    let projected = Request::from_wire(&request.to_wire()).expect("exact typed fields round trip");
    assert_digest_bytes(
        &[
            projected.nonce,
            projected.audience_sha256,
            projected.transaction_data_sha256,
            projected.requested_claims_sha256,
            projected.verifier_policy_sha256,
            projected.transport_context_sha256,
        ],
        &digests,
    );
    assert_eq!(projected.protocol, request.protocol);
    assert_eq!(projected.response_mode, request.response_mode);
    assert_eq!(projected.issued_at_unix, request.issued_at_unix);
    assert_eq!(projected.expires_at_unix, request.expires_at_unix);
}

#[kani::proof]
#[kani::unwind(36)]
#[kani::stub(zeroize::optimization_barrier, model_zeroize_barrier)]
fn typed_holder_fields_round_trip_through_the_generated_message() {
    let private: bool = kani::any();
    let digests: [[u8; 32]; 3] = kani::any();
    let [evidence, status, request] = digests;
    let auth = Auth {
        mode: if private {
            Mode::PrivatePersonaOneTimeV1
        } else {
            Mode::PublicPersonaV1
        },
        evidence_proof_set_sha256: evidence,
        current_state_sha256: status,
        verifier_request_sha256: request,
    };
    let projected = Auth::from_wire(&auth.to_wire()).expect("exact typed fields round trip");
    assert_eq!(projected.mode, auth.mode);
    assert_digest_bytes(
        &[
            projected.evidence_proof_set_sha256,
            projected.current_state_sha256,
            projected.verifier_request_sha256,
        ],
        &digests,
    );
}

fn assert_digest_bytes<const N: usize>(observed: &[[u8; 32]; N], expected: &[[u8; 32]; N]) {
    let (field, byte): (u8, u8) = kani::any();
    let (field, byte) = (usize::from(field), usize::from(byte));
    kani::assume(field < N && byte < 32);
    assert_eq!(observed[field][byte], expected[field][byte]);
}

#[kani::proof]
#[kani::unwind(14)]
#[kani::stub(<Request as core::ops::Drop>::drop, drop_request_after_write)]
#[kani::stub(<RequestWire as core::ops::Drop>::drop, drop_request_wire_after_write)]
fn generated_request_writer_emits_exact_canonical_fields() {
    assert_request_writer::<false>();
}

#[kani::proof]
#[kani::unwind(14)]
#[kani::stub(<Request as core::ops::Drop>::drop, drop_request_after_write)]
#[kani::stub(<RequestWire as core::ops::Drop>::drop, drop_request_wire_after_write)]
#[kani::stub(zeroize::optimization_barrier, model_zeroize_barrier)]
fn nested_request_writer_preserves_the_payload() {
    assert_request_writer::<true>();
}

#[allow(
    dead_code,
    reason = "Erasure after the writer assertions is outside their scope"
)]
pub(super) fn drop_request_after_write(_: &mut Request) {}

#[allow(
    dead_code,
    reason = "Erasure after the writer assertions is outside their scope"
)]
fn drop_request_wire_after_write(_: &mut RequestWire) {}

fn assert_request_writer<const NESTED: bool>() {
    const REQUEST_TAG: u8 = 0x4a;
    const NESTED_HEADER_BYTES: usize = 3;
    let header_len = if NESTED { NESTED_HEADER_BYTES } else { 0 };
    let mode_id: u8 = kani::any();
    kani::assume((1..=7).contains(&mode_id));
    let direct = mode_id == 1;
    let protocol_id = if direct { 1 } else { 2 };
    let digests: [[u8; 32]; 6] = kani::any();
    let [nonce, audience, transaction, claims, policy, transport] = digests;
    let (issued, expires): (u64, u64) = kani::any();
    kani::assume(issued < expires);
    let request = Request {
        protocol: if direct {
            Protocol::ReallyMeDirect
        } else {
            Protocol::OpenId4Vp
        },
        response_mode: RESPONSE_MODES[usize::from(mode_id - 1)],
        nonce,
        audience_sha256: audience,
        transaction_data_sha256: transaction,
        requested_claims_sha256: claims,
        verifier_policy_sha256: policy,
        transport_context_sha256: transport,
        issued_at_unix: issued,
        expires_at_unix: expires,
    };
    let wire = request.to_wire();
    let position = usize::from(kani::any::<u8>());
    let issued_field_len = if issued == 0 {
        0
    } else {
        1 + varint_len(issued)
    };
    let request_len = REQUEST_INTERVAL_START + issued_field_len + 1 + varint_len(expires);
    let expected_len = header_len + request_len;
    kani::assume(position < expected_len);
    let expected = if position < header_len {
        timestamp_byte(
            REQUEST_TAG,
            u64::try_from(request_len).expect("bounded nested payload"),
            position,
        )
    } else {
        let offset = position - header_len;
        match offset {
            0..REQUEST_DIGESTS_START => [0x08, protocol_id, 0x10, mode_id][offset],
            REQUEST_DIGESTS_START..REQUEST_INTERVAL_START => digest_byte(
                [0x1a, 0x22, 0x2a, 0x32, 0x3a, 0x42],
                &digests,
                offset - REQUEST_DIGESTS_START,
            ),
            _ => {
                let index = offset - REQUEST_INTERVAL_START;
                if index < issued_field_len {
                    timestamp_byte(0x48, issued, index)
                } else {
                    timestamp_byte(0x50, expires, index - issued_field_len)
                }
            }
        }
    };
    if NESTED {
        let mut outer = ZkPersonaCredentialEvidencePresentation::default();
        outer.verifier_request = MessageField::some(wire);
        assert_generated_byte(&outer, position, expected_len, expected);
    } else {
        assert_generated_byte(&wire, position, expected_len, expected);
    }
    kani::cover!(position == header_len.saturating_sub(1));
    kani::cover!(issued == 0 && expires == 1 && position == header_len + 209);
    kani::cover!(issued == u64::MAX - 1 && expires == u64::MAX && position == header_len + 229);
    kani::cover!(mode_id == 7 && position == header_len + 3);
}

#[kani::proof]
#[kani::unwind(14)]
#[kani::stub(<Auth as core::ops::Drop>::drop, drop_holder_after_observation)]
#[kani::stub(<AuthWire as core::ops::Drop>::drop, drop_holder_wire_after_write)]
fn generated_authentication_writer_emits_exact_canonical_fields() {
    let private: bool = kani::any();
    let digests: [[u8; 32]; 3] = kani::any();
    let [evidence, status, request] = digests;
    let auth = Auth {
        mode: if private {
            Mode::PrivatePersonaOneTimeV1
        } else {
            Mode::PublicPersonaV1
        },
        evidence_proof_set_sha256: evidence,
        current_state_sha256: status,
        verifier_request_sha256: request,
    };
    let position = usize::from(kani::any::<u8>());
    kani::assume(position < AUTH_WIRE_BYTES);
    let expected = if position < AUTH_DIGESTS_START {
        [0x08, if private { 2 } else { 1 }][position]
    } else {
        digest_byte([0x12, 0x1a, 0x22], &digests, position - AUTH_DIGESTS_START)
    };
    assert_generated_byte(&auth.to_wire(), position, AUTH_WIRE_BYTES, expected);
    kani::cover!(private && position == 1);
    kani::cover!(!private && position == 103);
}

#[allow(
    dead_code,
    reason = "Erasure after the assertions is outside their scope"
)]
fn drop_holder_after_observation(_: &mut Auth) {}

#[allow(
    dead_code,
    reason = "Erasure after the writer assertions is outside their scope"
)]
fn drop_holder_wire_after_write(_: &mut AuthWire) {}

fn varint_len(value: u64) -> usize {
    let used_bits = (u64::BITS - value.leading_zeros()).max(1);
    usize::try_from(used_bits.div_ceil(7)).expect("a varint has at most ten groups")
}

fn timestamp_byte(tag: u8, value: u64, field_offset: usize) -> u8 {
    if field_offset == 0 {
        return tag;
    }
    let group = field_offset - 1;
    let digit = u8::try_from((value >> (7 * group)) & 0x7f).expect("masked to seven bits");
    if field_offset < varint_len(value) {
        digit | 0x80
    } else {
        digit
    }
}

fn digest_byte<const N: usize>(tags: [u8; N], digests: &[[u8; 32]; N], offset: usize) -> u8 {
    let field = offset / DIGEST_FIELD_BYTES;
    match offset % DIGEST_FIELD_BYTES {
        0 => tags[field],
        1 => 32,
        position => digests[field][position - 2],
    }
}

// The generated writer emits through EncodeSink. Observe one arbitrary byte
// and the total length of that stream without involving heap buffer growth.
struct ByteObserver {
    position: usize,
    byte: Option<u8>,
    written: usize,
}

impl EncodeSink for ByteObserver {
    fn put_u8(&mut self, byte: u8) {
        self.put_slice(&[byte]);
    }

    fn put_slice(&mut self, bytes: &[u8]) {
        if let Some(relative) = self.position.checked_sub(self.written) {
            if let Some(byte) = bytes.get(relative) {
                self.byte = Some(*byte);
            }
        }
        self.written = self
            .written
            .checked_add(bytes.len())
            .expect("bounded stream");
    }

    fn put_u32_le(&mut self, value: u32) {
        self.put_slice(&value.to_le_bytes());
    }

    fn put_u64_le(&mut self, value: u64) {
        self.put_slice(&value.to_le_bytes());
    }
}

fn assert_generated_byte(wire: &impl Message, position: usize, length: usize, expected: u8) {
    let mut observed = ByteObserver {
        position,
        byte: None,
        written: 0,
    };
    let mut cache = SizeCache::new();
    assert_eq!(
        wire.compute_size(&mut cache),
        u32::try_from(length).unwrap()
    );
    wire.write_to(&mut cache, &mut observed);
    assert_eq!(observed.written, length);
    assert_eq!(observed.byte, Some(expected));
}

#[path = "../../../tests/zeroize_model.rs"]
mod zeroize_model;
use zeroize_model::optimization_barrier as model_zeroize_barrier;

#[kani::proof]
#[kani::unwind(5)]
#[kani::stub(zeroize::optimization_barrier, model_zeroize_barrier)]
fn barrier_model_preserves_zeroizing_writes() {
    use zeroize::Zeroize;

    let mut bytes: [u8; 4] = kani::any();
    bytes.zeroize();
    assert_eq!(bytes, [0; 4]);
}
