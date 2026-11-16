// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::{
    cell::Cell,
    ptr,
    sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering::Relaxed},
};
use subtle::Choice;
use zeroize::Zeroizing;

use crate::persona_credential_evidence_auth::{
    require_exact_request, PreparedRequestMatchError,
    ZkPersonaCredentialEvidenceAuthError as AuthError, ZkPersonaCredentialEvidenceAuthReason,
    ZkPersonaCredentialEvidenceRequestProtocol as Protocol,
    ZkPersonaCredentialEvidenceResponseMode as ResponseMode,
    ZkPersonaCredentialEvidenceVerifierRequest as Request, REQUEST_WIRE_LIMIT,
};

use super::{
    admit_header, decode_canonical, pb, rejected, require_bounded_size, EnumValue, Reason,
    ZkCredentialHashAlgorithm as Lane, ZkPersonaCredentialEvidenceMode as Mode, ZkProofSuite,
    MAX_PREPARED_PRESENTATION_BYTES,
};

const FIELD_WIDTH: usize = 4;
const DIGEST_WIDTH: usize = 32;
const ISSUED: u64 = 1;
const EXPIRES: u64 = 2;

#[path = "proofs/exact_transcript.rs"]
mod transcript;

#[kani::proof]
fn prepared_transport_size_boundary() {
    let length: usize = kani::any();
    let result = require_bounded_size(length).map_err(|error| error.reason());
    assert_eq!(
        result,
        if length <= MAX_PREPARED_PRESENTATION_BYTES {
            Ok(())
        } else {
            Err(Reason::InvalidEncoding)
        }
    );
    kani::cover!(result.is_ok() && length == MAX_PREPARED_PRESENTATION_BYTES);
    kani::cover!(result.is_err() && length == MAX_PREPARED_PRESENTATION_BYTES + 1);
}

#[kani::proof]
#[kani::unwind(8)]
#[kani::stub(Request::validate_at, model_request_time)]
#[kani::stub(<Request as core::ops::Drop>::drop, drop_request)]
fn canonical_decode_returns_same_owner() {
    let received: [u8; FIELD_WIDTH] = kani::any();
    let canonical: [u8; FIELD_WIDTH] = kani::any();
    let model_decodes: bool = kani::any();
    let model_encodes: bool = kani::any();
    let request_is_current: bool = kani::any();
    let tag: u8 = kani::any();
    let now = if request_is_current { ISSUED } else { EXPIRES };
    let request = request_fixture(tag);
    let decoded = Cell::new(false);
    let encoded = Cell::new(false);
    let result = decode_canonical(
        &received,
        &request,
        now,
        |supplied| {
            assert!(!decoded.replace(true));
            assert!(core::ptr::eq(supplied, received.as_slice()));
            if model_decodes {
                Ok((tag, canonical))
            } else {
                Err(rejected(Reason::InvalidEncoding))
            }
        },
        |owner, input| {
            assert!(decoded.get());
            assert!(!encoded.replace(true));
            assert_eq!(*owner, (tag, canonical));
            assert!(core::ptr::eq(input, received.as_slice()));
            model_encodes && owner.1 == input
        },
    )
    .map_err(|error| error.reason());
    let should_encode = request_is_current && model_decodes;
    let expected = if !request_is_current {
        Err(Reason::RequestRejected)
    } else if !should_encode || !model_encodes || received != canonical {
        Err(Reason::InvalidEncoding)
    } else {
        Ok((tag, canonical))
    };
    assert_eq!(result, expected);
    assert_eq!(decoded.get(), request_is_current);
    assert_eq!(encoded.get(), should_encode);
    kani::cover!(result.is_ok());
    kani::cover!(should_encode && result.is_err());
    kani::cover!(should_encode && !model_encodes && received == canonical);
    kani::cover!(result == Err(Reason::RequestRejected));
}

#[kani::proof]
fn header_requires_policy_and_production_suite() {
    let mode: i32 = kani::any();
    let lane: i32 = kani::any();
    let suite: i32 = kani::any();
    let (policy_mode, mode_number) = if kani::any() {
        (
            Mode::PublicPersonaV1,
            pb::ZkPersonaCredentialEvidenceMode::PublicPersonaV1 as i32,
        )
    } else {
        (
            Mode::PrivatePersonaOneTimeV1,
            pb::ZkPersonaCredentialEvidenceMode::PrivatePersonaOneTimeV1 as i32,
        )
    };
    let (policy_lane, lane_number) = if kani::any() {
        (Lane::Sha256, pb::ZkCredentialHashAlgorithm::Sha256 as i32)
    } else {
        (
            Lane::Poseidon2,
            pb::ZkCredentialHashAlgorithm::Poseidon2 as i32,
        )
    };
    let suite_number = pb::ZkProofSuite::BarretenbergUltraHonkKeccakZkNoIpa as i32;
    let result = admit_header(
        EnumValue::from(mode),
        EnumValue::from(lane),
        EnumValue::from(suite),
        policy_mode,
        policy_lane,
    );
    let exact_header = mode == mode_number && lane == lane_number && suite == suite_number;
    assert_eq!(result.is_ok(), exact_header);
    if let Ok(header) = result {
        assert_eq!(header.mode, policy_mode);
        assert_eq!(header.credential_hash_algorithm, policy_lane);
        assert_eq!(header.proof_suite, ZkProofSuite::PRODUCTION);
    }
    kani::cover!(
        exact_header && policy_mode == Mode::PublicPersonaV1 && policy_lane == Lane::Sha256
    );
    kani::cover!(
        exact_header
            && policy_mode == Mode::PrivatePersonaOneTimeV1
            && policy_lane == Lane::Poseidon2
    );
    kani::cover!(!exact_header && mode == mode_number && lane == lane_number);
}

#[kani::proof]
#[kani::unwind(8)]
fn request_must_be_present_and_byte_exact() {
    let expected: [u8; FIELD_WIDTH] = kani::any();
    let supplied: [u8; FIELD_WIDTH] = kani::any();
    let expected_length = usize::from(kani::any::<u8>());
    let supplied_length = usize::from(kani::any::<u8>());
    kani::assume(expected_length <= FIELD_WIDTH && supplied_length <= FIELD_WIDTH);
    let present: bool = kani::any();
    let expected = &expected[..expected_length];
    let supplied = &supplied[..supplied_length];
    let result = require_exact_request(expected, present.then_some(supplied));
    if let Ok(original) = &result {
        assert!(core::ptr::eq(*original, supplied));
    }
    let result = result.map(|_| ());
    assert_eq!(
        result,
        if !present {
            Err(PreparedRequestMatchError::Missing)
        } else if supplied == expected {
            Ok(())
        } else {
            Err(PreparedRequestMatchError::Mismatch)
        }
    );
    kani::cover!(result.is_ok() && expected_length == FIELD_WIDTH);
    kani::cover!(result.is_err() && present && expected_length == supplied_length);
    kani::cover!(result.is_err() && present && expected_length != supplied_length);
}

#[kani::proof]
#[kani::unwind(258)]
fn equal_lengths_compare_every_request_byte() {
    assert_eq!(REQUEST_WIRE_LIMIT, usize::from(u8::MAX) + 1);
    let expected: [u8; REQUEST_WIRE_LIMIT] = kani::any();
    let supplied: [u8; REQUEST_WIRE_LIMIT] = kani::any();
    let length = if kani::any() {
        REQUEST_WIRE_LIMIT
    } else {
        usize::from(kani::any::<u8>())
    };
    // State the specification over all positions in a fixed array. Indexing
    // two variable-length slices again inside the oracle repeats the dynamic
    // memory and loop checks that the comparison itself already performs.
    let mut prefix_equal = true;
    for (position, (left, right)) in expected.iter().zip(&supplied).enumerate() {
        prefix_equal &= (length <= position) | (left == right);
    }
    let matched = require_exact_request(&expected[..length], Some(&supplied[..length])).is_ok();
    assert_eq!(matched, prefix_equal);
    kani::cover!(matched && length == REQUEST_WIRE_LIMIT);
    kani::cover!(!matched && length == REQUEST_WIRE_LIMIT);
    kani::cover!(matched && length == 0);
}

static ORIGINAL_BYTES: AtomicPtr<u8> = AtomicPtr::new(ptr::null_mut());
static EXPECTED_BYTES: AtomicPtr<u8> = AtomicPtr::new(ptr::null_mut());
static ORIGINAL_LENGTH: AtomicUsize = AtomicUsize::new(0);
static EXPECTED_LENGTH: AtomicUsize = AtomicUsize::new(0);
static SAME_BYTES: AtomicBool = AtomicBool::new(false);
static COMPARED: AtomicBool = AtomicBool::new(false);

#[kani::proof]
#[kani::unwind(4)]
#[kani::stub(<[u8] as subtle::ConstantTimeEq>::ct_eq, observe_request_comparison)]
fn request_match_returns_the_original_slice_at_every_bounded_length() {
    let expected: [u8; REQUEST_WIRE_LIMIT] = kani::any();
    let supplied: [u8; REQUEST_WIRE_LIMIT + 1] = kani::any();
    let expected_length = usize::from(kani::any::<u16>());
    let original_length = usize::from(kani::any::<u16>());
    kani::assume(expected_length <= expected.len() && original_length <= supplied.len());
    let (present, same_contents): (bool, bool) = kani::any();
    let same = same_contents && expected_length == original_length;
    let expected = &expected[..expected_length];
    let original = &supplied[..original_length];
    ORIGINAL_BYTES.store(original.as_ptr().cast_mut(), Relaxed);
    EXPECTED_BYTES.store(expected.as_ptr().cast_mut(), Relaxed);
    ORIGINAL_LENGTH.store(original.len(), Relaxed);
    EXPECTED_LENGTH.store(expected.len(), Relaxed);
    SAME_BYTES.store(same, Relaxed);
    COMPARED.store(false, Relaxed);

    let result = require_exact_request(expected, present.then_some(original));
    assert_eq!(COMPARED.load(Relaxed), present);
    if !present {
        assert_eq!(result.err(), Some(PreparedRequestMatchError::Missing));
    } else if !same {
        assert_eq!(result.err(), Some(PreparedRequestMatchError::Mismatch));
    } else {
        let matched = result.expect("equal bytes match");
        assert!(ptr::eq(matched, original));
    }
    kani::cover!(present && same && expected_length == REQUEST_WIRE_LIMIT);
    kani::cover!(present && !same && original_length == REQUEST_WIRE_LIMIT + 1);
    kani::cover!(!present);
}

// The full comparison proofs check the equality primitive independently.
// This model checks the wrapper's two input slices and every comparison result.
#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
fn observe_request_comparison<T: subtle::ConstantTimeEq>(original: &[T], expected: &[T]) -> Choice {
    assert!(!COMPARED.swap(true, Relaxed));
    assert!(ptr::eq(
        original.as_ptr().cast::<u8>(),
        ORIGINAL_BYTES.load(Relaxed).cast_const()
    ));
    assert!(ptr::eq(
        expected.as_ptr().cast::<u8>(),
        EXPECTED_BYTES.load(Relaxed).cast_const()
    ));
    assert_eq!(original.len(), ORIGINAL_LENGTH.load(Relaxed));
    assert_eq!(expected.len(), EXPECTED_LENGTH.load(Relaxed));
    Choice::from(u8::from(SAME_BYTES.load(Relaxed)))
}

#[kani::proof]
#[kani::unwind(3)]
fn foreign_request_lengths_are_rejected() {
    let expected: [u8; REQUEST_WIRE_LIMIT] = kani::any();
    let supplied: [u8; REQUEST_WIRE_LIMIT + 1] = kani::any();
    let expected_length = usize::from(kani::any::<u16>());
    let supplied_length = usize::from(kani::any::<u16>());
    kani::assume(expected_length <= REQUEST_WIRE_LIMIT);
    kani::assume(supplied_length <= supplied.len());
    kani::assume(expected_length != supplied_length);
    let result = require_exact_request(
        &expected[..expected_length],
        Some(&supplied[..supplied_length]),
    );
    assert_eq!(result, Err(PreparedRequestMatchError::Mismatch));
    kani::cover!(expected_length == REQUEST_WIRE_LIMIT && supplied_length == supplied.len());
}

fn request_fixture(tag: u8) -> Request {
    Request {
        protocol: Protocol::OpenId4Vp,
        response_mode: ResponseMode::DirectPost,
        nonce: [tag; DIGEST_WIDTH],
        audience_sha256: [2; DIGEST_WIDTH],
        transaction_data_sha256: [3; DIGEST_WIDTH],
        requested_claims_sha256: [4; DIGEST_WIDTH],
        verifier_policy_sha256: [5; DIGEST_WIDTH],
        transport_context_sha256: [6; DIGEST_WIDTH],
        issued_at_unix: ISSUED,
        expires_at_unix: EXPIRES,
    }
}

// The request interval is independently checked by the request harness.
#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
fn model_request_time(request: &Request, now: u64) -> Result<(), AuthError> {
    assert_eq!(request.issued_at_unix, ISSUED);
    assert_eq!(request.expires_at_unix, EXPIRES);
    if now == ISSUED {
        Ok(())
    } else {
        assert_eq!(now, EXPIRES);
        Err(AuthError::modeled(
            ZkPersonaCredentialEvidenceAuthReason::NotCurrent,
        ))
    }
}

#[allow(
    dead_code,
    reason = "Erasure happens after the harness last observes the request"
)]
fn drop_request(_: &mut Request) {}
