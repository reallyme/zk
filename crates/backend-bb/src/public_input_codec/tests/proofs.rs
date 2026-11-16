// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    circuits::ZkCredentialHashAlgorithm,
    claim_bundle::{ZkClaimProofBundleKind, ZkClaimProofBundleStage},
    errors::ZkErrorReason,
    proofs::{ZkPublicInputDescriptor, ZkPublicInputType},
};

use super::{
    encode_byte_elements, encode_value, take_compact_value, take_field_payload,
    take_serialized_field, BARRETENBERG_FIELD_BYTES,
};

#[kani::proof]
fn serialized_field_cursor_requires_one_complete_field() {
    const WIDTH: usize = BARRETENBERG_FIELD_BYTES;
    let input = [0_u8; 2 * WIDTH];
    let start: usize = kani::any();
    let mut cursor = start;
    let result = take_serialized_field(&input, &mut cursor).map_err(|error| error.reason());
    if start > usize::MAX - WIDTH {
        assert_eq!(result, Err(ZkErrorReason::LengthOverflow));
        assert_eq!(cursor, start);
    } else if start > input.len() - WIDTH {
        assert_eq!(result, Err(ZkErrorReason::InvalidProofEncoding));
        assert_eq!(cursor, start);
    } else {
        assert_eq!(cursor, start + WIDTH);
        let field = result.expect("a complete field returns its original slice");
        assert!(core::ptr::eq(field, &input[start..cursor]));
    }
    kani::cover!(start == input.len() - WIDTH && result.is_ok());
    kani::cover!(result == Err(ZkErrorReason::LengthOverflow));
}

#[kani::proof]
#[kani::unwind(34)]
fn compact_decoder_accepts_exactly_the_zero_padded_field_payload() {
    const WIDTH: usize = BARRETENBERG_FIELD_BYTES;
    let field: [u8; WIDTH] = kani::any();
    let length = if kani::any() {
        1
    } else if kani::any() {
        4
    } else {
        8
    };
    let canonical = field[..WIDTH - length].iter().all(|byte| *byte == 0);
    let mut cursor = 0;
    let result = take_field_payload(&field, &mut cursor, length).map_err(|error| error.reason());
    assert_eq!(cursor, WIDTH);
    if canonical {
        let decoded = result.expect("zero padding admits the original payload");
        assert!(core::ptr::eq(decoded, &field[WIDTH - length..]));
    } else {
        assert_eq!(result, Err(ZkErrorReason::InvalidProofEncoding));
    }
    kani::cover!(length == 1 && canonical);
    kani::cover!(length == 4 && canonical);
    kani::cover!(length == 8 && canonical);
    kani::cover!(!canonical && result.is_err());
}

#[kani::proof]
fn compact_field_slice_advances_only_over_the_exact_requested_bytes() {
    let input: [u8; 12] = kani::any();
    let start: usize = kani::any();
    let width: usize = kani::any();
    let mut cursor = start;
    let result = take_compact_value(&input, &mut cursor, width);

    if width > usize::MAX - start {
        assert_eq!(
            result.map_err(|error| error.reason()),
            Err(ZkErrorReason::LengthOverflow)
        );
        assert_eq!(cursor, start);
    } else if start + width > input.len() {
        assert_eq!(
            result.map_err(|error| error.reason()),
            Err(ZkErrorReason::InvalidProofEncoding)
        );
        assert_eq!(cursor, start);
    } else {
        let field = result.expect("an in-bounds range must return the original slice");
        assert_eq!(cursor, start + width);
        assert!(core::ptr::eq(field, &input[start..cursor]));
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn compact_scalar_encoding_preserves_every_byte_in_canonical_field_order() {
    let input = if kani::any() {
        ZkPublicInputType::U32
    } else {
        ZkPublicInputType::U64
    };
    let width = if input == ZkPublicInputType::U32 {
        4
    } else {
        8
    };
    let data: [u8; 8] = kani::any();
    let compact = &data[..width];
    let mut encoded = Vec::with_capacity(BARRETENBERG_FIELD_BYTES);
    let result = encode_value(input, compact, &mut encoded);
    assert!(result.is_ok());
    assert_eq!(encoded.len(), 32);
    let offset: usize = kani::any();
    kani::assume(offset < 32);
    let expected = if offset < 32 - width {
        0
    } else {
        compact[offset - (32 - width)]
    };
    assert_eq!(encoded[offset], expected);
}

#[kani::proof]
#[kani::unwind(5)]
fn compact_byte_elements_keep_their_order_and_zero_padding() {
    // Each iteration emits one field without inspecting earlier inputs.
    // Two distinct symbolic bytes also exercise the append boundary.
    let compact: [u8; 2] = kani::any();
    let mut encoded = Vec::with_capacity(compact.len() * BARRETENBERG_FIELD_BYTES);
    assert!(encode_byte_elements(&compact, &mut encoded).is_ok());
    assert_eq!(encoded.len(), 64);
    let offset: usize = kani::any();
    kani::assume(offset < 64);
    assert_eq!(
        encoded[offset],
        if offset % 32 == 31 {
            compact[offset / 32]
        } else {
            0
        }
    );
}

#[kani::proof]
#[kani::unwind(20)]
fn every_claim_bundle_stage_uses_only_the_proved_compact_field_types() {
    let profile = if kani::any() {
        ZkClaimProofBundleKind::CredentialSubjectClaimV1
    } else {
        ZkClaimProofBundleKind::PrivatePersonaClaimV1
    };
    let lane = if kani::any() {
        ZkCredentialHashAlgorithm::Sha256
    } else {
        ZkCredentialHashAlgorithm::Poseidon2
    };
    let stage = if kani::any() {
        if kani::any() {
            ZkClaimProofBundleStage::Session
        } else {
            ZkClaimProofBundleStage::CredentialEnvelope
        }
    } else if kani::any() {
        ZkClaimProofBundleStage::CredentialRoot
    } else {
        ZkClaimProofBundleStage::Claim
    };
    let descriptor = ZkPublicInputDescriptor::for_circuit(profile.source_ref(lane, stage))
        .expect("every required stage must have a compact ABI");
    let mut bytes = 0;
    let mut elements = 0;
    for field in descriptor.fields() {
        let (field_bytes, field_elements) = match field.input_type {
            ZkPublicInputType::Bytes32 => (32, 32),
            ZkPublicInputType::Bytes64 => (64, 64),
            ZkPublicInputType::U64 => (8, 1),
            ZkPublicInputType::U32 => (4, 1),
            _ => {
                assert!(false, "required stage uses an unproved compact field type");
                (0, 0)
            }
        };
        assert_eq!(field.input_type.encoded_len(), field_bytes);
        assert_eq!(field.input_type.flattened_element_count(), field_elements);
        bytes += field_bytes;
        elements += field_elements;
    }
    assert_eq!(descriptor.encoded_len(), Ok(bytes));
    assert_eq!(descriptor.flattened_element_count(), Ok(elements));
}
