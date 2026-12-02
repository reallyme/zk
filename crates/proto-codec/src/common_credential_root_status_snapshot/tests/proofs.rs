// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::{cell::Cell, mem::ManuallyDrop};

use buffa::{
    bytes::Buf,
    encoding::{encode_varint, Tag, WireType},
    DecodeContext, DecodeError, Message, MessageField,
};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;

use super::{invalid, SnapshotParts, MAX_ROOT_STATUS_SNAPSHOT_BYTES};

const WIRE_CAP: usize = MAX_ROOT_STATUS_SNAPSHOT_BYTES;
const FIELD_BYTES: usize = 32;
const SIGNATURE_BYTES: usize = 2 * FIELD_BYTES;

#[kani::proof]
#[kani::unwind(66)]
fn snapshot_wire_fields_require_v1_and_exact_widths_and_preserve_original_metadata() {
    let lengths: [u16; 4] = kani::any();
    let lengths = lengths.map(usize::from);
    kani::assume(lengths.iter().all(|length| *length <= WIRE_CAP));
    let [root_len, x_len, y_len, signature_len] = lengths;
    let [root, x, y, signature]: [[u8; WIRE_CAP]; 4] = kani::any();
    let (issued, expires, sequence): (u64, u64, u64) = kani::any();
    let present: bool = kani::any();
    let version: u32 = kani::any();
    let signer = if present {
        MessageField::some(pb::ZkP256PublicKey {
            x: field_at_length(x, x_len),
            y: field_at_length(y, y_len),
            ..Default::default()
        })
    } else {
        MessageField::none()
    };
    let mut wire = pb::ZkRootStatusSnapshot::default();
    wire.format_version = version;
    wire.status_root = field_at_length(root, root_len);
    wire.issued_unix = issued;
    wire.expires_unix = expires;
    wire.sequence = sequence;
    wire.signer = signer;
    wire.signature = field_at_length(signature, signature_len);

    // This proof covers field admission. The generated-owner erasure
    // contract has separate regression coverage.
    let wire = ManuallyDrop::new(wire);
    let widths_match = lengths == [FIELD_BYTES, FIELD_BYTES, FIELD_BYTES, SIGNATURE_BYTES];
    let result = SnapshotParts::read(&wire);
    let accepted = version == 1 && present && widths_match;
    assert_eq!(result.is_ok(), accepted);
    match result {
        Ok(parts) => {
            let parts = ManuallyDrop::new(parts);
            assert_eq!(parts.status_root.as_slice(), &root[..FIELD_BYTES]);
            assert_eq!(parts.issued_unix, issued);
            assert_eq!(parts.expires_unix, expires);
            assert_eq!(parts.sequence, sequence);
            assert_eq!(parts.signer.x.as_slice(), &x[..FIELD_BYTES]);
            assert_eq!(parts.signer.y.as_slice(), &y[..FIELD_BYTES]);
            assert_eq!(parts.signature.as_slice(), &signature[..SIGNATURE_BYTES]);
        }
        Err(error) => assert_eq!(error, invalid()),
    }
    kani::cover!(accepted && expires == u64::MAX && sequence == u64::MAX);
    kani::cover!(version != 1 && present && widths_match);
    kani::cover!(!present && widths_match);
    kani::cover!(present && root_len == WIRE_CAP && signature_len == 0);
    kani::cover!(present && x_len == FIELD_BYTES - 1 && y_len == FIELD_BYTES + 1);
}

fn field_at_length(storage: [u8; WIRE_CAP], length: usize) -> Vec<u8> {
    let mut field = Vec::from(storage);
    field.truncate(length);
    field
}

#[kani::proof]
#[kani::unwind(13)]
#[kani::stub(zeroize::optimization_barrier, zeroize_model::optimization_barrier)]
fn generated_snapshot_scalar_fields_preserve_unsigned_values_and_the_original_suffix() {
    let field: u8 = kani::any();
    kani::assume(field < 4);
    let (version, issued, expires, sequence): (u32, u64, u64, u64) = kani::any();
    let mut wire = pb::ZkRootStatusSnapshot::default();
    wire.format_version = version;
    wire.issued_unix = issued;
    wire.expires_unix = expires;
    wire.sequence = sequence;
    let new_version: u32 = kani::any();
    let new_value: u64 = kani::any();
    let (number, value) = match field {
        0 => (1, u64::from(new_version)),
        1 => (3, new_value),
        2 => (4, new_value),
        _ => (5, new_value),
    };
    let mut frame = Vec::with_capacity(11);
    encode_varint(value, &mut frame);
    let end = frame.len();
    frame.push(kani::any());
    let mut remaining = frame.as_slice();
    let unknown = Cell::new(0);
    let context = DecodeContext::new(super::RECURSION_LIMIT, &unknown);
    assert!(wire
        .merge_field(Tag::new(number, WireType::Varint), &mut remaining, context)
        .is_ok());

    assert!(core::ptr::eq(remaining, &frame[end..]));
    assert_eq!(
        wire.format_version,
        if field == 0 { new_version } else { version }
    );
    assert_eq!(
        wire.issued_unix,
        if field == 1 { new_value } else { issued }
    );
    assert_eq!(
        wire.expires_unix,
        if field == 2 { new_value } else { expires }
    );
    assert_eq!(wire.sequence, if field == 3 { new_value } else { sequence });
    kani::cover!(wire.format_version == u32::MAX && field == 0);
    kani::cover!(wire.sequence == u64::MAX && field == 3);
}

#[kani::proof]
#[kani::unwind(5)]
#[kani::stub(buffa::types::merge_bytes, model_snapshot_payload_copy)]
#[kani::stub(zeroize::optimization_barrier, zeroize_model::optimization_barrier)]
fn generated_snapshot_root_payload_routes_original_buffer_and_propagates_copy_errors() {
    check_snapshot_payload_dispatch::<false, true>();
}

#[kani::proof]
#[kani::unwind(5)]
#[kani::stub(buffa::types::merge_bytes, model_snapshot_payload_copy)]
#[kani::stub(zeroize::optimization_barrier, zeroize_model::optimization_barrier)]
fn generated_snapshot_signature_payload_routes_original_buffer_and_propagates_copy_errors() {
    check_snapshot_payload_dispatch::<true, true>();
}

#[kani::proof]
#[kani::unwind(5)]
#[kani::stub(buffa::types::merge_bytes, model_snapshot_payload_copy)]
#[kani::stub(zeroize::optimization_barrier, zeroize_model::optimization_barrier)]
fn generated_snapshot_root_payload_rejects_wrong_wire_type_without_mutation() {
    check_snapshot_payload_dispatch::<false, false>();
}

#[kani::proof]
#[kani::unwind(5)]
#[kani::stub(buffa::types::merge_bytes, model_snapshot_payload_copy)]
#[kani::stub(zeroize::optimization_barrier, zeroize_model::optimization_barrier)]
fn generated_snapshot_signature_payload_rejects_wrong_wire_type_without_mutation() {
    check_snapshot_payload_dispatch::<true, false>();
}

// Separate dispatch cases keep allocator alias analysis local while retaining
// every combination of field, wire type, payload marker and prior field value.
fn check_snapshot_payload_dispatch<const SIGNATURE_FIELD: bool, const LENGTH_DELIMITED: bool>() {
    let signature_field = SIGNATURE_FIELD;
    let length_delimited = LENGTH_DELIMITED;
    let previous_root: u8 = kani::any();
    let previous_signature: u8 = kani::any();
    let original: [u8; 2] = kani::any();
    let [marker, _] = original;
    let mut remaining = original.as_slice();
    let mut wire = ManuallyDrop::new(pb::ZkRootStatusSnapshot::default());
    wire.status_root = vec![previous_root];
    wire.signature = vec![previous_signature];
    let field = if signature_field { 7 } else { 2 };
    let wire_type = if length_delimited {
        WireType::LengthDelimited
    } else {
        WireType::Varint
    };
    let unknown = Cell::new(0);
    let context = DecodeContext::new(super::RECURSION_LIMIT, &unknown);
    let result = wire.merge_field(Tag::new(field, wire_type), &mut remaining, context);
    let (selected, other, previous, original_untouched) = if signature_field {
        (
            &wire.signature,
            &wire.status_root,
            previous_signature,
            previous_root,
        )
    } else {
        (
            &wire.status_root,
            &wire.signature,
            previous_root,
            previous_signature,
        )
    };
    assert_eq!(other.as_slice(), &[original_untouched]);
    if length_delimited {
        assert!(core::ptr::eq(remaining, &original[1..]));
        if marker == 0 {
            assert!(matches!(result, Err(DecodeError::UnexpectedEof)));
            assert!(selected.is_empty());
        } else {
            assert!(result.is_ok());
            assert_eq!(selected.as_slice(), &[marker]);
        }
    } else {
        assert!(result.is_err());
        assert!(core::ptr::eq(remaining, original.as_slice()));
        assert_eq!(selected.as_slice(), &[previous]);
    }
    if length_delimited {
        kani::cover!(marker != 0);
        kani::cover!(marker == 0);
    } else {
        kani::cover!(result.is_err());
    }
}

// The shared payload proof checks Buffa's copy over its full length range.
// Here a byte supplied by the original buffer identifies the transfer so
// this proof can focus on generated dispatch and its error path.
fn model_snapshot_payload_copy(value: &mut Vec<u8>, buf: &mut impl Buf) -> Result<(), DecodeError> {
    let marker = buf.get_u8();
    if marker == 0 {
        return Err(DecodeError::UnexpectedEof);
    }
    *value = vec![marker];
    Ok(())
}

#[path = "../../tests/zeroize_model.rs"]
mod zeroize_model;
