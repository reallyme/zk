// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::{
    cell::Cell,
    mem::ManuallyDrop,
    ptr::null_mut,
    sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering::Relaxed},
};

use buffa::{
    bytes::Buf,
    encoding::{varint_len, Tag, WireType},
    DecodeContext, DecodeError, Message, MessageField,
};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;

use super::{invalid, AttestationParts, FIELD_BYTES, MAX_ROOT_ASSURANCE_ATTESTATION_BYTES};

const WIRE_CAP: usize = MAX_ROOT_ASSURANCE_ATTESTATION_BYTES;

#[kani::proof]
#[kani::unwind(5)]
#[kani::stub(buffa::encoding::decode_varint, observed_varint)]
fn generated_attestation_version_preserves_wire_value() {
    check_unsigned_field::<1>();
}

#[kani::proof]
#[kani::unwind(5)]
#[kani::stub(buffa::encoding::decode_varint, observed_varint)]
fn generated_attestation_issued_preserves_wire_value() {
    check_unsigned_field::<4>();
}

#[kani::proof]
#[kani::unwind(5)]
#[kani::stub(buffa::encoding::decode_varint, observed_varint)]
fn generated_attestation_expiry_preserves_wire_value() {
    check_unsigned_field::<5>();
}

#[kani::proof]
#[kani::unwind(5)]
#[kani::stub(buffa::encoding::decode_varint, observed_varint)]
fn generated_attestation_epoch_preserves_wire_value() {
    check_unsigned_field::<6>();
}

fn check_unsigned_field<const TAG: u32>() {
    let (valid_type, complete): (bool, bool) = kani::any();
    let (version, issued, expires, epoch): (u32, u64, u64, u32) = kani::any();
    let wide: u64 = kani::any();
    let [a, b, c, d, _, _, _, _] = wide.to_le_bytes();
    let low_word = u32::from_le_bytes([a, b, c, d]);
    let frame: [u8; 11] = kani::any();
    let extent = usize::from(kani::any::<u8>());
    kani::assume(extent < frame.len());
    kani::assume(!complete || extent >= varint_len(wide));
    FRAME_START.store(frame.as_ptr().cast_mut(), Relaxed);
    VARINT_WIDTH.store(extent, Relaxed);
    VARINT_VALUE.store(wide, Relaxed);
    VARINT_COMPLETE.store(complete, Relaxed);
    let mut remaining = frame.as_slice();
    let unknown = Cell::new(0);
    let context = DecodeContext::new(super::RECURSION_LIMIT, &unknown);
    let wire_type = if valid_type {
        WireType::Varint
    } else {
        WireType::LengthDelimited
    };
    let mut wire = ManuallyDrop::new(pb::ZkRootAssuranceAttestation::default());
    wire.format_version = version;
    wire.issued_unix = issued;
    wire.expires_unix = expires;
    wire.epoch = epoch;
    let expected_success = valid_type && complete;
    let result = wire.merge_field(Tag::new(TAG, wire_type), &mut remaining, context);
    assert_eq!(result.is_ok(), expected_success);
    if valid_type && !complete {
        assert!(matches!(result, Err(DecodeError::UnexpectedEof)));
    }
    assert!(core::ptr::eq(
        remaining,
        &frame[if valid_type { extent } else { 0 }..]
    ));
    assert_eq!(
        wire.format_version,
        if expected_success && TAG == 1 {
            low_word
        } else {
            version
        }
    );
    assert_eq!(
        wire.issued_unix,
        if expected_success && TAG == 4 {
            wide
        } else {
            issued
        }
    );
    assert_eq!(
        wire.expires_unix,
        if expected_success && TAG == 5 {
            wide
        } else {
            expires
        }
    );
    assert_eq!(
        wire.epoch,
        if expected_success && TAG == 6 {
            low_word
        } else {
            epoch
        }
    );
    kani::cover!(expected_success && wide == u64::MAX);
    kani::cover!(valid_type && !complete);
    kani::cover!(!valid_type);
}

static FRAME_START: AtomicPtr<u8> = AtomicPtr::new(null_mut());
static VARINT_WIDTH: AtomicUsize = AtomicUsize::new(0);
static VARINT_VALUE: AtomicU64 = AtomicU64::new(0);
static VARINT_COMPLETE: AtomicBool = AtomicBool::new(false);

// The shared varint proof establishes the value and cursor contracts. Model
// those effects here to isolate the generated dispatch and scalar conversion.
#[allow(
    dead_code,
    reason = "Kani calls this function through the stub annotation"
)]
fn observed_varint(buf: &mut impl Buf) -> Result<u64, DecodeError> {
    assert!(core::ptr::eq(
        buf.chunk().as_ptr(),
        FRAME_START.load(Relaxed)
    ));
    buf.advance(VARINT_WIDTH.load(Relaxed));
    if VARINT_COMPLETE.load(Relaxed) {
        Ok(VARINT_VALUE.load(Relaxed))
    } else {
        Err(DecodeError::UnexpectedEof)
    }
}

#[kani::proof]
#[kani::unwind(66)]
fn attestation_wire_projection_preserves_signed_fields() {
    let lengths: [u16; 5] = kani::any();
    let lengths = lengths.map(usize::from);
    kani::assume(lengths.iter().all(|length| *length <= WIRE_CAP));
    let [root_len, policy_len, x_len, y_len, signature_len] = lengths;
    let [root, policy, x, y, signature]: [[u8; WIRE_CAP]; 5] = kani::any();
    let (version, issued, expires, epoch, signer_present): (u32, u64, u64, u32, bool) = kani::any();
    let signer = if signer_present {
        MessageField::some(pb::ZkP256PublicKey {
            x: field_at_length(x, x_len),
            y: field_at_length(y, y_len),
            ..Default::default()
        })
    } else {
        MessageField::none()
    };
    // Erasure is outside this proof's wire-to-fields contract.
    let mut wire = ManuallyDrop::new(pb::ZkRootAssuranceAttestation::default());
    wire.format_version = version;
    wire.root_commitment = field_at_length(root, root_len);
    wire.assurance_policy_id = field_at_length(policy, policy_len);
    wire.issued_unix = issued;
    wire.expires_unix = expires;
    wire.epoch = epoch;
    wire.signer = signer;
    wire.signature = field_at_length(signature, signature_len);
    let exact_widths = lengths == [32, 32, 32, 32, 64];
    let result = AttestationParts::read(&wire);
    assert_eq!(
        result.is_ok(),
        version == 1 && signer_present && exact_widths
    );
    match result {
        Ok(parts) => {
            let parts = ManuallyDrop::new(parts);
            assert_eq!(parts.root_commitment.as_slice(), &root[..FIELD_BYTES]);
            assert_eq!(parts.assurance_policy_id.as_slice(), &policy[..FIELD_BYTES]);
            assert_eq!(parts.issued_unix, issued);
            assert_eq!(parts.expires_unix, expires);
            assert_eq!(parts.epoch, epoch);
            assert_eq!(parts.signer.x.as_slice(), &x[..FIELD_BYTES]);
            assert_eq!(parts.signer.y.as_slice(), &y[..FIELD_BYTES]);
            assert_eq!(parts.signature.as_slice(), &signature[..64]);
        }
        Err(error) => assert_eq!(error, invalid()),
    }
    kani::cover!(version == 1 && signer_present && exact_widths && epoch == 0);
    kani::cover!(version == 1 && signer_present && exact_widths && epoch == u32::MAX);
    kani::cover!(version == 1 && !signer_present && exact_widths);
    kani::cover!(version == 1 && signer_present && policy_len == WIRE_CAP);
    kani::cover!(version != 1 && signer_present && exact_widths);
}

fn field_at_length(storage: [u8; WIRE_CAP], length: usize) -> Vec<u8> {
    let mut field = Vec::from(storage);
    field.truncate(length);
    field
}
