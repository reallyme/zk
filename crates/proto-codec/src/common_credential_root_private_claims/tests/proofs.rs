// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::mem::ManuallyDrop;

use super::{
    invalid, pb, require_claims_shape, require_issuer_binding, take_opening, EnumValue,
    ZkCommonCredentialRootClaimsReason as Reason, ZkCredentialHashAlgorithm,
};

#[kani::proof]
fn prepared_claims_require_version_and_opening_count() {
    let (version, openings): (u32, usize) = kani::any();
    let expected = version == 1 && openings >= 2 && openings <= 64;
    let result = require_claims_shape(version, openings);
    assert_eq!(result.is_ok(), expected);
    if let Err(error) = result {
        assert_eq!(error, invalid(Reason::InvalidEncoding));
    }
    kani::cover!(expected && openings == 2);
    kani::cover!(expected && openings == 64);
    kani::cover!(version == 1 && openings == 65);
}

#[kani::proof]
#[kani::unwind(34)]
fn prepared_claims_require_exact_issuer_and_lane() {
    const FIELD_MODEL_BYTES: usize = 33;
    let (authorized_root, authorized_binding): ([u8; 32], [u8; 32]) = kani::any();
    let (wire_root, wire_binding): ([u8; FIELD_MODEL_BYTES], [u8; FIELD_MODEL_BYTES]) = kani::any();
    let (root_len, binding_len, lane_raw, poseidon): (u8, u8, i32, bool) = kani::any();
    let (root_len, binding_len) = (usize::from(root_len), usize::from(binding_len));
    kani::assume(root_len <= FIELD_MODEL_BYTES && binding_len <= FIELD_MODEL_BYTES);
    let (approved_raw, approved_lane) = if poseidon {
        (2, ZkCredentialHashAlgorithm::Poseidon2)
    } else {
        (1, ZkCredentialHashAlgorithm::Sha256)
    };
    let exact_root = root_len == 32 && wire_root[..32] == authorized_root;
    let exact_binding = binding_len == 32 && wire_binding[..32] == authorized_binding;
    let expected = if !exact_root || !exact_binding {
        Some(Reason::BindingMismatch)
    } else if lane_raw != 1 && lane_raw != 2 {
        Some(Reason::InvalidEncoding)
    } else if lane_raw != approved_raw {
        Some(Reason::BindingMismatch)
    } else {
        None
    };
    let result = require_issuer_binding(
        &wire_root[..root_len],
        &wire_binding[..binding_len],
        EnumValue::from(lane_raw),
        authorized_root,
        authorized_binding,
        approved_lane,
    );
    assert_eq!(result.err().map(|error| error.reason()), expected);
    kani::cover!(expected.is_none() && poseidon);
    kani::cover!(expected.is_none() && !poseidon);
    kani::cover!(exact_root && exact_binding && lane_raw == 2 && !poseidon);
    kani::cover!(exact_root && exact_binding && lane_raw == 1 && poseidon);
    kani::cover!(exact_root && exact_binding && lane_raw == i32::MIN);
    kani::cover!(exact_root && binding_len == FIELD_MODEL_BYTES && lane_raw == approved_raw);
}

#[kani::proof]
#[kani::unwind(66)]
#[kani::stub(zeroize::optimization_barrier, zeroize_model::optimization_barrier)]
fn prepared_opening_preserves_ordered_fields() {
    const MAX_VALUE: usize = 64;
    const DEPTH: usize = 6;
    let name: [u8; 32] = kani::any();
    let salt: [u8; 16] = kani::any();
    let value: [u8; MAX_VALUE] = kani::any();
    let siblings: [[u8; 32]; DEPTH] = kani::any();
    let index: u32 = kani::any();
    let (value_len, checked_slot, checked_byte): (u8, u8, u8) = kani::any();
    let (value_len, checked_slot, checked_byte) = (
        usize::from(value_len),
        usize::from(checked_slot),
        usize::from(checked_byte),
    );
    kani::assume(value_len <= MAX_VALUE && checked_slot < DEPTH && checked_byte < 32);
    let mut wire = ManuallyDrop::new(pb::ZkCommonCredentialRootPrivateClaimOpening::default());
    wire.claim_name_hash = Vec::from(name);
    wire.claim_salt = Vec::from(salt);
    wire.claim_value = Vec::from(value);
    wire.claim_value.truncate(value_len);
    wire.leaf_index = index;
    wire.siblings = Vec::with_capacity(DEPTH);
    for bytes in siblings {
        let mut sibling = pb::ZkInputBytes32::default();
        sibling.value = Vec::from(bytes);
        wire.siblings.push(sibling);
    }
    let value_ptr = wire.claim_value.as_ptr();
    let result = take_opening(&mut wire);
    assert!(result.is_ok());
    match result {
        Ok(opening) => {
            let opening = ManuallyDrop::new(opening);
            assert_eq!(opening.name_hash(), name);
            assert_eq!(opening.salt(), &salt);
            assert_eq!(opening.value(), &value[..value_len]);
            assert_eq!(opening.value().as_ptr(), value_ptr);
            assert_eq!(opening.leaf_index(), index);
            assert_eq!(opening.siblings().len(), DEPTH);
            // The slot and byte are universally chosen, so one comparison
            // checks every sibling byte without expanding six slice loops.
            assert_eq!(
                opening.siblings()[checked_slot][checked_byte],
                siblings[checked_slot][checked_byte]
            );
        }
        Err(error) => assert_eq!(error, invalid(Reason::InvalidEncoding)),
    }
    kani::cover!(value_len == MAX_VALUE && index == u32::MAX && checked_slot == DEPTH - 1);
}

#[kani::proof]
fn opening_depth_guard_requires_exactly_six() {
    let depth: usize = kani::any();
    assert_eq!(crate::claim_tree::is_claim_tree_depth(depth), depth == 6);
    kani::cover!(depth == 5);
    kani::cover!(depth == 6);
    kani::cover!(depth == 7);
}

#[kani::proof]
#[kani::unwind(34)]
fn opening_field_conversion_requires_exact_width() {
    // The same conversion is used for the name, salt, and every sibling.
    let payload: [u8; 64] = kani::any();
    let (length, salt): (u8, bool) = kani::any();
    let length = usize::from(length);
    kani::assume(length <= payload.len());
    let field = &payload[..length];
    if salt {
        let result = super::fixed::<16>(field);
        assert_eq!(result.is_ok(), length == 16);
        match result {
            Ok(value) => assert_eq!(value.as_slice(), &payload[..16]),
            Err(error) => assert_eq!(error, invalid(Reason::InvalidEncoding)),
        }
    } else {
        let result = super::fixed::<32>(field);
        assert_eq!(result.is_ok(), length == 32);
        match result {
            Ok(value) => assert_eq!(value.as_slice(), &payload[..32]),
            Err(error) => assert_eq!(error, invalid(Reason::InvalidEncoding)),
        }
    }
    kani::cover!(salt && length == 16);
    kani::cover!(salt && length == 17);
    kani::cover!(!salt && length == 31);
    kani::cover!(!salt && length == 32);
    kani::cover!(!salt && length == payload.len());
}

#[path = "../../tests/zeroize_model.rs"]
mod zeroize_model;
