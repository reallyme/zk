// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::mem::ManuallyDrop;

use super::{
    invalid, pb, require_issuer_envelope, require_payload_shape, restore_wallet_components,
    LineageParts, ZkWalletStoredCredentialReason as Reason,
};

#[kani::proof]
#[kani::unwind(35)]
fn wallet_requires_claims_then_matching_lineage() {
    let (claim_ok, lineage_present, lineage_ok): (bool, bool, bool) = kani::any();
    let (restored_claims, restored_lineage): (u64, u64) = kani::any();
    let claims_pb: [u8; 32] = kani::any();
    let mut wire = ManuallyDrop::new(pb::ZkCommonCredentialRootPrivateLineageMaterial::default());
    wire.root = vec![1; 32];
    wire.relationship_did = "did:me:retained".to_owned();
    wire.nonce = vec![2; 32];
    let did_ptr = wire.relationship_did.as_ptr();
    let calls = core::cell::Cell::new(0);
    let result = restore_wallet_components(
        &claims_pb,
        lineage_present.then_some(&mut *wire),
        |original| {
            assert_eq!(calls.replace(1), 0);
            assert!(core::ptr::eq(original, claims_pb.as_slice()));
            if claim_ok {
                Ok(restored_claims)
            } else {
                Err(invalid(Reason::PrivateClaimMismatch))
            }
        },
        |parts, claims| {
            assert_eq!(calls.replace(2), 1);
            assert!(claim_ok && lineage_present);
            assert_eq!(*claims, restored_claims);
            let parts = ManuallyDrop::new(parts);
            assert_eq!(parts.relationship_did.as_ptr(), did_ptr);
            if lineage_ok {
                Ok(restored_lineage)
            } else {
                Err(invalid(Reason::PrivateLineageMismatch))
            }
        },
    );
    let expected = if !claim_ok {
        Err(invalid(Reason::PrivateClaimMismatch))
    } else if !lineage_present {
        Err(invalid(Reason::InvalidEncoding))
    } else if !lineage_ok {
        Err(invalid(Reason::PrivateLineageMismatch))
    } else {
        Ok((restored_claims, restored_lineage))
    };
    assert_eq!(result, expected);
    assert_eq!(calls.get(), if claim_ok && lineage_present { 2 } else { 1 });
    if !claim_ok {
        assert_eq!(wire.relationship_did.as_ptr(), did_ptr);
    }
    kani::cover!(claim_ok && lineage_present && lineage_ok);
    kani::cover!(!claim_ok && lineage_present && lineage_ok);
    kani::cover!(claim_ok && !lineage_present);
    kani::cover!(claim_ok && lineage_present && !lineage_ok);
}

#[kani::proof]
fn wallet_header_requires_exact_version_and_limits() {
    let (version, envelope_len, prepared_len): (u32, usize, usize) = kani::any();
    let exact = version == 2
        && envelope_len != 0
        && envelope_len <= 1_048_576
        && prepared_len != 0
        && prepared_len <= 32_768;
    let result = require_payload_shape(version, envelope_len, prepared_len);
    assert_eq!(result.is_ok(), exact);
    if let Err(error) = result {
        assert_eq!(error, invalid(Reason::InvalidEncoding));
    }
    kani::cover!(exact && envelope_len == 1_048_576 && prepared_len == 32_768);
    kani::cover!(version == 2 && envelope_len == 1_048_577 && prepared_len == 32_768);
    kani::cover!(version == 2 && envelope_len == 1_048_576 && prepared_len == 32_769);
}

#[kani::proof]
#[kani::unwind(66)]
fn wallet_gate_compares_the_whole_envelope() {
    const MODEL_CAP: usize = 64;
    let (stored, authenticated): ([u8; MODEL_CAP], [u8; MODEL_CAP]) = kani::any();
    let (left_len, right_len): (u8, u8) = kani::any();
    let (version, prepared_len): (u32, usize) = kani::any();
    let left_len = usize::from(left_len);
    let right_len = usize::from(right_len);
    kani::assume(left_len <= MODEL_CAP && right_len <= MODEL_CAP);
    let same_bytes = stored
        .iter()
        .zip(authenticated)
        .enumerate()
        .all(|(index, (left, right))| index >= left_len || *left == right);
    let exact = left_len == right_len && same_bytes && left_len != 0;
    let expected = version == 2 && prepared_len != 0 && prepared_len <= 32_768 && exact;
    let result = require_issuer_envelope(
        version,
        &stored[..left_len],
        prepared_len,
        &authenticated[..right_len],
    );
    assert_eq!(result.is_ok(), expected);
    if let Err(error) = result {
        assert_eq!(error, invalid(Reason::InvalidEncoding));
    }
    kani::cover!(expected && left_len == MODEL_CAP);
    kani::cover!(
        version == 2 && prepared_len == 1 && same_bytes && right_len > left_len && left_len > 0
    );
    kani::cover!(
        version == 2 && prepared_len == 1 && left_len == right_len && left_len > 0 && !same_bytes
    );
}

#[kani::proof]
#[kani::unwind(66)]
fn wallet_lineage_projection_preserves_parts() {
    const SCALAR_CAP: usize = 64;
    const DID_CAP: usize = 2_048;
    const DID_MODEL: &str = match str::from_utf8(&[b'd'; DID_CAP + 1]) {
        Ok(did) => did,
        Err(_) => panic!("the modeled relationship identifier is ASCII"),
    };
    let (root, nonce): ([u8; SCALAR_CAP], [u8; SCALAR_CAP]) = kani::any();
    let (root_len, nonce_len, did_len, present): (u8, u8, u16, bool) = kani::any();
    let (root_len, nonce_len, did_len) = (
        usize::from(root_len),
        usize::from(nonce_len),
        usize::from(did_len),
    );
    kani::assume(root_len <= SCALAR_CAP && nonce_len <= SCALAR_CAP && did_len <= DID_MODEL.len());
    let mut wire = pb::ZkCommonCredentialRootPrivateLineageMaterial::default();
    wire.root = Vec::from(root);
    wire.root.truncate(root_len);
    wire.nonce = Vec::from(nonce);
    wire.nonce.truncate(nonce_len);
    wire.relationship_did = DID_MODEL.to_owned();
    wire.relationship_did.truncate(did_len);
    let did_ptr = wire.relationship_did.as_ptr();
    let mut wire = ManuallyDrop::new(wire);
    let expected = present && root_len == 32 && nonce_len == 32 && (1..=DID_CAP).contains(&did_len);
    let result = LineageParts::take_from(present.then_some(&mut *wire));
    assert_eq!(result.is_ok(), expected);
    match result {
        Ok(parts) => {
            // The moved allocation retains all original UTF-8 bytes.
            let parts = ManuallyDrop::new(parts);
            assert_eq!(parts.root.as_slice(), &root[..32]);
            assert_eq!(parts.nonce.as_slice(), &nonce[..32]);
            assert_eq!(parts.relationship_did.as_ptr(), did_ptr);
            assert_eq!(parts.relationship_did.len(), did_len);
            assert!(wire.relationship_did.is_empty());
        }
        Err(error) => assert_eq!(error, invalid(Reason::InvalidEncoding)),
    }
    kani::cover!(expected && did_len == DID_CAP);
    kani::cover!(present && root_len == 32 && nonce_len == 32 && did_len > DID_CAP);
    kani::cover!(!present && root_len == 32 && nonce_len == 32 && did_len == 1);
}
