// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::{mem::ManuallyDrop, ptr};

use zeroize::Zeroizing;

use super::{
    verify_reserved_value, ZkCommonCredentialRootClaimOpening,
    ZkCommonCredentialRootDerivedLineage, ZkCommonCredentialRootLineageError,
    ZkCommonCredentialRootLineageReason as Reason, ZkCommonCredentialRootPrivateLineageMaterial,
    ZkCommonCredentialRootSubjectPublicKey, ZkIssuerPublicKey, FIELD_BYTES,
};

#[kani::proof]
#[kani::unwind(66)]
fn reserved_lineage_value_matches_both_hashes() {
    const VALUE_BYTES: usize = 2 * FIELD_BYTES;
    let (context, tag): ([u8; FIELD_BYTES], [u8; FIELD_BYTES]) = kani::any();
    let value: [u8; VALUE_BYTES + 1] = kani::any();
    let length: u8 = kani::any();
    let length = usize::from(length);
    kani::assume(length <= value.len());
    let derived = ManuallyDrop::new(ZkCommonCredentialRootDerivedLineage {
        context_hash: context,
        tag: Zeroizing::new(tag),
    });
    let has_context = value[..32] == context;
    let has_tag = value[32..64] == tag;
    let expected = length == 64 && has_context && has_tag;
    let result = verify_reserved_value(&value[..length], &derived);
    assert_eq!(result.is_ok(), expected);
    if let Err(error) = result {
        assert_eq!(error.reason(), Reason::OpeningMismatch);
    }
    kani::cover!(expected);
    kani::cover!(length == 64 && !has_context && has_tag);
    kani::cover!(length == 64 && has_context && !has_tag);
    kani::cover!(length == 65 && has_context && has_tag);
}

#[kani::proof]
#[kani::unwind(66)]
fn lineage_uses_original_inputs_and_only_first_opening() {
    let (root, nonce): ([u8; FIELD_BYTES], [u8; FIELD_BYTES]) = kani::any();
    let issuer = ZkIssuerPublicKey {
        x: kani::any(),
        y: kani::any(),
    };
    let subject = ZkCommonCredentialRootSubjectPublicKey {
        x: kani::any(),
        y: kani::any(),
    };
    let (present, off_by_one, derivation_fails): (bool, bool, bool) = kani::any();
    let value: [u8; 64] = kani::any();
    let ctx: [u8; 32] = value[..32].try_into().unwrap();
    let tag: [u8; 32] = value[32..].try_into().unwrap();
    let material = ManuallyDrop::new(ZkCommonCredentialRootPrivateLineageMaterial {
        root: Zeroizing::new(root),
        relationship_did: Zeroizing::new("did:me:restore-fixture".to_owned()),
        nonce: Zeroizing::new(nonce),
    });
    let mut first_value = value;
    if off_by_one {
        first_value[63] ^= 1;
    }
    // A matching later opening is never a substitute for the reserved slot.
    let openings = ManuallyDrop::new([
        ZkCommonCredentialRootClaimOpening::restore(
            [1; 32],
            Vec::from(first_value),
            [1; 16],
            0,
            Vec::new(),
        ),
        ZkCommonCredentialRootClaimOpening::restore(
            [2; 32],
            Vec::from(value),
            [2; 16],
            1,
            Vec::new(),
        ),
    ]);
    let openings = if present { &openings[..] } else { &[] };
    let mut calls = 0;
    let result = material.validate_with(
        issuer,
        subject,
        openings,
        |observed_root, observed_issuer, observed_did, observed_subject, observed_nonce| {
            calls += 1;
            assert!(ptr::eq(observed_root, material.root()));
            assert_eq!(observed_issuer, issuer);
            assert!(ptr::eq(observed_did, material.relationship_did()));
            assert_eq!(observed_subject, subject);
            assert!(ptr::eq(observed_nonce, material.nonce()));
            if derivation_fails {
                return Err(ZkCommonCredentialRootLineageError {
                    reason: Reason::DerivationFailed,
                });
            }
            Ok(ZkCommonCredentialRootDerivedLineage {
                context_hash: ctx,
                tag: Zeroizing::new(tag),
            })
        },
    );
    let expected = if derivation_fails {
        Some(Reason::DerivationFailed)
    } else if !present || off_by_one {
        Some(Reason::OpeningMismatch)
    } else {
        None
    };
    assert_eq!(calls, 1);
    assert_eq!(result.err().map(|err| err.reason()), expected);
    kani::cover!(expected.is_none());
    kani::cover!(!derivation_fails && present && off_by_one);
    kani::cover!(!derivation_fails && !present);
    kani::cover!(derivation_fails && present && !off_by_one);
}
