// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    errors::{ZkError, ZkErrorReason},
    issuer_status::{ZkIssuerStatusFeed, ZkIssuerStatusPurpose},
    keys::ZkIssuerPublicKey,
};

use super::ZkIssuerCredentialStatusStatement;

#[kani::proof]
#[kani::unwind(35)]
fn status_qualified_credential_join_requires_the_exact_issuer_expiry_and_commitment() {
    let proof_key = arbitrary_key();
    let proof_expiry: u64 = kani::any();
    let proof_binding: [u8; 32] = kani::any();
    let claimed_key = if kani::any() {
        proof_key
    } else {
        arbitrary_key()
    };
    let claimed_expiry = if kani::any() {
        proof_expiry
    } else {
        kani::any()
    };
    let claimed_binding = if kani::any() {
        proof_binding
    } else {
        kani::any()
    };

    let statement = ZkIssuerCredentialStatusStatement::from_parts(
        proof_key,
        proof_expiry,
        proof_binding,
        ZkIssuerStatusFeed {
            root: [1; 32],
            length: 2,
            list_id: [2; 32],
            url_hash: [3; 32],
            purpose: ZkIssuerStatusPurpose::Revocation,
        },
        40,
    );
    let issuer_matches = proof_key.x == claimed_key.x && proof_key.y == claimed_key.y;
    let expiry_matches = proof_expiry == claimed_expiry;
    let binding_matches = proof_binding == claimed_binding;
    let result = statement.validate_claim_binding(claimed_key, claimed_expiry, &claimed_binding);
    assert_eq!(
        result,
        if issuer_matches && expiry_matches && binding_matches {
            Ok(())
        } else {
            Err(ZkError::new(ZkErrorReason::BindingMismatch))
        },
    );

    kani::cover!(result.is_ok());
    kani::cover!(!issuer_matches && expiry_matches && binding_matches && result.is_err());
    kani::cover!(issuer_matches && !expiry_matches && binding_matches && result.is_err());
    kani::cover!(issuer_matches && expiry_matches && !binding_matches && result.is_err());
}

fn arbitrary_key() -> ZkIssuerPublicKey {
    ZkIssuerPublicKey {
        x: kani::any(),
        y: kani::any(),
    }
}

mod acceptance;
mod feed;
