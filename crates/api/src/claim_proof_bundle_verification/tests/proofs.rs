// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    errors::ZkErrorReason,
    public_inputs::{HASH_BYTES, VALUE_BYTES},
};

use super::{
    validate_presentation_expiry, ZkClaimProofBundleKind, ZkClaimedStatement, ZkIssuerPublicKey,
    ZkPersonaPublicKey, ZkPresentationBoundClaimBundleVerification,
    ZkPresentationBoundClaimStatement, ZkProofSuite, MAX_PRESENTATION_LIFETIME_SECONDS,
};

#[kani::proof]
fn bundle_expiry_enforces_a_strict_bounded_lifetime() {
    let expiry: u64 = kani::any();
    let now: u64 = kani::any();

    // The request constructor checks the trusted clock for zero before calling
    // this helper. The arithmetic property itself holds for all u64 pairs.
    let remaining = i128::from(expiry) - i128::from(now);
    let expected = if remaining <= 0 {
        Err(ZkErrorReason::PresentationExpired)
    } else if remaining > i128::from(MAX_PRESENTATION_LIFETIME_SECONDS) {
        Err(ZkErrorReason::PresentationExpiryTooFar)
    } else {
        Ok(())
    };

    assert_eq!(
        validate_presentation_expiry(expiry, now).map_err(|error| error.reason()),
        expected
    );
}

#[kani::proof]
#[kani::unwind(66)]
#[kani::stub(<ZkClaimedStatement as core::ops::Drop>::drop, drop_claimed)]
#[kani::stub(<ZkPresentationBoundClaimStatement as core::ops::Drop>::drop, drop_bound)]
fn verified_bundle_result_preserves_the_statement_and_evidence_metadata() {
    let kind = ZkClaimProofBundleKind::ALL[bounded_index(ZkClaimProofBundleKind::ALL.len())];
    let suite = ZkProofSuite::ALL[bounded_index(ZkProofSuite::ALL.len())];
    let stage_count: u8 = kani::any();
    let issuer = ZkIssuerPublicKey {
        x: kani::any(),
        y: kani::any(),
    };
    let persona = kani::any::<bool>().then(|| ZkPersonaPublicKey {
        x: kani::any(),
        y: kani::any(),
    });
    let credential_binding: [u8; HASH_BYTES] = kani::any();
    let claim_name: [u8; HASH_BYTES] = kani::any();
    let session_link: [u8; HASH_BYTES] = kani::any();
    let expiry: u64 = kani::any();
    let value: [u8; VALUE_BYTES] = kani::any();
    let length: u8 = kani::any();
    let length_usize = usize::from(length);
    kani::assume((1..=VALUE_BYTES).contains(&length_usize));
    let mut canonical_value = value;
    canonical_value[length_usize..].fill(0);

    // The join proof establishes the claimed statement's shape. Construct an
    // arbitrary statement of that shape to check the evidence returned by the
    // result constructors, including its original visible value prefix.
    let claimed = ZkClaimedStatement {
        issuer,
        persona,
        credential_binding,
        claim_name_hash: claim_name,
        claim_value: canonical_value,
        claim_value_length: length,
        presentation_expiry_unix: expiry,
    };
    let bound = ZkPresentationBoundClaimStatement::from_claimed(claimed, session_link);
    let result =
        ZkPresentationBoundClaimBundleVerification::from_verified(kind, stage_count, suite, bound);
    assert_eq!(result.bundle_kind(), kind);
    assert_eq!(result.verified_stage_count(), stage_count);
    assert_eq!(result.proof_suite(), suite);
    let statement = result.statement();
    assert_eq!(statement.issuer(), issuer);
    assert_eq!(statement.persona(), persona);
    assert_eq!(statement.credential_binding(), credential_binding);
    assert_eq!(statement.claim_name_hash(), claim_name);
    assert_eq!(statement.session_link_commitment(), session_link);
    assert_eq!(statement.presentation_expiry_unix(), expiry);
    assert!(statement.claim_value() == &value[..length_usize]);
    kani::cover!(length_usize == 1 && persona.is_none());
    kani::cover!(length_usize == VALUE_BYTES && persona.is_some());
}

fn bounded_index(length: usize) -> usize {
    let index = usize::from(kani::any::<u8>());
    kani::assume(index < length);
    index
}

// Erasure follows the last field observation in this proof.
#[allow(dead_code, reason = "Used by the Kani stub resolver")]
fn drop_claimed(_: &mut ZkClaimedStatement) {}

#[allow(dead_code, reason = "Used by the Kani stub resolver")]
fn drop_bound(_: &mut ZkPresentationBoundClaimStatement) {}
