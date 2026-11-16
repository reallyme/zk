// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    claim_bundle::ZkClaimProofBundleStage,
    errors::{ZkError, ZkErrorReason},
};

use super::{super::verification::verify_required_stages, arbitrary_stage};

// Independently pin the current verifier contract so a registry change
// requires a review of the harness and its loop bound.
const REQUIRED: [ZkClaimProofBundleStage; 4] = [
    ZkClaimProofBundleStage::Session,
    ZkClaimProofBundleStage::CredentialEnvelope,
    ZkClaimProofBundleStage::CredentialRoot,
    ZkClaimProofBundleStage::Claim,
];

#[kani::proof]
#[kani::unwind(6)]
fn bundle_requires_every_stage_once_in_order_and_propagates_failure() {
    let stages = [
        arbitrary_stage(),
        arbitrary_stage(),
        arbitrary_stage(),
        arbitrary_stage(),
        arbitrary_stage(),
    ];
    let length: usize = kani::any();
    kani::assume(length <= stages.len());
    let outcomes: [bool; REQUIRED.len()] = kani::any();
    let mut calls = 0;
    let actual = verify_required_stages(
        &stages[..length],
        |stage| *stage,
        |stage, received| {
            assert!(calls < REQUIRED.len());
            assert_eq!(stage, REQUIRED[calls]);
            assert!(core::ptr::eq(received, &stages[calls]));
            let accepted = outcomes[calls];
            calls += 1;
            if accepted {
                Ok(())
            } else {
                Err(ZkError::new(ZkErrorReason::InvalidProof))
            }
        },
    );
    let mut expected_calls = 0;
    let expected = if length < REQUIRED.len() {
        Err(ZkErrorReason::MissingStage)
    } else if length > REQUIRED.len() {
        Err(ZkErrorReason::DuplicateStage)
    } else {
        let mut result = Ok(());
        for index in 0..REQUIRED.len() {
            if stages[index] != REQUIRED[index] {
                result = Err(ZkErrorReason::StageMismatch);
                break;
            }
            expected_calls += 1;
            if !outcomes[index] {
                result = Err(ZkErrorReason::InvalidProof);
                break;
            }
        }
        result
    };

    assert_eq!(actual.map_err(|error| error.reason()), expected);
    assert_eq!(calls, expected_calls);
    kani::cover!(actual.is_ok() && calls == REQUIRED.len());
    kani::cover!(actual.is_err() && calls == REQUIRED.len());
}
