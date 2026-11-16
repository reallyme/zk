// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    common_root::{
        common_credential_root_issuer_status_opening,
        verify_common_credential_root_issuer_status_opening,
    },
    errors::ZkErrorReason,
};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1::{
    self as pb, zk_common_credential_root_stage_prove_operation::Input,
};
use reallyme_zk_proto_codec::result::ZkCommonCredentialRootVerificationReport;
use zeroize::Zeroizing;

use super::{
    assert_claim_proof_bundle_verify_failure,
    status_snapshot_proofs::{
        require_verified, stage_input, verification_parts, SnapshotProof, SnapshotSlot,
    },
    PlatformContextGuard, TestError,
};

const FIXTURE_LIST_BITS: u64 = 8;
const FIRST_UNRELATED_STATUS_BIT: u8 = 1 << 2;
const SECOND_UNRELATED_STATUS_BIT: u8 = 1 << 3;

pub(super) fn exercise(
    context: &PlatformContextGuard,
    mut original: pb::ZkProviderOperationRequest,
    [first_stage, second_stage]: [pb::ZkProviderOperationRequest; 2],
    expected: ZkCommonCredentialRootVerificationReport,
) -> Result<(), TestError> {
    let first = prove_update(
        context,
        &mut original,
        SnapshotSlot::FirstIssuer,
        first_stage,
        FIRST_UNRELATED_STATUS_BIT,
    )?;
    let second = prove_update(
        context,
        &mut original,
        SnapshotSlot::SecondIssuer,
        second_stage,
        SECOND_UNRELATED_STATUS_BIT,
    )?;
    if first.root() == second.root() {
        return Err(TestError::UnexpectedResponse);
    }
    first.check_substitutions(context, &original, expected)?;
    second.check_substitutions(context, &original, expected)?;

    // Both issuer lists can change while the same presentation, active set,
    // credential bindings, and verification clock continue to apply.
    let mut both = original;
    first.apply(&mut both)?;
    second.apply(&mut both)?;
    require_verified(context, both.clone(), expected)?;

    // Each new root is trusted for one issuer role. Exchanging the roots
    // must fail even though both intact proof packages still verify.
    for (slot, root) in [
        (SnapshotSlot::FirstIssuer, second.root()),
        (SnapshotSlot::SecondIssuer, first.root()),
    ] {
        let (policy, _) = verification_parts(&mut both, slot)?;
        *slot.policy_root(policy)? = root.to_vec();
    }
    assert_claim_proof_bundle_verify_failure(context, both, ZkErrorReason::BindingMismatch)
}

fn prove_update(
    context: &PlatformContextGuard,
    original: &mut pb::ZkProviderOperationRequest,
    slot: SnapshotSlot,
    mut prove_status: pb::ZkProviderOperationRequest,
    changed_bit: u8,
) -> Result<SnapshotProof, TestError> {
    let (policy, _) = verification_parts(original, slot)?;
    let root = slot.policy_root(policy)?;
    let Input::IssuerCredentialStatus(input) = stage_input(&mut prove_status)? else {
        return Err(TestError::UnexpectedResponse);
    };
    let length = input.status_length;
    let index = input.status_index;
    if length != FIXTURE_LIST_BITS
        || index == u64::from(changed_bit.trailing_zeros())
        || input.path_length != 0
        || !input.path.is_empty()
    {
        return Err(TestError::UnexpectedResponse);
    }
    let first_byte = *input.status_chunk.value.first().ok_or(TestError::Decode)?;
    let encoded = Zeroizing::new([first_byte]);
    let (initial_root, initial_opening) =
        common_credential_root_issuer_status_opening(encoded.as_slice(), length, index)
            .map_err(|_| TestError::UnexpectedResponse)?;
    if root.as_slice() != initial_root
        || input.status_root.value != initial_root
        || input.status_chunk.value != *initial_opening.chunk()
        || !initial_opening.siblings().is_empty()
    {
        return Err(TestError::UnexpectedResponse);
    }

    // The fixture supplies the trusted issuer list bytes. Only a bit outside
    // the selected index changes, so the issuer's signed locator stays valid.
    let updated_list = Zeroizing::new([first_byte ^ changed_bit]);
    let (updated_root, opening) =
        common_credential_root_issuer_status_opening(updated_list.as_slice(), length, index)
            .map_err(|_| TestError::UnexpectedResponse)?;
    verify_common_credential_root_issuer_status_opening(&updated_root, length, index, &opening)
        .map_err(|_| TestError::UnexpectedResponse)?;
    if !opening.siblings().is_empty() {
        return Err(TestError::UnexpectedResponse);
    }
    input
        .status_root
        .as_option_mut()
        .ok_or(TestError::Decode)?
        .value = updated_root.to_vec();
    input
        .status_chunk
        .as_option_mut()
        .ok_or(TestError::Decode)?
        .value = opening.chunk().to_vec();

    SnapshotProof::prove(context, slot, original, prove_status, updated_root)
}
