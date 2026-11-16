// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    common_root::ZkCommonCredentialRootProofSlot as Slot, errors::ZkErrorReason,
};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;
use reallyme_zk_proto_codec::{
    common_credential_root::common_credential_root_raw_proof_package_to_proto,
    result::{ZkCommonCredentialRootVerificationReport, ZkProviderOperationResult},
};
use zeroize::Zeroizing;

use super::{
    assert_claim_proof_bundle_verify_failure, dispatch_success, PlatformContextGuard, TestError,
};

pub(super) const FIELD_BYTES: usize = 32;
const ACTIVE_SET_ROOT_FIELD: usize = 96;
const ISSUER_LIST_ROOT_FIELD: usize = 193;

#[derive(Clone, Copy)]
pub(super) enum SnapshotSlot {
    ActiveSet,
    FirstIssuer,
    SecondIssuer,
}

impl SnapshotSlot {
    pub(super) const fn proof_slot(self) -> Slot {
        match self {
            Self::ActiveSet => Slot::RootStatus,
            Self::FirstIssuer => Slot::IssuerCredentialStatus0,
            Self::SecondIssuer => Slot::IssuerCredentialStatus1,
        }
    }

    pub(super) fn policy_root(
        self,
        policy: &mut pb::ZkCommonCredentialRootJoinPolicy,
    ) -> Result<&mut Vec<u8>, TestError> {
        match self {
            Self::ActiveSet => Ok(&mut policy.status_root),
            Self::FirstIssuer | Self::SecondIssuer => policy
                .issuer_status
                .get_mut(usize::from(matches!(self, Self::SecondIssuer)))
                .map(|issuer| &mut issuer.root)
                .ok_or(TestError::UnexpectedResponse),
        }
    }

    const fn root_field(self) -> usize {
        match self {
            Self::ActiveSet => ACTIVE_SET_ROOT_FIELD,
            Self::FirstIssuer | Self::SecondIssuer => ISSUER_LIST_ROOT_FIELD,
        }
    }
}

pub(super) struct SnapshotProof {
    slot: SnapshotSlot,
    root: [u8; FIELD_BYTES],
    package: pb::ZkCommonCredentialRootRawProofPackage,
    original_fields: Zeroizing<Vec<u8>>,
}

impl SnapshotProof {
    pub(super) fn prove(
        context: &PlatformContextGuard,
        slot: SnapshotSlot,
        original: &mut pb::ZkProviderOperationRequest,
        prove: pb::ZkProviderOperationRequest,
        updated_root: [u8; FIELD_BYTES],
    ) -> Result<Self, TestError> {
        let (policy, previous) = verification_parts(original, slot)?;
        let initial_root = <[u8; FIELD_BYTES]>::try_from(slot.policy_root(policy)?.as_slice())
            .map_err(|_| TestError::Decode)?;
        let ZkProviderOperationResult::CommonCredentialRootStageProof(proof) =
            dispatch_success(context, prove)?
        else {
            return Err(TestError::UnexpectedResponse);
        };
        let package = common_credential_root_raw_proof_package_to_proto(&proof)
            .map_err(|error| TestError::Domain(error.reason()))?;
        let original_fields =
            check_public_inputs(slot, previous, &package, &initial_root, &updated_root)?;
        Ok(Self {
            slot,
            root: updated_root,
            package,
            original_fields,
        })
    }

    pub(super) const fn root(&self) -> &[u8; FIELD_BYTES] {
        &self.root
    }

    pub(super) fn apply(
        &self,
        request: &mut pb::ZkProviderOperationRequest,
    ) -> Result<(), TestError> {
        let (policy, proof) = verification_parts(request, self.slot)?;
        *self.slot.policy_root(policy)? = self.root.to_vec();
        proof.clone_from(&self.package);
        Ok(())
    }

    pub(super) fn check_substitutions(
        &self,
        context: &PlatformContextGuard,
        original: &pb::ZkProviderOperationRequest,
        expected: ZkCommonCredentialRootVerificationReport,
    ) -> Result<(), TestError> {
        let mut changed_proof = original.clone();
        verification_parts(&mut changed_proof, self.slot)?
            .1
            .clone_from(&self.package);
        assert_claim_proof_bundle_verify_failure(
            context,
            changed_proof.clone(),
            ZkErrorReason::BindingMismatch,
        )?;
        let mut changed_policy = original.clone();
        let (policy, _) = verification_parts(&mut changed_policy, self.slot)?;
        *self.slot.policy_root(policy)? = self.root.to_vec();
        assert_claim_proof_bundle_verify_failure(
            context,
            changed_policy,
            ZkErrorReason::BindingMismatch,
        )?;
        let (policy, _) = verification_parts(&mut changed_proof, self.slot)?;
        *self.slot.policy_root(policy)? = self.root.to_vec();
        require_verified(context, changed_proof.clone(), expected)?;

        // Restore the original public fields while keeping the updated proof
        // and its pinned key. This failure must precede the policy join.
        verification_parts(&mut changed_proof, self.slot)?
            .1
            .public_inputs
            .as_option_mut()
            .ok_or(TestError::Decode)?
            .raw_fields
            .clone_from(&self.original_fields);
        assert_claim_proof_bundle_verify_failure(
            context,
            changed_proof,
            ZkErrorReason::InvalidProof,
        )
    }
}

fn check_public_inputs(
    slot: SnapshotSlot,
    previous: &pb::ZkCommonCredentialRootRawProofPackage,
    alternate: &pb::ZkCommonCredentialRootRawProofPackage,
    initial_root: &[u8; FIELD_BYTES],
    updated_root: &[u8; FIELD_BYTES],
) -> Result<Zeroizing<Vec<u8>>, TestError> {
    let original = &previous.public_inputs.raw_fields;
    let changed = &alternate.public_inputs.raw_fields;
    let start = slot
        .root_field()
        .checked_mul(FIELD_BYTES)
        .ok_or(TestError::Domain(ZkErrorReason::LengthOverflow))?;
    let end = FIELD_BYTES
        .checked_mul(FIELD_BYTES)
        .and_then(|width| start.checked_add(width))
        .ok_or(TestError::Domain(ZkErrorReason::LengthOverflow))?;
    if initial_root == updated_root
        || changed.len() != original.len()
        || original.len() < end
        || changed[..start] != original[..start]
        || changed[end..] != original[end..]
        || !root_fields_match(&original[start..end], initial_root)
        || !root_fields_match(&changed[start..end], updated_root)
        || alternate.persona_mode != previous.persona_mode
        || alternate.slot != previous.slot
        || alternate.circuit_ref != previous.circuit_ref
        || alternate.proof_suite != previous.proof_suite
        || alternate.artifact_identity != previous.artifact_identity
    {
        return Err(TestError::UnexpectedResponse);
    }
    Ok(Zeroizing::new(original.clone()))
}

fn root_fields_match(bytes: &[u8], root: &[u8; FIELD_BYTES]) -> bool {
    let (fields, remainder) = bytes.as_chunks::<FIELD_BYTES>();
    remainder.is_empty()
        && fields.len() == root.len()
        && fields.iter().zip(root).all(|(field, byte)| {
            field
                .split_last()
                .is_some_and(|(last, high)| last == byte && high.iter().all(|value| *value == 0))
        })
}

pub(super) fn require_verified(
    context: &PlatformContextGuard,
    request: pb::ZkProviderOperationRequest,
    expected: ZkCommonCredentialRootVerificationReport,
) -> Result<(), TestError> {
    match dispatch_success(context, request)? {
        ZkProviderOperationResult::CommonCredentialRootVerification(report)
            if report == expected =>
        {
            Ok(())
        }
        _ => Err(TestError::UnexpectedResponse),
    }
}

pub(super) fn stage_input(
    request: &mut pb::ZkProviderOperationRequest,
) -> Result<&mut pb::zk_common_credential_root_stage_prove_operation::Input, TestError> {
    use pb::zk_provider_operation_request::Operation;

    let Some(Operation::ProveCommonCredentialRootStage(stage)) = request.operation.as_mut() else {
        return Err(TestError::UnexpectedResponse);
    };
    stage.input.as_mut().ok_or(TestError::UnexpectedResponse)
}

pub(super) fn verification_parts(
    request: &mut pb::ZkProviderOperationRequest,
    slot: SnapshotSlot,
) -> Result<
    (
        &mut pb::ZkCommonCredentialRootJoinPolicy,
        &mut pb::ZkCommonCredentialRootRawProofPackage,
    ),
    TestError,
> {
    use pb::zk_provider_operation_request::Operation;

    let Some(Operation::VerifyCommonCredentialRoot(verify)) = request.operation.as_mut() else {
        return Err(TestError::UnexpectedResponse);
    };
    let policy = verify
        .join_policy
        .as_option_mut()
        .ok_or(TestError::Decode)?;
    let presentation = verify
        .presentation
        .as_option_mut()
        .ok_or(TestError::Decode)?;
    let proof = presentation
        .proofs
        .get_mut(usize::from(slot.proof_slot().index()))
        .ok_or(TestError::UnexpectedResponse)?;
    Ok((policy, proof))
}
