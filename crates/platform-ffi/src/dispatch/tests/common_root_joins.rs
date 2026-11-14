// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::Message;
use reallyme_zk_api::{
    common_root::ZkCommonCredentialRootProofSlot as Slot,
    errors::{ZkError, ZkErrorReason},
};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;
use reallyme_zk_proto_codec::result::{decode_operation_response, ZkProviderOperationOutcome};
use zeroize::Zeroizing;

use super::{dispatch_operation, PlatformContext};

pub(super) fn reject_mixed_valid_slots(
    context: &PlatformContext,
    request: &[u8],
) -> Result<(), ZkError> {
    for (first, second) in [
        (Slot::Lineage0, Slot::Lineage1),
        (Slot::SelectedClaim0, Slot::SelectedClaim1),
        (Slot::IssuerCredentialStatus0, Slot::IssuerCredentialStatus1),
    ] {
        let mut mixed = decode_fixture(request)?;
        let presentation = operation(&mut mixed)?
            .presentation
            .as_option_mut()
            .ok_or(ZkError::new(ZkErrorReason::InvalidClaimProofBundle))?;
        let proofs = presentation.proofs.as_mut_slice();
        let second_index = usize::from(second.index());
        if second_index >= proofs.len() {
            return Err(ZkError::new(ZkErrorReason::MissingStage));
        }
        let (left, right) = proofs.split_at_mut(second_index);
        let left = left
            .get_mut(usize::from(first.index()))
            .ok_or(ZkError::new(ZkErrorReason::MissingStage))?;
        let right = right
            .first_mut()
            .ok_or(ZkError::new(ZkErrorReason::MissingStage))?;
        assert_eq!(left.circuit_ref, right.circuit_ref);
        assert_eq!(left.artifact_identity, right.artifact_identity);
        // Preserve each cryptographic proof together with its original public
        // inputs. A failure in proof verification would miss the join check.
        core::mem::swap(&mut left.proof, &mut right.proof);
        let left_inputs = left
            .public_inputs
            .as_option_mut()
            .ok_or(ZkError::new(ZkErrorReason::EmptyInput))?;
        let right_inputs = right
            .public_inputs
            .as_option_mut()
            .ok_or(ZkError::new(ZkErrorReason::EmptyInput))?;
        core::mem::swap(&mut left_inputs.raw_fields, &mut right_inputs.raw_fields);
        let rejected = rejection(context, &mixed)?;
        assert!(
            matches!(
                rejected,
                ZkErrorReason::BindingMismatch | ZkErrorReason::UntrustedIssuer
            ),
            "{first:?}/{second:?} returned {rejected:?}"
        );
    }

    for snapshot in [None, Some(0), Some(1)] {
        let mut mixed = decode_fixture(request)?;
        let policy = operation(&mut mixed)?
            .join_policy
            .as_option_mut()
            .ok_or(ZkError::new(ZkErrorReason::BindingMismatch))?;
        let root = if let Some(role) = snapshot {
            &mut policy
                .issuer_status
                .get_mut(role)
                .ok_or(ZkError::new(ZkErrorReason::MissingStage))?
                .root
        } else {
            &mut policy.status_root
        };
        *root
            .first_mut()
            .ok_or(ZkError::new(ZkErrorReason::InvalidProofEncoding))? ^= 1;
        assert_eq!(rejection(context, &mixed)?, ZkErrorReason::BindingMismatch);
    }

    let mut replay = decode_fixture(request)?;
    let operation = operation(&mut replay)?;
    let policy = operation
        .join_policy
        .as_option_mut()
        .ok_or(ZkError::new(ZkErrorReason::BindingMismatch))?;
    let envelope = operation
        .presentation
        .as_option_mut()
        .and_then(|presentation| presentation.session_binding.as_option_mut())
        .ok_or(ZkError::new(ZkErrorReason::BindingMismatch))?;
    *policy
        .challenge
        .first_mut()
        .ok_or(ZkError::new(ZkErrorReason::BindingMismatch))? ^= 1;
    envelope.nonce_hash.clone_from(&policy.challenge);
    assert_eq!(rejection(context, &replay)?, ZkErrorReason::BindingMismatch);

    Ok(())
}

fn decode_fixture(request: &[u8]) -> Result<pb::ZkProviderOperationRequest, ZkError> {
    let mut bytes = request;
    pb::ZkProviderOperationRequest::decode(&mut bytes)
        .map_err(|_| ZkError::new(ZkErrorReason::MalformedProtobuf))
}

fn operation(
    request: &mut pb::ZkProviderOperationRequest,
) -> Result<&mut pb::ZkCommonCredentialRootVerifyOperation, ZkError> {
    match request.operation.as_mut() {
        Some(pb::zk_provider_operation_request::Operation::VerifyCommonCredentialRoot(op)) => {
            Ok(op)
        }
        _ => Err(ZkError::new(ZkErrorReason::MissingOperation)),
    }
}

fn rejection(
    context: &PlatformContext,
    request: &pb::ZkProviderOperationRequest,
) -> Result<ZkErrorReason, ZkError> {
    let encoded = Zeroizing::new(request.encode_to_vec());
    let response = dispatch_operation(context, encoded.as_slice())?;
    match decode_operation_response(response.as_slice())?.into_outcome() {
        ZkProviderOperationOutcome::Failure(error) => Ok(error.reason()),
        ZkProviderOperationOutcome::Success(_) => Err(ZkError::new(ZkErrorReason::BackendFailure)),
    }
}
