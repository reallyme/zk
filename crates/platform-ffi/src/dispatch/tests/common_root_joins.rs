// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::Message;
use reallyme_zk_api::{
    circuits::ZkCredentialHashAlgorithm as Lane,
    common_root::{
        ZkCommonCredentialRootPersonaMode as Mode, ZkCommonCredentialRootProofSlot as Slot,
        ZkCommonCredentialRootRawPublicInputs,
    },
    errors::{ZkError, ZkErrorReason},
    proofs::{ZkProofBytes, ZkProofSuite},
};
use reallyme_zk_artifacts::{ArtifactBytes, ArtifactKind};
use reallyme_zk_backend_bb::{
    BarretenbergCommonCredentialRootArtifactResolver, BbCommonCredentialRootRawVerifyRequest,
};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;
use reallyme_zk_proto_codec::result::{decode_operation_response, ZkProviderOperationOutcome};
use zeroize::Zeroizing;

use crate::trust_root::verify_pinned_key;

use super::{dispatch_operation, PlatformContext};

pub(super) fn reject_foreign_hash_lane(
    context: &PlatformContext,
    target: &[u8],
    foreign: &[u8],
    mode: Mode,
    target_lane: Lane,
    foreign_lane: Lane,
) -> Result<(), ZkError> {
    let mut foreign_package = decode_fixture(foreign)?;
    for &slot in Slot::ALL {
        let foreign = slot_at(&mut foreign_package, slot)?;
        let mut substituted_package = decode_fixture(target)?;
        *slot_at(&mut substituted_package, slot)? = foreign.clone();
        assert_eq!(
            rejection(context, &substituted_package)?,
            ZkErrorReason::StageMismatch,
            "{target_lane:?} {mode:?} {slot:?} foreign circuit"
        );

        let mut substituted_identity = decode_fixture(target)?;
        let expected = slot_at(&mut substituted_identity, slot)?;
        let expected_len = expected.proof.len();
        assert!(expected.artifact_identity != foreign.artifact_identity);
        expected
            .artifact_identity
            .clone_from(&foreign.artifact_identity);
        assert_eq!(
            rejection(context, &substituted_identity)?,
            ZkErrorReason::ArtifactMismatch,
            "{target_lane:?} {mode:?} {slot:?} foreign release identity"
        );

        let suite = ZkProofSuite::PRODUCTION;
        let circuit_ref = mode.source_ref(target_lane, slot);
        let foreign_ref = mode.source_ref(foreign_lane, slot);
        let target_artifacts =
            context.resolve_common_credential_root_artifacts(mode, slot, circuit_ref, suite)?;
        let foreign_artifacts =
            context.resolve_common_credential_root_artifacts(mode, slot, foreign_ref, suite)?;
        let target_key = target_artifacts.verification_key();
        let foreign_key = foreign_artifacts.verification_key();
        if matches!(slot, Slot::RootAttestation | Slot::RootStatus) {
            // These two circuits use the same SHA-256 relations in both
            // lanes. Their tested release references still have separate pins.
            assert!(target_key.as_bytes() == foreign_key.as_bytes());
            continue;
        }
        let foreign_key = ArtifactBytes::try_copy_from_slice(
            ArtifactKind::VerificationKey,
            foreign_key.as_bytes(),
        )?;
        assert_eq!(
            verify_pinned_key(foreign_key, target_key.digest())
                .err()
                .map(|error| error.reason()),
            Some(ZkErrorReason::ArtifactMismatch),
            "{target_lane:?} {mode:?} {slot:?} foreign verification key"
        );

        // Keep the proof's original public field stream and select the
        // target circuit at the linked boundary. Shared field layouts allow
        // decoding, so the pinned length or genuine target key must reject.
        let foreign_inputs = foreign
            .public_inputs
            .as_option()
            .ok_or(ZkError::new(ZkErrorReason::EmptyInput))?;
        let public_inputs = ZkCommonCredentialRootRawPublicInputs::try_copy_from_slice(
            circuit_ref,
            &foreign_inputs.raw_fields,
        )?;
        let proof_bytes = ZkProofBytes::try_copy_from_slice(&foreign.proof)?;
        let rejected = context
            .backend()
            .verify_common_credential_root_raw_exact_circuit(
                BbCommonCredentialRootRawVerifyRequest {
                    circuit_ref,
                    proof_suite: suite,
                    artifact_identity: target_artifacts.artifact_identity(),
                    artifacts: &target_artifacts,
                    proof_bytes: &proof_bytes,
                    public_inputs: &public_inputs,
                },
            );
        let reason = if foreign.proof.len() == expected_len {
            ZkErrorReason::InvalidProof
        } else {
            ZkErrorReason::InvalidProofEncoding
        };
        assert_eq!(
            rejected.err().map(|error| error.reason()),
            Some(reason),
            "{target_lane:?} {mode:?} {slot:?} foreign proof and original public fields"
        );
    }
    Ok(())
}

fn slot_at(
    request: &mut pb::ZkProviderOperationRequest,
    slot: Slot,
) -> Result<&mut pb::ZkCommonCredentialRootRawProofPackage, ZkError> {
    let presentation = operation(request)?
        .presentation
        .as_option_mut()
        .ok_or(ZkError::new(ZkErrorReason::InvalidClaimProofBundle))?;
    presentation
        .proofs
        .get_mut(usize::from(slot.index()))
        .ok_or(ZkError::new(ZkErrorReason::MissingStage))
}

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
