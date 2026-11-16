// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::MessageField;
use reallyme_zk_api::{
    common_root::{
        verify_root_status_snapshot, ZkCommonCredentialRootActiveSet,
        ZkCommonCredentialRootProofSlot, ZkRootStatusSnapshot, ZkRootStatusTrustPolicy,
        ZkVerifiedRootStatusSnapshot,
    },
    errors::{ZkError, ZkErrorReason},
    keys::ZkStatusAuthorityPublicKey,
};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;
use reallyme_zk_proto_codec::{
    common_credential_root::common_credential_root_raw_proof_package_to_proto,
    common_credential_root_status_snapshot::{
        decode_root_status_snapshot, encode_root_status_snapshot,
    },
    result::{ZkCommonCredentialRootVerificationReport, ZkProviderOperationResult},
};
use zeroize::Zeroizing;

use super::{
    assert_claim_proof_bundle_verify_failure, dispatch_success, PlatformContextGuard, TestError,
};

const ROOT_STATUS_SLOT: ZkCommonCredentialRootProofSlot =
    ZkCommonCredentialRootProofSlot::RootStatus;
const FIELD_BYTES: usize = 32;
const ACTIVE_ROOT_FIELD: usize = 96;
const P256_COORDINATE_BYTES: usize = 32;
const AUTHORITY_SECRET_SCALAR: u8 = 37;
const INITIAL_SEQUENCE: u64 = 7;
const UPDATED_SEQUENCE: u64 = 8;
const MAXIMUM_AGE_SECONDS: u64 = 60;

pub(super) fn exercise(
    context: &PlatformContextGuard,
    mut original: pb::ZkProviderOperationRequest,
    mut prove_status: pb::ZkProviderOperationRequest,
    expected: ZkCommonCredentialRootVerificationReport,
) -> Result<(), TestError> {
    let (policy, _) = verification_parts(&mut original)?;
    let now = policy.status_validation_time_unix;
    let input = proving_input(&mut prove_status)?;
    let attestation_id = <[u8; FIELD_BYTES]>::try_from(input.attestation_id.value.as_slice())
        .map_err(|_| TestError::Decode)?;
    let initial = ZkCommonCredentialRootActiveSet::try_from_sorted_ids(&[attestation_id])
        .map_err(|_| TestError::UnexpectedResponse)?;
    let initial_path = input.status_path.as_option().ok_or(TestError::Decode)?;
    if policy.status_root != initial.root()
        || input.active_status_root.value != initial.root()
        || input.status_index != 0
        || initial_path.path_length != 0
        || !initial_path.siblings.is_empty()
    {
        return Err(TestError::UnexpectedResponse);
    }

    // Keep the same attestation and all of its joins. Adding an unrelated
    // leaf changes the global root and replaces the depth-zero opening.
    let mut ids = [attestation_id, [u8::MAX; FIELD_BYTES]];
    ids.sort_unstable();
    let updated = ZkCommonCredentialRootActiveSet::try_from_sorted_ids(&ids)
        .map_err(|_| TestError::UnexpectedResponse)?;
    let [initial_snapshot, updated_snapshot] =
        signed_snapshots(initial.root(), updated.root(), now)?;
    let opening = updated
        .open_against(updated_snapshot, now, &attestation_id)
        .map_err(|_| TestError::UnexpectedResponse)?;
    policy.status_root = initial_snapshot.root().to_vec();
    input
        .active_status_root
        .as_option_mut()
        .ok_or(TestError::Decode)?
        .value = updated_snapshot.root().to_vec();
    input.status_index = opening.index();
    input.status_path = MessageField::some(pb::ZkInputCommonCredentialRootStatusPath {
        path_length: u32::try_from(opening.siblings().len())
            .map_err(|_| TestError::Domain(ZkErrorReason::LengthOverflow))?,
        siblings: opening
            .siblings()
            .iter()
            .map(|sibling| pb::ZkInputBytes32 {
                value: sibling.to_vec(),
                __buffa_unknown_fields: Default::default(),
            })
            .collect(),
        __buffa_unknown_fields: Default::default(),
    });

    let ZkProviderOperationResult::CommonCredentialRootStageProof(proof) =
        dispatch_success(context, prove_status)?
    else {
        return Err(TestError::UnexpectedResponse);
    };
    proof
        .public_inputs()
        .validate_active_status_root(&updated_snapshot.root())
        .map_err(domain)?;
    let mut changed_proof = original.clone();
    let (_, previous) = verification_parts(&mut changed_proof)?;
    let alternate = common_credential_root_raw_proof_package_to_proto(&proof).map_err(domain)?;
    let original_fields = check_public_inputs(previous, &alternate)?;
    *previous = alternate;

    assert_claim_proof_bundle_verify_failure(
        context,
        changed_proof.clone(),
        ZkErrorReason::BindingMismatch,
    )?;
    let mut changed_policy = original;
    verification_parts(&mut changed_policy)?.0.status_root = updated_snapshot.root().to_vec();
    assert_claim_proof_bundle_verify_failure(
        context,
        changed_policy,
        ZkErrorReason::BindingMismatch,
    )?;

    verification_parts(&mut changed_proof)?.0.status_root = updated_snapshot.root().to_vec();
    let result = dispatch_success(context, changed_proof.clone())?;
    if !matches!(result, ZkProviderOperationResult::CommonCredentialRootVerification(report) if report == expected)
    {
        return Err(TestError::UnexpectedResponse);
    }

    // Keep the alternate proof and its pinned key while restoring the old
    // raw fields. The linked verifier must catch this before the join.
    verification_parts(&mut changed_proof)?
        .1
        .public_inputs
        .as_option_mut()
        .ok_or(TestError::Decode)?
        .raw_fields
        .clone_from(&original_fields);
    assert_claim_proof_bundle_verify_failure(context, changed_proof, ZkErrorReason::InvalidProof)
}

fn check_public_inputs(
    previous: &pb::ZkCommonCredentialRootRawProofPackage,
    alternate: &pb::ZkCommonCredentialRootRawProofPackage,
) -> Result<Zeroizing<Vec<u8>>, TestError> {
    let original = &previous.public_inputs.raw_fields;
    let changed = &alternate.public_inputs.raw_fields;
    let start = ACTIVE_ROOT_FIELD
        .checked_mul(FIELD_BYTES)
        .ok_or(TestError::Domain(ZkErrorReason::LengthOverflow))?;
    let end = FIELD_BYTES
        .checked_mul(FIELD_BYTES)
        .and_then(|width| start.checked_add(width))
        .ok_or(TestError::Domain(ZkErrorReason::LengthOverflow))?;
    if changed.len() != original.len()
        || original.len() < end
        || changed[..start] != original[..start]
        || changed[start..end] == original[start..end]
        || changed[end..] != original[end..]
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

fn signed_snapshots(
    initial: [u8; FIELD_BYTES],
    updated: [u8; FIELD_BYTES],
    now: u64,
) -> Result<[ZkVerifiedRootStatusSnapshot; 2], TestError> {
    let mut secret = Zeroizing::new([0_u8; P256_COORDINATE_BYTES]);
    let last = secret.last_mut().ok_or(TestError::UnexpectedResponse)?;
    *last = AUTHORITY_SECRET_SCALAR;
    let (compressed, _) = crypto_p256::generate_p256_keypair_from_secret_key(&secret)
        .map_err(|_| TestError::UnexpectedResponse)?;
    let point = crypto_p256::decompress_public_key(&compressed)
        .map_err(|_| TestError::UnexpectedResponse)?;
    let [_, coordinates @ ..] = point.as_slice() else {
        return Err(TestError::UnexpectedResponse);
    };
    let (coordinates, remainder) = coordinates.as_chunks::<P256_COORDINATE_BYTES>();
    let [x, y] = coordinates else {
        return Err(TestError::UnexpectedResponse);
    };
    if !remainder.is_empty() {
        return Err(TestError::UnexpectedResponse);
    }
    let authority = ZkStatusAuthorityPublicKey { x: *x, y: *y };
    let issued = now
        .checked_sub(1)
        .ok_or(TestError::Domain(ZkErrorReason::LengthOverflow))?;
    let expires = now
        .checked_add(MAXIMUM_AGE_SECONDS)
        .ok_or(TestError::Domain(ZkErrorReason::LengthOverflow))?;
    let verify = |root, sequence| {
        let digest = crypto_p256::P256Sha256Digest::new(
            ZkRootStatusSnapshot::signing_digest_for_fields(root, issued, expires, sequence),
        );
        let der = crypto_p256::sign_p256_sha256_digest_low_s_der(secret.as_slice(), &digest)
            .map_err(|_| TestError::UnexpectedResponse)?;
        let signature = crypto_p256::p256_ecdsa_der_to_jose_signature(&der)
            .map_err(|_| TestError::UnexpectedResponse)?;
        let snapshot = ZkRootStatusSnapshot::try_from_parts(
            root, issued, expires, sequence, authority, signature,
        )
        .map_err(|_| TestError::UnexpectedResponse)?;
        let wire = encode_root_status_snapshot(&snapshot).map_err(domain)?;
        let decoded = decode_root_status_snapshot(&wire).map_err(domain)?;
        verify_root_status_snapshot(
            decoded,
            ZkRootStatusTrustPolicy {
                authority,
                minimum_sequence: sequence,
                maximum_age_seconds: MAXIMUM_AGE_SECONDS,
            },
            now,
        )
        .map_err(|_| TestError::UnexpectedResponse)
    };
    Ok([
        verify(initial, INITIAL_SEQUENCE)?,
        verify(updated, UPDATED_SEQUENCE)?,
    ])
}

fn proving_input(
    request: &mut pb::ZkProviderOperationRequest,
) -> Result<&mut pb::ZkCommonCredentialRootStatusInput, TestError> {
    use pb::{
        zk_common_credential_root_stage_prove_operation::Input,
        zk_provider_operation_request::Operation,
    };

    let Some(Operation::ProveCommonCredentialRootStage(stage)) = request.operation.as_mut() else {
        return Err(TestError::UnexpectedResponse);
    };
    let Some(Input::RootStatus(input)) = stage.input.as_mut() else {
        return Err(TestError::UnexpectedResponse);
    };
    Ok(input)
}

fn verification_parts(
    request: &mut pb::ZkProviderOperationRequest,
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
        .get_mut(usize::from(ROOT_STATUS_SLOT.index()))
        .ok_or(TestError::UnexpectedResponse)?;
    Ok((policy, proof))
}

fn domain(error: ZkError) -> TestError {
    TestError::Domain(error.reason())
}
