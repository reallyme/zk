// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::MessageField;
use reallyme_zk_api::{
    common_root::{
        verify_root_status_snapshot, ZkCommonCredentialRootActiveSet, ZkRootStatusSnapshot,
        ZkRootStatusTrustPolicy, ZkVerifiedRootStatusSnapshot,
    },
    errors::{ZkError, ZkErrorReason},
    keys::ZkStatusAuthorityPublicKey,
};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1::{
    self as pb, zk_common_credential_root_stage_prove_operation::Input,
};
use reallyme_zk_proto_codec::{
    common_credential_root_status_snapshot::{
        decode_root_status_snapshot, encode_root_status_snapshot,
    },
    result::ZkCommonCredentialRootVerificationReport,
};
use zeroize::Zeroizing;

use super::{
    status_snapshot_proofs::{
        stage_input, verification_parts, SnapshotProof, SnapshotSlot, FIELD_BYTES,
    },
    PlatformContextGuard, TestError,
};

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
    let (policy, _) = verification_parts(&mut original, SnapshotSlot::ActiveSet)?;
    let now = policy.status_validation_time_unix;
    let Input::RootStatus(input) = stage_input(&mut prove_status)? else {
        return Err(TestError::UnexpectedResponse);
    };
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

    let update = SnapshotProof::prove(
        context,
        SnapshotSlot::ActiveSet,
        &mut original,
        prove_status,
        updated_snapshot.root(),
    )?;
    update.check_substitutions(context, &original, expected)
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

fn domain(error: ZkError) -> TestError {
    TestError::Domain(error.reason())
}
