// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    common_root::{
        verify_root_status_snapshot, ZkRootStatusSnapshot, ZkRootStatusTrustPolicy,
        ZkRootStatusVerificationReason, ZkVerifiedRootStatusSnapshot,
    },
    keys::ZkStatusAuthorityPublicKey,
};
use reallyme_zk_proto_codec::common_credential_root_status_snapshot::{
    decode_root_status_snapshot, encode_root_status_snapshot,
};

use super::super::super::{
    active_set::ActiveSetWitness, coordinates, hash, key, sign, ClaimAcirError, DigestBytes,
    HashLane, Reason, SigningKey,
};
use super::reference_error;

const INITIAL_SEQUENCE: u64 = 7;
const UPDATED_SEQUENCE: u64 = 8;
const MAXIMUM_AGE_SECONDS: u64 = 60;

pub(super) fn admit(
    original: &ActiveSetWitness,
    alternate: &ActiveSetWitness,
    now: u64,
) -> Result<[ZkVerifiedRootStatusSnapshot; 2], ClaimAcirError> {
    let mismatch = ClaimAcirError(Reason::CommonRootReferenceMismatch);
    let signer = key(37)?;
    let [x, y] = coordinates(&signer)?;
    let trust = ZkRootStatusTrustPolicy {
        authority: ZkStatusAuthorityPublicKey { x, y },
        minimum_sequence: INITIAL_SEQUENCE,
        maximum_age_seconds: MAXIMUM_AGE_SECONDS,
    };
    let issued = now.checked_sub(1).ok_or(mismatch)?;
    let expires = now.checked_add(MAXIMUM_AGE_SECONDS).ok_or(mismatch)?;
    let build =
        |root, sequence| signed_snapshot(root, issued, expires, sequence, &signer, trust.authority);
    let initial = build(original.root(), INITIAL_SEQUENCE)?;
    let updated = build(alternate.root(), UPDATED_SEQUENCE)?;
    let initial_verified =
        verify_root_status_snapshot(initial, trust, now).map_err(|_| mismatch)?;
    let updated_verified =
        verify_root_status_snapshot(updated, trust, now).map_err(|_| mismatch)?;
    original.compare_wallet(initial_verified, now)?;
    alternate.compare_wallet(updated_verified, now)?;

    // The deployment supplies its sequence floor. Both snapshots are fresh
    // at this clock and were independently authenticated before advancing it.
    let refreshed_trust = ZkRootStatusTrustPolicy {
        minimum_sequence: updated_verified.sequence(),
        ..trust
    };
    assert_eq!(
        verify_root_status_snapshot(initial, refreshed_trust, now)
            .err()
            .map(|error| error.reason()),
        Some(ZkRootStatusVerificationReason::SequenceRollback)
    );
    assert!(
        verify_root_status_snapshot(updated, refreshed_trust, now).map_err(|_| mismatch)?
            == updated_verified
    );
    Ok([initial_verified, updated_verified])
}

fn signed_snapshot(
    root: DigestBytes,
    issued: u64,
    expires: u64,
    sequence: u64,
    signer: &SigningKey,
    authority: ZkStatusAuthorityPublicKey,
) -> Result<ZkRootStatusSnapshot, ClaimAcirError> {
    let digest = hash(
        HashLane::Sha256,
        &[
            b"RMRSTAT1",
            &root,
            &issued.to_be_bytes(),
            &expires.to_be_bytes(),
            &sequence.to_be_bytes(),
        ],
    )?;
    let snapshot = ZkRootStatusSnapshot::try_from_parts(
        root,
        issued,
        expires,
        sequence,
        authority,
        sign(signer, &digest)?,
    )
    .map_err(|_| ClaimAcirError(Reason::CommonRootReferenceMismatch))?;
    assert!(snapshot.signing_digest() == digest);
    let encoded = encode_root_status_snapshot(&snapshot).map_err(reference_error)?;
    let decoded = decode_root_status_snapshot(&encoded).map_err(reference_error)?;
    assert!(decoded == snapshot);
    Ok(decoded)
}
