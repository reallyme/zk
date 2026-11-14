// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    error, verify_root_status_snapshot, ZkRootStatusSnapshot, ZkRootStatusTrustPolicy,
    ZkRootStatusVerificationError, ZkRootStatusVerificationReason as Reason,
    ZkStatusAuthorityPublicKey,
};

const AUTHORITY: ZkStatusAuthorityPublicKey = ZkStatusAuthorityPublicKey {
    x: [0x12; 32],
    y: [0x34; 32],
};
const VALID_SIGNATURE: [u8; 64] = [1; 64];
const INVALID_SIGNATURE: [u8; 64] = [2; 64];

// Both signatures represent canonical encodings, with an independently
// chosen authenticator outcome. Native tests exercise the real P-256 check.
#[allow(
    dead_code,
    reason = "Kani resolves the signature model from stub attributes"
)]
fn verify_modeled_signature(
    snapshot: &ZkRootStatusSnapshot,
    authority: ZkStatusAuthorityPublicKey,
) -> Result<(), ZkRootStatusVerificationError> {
    assert!(authority == AUTHORITY && snapshot.signer() == authority);
    if *snapshot.signature() == VALID_SIGNATURE {
        Ok(())
    } else {
        Err(error(Reason::SignatureInvalid))
    }
}

fn freshness(issued: u64, expires: u64, maximum_age: u64, now: u64) -> bool {
    issued <= now
        && now < expires
        && u128::from(now) <= u128::from(issued) + u128::from(maximum_age)
}

#[kani::proof]
#[kani::unwind(66)]
#[kani::stub(super::verify_snapshot_signature, verify_modeled_signature)]
fn signed_snapshot_admission_requires_signature_freshness_and_persisted_floor() {
    let issued = kani::any::<u64>();
    let expires = kani::any::<u64>();
    let sequence = kani::any::<u64>();
    // Shape admission has already checked these invariants before verification.
    kani::assume(0 < issued && issued < expires && sequence != 0);
    let minimum_sequence = kani::any::<u64>();
    let maximum_age_seconds = kani::any::<u64>();
    let now = kani::any::<u64>();
    let authentic = kani::any::<bool>();
    let signer = ZkStatusAuthorityPublicKey {
        x: kani::any(),
        y: kani::any(),
    };
    let status_root: [u8; 32] = kani::any();
    kani::assume(status_root != [0; 32] && (signer.x != [0; 32] || signer.y != [0; 32]));
    let snapshot = ZkRootStatusSnapshot {
        status_root,
        issued_unix: issued,
        expires_unix: expires,
        sequence,
        signer,
        signature: if authentic {
            VALID_SIGNATURE
        } else {
            INVALID_SIGNATURE
        },
    };
    let trust = ZkRootStatusTrustPolicy {
        authority: AUTHORITY,
        minimum_sequence,
        maximum_age_seconds,
    };

    let fresh = freshness(issued, expires, maximum_age_seconds, now);
    let trusted_signer = signer.x == AUTHORITY.x && signer.y == AUTHORITY.y;
    let expected = if !trusted_signer || maximum_age_seconds == 0 {
        Err(Reason::AuthorityPolicy)
    } else if sequence < minimum_sequence {
        Err(Reason::SequenceRollback)
    } else if !authentic {
        Err(Reason::SignatureInvalid)
    } else if !fresh {
        Err(Reason::Stale)
    } else {
        Ok(())
    };
    let decision = verify_root_status_snapshot(snapshot, trust, now);
    let outcome = decision.map(|_| ()).map_err(|rejected| rejected.reason());
    assert_eq!(outcome, expected);
    if let Ok(verified) = decision {
        assert_eq!(verified.root(), snapshot.status_root());
        assert_eq!(verified.issued_unix(), issued);
        assert_eq!(verified.expires_unix(), expires);
        assert_eq!(verified.sequence(), sequence);
        let use_time = kani::any::<u64>();
        assert_eq!(
            verified.validate_at(use_time).is_ok(),
            freshness(issued, expires, maximum_age_seconds, use_time)
        );
    }

    kani::cover!(sequence == minimum_sequence && outcome.is_ok());
    kani::cover!(now.checked_sub(issued) == Some(maximum_age_seconds) && outcome.is_ok());
    kani::cover!(
        signer.x != AUTHORITY.x
            && signer.y == AUTHORITY.y
            && outcome == Err(Reason::AuthorityPolicy)
    );
    kani::cover!(
        signer.x == AUTHORITY.x
            && signer.y != AUTHORITY.y
            && outcome == Err(Reason::AuthorityPolicy)
    );
    kani::cover!(authentic && fresh && outcome == Err(Reason::SequenceRollback));
    kani::cover!(outcome == Err(Reason::SignatureInvalid));
    kani::cover!(now < issued && outcome == Err(Reason::Stale));
    kani::cover!(now == expires && outcome == Err(Reason::Stale));
    kani::cover!(issued <= now && now < expires && outcome == Err(Reason::Stale));
}

#[kani::proof]
#[kani::unwind(66)]
#[kani::stub(super::verify_snapshot_signature, verify_modeled_signature)]
fn reloaded_sequence_floor_rejects_a_previously_admissible_signed_snapshot() {
    let first_sequence = kani::any::<u64>();
    let next_sequence = kani::any::<u64>();
    let initial_floor = kani::any::<u64>();
    kani::assume(0 < first_sequence && first_sequence < next_sequence);
    kani::assume(initial_floor <= first_sequence);
    const ISSUED: u64 = 100;
    const NOW: u64 = 110;
    const EXPIRES: u64 = 120;
    let first = ZkRootStatusSnapshot {
        status_root: [0x42; 32],
        issued_unix: ISSUED,
        expires_unix: EXPIRES,
        sequence: first_sequence,
        signer: AUTHORITY,
        signature: VALID_SIGNATURE,
    };
    let next = ZkRootStatusSnapshot {
        status_root: [0x24; 32],
        sequence: next_sequence,
        ..first
    };
    let original = ZkRootStatusTrustPolicy {
        authority: AUTHORITY,
        minimum_sequence: initial_floor,
        maximum_age_seconds: NOW - ISSUED,
    };
    assert!(verify_root_status_snapshot(first, original, NOW).is_ok());
    let Ok(verified) = verify_root_status_snapshot(next, original, NOW) else {
        assert!(false, "the newer, fresh signed snapshot must be admissible");
        return;
    };

    // A deployment persists the accepted sequence and supplies it on reopen.
    let restored = ZkRootStatusTrustPolicy {
        minimum_sequence: verified.sequence(),
        ..original
    };
    let replay = verify_root_status_snapshot(first, restored, NOW)
        .map(|_| ())
        .map_err(|rejected| rejected.reason());
    assert_eq!(replay, Err(Reason::SequenceRollback));
    assert!(verify_root_status_snapshot(next, restored, NOW).is_ok());
    kani::cover!(initial_floor == first_sequence && next_sequence == u64::MAX);
}
