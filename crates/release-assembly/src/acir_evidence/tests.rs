// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    check_pin, covers, validate_scope, ArtifactPin, Digest32, Reason, SourcePin, ZkCircuitRef,
};

const SCOPES: [(&str, usize); 9] = [
    ("claim", 2),
    ("split-authorization", 10),
    ("private-claim", 2),
    ("baseline-paired", 16),
    ("status-qualified-paired", 18),
    ("bundle", 4),
    ("bundle-hash", 4),
    ("prepared", 12),
    ("common-root", 16),
];

#[test]
fn scopes_cover_registry_and_require_every_exact_coordinate() {
    for circuit in ZkCircuitRef::ALL {
        assert!(SCOPES.iter().any(|(scope, _)| covers(scope, *circuit)));
    }
    for (scope, count) in SCOPES {
        let mut circuits: Vec<_> = ZkCircuitRef::ALL
            .iter()
            .copied()
            .filter(|circuit| covers(scope, *circuit))
            .collect();
        assert_eq!(circuits.len(), count);
        assert_eq!(
            validate_scope(scope, &circuits).ok().as_deref(),
            Some(circuits.as_slice())
        );

        let duplicate = circuits[0];
        let mut missing = circuits.clone();
        missing.truncate(1);
        assert_eq!(
            validate_scope(scope, &missing)
                .err()
                .map(|error| error.reason()),
            Some(Reason::ConstraintEvidenceMismatch)
        );
        circuits[1] = duplicate;
        assert_eq!(
            validate_scope(scope, &circuits)
                .err()
                .map(|error| error.reason()),
            Some(Reason::ConstraintEvidenceMismatch)
        );
    }
}

#[test]
fn sealed_compact_and_raw_sources_and_programs_must_match() {
    let lock = Digest32::from_bytes([1; 32]);
    let closure = Digest32::from_bytes([2; 32]);
    let dependencies = Digest32::from_bytes([3; 32]);
    let program = Digest32::from_bytes([4; 32]);
    let key = Digest32::from_bytes([5; 32]);
    let compact = |dependency_digest| ArtifactPin {
        source: SourcePin::Dependencies(dependency_digest),
        program_sha256: program,
        key_sha256: key,
    };
    let raw = |lock, closure| ArtifactPin {
        source: SourcePin::Locked { lock, closure },
        program_sha256: program,
        key_sha256: key,
    };
    assert!(check_pin(
        Some(compact(dependencies)),
        lock,
        closure,
        dependencies,
        program
    )
    .is_ok());
    assert!(check_pin(
        Some(raw(lock, closure)),
        lock,
        closure,
        dependencies,
        program
    )
    .is_ok());
    for (pin, compiled) in [
        (compact(closure), program),
        (raw(closure, closure), program),
        (raw(lock, lock), program),
        (compact(dependencies), key),
        (raw(lock, closure), key),
    ] {
        assert_eq!(
            check_pin(Some(pin), lock, closure, dependencies, compiled)
                .err()
                .map(|error| error.reason()),
            Some(Reason::ConstraintEvidenceMismatch),
        );
    }
}
