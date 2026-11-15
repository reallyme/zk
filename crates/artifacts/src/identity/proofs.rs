// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::ptr;

use reallyme_zk_api::circuits::ZkCircuitRef;

use super::{exact_source_artifact_preimage, Digest32};

#[kani::proof]
#[kani::unwind(45)]
fn artifact_preimage_keeps_the_exact_domain_path_suite_and_digest_order() {
    let index = usize::from(kani::any::<u8>());
    kani::assume(index < ZkCircuitRef::ALL.len());
    let circuit = ZkCircuitRef {
        revision: kani::any(),
        ..ZkCircuitRef::ALL[index]
    };
    let source = Digest32::from_bytes(kani::any());
    let program = Digest32::from_bytes(kani::any());
    let key = Digest32::from_bytes(kani::any());
    let parts = exact_source_artifact_preimage(circuit, &source, &program, &key);

    assert_eq!(parts[0], b"reallyme-zk-linked-all30-v1\n");
    assert_eq!(
        parts[1],
        circuit.credential_hash_algorithm.source_dir().as_bytes()
    );
    assert_eq!(parts[2], b"/families/");
    assert_eq!(parts[3], circuit.family.source_dir().as_bytes());
    assert_eq!(parts[4], b"/");
    assert_eq!(parts[5], circuit.stage.source_dir().as_bytes());
    assert_eq!(parts[6], b"\n");
    assert_eq!(parts[7], b"barretenberg_ultra_honk_keccak_zk_no_ipa");
    assert_eq!(parts[8], b"\n");
    assert!(ptr::eq(parts[9], source.as_bytes().as_slice()));
    assert!(ptr::eq(parts[10], program.as_bytes().as_slice()));
    assert!(ptr::eq(parts[11], key.as_bytes().as_slice()));
    kani::cover!(index == 0 && circuit.revision == 0);
    kani::cover!(index + 1 == ZkCircuitRef::ALL.len() && circuit.revision == u32::MAX);
}

#[kani::proof]
#[kani::unwind(45)]
fn registered_source_paths_have_unambiguous_boundaries_and_distinct_components() {
    let (left, right): (u8, u8) = kani::any();
    let (left, right) = (usize::from(left), usize::from(right));
    kani::assume(left < ZkCircuitRef::ALL.len() && right < ZkCircuitRef::ALL.len());
    let digest = Digest32::from_bytes([0; 32]);
    let left_parts =
        exact_source_artifact_preimage(ZkCircuitRef::ALL[left], &digest, &digest, &digest);
    let right_parts =
        exact_source_artifact_preimage(ZkCircuitRef::ALL[right], &digest, &digest, &digest);

    // Slash and newline occur only at the explicit path and line boundaries.
    for component in [left_parts[1], left_parts[3], left_parts[5]] {
        assert!(!component.is_empty());
        assert!(component
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_'));
    }
    let same_path = left_parts[1] == right_parts[1]
        && left_parts[3] == right_parts[3]
        && left_parts[5] == right_parts[5];
    assert_eq!(same_path, left == right);
    kani::cover!(left == right);
    kani::cover!(
        !same_path
            && ZkCircuitRef::ALL[left].credential_hash_algorithm
                != ZkCircuitRef::ALL[right].credential_hash_algorithm
    );
}

#[kani::proof]
#[kani::unwind(29)]
fn artifact_identity_domain_is_disjoint_from_the_reviewed_signing_domains() {
    // The signing transcript proofs check that their production encoders
    // emit these prefixes. Use the artifact encoder to get its actual prefix.
    let signing_domains: [&[u8]; 5] = [
        b"RMPREQ1\0",
        b"RMPAUTH1",
        b"RMRSTAT1",
        b"PRECB2",
        b"PKAUTH1",
    ];
    let index = usize::from(kani::any::<u8>());
    kani::assume(index < signing_domains.len());
    let digest = Digest32::from_bytes([0; 32]);
    let parts = exact_source_artifact_preimage(ZkCircuitRef::ALL[0], &digest, &digest, &digest);
    let artifact_domain = parts[0];
    let signing_domain = signing_domains[index];
    assert!(!artifact_domain.starts_with(signing_domain));
    assert!(!signing_domain.starts_with(artifact_domain));
}
