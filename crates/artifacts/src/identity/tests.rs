// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    circuits::{ZkCircuitFamily, ZkCircuitRef, ZkCircuitStage, ZkCredentialHashAlgorithm},
    errors::ZkError,
};

use super::{exact_source_artifact_identity, Digest32};

#[test]
fn artifact_identities_match_the_legacy_byte_stream_for_every_registered_source(
) -> Result<(), ZkError> {
    let source = Digest32::from_bytes([1; 32]);
    let program = Digest32::from_bytes([2; 32]);
    let key = Digest32::from_bytes([3; 32]);

    for circuit in ZkCircuitRef::ALL.iter().copied() {
        let prefix = format!(
            "reallyme-zk-linked-all30-v1\n{}/families/{}/{}\nbarretenberg_ultra_honk_keccak_zk_no_ipa\n",
            circuit.credential_hash_algorithm.source_dir(),
            circuit.family.source_dir(),
            circuit.stage.source_dir(),
        );
        let mut reference = prefix.into_bytes();
        for digest in [source, program, key] {
            reference.extend_from_slice(digest.as_bytes());
        }
        let actual = exact_source_artifact_identity(circuit, source, program, key)?;
        assert_eq!(actual.as_bytes(), Digest32::sha256(&reference).as_bytes());
    }
    Ok(())
}

#[test]
fn synthetic_common_root_identities_match_independent_sha256_vectors() -> Result<(), ZkError> {
    let cases = [
        (
            ZkCredentialHashAlgorithm::Sha256,
            [
                0x99, 0xec, 0x19, 0x06, 0x74, 0x48, 0x88, 0xbc, 0xbd, 0xc5, 0xd8, 0x6e, 0x47, 0xb0,
                0x1b, 0xf7, 0xe0, 0x49, 0x52, 0xfc, 0xcb, 0xa6, 0x3c, 0x4f, 0xb8, 0x72, 0xb1, 0xef,
                0xf8, 0x67, 0x3c, 0x07,
            ],
        ),
        (
            ZkCredentialHashAlgorithm::Poseidon2,
            [
                0x55, 0xdb, 0x4e, 0x59, 0x26, 0x4e, 0xd7, 0xd6, 0x3f, 0x7e, 0xfd, 0x69, 0xdc, 0xf1,
                0x69, 0xfb, 0xb0, 0x26, 0xb6, 0x5d, 0x46, 0x71, 0xc7, 0xf9, 0xc4, 0x14, 0xf0, 0x95,
                0x16, 0x32, 0x1b, 0x84,
            ],
        ),
    ];
    for (lane, expected) in cases {
        let circuit = ZkCircuitRef::new(
            lane,
            ZkCircuitFamily::CommonCredentialRootV1,
            ZkCircuitStage::IssuerCredentialStatus,
        );
        let actual = exact_source_artifact_identity(
            circuit,
            Digest32::from_bytes([1; 32]),
            Digest32::from_bytes([2; 32]),
            Digest32::from_bytes([3; 32]),
        )?;
        assert_eq!(actual.as_bytes(), &expected);
    }
    Ok(())
}
