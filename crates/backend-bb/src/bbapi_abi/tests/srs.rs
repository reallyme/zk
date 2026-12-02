// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::errors::{ZkError, ZkErrorReason};

use super::super::{
    command::BbapiSrsInitProfile,
    message::{
        FULL_PROVER_CRS_G1_POINTS, FULL_PROVER_CRS_G1_PREFIX_BYTES, VERIFIER_CRS_G1_PREFIX_BYTES,
        VERIFIER_CRS_G2_BYTES,
    },
    BbapiSrsInitCommand,
};

fn verifier_g1_prefix() -> [u8; VERIFIER_CRS_G1_PREFIX_BYTES] {
    let mut bytes = [0_u8; VERIFIER_CRS_G1_PREFIX_BYTES];
    bytes[31] = 1;
    bytes
}

fn verifier_g2_point() -> [u8; VERIFIER_CRS_G2_BYTES] {
    let mut bytes = [0_u8; VERIFIER_CRS_G2_BYTES];
    bytes[63] = 2;
    bytes[127] = 3;
    bytes
}

#[test]
fn full_prover_profile_uses_the_smallest_complete_chunk_capacity() -> Result<(), ZkError> {
    const UPSTREAM_CHUNK_POINTS: u64 = 131_072;
    const MINIMUM_PROVER_POINTS: u64 = 1_048_577;
    const UNCOMPRESSED_POINT_BYTES: usize = 64;
    const {
        assert!(FULL_PROVER_CRS_G1_POINTS.is_multiple_of(UPSTREAM_CHUNK_POINTS));
        assert!(FULL_PROVER_CRS_G1_POINTS >= MINIMUM_PROVER_POINTS);
    }
    let previous_capacity = FULL_PROVER_CRS_G1_POINTS
        .checked_sub(UPSTREAM_CHUNK_POINTS)
        .ok_or(ZkError::new(ZkErrorReason::LengthOverflow))?;
    assert!(previous_capacity < MINIMUM_PROVER_POINTS);
    let points = usize::try_from(FULL_PROVER_CRS_G1_POINTS)
        .map_err(|_| ZkError::new(ZkErrorReason::LengthOverflow))?;
    assert_eq!(
        points
            .checked_mul(UNCOMPRESSED_POINT_BYTES)
            .ok_or(ZkError::new(ZkErrorReason::LengthOverflow))?,
        FULL_PROVER_CRS_G1_PREFIX_BYTES
    );
    Ok(())
}

#[test]
fn srs_init_command_is_exact_one_point_verifier_schema() -> Result<(), ZkError> {
    let g1 = verifier_g1_prefix();
    let g2 = verifier_g2_point();

    let command = BbapiSrsInitCommand::try_new_verifier(&g1, &g2)?;

    assert!(command.as_bytes().starts_with(&[0x91, 0x92, 0xaa]));
    assert!(command
        .as_bytes()
        .windows(10)
        .any(|window| window == b"SrsInitSrs"));
    assert!(command
        .as_bytes()
        .windows(10)
        .any(|window| window == b"points_buf"));
    assert!(command
        .as_bytes()
        .windows(10)
        .any(|window| window == b"num_points"));
    assert!(command
        .as_bytes()
        .windows(8)
        .any(|window| window == b"g2_point"));
    assert!(command
        .as_bytes()
        .windows(3)
        .any(|window| window == [0xc4, 0x40, g1[0]]));
    assert!(command
        .as_bytes()
        .windows(3)
        .any(|window| window == [0xc4, 0x80, g2[0]]));
    Ok(())
}

#[test]
fn srs_init_command_rejects_wrong_crs_lengths() -> Result<(), ZkError> {
    let g1 = verifier_g1_prefix();
    let g2 = verifier_g2_point();

    let short_g1 = g1
        .get(1..)
        .ok_or(ZkError::new(ZkErrorReason::ArtifactMismatch))?;
    let error = BbapiSrsInitCommand::try_new_verifier(short_g1, &g2)
        .err()
        .ok_or(ZkError::new(ZkErrorReason::BackendFailure))?;
    assert_eq!(error.reason(), ZkErrorReason::ArtifactMismatch);

    let short_g2 = g2
        .get(1..)
        .ok_or(ZkError::new(ZkErrorReason::ArtifactMismatch))?;
    let error = BbapiSrsInitCommand::try_new_verifier(&g1, short_g2)
        .err()
        .ok_or(ZkError::new(ZkErrorReason::BackendFailure))?;
    assert_eq!(error.reason(), ZkErrorReason::ArtifactMismatch);
    Ok(())
}

#[test]
fn srs_init_command_encodes_explicit_multi_point_profile() -> Result<(), ZkError> {
    let g1 = [7_u8; 192];
    let g2 = verifier_g2_point();

    let command = BbapiSrsInitCommand::try_new(
        &g1,
        &g2,
        BbapiSrsInitProfile {
            g1_prefix_bytes: 192,
            g2_bytes: VERIFIER_CRS_G2_BYTES,
            num_points: 3,
        },
    )?;

    assert!(command
        .as_bytes()
        .windows(3)
        .any(|window| window == [0xc4, 0xc0, g1[0]]));
    assert!(command.as_bytes().windows(1).any(|window| window == [0x03]));
    Ok(())
}
