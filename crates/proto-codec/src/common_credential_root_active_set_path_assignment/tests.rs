// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{DecodeOptions, Message};
use reallyme_zk_api::common_root::COMMON_CREDENTIAL_ROOT_V1_STATUS_DEPTH;
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;
use thiserror::Error;

use super::{
    decode_root_active_set_path_assignment, encode_root_active_set_path_assignment, invalid,
    ZkRootActiveSetPathAssignmentReason, ZkRootActiveSetPathAssignmentRef, FORMAT_VERSION,
};

const FEED: [u8; 32] = [0x5a; 32];
const ROOT: [u8; 32] = [0x61; 32];
const ID: [u8; 32] = [0x72; 32];
const PATH: [[u8; 32]; 2] = [[0x11; 32], [0x22; 32]];

#[derive(Debug, Error)]
#[error("active-set path assignment test fixture failed")]
struct TestError;

#[test]
fn canonical_path_assignment_round_trips() -> Result<(), TestError> {
    let encoded = encode_root_active_set_path_assignment(ZkRootActiveSetPathAssignmentRef {
        feed_id: FEED,
        active_status_root: ROOT,
        sequence: 7,
        attestation_id: &ID,
        status_index: 3,
        status_path: &PATH,
    })
    .map_err(|_| TestError)?;
    let decoded = decode_root_active_set_path_assignment(&encoded).map_err(|_| TestError)?;

    assert_eq!(decoded.feed_id(), FEED);
    assert_eq!(decoded.active_status_root(), ROOT);
    assert_eq!(decoded.sequence(), 7);
    assert_eq!(decoded.attestation_id(), &ID);
    assert_eq!(decoded.status_index(), 3);
    assert_eq!(decoded.status_path(), PATH);
    Ok(())
}

#[test]
fn path_assignment_rejects_malformed_or_noncanonical_material() -> Result<(), TestError> {
    assert_eq!(
        encode_root_active_set_path_assignment(ZkRootActiveSetPathAssignmentRef {
            feed_id: [0_u8; 32],
            active_status_root: ROOT,
            sequence: 7,
            attestation_id: &ID,
            status_index: 3,
            status_path: &PATH,
        })
        .err()
        .map(|error| error.reason()),
        Some(ZkRootActiveSetPathAssignmentReason::InvalidEncoding)
    );

    let encoded = encode_root_active_set_path_assignment(ZkRootActiveSetPathAssignmentRef {
        feed_id: FEED,
        active_status_root: ROOT,
        sequence: 7,
        attestation_id: &ID,
        status_index: 3,
        status_path: &PATH,
    })
    .map_err(|_| TestError)?;
    let mut wire = DecodeOptions::new()
        .decode_from_slice::<pb::ZkRootActiveSetPathAssignment>(&encoded)
        .map_err(|_| TestError)?;
    let status_path = wire.status_path.as_option_mut().ok_or(TestError)?;
    status_path.path_length = 1;
    assert_eq!(
        decode_root_active_set_path_assignment(&wire.encode_to_vec())
            .err()
            .map(|error| error.reason()),
        Some(ZkRootActiveSetPathAssignmentReason::InvalidEncoding)
    );

    let mut trailing = encoded;
    trailing.push(0);
    assert!(decode_root_active_set_path_assignment(&trailing).is_err());
    Ok(())
}

#[test]
fn full_depth_path_assignment_round_trips() -> Result<(), TestError> {
    let path = [[0x33_u8; 32]; COMMON_CREDENTIAL_ROOT_V1_STATUS_DEPTH];
    let encoded = encode_root_active_set_path_assignment(ZkRootActiveSetPathAssignmentRef {
        feed_id: FEED,
        active_status_root: ROOT,
        sequence: 7,
        attestation_id: &ID,
        status_index: 3,
        status_path: &path,
    })
    .map_err(|_| TestError)?;
    let decoded = decode_root_active_set_path_assignment(&encoded).map_err(|_| TestError)?;

    assert_eq!(decoded.status_path(), path);
    Ok(())
}

#[test]
fn path_assignment_rejects_path_beyond_status_depth() -> Result<(), TestError> {
    let encoded = encode_root_active_set_path_assignment(ZkRootActiveSetPathAssignmentRef {
        feed_id: FEED,
        active_status_root: ROOT,
        sequence: 7,
        attestation_id: &ID,
        status_index: 3,
        status_path: &PATH,
    })
    .map_err(|_| TestError)?;
    let mut wire = DecodeOptions::new()
        .decode_from_slice::<pb::ZkRootActiveSetPathAssignment>(&encoded)
        .map_err(|_| TestError)?;
    let status_path = wire.status_path.as_option_mut().ok_or(TestError)?;
    let surplus_length = COMMON_CREDENTIAL_ROOT_V1_STATUS_DEPTH
        .checked_add(1)
        .ok_or(TestError)?;
    status_path.siblings.clear();
    for _ in 0..surplus_length {
        let mut sibling = pb::ZkInputBytes32::default();
        sibling.value = vec![0x44_u8; 32];
        status_path.siblings.push(sibling);
    }
    status_path.path_length = u32::try_from(surplus_length).map_err(|_| TestError)?;

    assert_eq!(
        decode_root_active_set_path_assignment(&wire.encode_to_vec())
            .err()
            .map(|error| error.reason()),
        Some(ZkRootActiveSetPathAssignmentReason::InvalidEncoding)
    );
    Ok(())
}

#[test]
fn codec_requires_an_index_representable_at_every_supported_depth() -> Result<(), TestError> {
    let siblings: [[u8; 32]; COMMON_CREDENTIAL_ROOT_V1_STATUS_DEPTH] =
        core::array::from_fn(|position| [position.to_le_bytes()[0]; 32]);
    for depth in 0..=siblings.len() {
        let path = siblings.get(..depth).ok_or(TestError)?;
        let first_invalid_index = 1_u32
            .checked_shl(u32::try_from(depth).map_err(|_| TestError)?)
            .ok_or(TestError)?;
        let index = first_invalid_index.checked_sub(1).ok_or(TestError)?;
        let assignment = |status_index| ZkRootActiveSetPathAssignmentRef {
            feed_id: FEED,
            active_status_root: ROOT,
            sequence: u64::MAX,
            attestation_id: &ID,
            status_index,
            status_path: path,
        };
        let wire =
            encode_root_active_set_path_assignment(assignment(index)).map_err(|_| TestError)?;
        let decoded = decode_root_active_set_path_assignment(&wire).map_err(|_| TestError)?;
        assert_eq!(decoded.sequence(), u64::MAX);
        assert_eq!(decoded.status_index(), index);
        assert_eq!(decoded.status_path(), path);

        assert_eq!(
            encode_root_active_set_path_assignment(assignment(first_invalid_index)).err(),
            Some(invalid())
        );
        let mut invalid_index = DecodeOptions::new()
            .decode_from_slice::<pb::ZkRootActiveSetPathAssignment>(&wire)
            .map_err(|_| TestError)?;
        invalid_index.status_index = first_invalid_index;
        assert_eq!(
            decode_root_active_set_path_assignment(&invalid_index.encode_to_vec()).err(),
            Some(invalid())
        );
    }
    Ok(())
}

#[test]
fn codec_rejects_nested_aliases_and_incomplete_sibling_lists() -> Result<(), TestError> {
    let wire = encode_root_active_set_path_assignment(ZkRootActiveSetPathAssignmentRef {
        feed_id: FEED,
        active_status_root: ROOT,
        sequence: 7,
        attestation_id: &ID,
        status_index: 3,
        status_path: &PATH,
    })
    .map_err(|_| TestError)?;
    let mut message = DecodeOptions::new()
        .decode_from_slice::<pb::ZkRootActiveSetPathAssignment>(&wire)
        .map_err(|_| TestError)?;
    let path = message.status_path.take().ok_or(TestError)?;
    let mut nested_alias = path.encode_to_vec();
    let declared = u8::try_from(path.path_length).map_err(|_| TestError)?;
    assert!(declared < 0x80);
    nested_alias.extend_from_slice(&[0x08, declared]);
    let mut alias = message.encode_to_vec();
    alias.push(0x3a);
    buffa::encoding::encode_varint(
        u64::try_from(nested_alias.len()).map_err(|_| TestError)?,
        &mut alias,
    );
    alias.extend_from_slice(&nested_alias);
    let mut ordinary = DecodeOptions::new()
        .decode_from_slice::<pb::ZkRootActiveSetPathAssignment>(&alias)
        .map_err(|_| TestError)?;
    assert_eq!(ordinary.encode_to_vec().as_slice(), wire.as_slice());
    assert_eq!(
        decode_root_active_set_path_assignment(&alias).err(),
        Some(invalid())
    );

    assert_eq!(
        decode_root_active_set_path_assignment(&message.encode_to_vec()).err(),
        Some(invalid())
    );
    message.status_path = buffa::MessageField::some(path);
    let last = message
        .status_path
        .as_option_mut()
        .and_then(|path| path.siblings.last_mut())
        .ok_or(TestError)?;
    last.value.pop();
    assert_eq!(
        decode_root_active_set_path_assignment(&message.encode_to_vec()).err(),
        Some(invalid())
    );
    ordinary.format_version = FORMAT_VERSION + 1;
    assert_eq!(
        decode_root_active_set_path_assignment(&ordinary.encode_to_vec()).err(),
        Some(invalid())
    );
    Ok(())
}
