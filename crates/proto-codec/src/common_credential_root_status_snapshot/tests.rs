// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{DecodeOptions, Message};
use reallyme_zk_api::{
    common_root::ZkRootStatusSnapshot,
    errors::{ZkError, ZkErrorReason},
    keys::ZkIssuerPublicKey,
};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;

use super::{
    decode_root_status_snapshot, encode_root_status_snapshot, invalid,
    MAX_ROOT_STATUS_SNAPSHOT_BYTES,
};

fn fixture() -> Result<ZkRootStatusSnapshot, ZkError> {
    ZkRootStatusSnapshot::try_from_parts(
        [1; 32],
        1_700_000_000,
        1_700_000_300,
        42,
        reallyme_zk_api::keys::ZkStatusAuthorityPublicKey::from(
            reallyme_zk_api::keys::ZkP256PublicKey::from(ZkIssuerPublicKey {
                x: [2; 32],
                y: [3; 32],
            }),
        ),
        [1; 64],
    )
    .map_err(|_| ZkError::new(ZkErrorReason::InvalidProofEncoding))
}

#[test]
fn signed_snapshot_proto_round_trip_preserves_exact_transcript() -> Result<(), ZkError> {
    let source = fixture()?;
    let encoded = encode_root_status_snapshot(&source)?;
    let decoded = decode_root_status_snapshot(&encoded)?;
    assert_eq!(decoded.signing_digest(), source.signing_digest());
    assert_eq!(decoded.signer(), source.signer());
    assert_eq!(decoded.signature(), source.signature());
    assert_eq!(encode_root_status_snapshot(&decoded)?, encoded);
    Ok(())
}

#[test]
fn signed_snapshot_proto_rejects_unknown_version_and_wrong_lengths() -> Result<(), ZkError> {
    let valid = encode_root_status_snapshot(&fixture()?)?;
    assert!(decode_root_status_snapshot(&[]).is_err());
    assert!(decode_root_status_snapshot(&vec![0; 257]).is_err());
    let mut wire = DecodeOptions::new()
        .decode_from_slice::<pb::ZkRootStatusSnapshot>(&valid)
        .map_err(|_| ZkError::new(ZkErrorReason::InvalidProofEncoding))?;
    wire.format_version = 2;
    assert!(decode_root_status_snapshot(&wire.encode_to_vec()).is_err());
    wire.format_version = 1;
    wire.signature.pop();
    assert!(decode_root_status_snapshot(&wire.encode_to_vec()).is_err());
    Ok(())
}

#[test]
fn signed_snapshot_proto_preserves_maximum_scalars_and_present_zero_coordinate(
) -> Result<(), ZkError> {
    let signer = reallyme_zk_api::keys::ZkStatusAuthorityPublicKey {
        x: [0; 32],
        y: [u8::MAX; 32],
    };
    let source = ZkRootStatusSnapshot::try_from_parts(
        [u8::MAX; 32],
        u64::MAX - 1,
        u64::MAX,
        u64::MAX,
        signer,
        [1; 64],
    )
    .map_err(|_| invalid())?;
    let bytes = encode_root_status_snapshot(&source)?;
    let decoded = decode_root_status_snapshot(&bytes)?;
    assert_eq!(decoded.status_root(), [u8::MAX; 32]);
    assert_eq!(decoded.issued_unix(), u64::MAX - 1);
    assert_eq!(decoded.expires_unix(), u64::MAX);
    assert_eq!(decoded.sequence(), u64::MAX);
    assert_eq!(decoded.signer(), signer);
    assert_eq!(decoded.signature(), &[1; 64]);
    assert_eq!(encode_root_status_snapshot(&decoded)?, bytes);
    Ok(())
}

#[test]
fn signed_snapshot_proto_rejects_merge_aliases_and_unknown_fields() -> Result<(), ZkError> {
    const ROOT_FIELD_HEADER_BYTES: usize = 2;
    const SIGNER_KEY_FIELDS_BYTES: usize = 2 * (2 + 32);
    const SIGNER_FRAME_BYTES: usize = 2 + SIGNER_KEY_FIELDS_BYTES;
    const SIGNATURE_FRAME_BYTES: usize = 2 + 64;

    let canonical = encode_root_status_snapshot(&fixture()?)?;
    let ([0x08, 0x01], after_version) = canonical.split_first_chunk::<2>().ok_or_else(invalid)?
    else {
        return Err(invalid());
    };
    let ([0x12, 32], after_root_header) = after_version
        .split_first_chunk::<ROOT_FIELD_HEADER_BYTES>()
        .ok_or_else(invalid)?
    else {
        return Err(invalid());
    };
    let before_signature = canonical
        .len()
        .checked_sub(SIGNATURE_FRAME_BYTES)
        .ok_or_else(invalid)?;
    let before_signer = before_signature
        .checked_sub(SIGNER_FRAME_BYTES)
        .ok_or_else(invalid)?;
    let (prefix, signer_and_signature) = canonical
        .split_at_checked(before_signer)
        .ok_or_else(invalid)?;
    let (signer, signature) = signer_and_signature
        .split_at_checked(SIGNER_FRAME_BYTES)
        .ok_or_else(invalid)?;
    let ([0x32, 68], coordinates) = signer.split_first_chunk::<2>().ok_or_else(invalid)? else {
        return Err(invalid());
    };
    let (x, y) = coordinates
        .split_at_checked(SIGNER_KEY_FIELDS_BYTES / 2)
        .ok_or_else(invalid)?;

    let aliases = [
        [&[0x08, 0x81, 0x00][..], after_version].concat(),
        [after_version, &[0x08, 0x01]].concat(),
        [canonical.as_slice(), &[0x08, 0x01]].concat(),
        [&[0x08, 0x01, 0x12, 0xa0, 0x00][..], after_root_header].concat(),
        [prefix, &[0x32, 34], x, &[0x32, 34], y, signature].concat(),
    ];
    // Ordinary protobuf decoding accepts each alias and generates the same
    // normalized record. The production boundary must reject the original.
    for alias in aliases {
        let normalized = DecodeOptions::new()
            .decode_from_slice::<pb::ZkRootStatusSnapshot>(&alias)
            .map_err(|_| invalid())?;
        assert_eq!(normalized.encode_to_vec(), canonical);
        assert_eq!(decode_root_status_snapshot(&alias).err(), Some(invalid()));
    }
    for unknown in [
        [canonical.as_slice(), &[0x40, 0x01]].concat(),
        [prefix, &[0x32, 70], coordinates, &[0x18, 0x01], signature].concat(),
    ] {
        assert_eq!(decode_root_status_snapshot(&unknown).err(), Some(invalid()));
    }
    for length in 0..canonical.len() {
        assert_eq!(
            decode_root_status_snapshot(&canonical[..length]).err(),
            Some(invalid())
        );
    }
    assert_eq!(
        decode_root_status_snapshot(&[0; MAX_ROOT_STATUS_SNAPSHOT_BYTES + 1]).err(),
        Some(invalid())
    );
    Ok(())
}

#[test]
fn signed_snapshot_decoding_rejects_canonical_records_with_invalid_domain_fields(
) -> Result<(), ZkError> {
    let canonical = encode_root_status_snapshot(&fixture()?)?;
    let wire = DecodeOptions::new()
        .decode_from_slice::<pb::ZkRootStatusSnapshot>(&canonical)
        .map_err(|_| invalid())?;

    let invalid_records: [fn(&mut pb::ZkRootStatusSnapshot); 9] = [
        |wire| wire.status_root.fill(0),
        |wire| wire.status_root.push(0),
        |wire| wire.sequence = 0,
        |wire| wire.issued_unix = 0,
        |wire| wire.expires_unix = wire.issued_unix,
        |wire| {
            wire.signer.take();
        },
        |wire| wire.signature.push(0),
        |wire| wire.signature[..32].fill(0),
        |wire| {
            // 2^255 is in the P-256 scalar range and strictly above half order.
            wire.signature[32..].fill(0);
            wire.signature[32] = 0x80;
        },
    ];
    for mutate in invalid_records {
        let mut invalid_wire = wire.clone();
        mutate(&mut invalid_wire);
        assert_eq!(
            decode_root_status_snapshot(&invalid_wire.encode_to_vec()).err(),
            Some(invalid())
        );
    }
    let invalid_signers: [fn(&mut pb::ZkP256PublicKey); 3] = [
        |signer| signer.x.clear(),
        |signer| signer.y.push(0),
        |signer| {
            signer.x.fill(0);
            signer.y.fill(0);
        },
    ];
    for mutate in invalid_signers {
        let mut invalid_wire = wire.clone();
        mutate(invalid_wire.signer.as_option_mut().ok_or_else(invalid)?);
        assert_eq!(
            decode_root_status_snapshot(&invalid_wire.encode_to_vec()).err(),
            Some(invalid())
        );
    }
    Ok(())
}
