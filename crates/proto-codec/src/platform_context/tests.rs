// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{decode_platform_configuration, MAX_PLATFORM_CONFIGURATION_BYTES};
use buffa::Message;
use reallyme_zk_api::errors::ZkErrorReason;
use reallyme_zk_proto::generated::proto::reallyme::zk::v1::{
    zk_platform_context_configuration::CrsSource, ZkPlatformContextConfiguration,
    ZkPlatformCrsFiles, ZkPlatformCrsMode,
};

fn configuration() -> ZkPlatformContextConfiguration {
    let mut value = ZkPlatformContextConfiguration::default();
    value.artifact_root = "/artifacts".into();
    value.release_index = vec![1];
    value.approved_release_index_sha256 = vec![1; 32];
    value.crs_mode = ZkPlatformCrsMode::VerifierOnly.into();
    value.crs_source = Some(CrsSource::Buffers(Box::default()));
    value
}

#[test]
fn accepts_both_modes_and_explicit_resource_sources() {
    for mode in [
        ZkPlatformCrsMode::VerifierOnly,
        ZkPlatformCrsMode::FullProver,
    ] {
        let mut value = configuration();
        value.crs_mode = mode.into();
        assert!(decode_platform_configuration(&value.encode_to_vec()).is_ok());
        let mut files = ZkPlatformCrsFiles::default();
        files.g1_path = "/crs/g1".into();
        files.g2_path = "/crs/g2".into();
        value.crs_source = Some(CrsSource::Files(Box::new(files)));
        assert!(decode_platform_configuration(&value.encode_to_vec()).is_ok());
    }
}

#[test]
fn rejects_absent_unknown_and_negative_modes() {
    for mode in [0, -1, 3, i32::MAX] {
        let mut value = configuration();
        value.crs_mode = buffa::EnumValue::from(mode);
        assert_eq!(
            decode_platform_configuration(&value.encode_to_vec())
                .err()
                .map(|error| error.reason()),
            Some(ZkErrorReason::ArtifactMismatch)
        );
    }
    let mut value = configuration();
    value.crs_source = None;
    assert_eq!(
        decode_platform_configuration(&value.encode_to_vec())
            .err()
            .map(|error| error.reason()),
        Some(ZkErrorReason::ArtifactMismatch)
    );
}

#[test]
fn rejects_invalid_paths_digests_and_empty_records() {
    for path in ["", "relative", "/nul\0suffix"] {
        let mut value = configuration();
        value.artifact_root = path.into();
        assert_eq!(
            decode_platform_configuration(&value.encode_to_vec())
                .err()
                .map(|error| error.reason()),
            Some(ZkErrorReason::ArtifactMismatch)
        );
    }
    for length in [0, 31, 33] {
        let mut value = configuration();
        value.approved_release_index_sha256 = vec![0; length];
        assert_eq!(
            decode_platform_configuration(&value.encode_to_vec())
                .err()
                .map(|error| error.reason()),
            Some(ZkErrorReason::ArtifactMismatch)
        );
    }
    let mut value = configuration();
    value.release_index.clear();
    assert_eq!(
        decode_platform_configuration(&value.encode_to_vec())
            .err()
            .map(|error| error.reason()),
        Some(ZkErrorReason::ArtifactMismatch)
    );
    assert_eq!(
        decode_platform_configuration(&[])
            .err()
            .map(|error| error.reason()),
        Some(ZkErrorReason::ArtifactMismatch)
    );
    assert_eq!(
        decode_platform_configuration(&vec![0; MAX_PLATFORM_CONFIGURATION_BYTES + 1])
            .err()
            .map(|error| error.reason()),
        Some(ZkErrorReason::MessageTooLarge)
    );
}

#[test]
fn rejects_unknown_duplicate_and_noncanonical_fields() {
    let canonical = configuration().encode_to_vec();
    for suffix in [
        &[0x78, 1][..],
        &[0x20, 1][..],
        &[0x20, 0x81, 0][..],
        &[0x2a, 0][..],
    ] {
        let mut bytes = canonical.clone();
        bytes.extend_from_slice(suffix);
        assert_eq!(
            decode_platform_configuration(&bytes)
                .err()
                .map(|error| error.reason()),
            Some(ZkErrorReason::MalformedProtobuf)
        );
    }
}
