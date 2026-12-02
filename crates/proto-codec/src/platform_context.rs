// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Strict semantic configuration for a native provider context.

use reallyme_zk_api::errors::{ZkError, ZkErrorReason};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1::{
    zk_platform_context_configuration::CrsSource, ZkPlatformContextConfiguration, ZkPlatformCrsMode,
};

/// Release index plus three bounded absolute paths and protobuf framing.
pub const MAX_PLATFORM_CONFIGURATION_BYTES: usize =
    crate::release::MAX_ZK_RELEASE_INDEX_BYTES + 16 * 1024;
const MAX_PATH_BYTES: usize = 4096;
const SHA256_DIGEST_BYTES: usize = 32;

/// Decode only a canonical configuration with explicit CRS ownership and mode.
pub fn decode_platform_configuration(
    bytes: &[u8],
) -> Result<ZkPlatformContextConfiguration, ZkError> {
    let configuration: ZkPlatformContextConfiguration = crate::canonical::decode_generated(
        bytes,
        MAX_PLATFORM_CONFIGURATION_BYTES,
        crate::canonical::EXACT_MESSAGE_RECURSION_LIMIT,
    )?;
    validate_path(&configuration.artifact_root)?;
    if configuration.release_index.is_empty()
        || configuration.release_index.len() > crate::release::MAX_ZK_RELEASE_INDEX_BYTES
        || configuration.approved_release_index_sha256.len() != SHA256_DIGEST_BYTES
        || !matches!(configuration.crs_mode.to_i32(),
            value if value == ZkPlatformCrsMode::VerifierOnly as i32
                || value == ZkPlatformCrsMode::FullProver as i32)
    {
        return Err(ZkError::new(ZkErrorReason::ArtifactMismatch));
    }
    match &configuration.crs_source {
        Some(CrsSource::Files(files)) => {
            validate_path(&files.g1_path)?;
            validate_path(&files.g2_path)?;
        }
        Some(CrsSource::Buffers(_)) => {}
        None => return Err(ZkError::new(ZkErrorReason::ArtifactMismatch)),
    }
    Ok(configuration)
}

fn validate_path(path: &str) -> Result<(), ZkError> {
    if path.is_empty()
        || path.len() > MAX_PATH_BYTES
        || path.as_bytes().contains(&0)
        || !std::path::Path::new(path).is_absolute()
    {
        return Err(ZkError::new(ZkErrorReason::ArtifactMismatch));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
