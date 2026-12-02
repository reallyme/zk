// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::errors::{ZkError, ZkErrorReason};

pub(super) fn snapshot(name: &str, bytes: &[u8]) -> Result<(), ZkError> {
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/sdk-provider-contract-v1");
    let path = directory.join(name);
    if std::env::var_os("REALLYME_ZK_UPDATE_SDK_FIXTURES").as_deref()
        == Some(std::ffi::OsStr::new("1"))
    {
        std::fs::create_dir_all(&directory)
            .map_err(|_| ZkError::new(ZkErrorReason::BackendFailure))?;
        std::fs::write(&path, bytes).map_err(|_| ZkError::new(ZkErrorReason::BackendFailure))?;
    }
    let expected = std::fs::read(path).map_err(|_| ZkError::new(ZkErrorReason::BackendFailure))?;
    assert_eq!(expected, bytes);
    Ok(())
}
