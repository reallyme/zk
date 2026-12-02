// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Public synthetic fixture integrity, independent of witness request encoding.

use super::{
    codec, storage, ReleaseEvidenceError, ReleaseEvidenceErrorReason, DIGEST_BYTES, FORMAT_VERSION,
};
use std::{ffi::OsString, io::Write, path::Path};
use thiserror::Error;

#[allow(missing_docs, dead_code, unused_imports, clippy::derivable_impls)]
mod pb {
    include!("generated/fixture/reallyme.zk.fixture.v1.mod.rs");
}

pub use pb::FixtureInventoryErrorReason;
/// Maximum encoded inventory size accepted by every adapter.
pub const MAX_FIXTURE_INVENTORY_BYTES: usize = 16 * 1024;
/// Maximum complete filename selection.
pub const MAX_FIXTURE_FILES: usize = 64;
const MAX_FILENAME_BYTES: usize = 128;
const HEX_DIGEST_BYTES: usize = 64;

/// Input-independent fixture failure; no names, requests, or paths are retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("fixture inventory failure")]
pub struct FixtureInventoryError {
    reason: FixtureInventoryErrorReason,
}
impl FixtureInventoryError {
    /// Schema-defined validation reason.
    #[must_use]
    pub const fn reason(self) -> FixtureInventoryErrorReason {
        self.reason
    }
    const fn new(reason: FixtureInventoryErrorReason) -> Self {
        Self { reason }
    }
}
fn malformed() -> FixtureInventoryError {
    FixtureInventoryError::new(FixtureInventoryErrorReason::Malformed)
}
fn filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_FILENAME_BYTES
        && name.ends_with(".pb")
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        })
        && !name.starts_with('.')
        && !name.contains("..")
}
fn validate(record: &pb::FixtureInventory) -> Result<(), FixtureInventoryError> {
    if record.format_version != FORMAT_VERSION {
        return Err(FixtureInventoryError::new(
            FixtureInventoryErrorReason::UnsupportedFormat,
        ));
    }
    if record.files.is_empty() || record.files.len() > MAX_FIXTURE_FILES {
        return Err(FixtureInventoryError::new(
            FixtureInventoryErrorReason::Incomplete,
        ));
    }
    let mut previous: Option<&str> = None;
    for row in &record.files {
        if !filename(&row.filename)
            || row.sha256.len() != DIGEST_BYTES
            || row.sha256.iter().all(|b| *b == 0)
        {
            return Err(malformed());
        }
        if previous.is_some_and(|name| name >= row.filename.as_str()) {
            return Err(FixtureInventoryError::new(
                FixtureInventoryErrorReason::Incomplete,
            ));
        }
        previous = Some(&row.filename);
    }
    Ok(())
}
fn decode(bytes: &[u8]) -> Result<pb::FixtureInventory, FixtureInventoryError> {
    if bytes.len() > MAX_FIXTURE_INVENTORY_BYTES {
        return Err(malformed());
    }
    let record = codec::binary_decode(bytes).map_err(|_| malformed())?;
    validate(&record)?;
    Ok(record)
}

pub(super) fn command(
    mode: &str,
    values: &mut impl Iterator<Item = OsString>,
    output: &mut dyn Write,
) -> Result<(), ReleaseEvidenceError> {
    let record = match mode {
        "fixture-inventory-create" => {
            let mut record = pb::FixtureInventory {
                format_version: FORMAT_VERSION,
                ..Default::default()
            };
            record
                .files
                .try_reserve_exact(MAX_FIXTURE_FILES)
                .map_err(|_| ReleaseEvidenceErrorReason::Limit)?;
            while let Some(name) = values.next() {
                if record.files.len() >= MAX_FIXTURE_FILES {
                    return Err(ReleaseEvidenceErrorReason::Limit.into());
                }
                let name = name
                    .into_string()
                    .map_err(|_| ReleaseEvidenceErrorReason::Arguments)?;
                if !filename(&name) {
                    return Err(ReleaseEvidenceErrorReason::Record.into());
                }
                let digest = values
                    .next()
                    .and_then(|v| v.into_string().ok())
                    .filter(|v| v.len() == HEX_DIGEST_BYTES)
                    .ok_or(ReleaseEvidenceErrorReason::Digest)?;
                record.files.push(pb::FixtureFile {
                    filename: name,
                    sha256: reallyme_codec::hex::lower_hex_to_bytes(&digest)
                        .map_err(|_| ReleaseEvidenceErrorReason::Digest)?,
                    ..Default::default()
                });
            }
            record.files.sort_by(|a, b| a.filename.cmp(&b.filename));
            validate(&record).map_err(|_| ReleaseEvidenceErrorReason::Record)?;
            record
        }
        "fixture-inventory-inspect" => {
            let path = values.next().ok_or(ReleaseEvidenceErrorReason::Arguments)?;
            if values.next().is_some() {
                return Err(ReleaseEvidenceErrorReason::Arguments.into());
            }
            decode(&storage::read_file(Path::new(&path))?)
                .map_err(|_| ReleaseEvidenceErrorReason::Record)?
        }
        _ => return Err(ReleaseEvidenceErrorReason::Arguments.into()),
    };
    let bytes = if mode == "fixture-inventory-create" {
        codec::binary_encode(&record)?
    } else {
        codec::encode(&record)?
    };
    if mode == "fixture-inventory-create" && bytes.len() > MAX_FIXTURE_INVENTORY_BYTES {
        return Err(ReleaseEvidenceErrorReason::Limit.into());
    }
    output
        .write_all(&bytes)
        .map_err(|_| ReleaseEvidenceErrorReason::Io.into())
}

#[cfg(test)]
mod tests;
