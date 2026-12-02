// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Public download provenance has the same schema ownership as native receipts.

use super::{
    codec, pb, storage, ReleaseEvidenceError as Error, ReleaseEvidenceErrorReason as Reason,
    DIGEST_BYTES, FORMAT_VERSION,
};
use std::{ffi::OsString, io::Write, path::Path};

const MAX_URL_BYTES: usize = 4096;
const MAX_CRS_BYTES: u64 = 1024 * 1024 * 1024;
const ASSETS: [(pb::CrsAsset, &str); 2] = [
    (
        pb::CrsAsset::Bn254G1,
        "https://crs.aztec-cdn.foundation/g1.dat",
    ),
    (
        pb::CrsAsset::Bn254G2,
        "https://crs.aztec-cdn.foundation/g2.dat",
    ),
];
fn next(values: &mut impl Iterator<Item = OsString>) -> Result<String, Error> {
    values
        .next()
        .and_then(|v| v.into_string().ok())
        .filter(|v| !v.is_empty() && v.len() <= MAX_URL_BYTES)
        .ok_or(Reason::Arguments.into())
}
fn number(text: &str) -> Result<u64, Error> {
    if !text.bytes().all(|b| b.is_ascii_digit()) || text.starts_with('0') {
        return Err(Reason::Arguments.into());
    }
    text.parse().map_err(|_| Reason::Arguments.into())
}
fn digest(text: &str) -> Result<Vec<u8>, Error> {
    let bytes =
        reallyme_codec::hex::lower_hex_to_bytes(text).map_err(|_| Error::new(Reason::Digest))?;
    if bytes.len() != DIGEST_BYTES || bytes.iter().all(|b| *b == 0) {
        return Err(Reason::Digest.into());
    }
    Ok(bytes)
}
fn valid_url(text: &str) -> bool {
    text.starts_with("https://")
        && text.len() > "https://".len()
        && text.len() <= MAX_URL_BYTES
        && text
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'@' && b != b'\\')
}
fn validate(record: &pb::CrsDownloadReceipt) -> Result<(), Error> {
    if record.format_version != FORMAT_VERSION || record.downloads.len() != ASSETS.len() {
        return Err(Reason::Record.into());
    }
    for (row, (asset, requested)) in record.downloads.iter().zip(ASSETS) {
        if row.asset.as_known() != Some(asset)
            || row.requested_url != requested
            || !valid_url(&row.effective_url)
            || row.retrieved_unix_seconds == 0
            || row.size_bytes == 0
            || row.size_bytes > MAX_CRS_BYTES
            || row.sha256.len() != DIGEST_BYTES
            || row.sha256.iter().all(|b| *b == 0)
        {
            return Err(Reason::Record.into());
        }
    }
    Ok(())
}
pub(super) fn command(
    mode: &str,
    values: &mut impl Iterator<Item = OsString>,
    output: &mut dyn Write,
) -> Result<(), Error> {
    if mode == "crs-receipt-create" {
        let mut record = pb::CrsDownloadReceipt {
            format_version: FORMAT_VERSION,
            ..Default::default()
        };
        for (asset, requested) in ASSETS {
            record.downloads.push(pb::CrsDownload {
                asset: asset.into(),
                requested_url: requested.to_owned(),
                effective_url: next(values)?,
                retrieved_unix_seconds: number(&next(values)?)?,
                size_bytes: number(&next(values)?)?,
                sha256: digest(&next(values)?)?,
                ..Default::default()
            });
        }
        if values.next().is_some() {
            return Err(Reason::Arguments.into());
        }
        validate(&record)?;
        output
            .write_all(&codec::binary_encode(&record)?)
            .map_err(|_| Reason::Io.into())
    } else if mode == "crs-receipt-verify" {
        let path = values.next().ok_or(Error::new(Reason::Arguments))?;
        let record: pb::CrsDownloadReceipt =
            codec::binary_decode(&storage::read_file(Path::new(&path))?)?;
        validate(&record)?;
        for row in &record.downloads {
            if row.size_bytes != number(&next(values)?)? || row.sha256 != digest(&next(values)?)? {
                return Err(Reason::Digest.into());
            }
        }
        if values.next().is_some() {
            return Err(Reason::Arguments.into());
        }
        Ok(())
    } else {
        Err(Reason::Arguments.into())
    }
}

#[cfg(test)]
mod tests;
