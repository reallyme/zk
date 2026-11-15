// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Prepare normalized artifacts and staged provenance rows for one checker run.

use std::{ffi::OsString, io, path::PathBuf};

use reallyme_zk_api::circuits::ZkCircuitRef;
use reallyme_zk_artifacts::{ArtifactVersion, Digest32};
use reallyme_zk_release_assembly::{
    acir_evidence::{prepare_scope, ReviewedRelease},
    ReleaseAssemblyError as Error, ReleaseAssemblyErrorReason as Reason,
};

const INVALID: Error = Error::new(Reason::InvalidArguments);

fn main() -> Result<(), Error> {
    let mut values = std::env::args_os().skip(1);
    let mode = next(&mut values)?;
    let scratch = PathBuf::from(next(&mut values)?);
    let scope = next(&mut values)?;
    let compiler = parse_digest(text(&next(&mut values)?)?)?;
    let release;
    let reviewed = match text(&mode)? {
        "compiled" => None,
        "sealed" => {
            release = PathBuf::from(next(&mut values)?);
            let version = ArtifactVersion::try_from_token(text(&next(&mut values)?)?)?;
            let index_sha256 = parse_digest(text(&next(&mut values)?)?)?;
            Some(ReviewedRelease {
                root: &release,
                version,
                index_sha256,
            })
        }
        _ => return Err(INVALID),
    };
    let mut circuits = Vec::new();
    for value in values {
        if circuits.len() >= ZkCircuitRef::ALL.len() {
            return Err(INVALID);
        }
        circuits.push(ZkCircuitRef::try_from_stable_name(text(&value)?)?);
    }
    prepare_scope(
        &scratch,
        text(&scope)?,
        compiler,
        &circuits,
        reviewed,
        &mut io::stdout().lock(),
    )
}

fn next(values: &mut impl Iterator<Item = OsString>) -> Result<OsString, Error> {
    values.next().ok_or(INVALID)
}

fn text(value: &std::ffi::OsStr) -> Result<&str, Error> {
    value.to_str().ok_or(INVALID)
}

fn parse_digest(text: &str) -> Result<Digest32, Error> {
    let mut digest = [0; 32];
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    if pairs.len() != digest.len() || !remainder.is_empty() {
        return Err(INVALID);
    }
    for (target, pair) in digest.iter_mut().zip(pairs) {
        let [high, low] = *pair;
        *target = (nibble(high)? << 4) | nibble(low)?;
    }
    Ok(Digest32::from_bytes(digest))
}

fn nibble(byte: u8) -> Result<u8, Error> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(INVALID),
    }
}
