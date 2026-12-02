// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{ffi::OsString, io::Write};

use super::{codec, pb, ReleaseEvidenceError as Error, ReleaseEvidenceErrorReason as Reason};

fn next(values: &mut impl Iterator<Item = OsString>) -> Result<String, Error> {
    values
        .next()
        .and_then(|v| v.into_string().ok())
        .filter(|v| !v.is_empty() && v.len() <= 128 && !v.bytes().any(|b| b.is_ascii_control()))
        .ok_or(Reason::Arguments.into())
}
fn digest(values: &mut impl Iterator<Item = OsString>) -> Result<Vec<u8>, Error> {
    let value = reallyme_codec::hex::lower_hex_to_bytes(&next(values)?)
        .map_err(|_| Error::new(Reason::Digest))?;
    if value.len() != super::DIGEST_BYTES || value.iter().all(|v| *v == 0) {
        return Err(Reason::Digest.into());
    }
    Ok(value)
}

pub(super) fn recipe(
    values: &mut impl Iterator<Item = OsString>,
) -> Result<pb::BarretenbergSourceRecipe, Error> {
    let target = match next(values)?.as_str() {
        "darwinArm64" => pb::NativeBuildTarget::MacosArm64,
        "darwinX86_64" => pb::NativeBuildTarget::MacosX8664,
        "iosArm64" => pb::NativeBuildTarget::IosArm64,
        "iosSimulatorArm64" => pb::NativeBuildTarget::IosSimulatorArm64,
        "linuxAmd64" => pb::NativeBuildTarget::LinuxX8664,
        "androidArm64" => pb::NativeBuildTarget::AndroidArm64,
        "androidX86_64" => pb::NativeBuildTarget::AndroidX8664,
        _ => return Err(Reason::Arguments.into()),
    };
    let value = pb::BarretenbergSourceRecipe {
        target: target.into(),
        barretenberg_version: next(values)?,
        source_archive_sha256: digest(values)?,
        generated_constants_sha256: digest(values)?,
        httplib_version: next(values)?,
        httplib_source_sha256: digest(values)?,
        httplib_header_sha256: digest(values)?,
        cmake_version: next(values)?,
        ninja_version: next(values)?,
        compiler_identity_sha256: digest(values)?,
        sdk_identity_sha256: digest(values)?,
        deployment_target: next(values)?,
        source_path_remapping: pb::SourcePathRemapping::HomeToSourceRootV1.into(),
        ..Default::default()
    };
    validate(&value)?;
    Ok(value)
}

pub(super) fn validate(value: &pb::BarretenbergSourceRecipe) -> Result<(), Error> {
    let deployment = match value.target.as_known() {
        Some(pb::NativeBuildTarget::MacosArm64 | pb::NativeBuildTarget::MacosX8664) => "14.0",
        Some(pb::NativeBuildTarget::IosArm64 | pb::NativeBuildTarget::IosSimulatorArm64) => "18.0",
        Some(pb::NativeBuildTarget::AndroidArm64 | pb::NativeBuildTarget::AndroidX8664) => "26",
        Some(pb::NativeBuildTarget::LinuxX8664) => "native",
        _ => return Err(Reason::Identity.into()),
    };
    if value.barretenberg_version != "6.1.0"
        || value.httplib_version != "0.67.0"
        || value.cmake_version != "4.5.1"
        || value.ninja_version != "1.13.2"
        || value.deployment_target != deployment
        || value.source_path_remapping.as_known()
            != Some(pb::SourcePathRemapping::HomeToSourceRootV1)
    {
        return Err(Reason::Identity.into());
    }
    for bytes in [
        &value.source_archive_sha256,
        &value.generated_constants_sha256,
        &value.httplib_source_sha256,
        &value.httplib_header_sha256,
        &value.compiler_identity_sha256,
        &value.sdk_identity_sha256,
    ] {
        if bytes.len() != super::DIGEST_BYTES || bytes.iter().all(|v| *v == 0) {
            return Err(Reason::Digest.into());
        }
    }
    Ok(())
}

pub(super) fn command(
    values: &mut impl Iterator<Item = OsString>,
    output: &mut dyn Write,
) -> Result<(), Error> {
    let value = recipe(values)?;
    if values.next().is_some() {
        return Err(Reason::Arguments.into());
    }
    output
        .write_all(&codec::binary_encode(&value)?)
        .map_err(|_| Reason::Io.into())
}

#[cfg(test)]
mod tests;
