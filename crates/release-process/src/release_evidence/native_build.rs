// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generated native receipts bind every reviewed build input and output.

use super::{
    codec, pb, storage, ReleaseEvidenceError as Error, ReleaseEvidenceErrorReason as Reason,
    DIGEST_BYTES, FORMAT_VERSION,
};
use pb::native_build_receipt::Build;
use std::{ffi::OsString, io::Write, path::Path};

fn next(values: &mut impl Iterator<Item = OsString>) -> Result<String, Error> {
    values
        .next()
        .and_then(|v| v.into_string().ok())
        .filter(|v| !v.is_empty() && v.len() <= 128 && !v.bytes().any(|b| b.is_ascii_control()))
        .ok_or(Reason::Arguments.into())
}
fn digest(values: &mut impl Iterator<Item = OsString>) -> Result<Vec<u8>, Error> {
    let text = next(values)?;
    let bytes =
        reallyme_codec::hex::lower_hex_to_bytes(&text).map_err(|_| Error::new(Reason::Digest))?;
    if bytes.len() != DIGEST_BYTES || bytes.iter().all(|v| *v == 0) {
        return Err(Reason::Digest.into());
    }
    Ok(bytes)
}
fn features(values: &mut impl Iterator<Item = OsString>) -> Result<Vec<String>, Error> {
    let text = next(values)?;
    if !matches!(text.as_str(), "native" | "native,diagnostic-exact-source") {
        return Err(Reason::Record.into());
    }
    Ok(text.split(',').map(str::to_owned).collect())
}
const MAX_BACKEND_ARCHIVE_BYTES: u64 = 4 * 1024 * 1024 * 1024;

fn number(value: &str) -> Result<u64, Error> {
    if !value.bytes().all(|b| b.is_ascii_digit()) || value.starts_with('0') {
        return Err(Reason::Arguments.into());
    }
    value
        .parse::<u64>()
        .ok()
        .filter(|n| *n <= MAX_BACKEND_ARCHIVE_BYTES)
        .ok_or(Reason::Limit.into())
}
fn create(values: &mut impl Iterator<Item = OsString>) -> Result<pb::NativeBuildReceipt, Error> {
    let build = match next(values)?.as_str() {
        "apple" => {
            let cargo_profile = next(values)?;
            let cargo_features = features(values)?;
            let macos_deployment_target = next(values)?;
            let ios_deployment_target = next(values)?;
            let barretenberg_version = next(values)?;
            if cargo_profile != "mobile-release"
                || cargo_features != ["native"]
                || macos_deployment_target != "27.0"
                || ios_deployment_target != "18.0"
                || barretenberg_version != "6.1.0"
            {
                return Err(Reason::Identity.into());
            }
            let source_closure_sha256 = digest(values)?;
            let header_sha256 = digest(values)?;
            let module_map_sha256 = digest(values)?;
            let mut archives = Vec::new();
            for target in [
                pb::NativeBuildTarget::MacosArm64,
                pb::NativeBuildTarget::IosArm64,
                pb::NativeBuildTarget::IosSimulatorArm64,
            ] {
                archives.push(pb::NativeArchiveIdentity {
                    target: target.into(),
                    barretenberg_library_sha256: digest(values)?,
                    platform_archive_sha256: digest(values)?,
                    ..Default::default()
                });
            }
            Build::from(pb::AppleNativeBuild {
                cargo_profile,
                cargo_features,
                macos_deployment_target,
                ios_deployment_target,
                source_path_remapping: pb::SourcePathRemapping::HomeToSourceRootV1.into(),
                barretenberg_version,
                source_closure_sha256,
                header_sha256,
                module_map_sha256,
                archives,
                ..Default::default()
            })
        }
        "android-platform" => {
            let cargo_profile = next(values)?;
            if cargo_profile != "mobile-release" {
                return Err(Reason::Identity.into());
            }
            Build::from(pb::AndroidPlatformBuild {
                cargo_profile,
                cargo_features: features(values)?,
                source_path_remapping: pb::SourcePathRemapping::HomeToSourceRootV1.into(),
                source_closure_sha256: digest(values)?,
                platform_archive_sha256: digest(values)?,
                platform_header_sha256: digest(values)?,
                platform_libdeflate_sha256: digest(values)?,
                ..Default::default()
            })
        }
        "android-jni" => Build::from(pb::AndroidJniBuild {
            source_closure_sha256: digest(values)?,
            platform_archive_sha256: digest(values)?,
            platform_libdeflate_sha256: digest(values)?,
            platform_header_sha256: digest(values)?,
            platform_metadata_sha256: digest(values)?,
            jni_source_sha256: digest(values)?,
            jni_exports_sha256: digest(values)?,
            jni_library_sha256: digest(values)?,
            libcxx_shared_sha256: digest(values)?,
            ..Default::default()
        }),
        "rust-cli" => {
            let cargo_profile = next(values)?;
            if !matches!(cargo_profile.as_str(), "release" | "mobile-release") {
                return Err(Reason::Identity.into());
            }
            let features = next(values)?;
            let cargo_features = if features == "none" {
                Vec::new()
            } else {
                if !features
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b == b'-' || b == b',')
                {
                    return Err(Reason::Arguments.into());
                }
                features.split(',').map(str::to_owned).collect()
            };
            if next(values)? != "aarch64-apple-darwin" {
                return Err(Reason::Identity.into());
            }
            Build::from(pb::RustCliBuild {
                cargo_profile,
                cargo_features,
                target: pb::NativeBuildTarget::MacosArm64.into(),
                source_path_remapping: pb::SourcePathRemapping::HomeToSourceRootV1.into(),
                binary_sha256: digest(values)?,
                ..Default::default()
            })
        }
        "android-barretenberg" => {
            let source_archive_sha256 = digest(values)?;
            let generated_constants_sha256 = digest(values)?;
            let barretenberg_archive_sha256 = digest(values)?;
            let barretenberg_archive_size = number(&next(values)?)?;
            let libdeflate_archive_sha256 = digest(values)?;
            let libdeflate_archive_size = number(&next(values)?)?;
            let android_ndk_version = next(values)?;
            let android_api_level =
                u32::try_from(number(&next(values)?)?).map_err(|_| Error::new(Reason::Limit))?;
            if next(values)? != "arm64-v8a" {
                return Err(Reason::Identity.into());
            }
            Build::from(pb::AndroidBarretenbergBuild {
                source_archive_sha256,
                generated_constants_sha256,
                barretenberg_archive_sha256,
                barretenberg_archive_size,
                libdeflate_archive_sha256,
                libdeflate_archive_size,
                android_ndk_version,
                android_api_level,
                target: pb::NativeBuildTarget::AndroidArm64.into(),
                android_stl: next(values)?,
                cmake_version: next(values)?,
                ninja_version: next(values)?,
                ..Default::default()
            })
        }
        "barretenberg-source" => {
            let recipe = super::barretenberg_source::recipe(values)?;
            let target = recipe
                .target
                .as_known()
                .ok_or(Error::new(Reason::Identity))?;
            let barretenberg_archive_sha256 = digest(values)?;
            let barretenberg_archive_size = number(&next(values)?)?;
            let (libdeflate_archive_sha256, libdeflate_archive_size) = optional_archive(values)?;
            let (cli_sha256, cli_size) = optional_archive(values)?;
            let android = matches!(
                target,
                pb::NativeBuildTarget::AndroidArm64 | pb::NativeBuildTarget::AndroidX8664
            );
            let host_cli = matches!(
                target,
                pb::NativeBuildTarget::MacosArm64 | pb::NativeBuildTarget::LinuxX8664
            );
            if android == libdeflate_archive_sha256.is_empty() || host_cli == cli_sha256.is_empty()
            {
                return Err(Reason::Identity.into());
            }
            Build::from(pb::BarretenbergSourceBuild {
                recipe: buffa::MessageField::some(recipe),
                barretenberg_archive_sha256,
                barretenberg_archive_size,
                libdeflate_archive_sha256,
                libdeflate_archive_size,
                cli_sha256,
                cli_size,
                ..Default::default()
            })
        }
        _ => return Err(Reason::Arguments.into()),
    };
    if values.next().is_some() {
        return Err(Reason::Arguments.into());
    }
    Ok(pb::NativeBuildReceipt {
        format_version: FORMAT_VERSION,
        build: Some(build),
        ..Default::default()
    })
}

// Optional archive identities use one explicit absent token. A digest without
// its positive size cannot be mistaken for an intentionally absent artifact.
fn optional_archive(values: &mut impl Iterator<Item = OsString>) -> Result<(Vec<u8>, u64), Error> {
    let value = next(values)?;
    if value == "none" {
        return Ok((Vec::new(), 0));
    }
    let mut digest_values = std::iter::once(OsString::from(value));
    Ok((digest(&mut digest_values)?, number(&next(values)?)?))
}

pub(super) fn command(
    mode: &str,
    values: &mut impl Iterator<Item = OsString>,
    output: &mut dyn Write,
) -> Result<(), Error> {
    match mode {
        "native-build-create" => {
            let record = create(values)?;
            output
                .write_all(&codec::binary_encode(&record)?)
                .map_err(|_| Reason::Io.into())
        }
        "native-build-verify" => {
            let path = values.next().ok_or(Error::new(Reason::Arguments))?;
            let record: pb::NativeBuildReceipt =
                codec::binary_decode(&storage::read_file(Path::new(&path))?)?;
            if record != create(values)? {
                return Err(Reason::Digest.into());
            }
            Ok(())
        }
        "native-build-features" => {
            let path = values.next().ok_or(Error::new(Reason::Arguments))?;
            if values.next().is_some() {
                return Err(Reason::Arguments.into());
            }
            let record: pb::NativeBuildReceipt =
                codec::binary_decode(&storage::read_file(Path::new(&path))?)?;
            let Some(Build::AndroidPlatform(build)) = record.build else {
                return Err(Reason::Record.into());
            };
            if record.format_version != FORMAT_VERSION
                || build.cargo_profile != "mobile-release"
                || build.source_path_remapping.as_known()
                    != Some(pb::SourcePathRemapping::HomeToSourceRootV1)
                || ![
                    &build.source_closure_sha256,
                    &build.platform_archive_sha256,
                    &build.platform_header_sha256,
                    &build.platform_libdeflate_sha256,
                ]
                .iter()
                .all(|d| d.len() == DIGEST_BYTES && d.iter().any(|b| *b != 0))
                || !matches!(
                    build
                        .cargo_features
                        .iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .as_slice(),
                    ["native"] | ["native", "diagnostic-exact-source"]
                )
            {
                return Err(Reason::Record.into());
            }
            output
                .write_all(build.cargo_features.join(",").as_bytes())
                .map_err(|_| Reason::Io.into())
        }
        _ => Err(Reason::Arguments.into()),
    }
}

#[cfg(test)]
mod tests;
