// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared build-time admission of the schema-owned toolchain catalog.

#[allow(
    dead_code,
    unused_imports,
    missing_docs,
    clippy::large_include_file,
    clippy::derivable_impls,
    clippy::match_single_binding,
    clippy::uninlined_format_args,
    clippy::doc_lazy_continuation
)]
#[path = "generated/reallyme.zk.toolchain.v1.catalog.rs"]
mod generated;
pub use generated::ToolchainAdmissionCatalog;
use generated::{ToolchainAdmissionSource, ToolchainAdmissionStatus};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1::ZkProofSuite;

#[path = "catalog_json.rs"]
mod json;

const MAX_CATALOG_BYTES: usize = 128 * 1024;
const SHA256_HEX_BYTES: usize = 64;
const GIT_COMMIT_HEX_BYTES: usize = 40;
const MAX_BINARY_PLATFORMS: usize = 16;
const MAX_ARCHIVES: usize = 32;
const MAX_PACKAGE_FILES: usize = 16;
const CRS_PROFILE_COUNT: usize = 2;
const RETAINED_CIRCUIT_COUNT: u32 = 20;
const ADMITTED_HTTP_VERSION: &str = "0.67.0";
const NATIVE_TARGETS: [&str; 7] = [
    "darwinArm64",
    "darwinX86_64",
    "iosArm64",
    "iosSimulatorArm64",
    "linuxAmd64",
    "androidArm64",
    "androidX86_64",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogErrorReason {
    Limit,
    Encoding,
    Admission,
}

#[derive(Debug, thiserror::Error)]
#[error("invalid toolchain admission catalog: {reason:?}")]
pub struct CatalogError {
    pub reason: CatalogErrorReason,
}

fn failure(reason: CatalogErrorReason) -> CatalogError {
    CatalogError { reason }
}

pub fn decode(bytes: &[u8]) -> Result<ToolchainAdmissionCatalog, CatalogError> {
    if bytes.is_empty() || bytes.len() > MAX_CATALOG_BYTES {
        return Err(failure(CatalogErrorReason::Limit));
    }
    json::check(bytes).map_err(|_| failure(CatalogErrorReason::Encoding))?;
    let catalog: ToolchainAdmissionCatalog =
        serde_json::from_slice(bytes).map_err(|_| failure(CatalogErrorReason::Encoding))?;
    validate(&catalog)?;
    Ok(catalog)
}

fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate(catalog: &ToolchainAdmissionCatalog) -> Result<(), CatalogError> {
    let bad = || failure(CatalogErrorReason::Admission);
    let pair = catalog.candidate_matched_pair.as_option().ok_or_else(bad)?;
    let backend = pair.barretenberg.as_option().ok_or_else(bad)?;
    let source = backend.source_build.as_option().ok_or_else(bad)?;
    let http = source.httplib.as_option().ok_or_else(bad)?;
    if catalog.schema_version != 2
        || pair.status != ToolchainAdmissionStatus::Promoted
        || pair.source != ToolchainAdmissionSource::OfficialAztecPackagesRelease
        || pair.proof_suite != ZkProofSuite::BarretenbergUltraHonkKeccakZkNoIpa
        || pair.expected_circuit_count != RETAINED_CIRCUIT_COUNT
        || backend.linkable_static_libraries.len() != NATIVE_TARGETS.len()
        || http.version != ADMITTED_HTTP_VERSION
        || !hex(&http.commit, GIT_COMMIT_HEX_BYTES)
        || !hex(&source.source_archive_sha256, SHA256_HEX_BYTES)
        || !hex(&source.source_commit, GIT_COMMIT_HEX_BYTES)
    {
        return Err(bad());
    }
    let noir = pair.noir.as_option().ok_or_else(bad)?;
    if !hex(&noir.revision, GIT_COMMIT_HEX_BYTES)
        || !hex(&backend.release_commit, GIT_COMMIT_HEX_BYTES)
        || !hex(&http.source_archive_sha256, SHA256_HEX_BYTES)
        || !hex(&http.header_sha256, SHA256_HEX_BYTES)
        || http.source_archive_size == 0
        || source.source_archive_size == 0
        || !hex(&source.generated_constants_sha256, SHA256_HEX_BYTES)
        || pair.local_binary_identities.is_empty()
        || pair.local_binary_identities.len() > MAX_BINARY_PLATFORMS
        || noir.archives.is_empty()
        || backend.archives.is_empty()
        || backend.cli_archives.is_empty()
    {
        return Err(bad());
    }
    for identity in pair.local_binary_identities.values() {
        if !hex(&identity.nargo_executable_sha256, SHA256_HEX_BYTES)
            || !hex(&identity.barretenberg_executable_sha256, SHA256_HEX_BYTES)
        {
            return Err(bad());
        }
    }
    for name in &pair.gate_executable_identity_platforms {
        if !pair.local_binary_identities.contains_key(name) {
            return Err(bad());
        }
    }
    for archives in [&noir.archives, &backend.archives, &backend.cli_archives] {
        if archives.len() > MAX_ARCHIVES {
            return Err(bad());
        }
        for (name, pin) in archives {
            if name.is_empty()
                || name.contains(['/', '\\', '\0'])
                || pin.size == 0
                || !hex(&pin.sha256, SHA256_HEX_BYTES)
            {
                return Err(bad());
            }
        }
    }
    for file in backend.extracted_static_libraries.values() {
        if file.file_name != "libbb-external.a"
            || file.size == 0
            || !hex(&file.sha256, SHA256_HEX_BYTES)
        {
            return Err(bad());
        }
    }
    if backend.crs_identities.len() != CRS_PROFILE_COUNT {
        return Err(bad());
    }
    for crs in backend.crs_identities.values() {
        if crs.g1_prefix_bytes == 0
            || crs.g2_bytes == 0
            || crs.bbapi_num_points == 0
            || !hex(&crs.g1_prefix_sha256, SHA256_HEX_BYTES)
            || !hex(&crs.g2_sha256, SHA256_HEX_BYTES)
            || (crs.g1_source_bytes != 0 && !hex(&crs.g1_source_sha256, SHA256_HEX_BYTES))
        {
            return Err(bad());
        }
    }
    for target in NATIVE_TARGETS {
        let library = backend
            .linkable_static_libraries
            .get(target)
            .ok_or_else(bad)?;
        let package = library.package.as_option().ok_or_else(bad)?;
        if library.file_name != "libbb-external.a"
            || library.size == 0
            || !hex(&library.sha256, SHA256_HEX_BYTES)
            || library.httplib_version != http.version
            || library.httplib_commit != http.commit
            || library.source_commit != source.source_commit
            || library.source_archive_sha256 != source.source_archive_sha256
            || library.status != ToolchainAdmissionStatus::QualifiedSourceBuild
            || library.source != ToolchainAdmissionSource::VerifiedSourceArchive
            || !hex(&package.sha256, SHA256_HEX_BYTES)
            || package.size == 0
            || package.file_name != "barretenberg-native.tar.gz"
            || !package
                .url
                .starts_with("https://static.reallyme.net/zk/native/")
            || package.files.is_empty()
            || package.files.len() > MAX_PACKAGE_FILES
        {
            return Err(bad());
        }
        let mut names = std::collections::BTreeSet::new();
        for file in &package.files {
            if file.file_name.is_empty()
                || file.file_name.starts_with('/')
                || file.file_name.contains(['\\', '\0'])
                || file
                    .file_name
                    .split('/')
                    .any(|part| part.is_empty() || part == ".." || part == ".")
                || !names.insert(&file.file_name)
                || file.size == 0
                || !hex(&file.sha256, SHA256_HEX_BYTES)
            {
                return Err(bad());
            }
        }
        if !package.files.iter().any(|file| {
            file.file_name == library.file_name
                && file.size == library.size
                && file.sha256 == library.sha256
        }) {
            return Err(bad());
        }
    }
    Ok(())
}
