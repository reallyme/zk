// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Schema-owned release authorization and native provenance records.

mod barretenberg_source;

mod codec;
mod command;
mod crs_download;
mod error;
pub mod fixture_inventory;
mod native_build;
mod provider_manifest;
pub mod qualification;
mod storage;
#[path = "../../backend-bb/build_support/catalog.rs"]
mod toolchain_catalog;
mod validation;

// Generated registry constants are unused by this private command-line adapter.
#[allow(missing_docs, dead_code, unused_imports, clippy::large_include_file)]
// The pinned generator emits explicit enum defaults; preserve its output.
#[allow(clippy::derivable_impls, clippy::match_single_binding)]
mod pb {
    include!("release_evidence/generated/reallyme.zk.release.v1.mod.rs");
}

pub use command::run;
pub use error::{ReleaseEvidenceError, ReleaseEvidenceErrorReason};

const FORMAT_VERSION: u32 = 1;
const MAX_RECORD_BYTES: usize = 128 * 1024;
const MAX_CRATES: usize = 64;
const MAX_ARCHIVE_BYTES: u64 = 32 * 1024 * 1024;
const DIGEST_BYTES: usize = 32;
const PREFLIGHT_WORKFLOW: &str = "crates-package-preflight.yml";

#[cfg(test)]
mod tests;
