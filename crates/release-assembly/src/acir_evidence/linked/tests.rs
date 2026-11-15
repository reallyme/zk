// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{
    env,
    path::{Path, PathBuf},
};

use reallyme_zk_api::proofs::ABSENT_TRANSACTION_DATA_HASH;
use reallyme_zk_artifact_package::{validate_mobile_public_runtime, ReleasePackageLayout};
use reallyme_zk_artifacts::ArtifactVersion;
use reallyme_zk_proto_codec::release::{decode_release_index, MAX_ZK_RELEASE_INDEX_BYTES};

use super::{
    admit_reviewed_release, fixture_binding, initialize_backend, qualify_index,
    qualify_linked_release, read_bounded, vectors, Digest32, Error, LinkedEvidenceRun,
    NativeBarretenbergBackend, Reason, ReviewedRelease, REQUEST_DIGEST_BYTES,
};

#[test]
fn compact_fixture_binding_rejects_missing_or_out_of_range_fields() {
    let bytes = format!("{:?}", [3; REQUEST_DIGEST_BYTES]);
    let good = format!("challenge = {bytes}\naudience_hash = {bytes}\n");
    assert!(fixture_binding(&good).is_ok_and(|binding| {
        binding.nonce_hash == [3; REQUEST_DIGEST_BYTES]
            && binding.audience_hash == [3; REQUEST_DIGEST_BYTES]
            && binding.transaction_data_hash.is_none()
    }));
    let absent = format!("{good}transaction_data_hash = {ABSENT_TRANSACTION_DATA_HASH:?}\n");
    assert!(fixture_binding(&absent).is_ok_and(|binding| binding.transaction_data_hash.is_none()));
    let present = format!("{good}transaction_data_hash = {bytes}\n");
    assert!(fixture_binding(&present)
        .is_ok_and(|binding| binding.transaction_data_hash == Some([3; REQUEST_DIGEST_BYTES])));
    let mut out_of_range = [3_u16; REQUEST_DIGEST_BYTES];
    out_of_range[0] = 256;
    for bad in [
        String::new(),
        format!("challenge = {bytes}\n"),
        format!("{good}transaction_data_hash = [255, 256]\n"),
        format!("{good}transaction_data_hash = {out_of_range:?}\n"),
    ] {
        assert_eq!(
            fixture_binding(&bad),
            Err(Error::new(Reason::QualificationFixtureInvalid))
        );
    }
}

#[test]
#[ignore = "requires a pinned linked toolchain and a complete sealed fixture"]
fn replay_verifies_each_shipped_case_against_its_reviewed_release() -> Result<(), Error> {
    let root = env_path("REALLYME_ZK_QUALIFICATION_TEST_SEALED")?;
    let toolchain = env_path("REALLYME_ZK_QUALIFICATION_TEST_TOOLCHAIN")?;
    let version = env::var("REALLYME_ZK_QUALIFICATION_TEST_VERSION")
        .map_err(|_| Error::new(Reason::InvalidArguments))?;
    let version = ArtifactVersion::try_from_token(&version)?;
    let index = ReleasePackageLayout::try_new(&root, version)?.index();
    let bytes = read_bounded(&index, MAX_ZK_RELEASE_INDEX_BYTES)?;
    let reviewed = ReviewedRelease {
        root: &root,
        version,
        index_sha256: Digest32::sha256(&bytes),
    };
    let release = admit_reviewed_release(&reviewed)?;
    let backend = NativeBarretenbergBackend::try_new()?;
    initialize_backend(&backend, &toolchain.join("crs"))?;
    let completed = vectors::verify_pinned_vectors(&backend, &reviewed, release.index())?;
    assert_eq!(completed.len(), 4);
    assert!(completed.iter().all(|set| set.count == 18));
    Ok(())
}

#[test]
#[ignore = "requires a pinned linked toolchain and an installed public runtime fixture"]
fn linked_cycles_cover_every_runtime_artifact_without_admitting_an_incomplete_release(
) -> Result<(), Error> {
    let runtime = env_path("REALLYME_ZK_QUALIFICATION_TEST_RUNTIME")?;
    let toolchain = env_path("REALLYME_ZK_QUALIFICATION_TEST_TOOLCHAIN")?;
    let scratch = env_path("REALLYME_ZK_QUALIFICATION_TEST_SCRATCH")?;
    let version = ArtifactVersion::try_from_token("v1")?;
    validate_mobile_public_runtime(&runtime, version)?;
    let index_path = ReleasePackageLayout::try_new(&runtime, version)?.index();
    let bytes = read_bounded(&index_path, MAX_ZK_RELEASE_INDEX_BYTES)?;
    let index = decode_release_index(&bytes)?;
    let repository_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let run = LinkedEvidenceRun {
        repository_root: &repository_root,
        scratch_root: &scratch,
        toolchain_root: &toolchain,
        nargo_sha256: executable_digest(&toolchain.join("bin/nargo"))?,
        barretenberg_sha256: executable_digest(&toolchain.join("bin/bb"))?,
        reviewed: ReviewedRelease {
            root: &runtime,
            version,
            index_sha256: Digest32::sha256(&bytes),
        },
    };
    let mut report = Vec::new();
    assert!(qualify_linked_release(&run, &mut report).is_err());
    assert!(report.is_empty());
    let backend = NativeBarretenbergBackend::try_new()?;
    initialize_backend(&backend, &toolchain.join("crs"))?;
    qualify_index(&run, &index, &backend, &mut report)?;
    let report = core::str::from_utf8(&report)
        .map_err(|_| Error::new(Reason::ConstraintEvidenceMismatch))?;
    assert_eq!(report.lines().count(), 42);
    assert!(report
        .lines()
        .all(|line| line.starts_with("linked-v1\t") && line.split('\t').count() == 10));
    Ok(())
}

fn env_path(key: &str) -> Result<PathBuf, Error> {
    env::var_os(key)
        .map(PathBuf::from)
        .ok_or(Error::new(Reason::InvalidArguments))
}

fn executable_digest(path: &Path) -> Result<Digest32, Error> {
    const MAX_TOOL_BYTES: usize = 256 * 1024 * 1024;
    Ok(Digest32::sha256(&read_bounded(path, MAX_TOOL_BYTES)?))
}
