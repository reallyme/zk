// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    pb, ReleaseEvidenceError as Error, ReleaseEvidenceErrorReason as Reason, DIGEST_BYTES,
    FORMAT_VERSION, MAX_ARCHIVE_BYTES, MAX_CRATES, PREFLIGHT_WORKFLOW,
};

const SEMVER_COMPONENTS: usize = 3;
const MAX_SEMVER_COMPONENT_DIGITS: usize = 10;
const MAX_REPOSITORY_COMPONENT_BYTES: usize = 100;
const SOURCE_COMMIT_HEX_BYTES: usize = 40;
const CRATE_NAME_PREFIX: &str = "reallyme-zk-";
const MAX_CRATE_NAME_BYTES: usize = 128;
const ARCHIVE_EXTENSION: &str = ".crate";
const MAX_ARCHIVE_FILENAME_BYTES: usize = 256;

pub(super) fn version(value: &str) -> bool {
    let mut parts = value.split('.');
    for _ in 0..SEMVER_COMPONENTS {
        let Some(part) = parts.next() else {
            return false;
        };
        if part.is_empty()
            || part.len() > MAX_SEMVER_COMPONENT_DIGITS
            || !part.bytes().all(|byte| byte.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return false;
        }
    }
    parts.next().is_none()
}

pub(super) fn identity(repository: &str, commit: &str, release_version: &str) -> bool {
    let mut parts = repository.split('/');
    let valid_part = |part: &str| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part.len() <= MAX_REPOSITORY_COMPONENT_BYTES
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    };
    parts.next().is_some_and(valid_part)
        && parts.next().is_some_and(valid_part)
        && parts.next().is_none()
        && commit.len() == SOURCE_COMMIT_HEX_BYTES
        && commit
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        && version(release_version)
}

pub(super) fn crate_name(value: &str) -> bool {
    value.starts_with(CRATE_NAME_PREFIX)
        && value.len() > CRATE_NAME_PREFIX.len()
        && value.len() <= MAX_CRATE_NAME_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

pub(super) fn archive(value: &pb::CrateArchive) -> Result<(), Error> {
    if value.sha256.len() != DIGEST_BYTES
        || value.size_bytes == 0
        || value.size_bytes > MAX_ARCHIVE_BYTES
        || !value.file.ends_with(ARCHIVE_EXTENSION)
        || value.file.len() > MAX_ARCHIVE_FILENAME_BYTES
        || !value
            .file
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'))
    {
        return Err(Reason::Archive.into());
    }
    Ok(())
}

pub(super) fn attestation(value: &pb::CratePreflightAttestation) -> Result<(), Error> {
    if value.format_version != FORMAT_VERSION
        || !identity(
            &value.repository,
            &value.source_commit,
            &value.release_version,
        )
        || value.workflow != PREFLIGHT_WORKFLOW
        || value.run_id == 0
        || value.run_attempt == 0
        || value.crates.is_empty()
        || value.crates.len() > MAX_CRATES
    {
        return Err(Reason::Record.into());
    }
    for (index, entry) in value.crates.iter().enumerate() {
        archive(entry)?;
        if value.crates[..index]
            .iter()
            .any(|previous| previous.file == entry.file)
        {
            return Err(Reason::Archive.into());
        }
    }
    Ok(())
}

pub(super) fn ledger(value: &pb::CratePublicationLedger) -> Result<(), Error> {
    if value.format_version != FORMAT_VERSION
        || !identity(
            &value.repository,
            &value.source_commit,
            &value.release_version,
        )
        || value.crates.is_empty()
        || value.crates.len() > MAX_CRATES
    {
        return Err(Reason::Record.into());
    }
    let state = value.state.as_known().ok_or(Error::new(Reason::Record))?;
    if state == pb::PublicationState::Unspecified {
        return Err(Reason::Record.into());
    }
    let mut unfinished = false;
    let mut attempted = false;
    for (index, entry) in value.crates.iter().enumerate() {
        let order = u32::try_from(index).map_err(|_| Error::new(Reason::Limit))?;
        let entry_state = entry.state.as_known().ok_or(Error::new(Reason::Archive))?;
        if !crate_name(&entry.name)
            || entry.version != value.release_version
            || entry.publish_order != order
            || value.crates[..index]
                .iter()
                .any(|previous| previous.name == entry.name)
        {
            return Err(Reason::Archive.into());
        }
        match entry_state {
            pb::CratePublicationState::Published | pb::CratePublicationState::VerifiedExisting => {
                if unfinished || entry.archive_sha256.len() != DIGEST_BYTES {
                    return Err(Reason::Archive.into());
                }
            }
            pb::CratePublicationState::Attempting => {
                if unfinished || attempted || !entry.archive_sha256.is_empty() {
                    return Err(Reason::Archive.into());
                }
                unfinished = true;
                attempted = true;
            }
            pb::CratePublicationState::Pending => {
                if !entry.archive_sha256.is_empty() {
                    return Err(Reason::Archive.into());
                }
                unfinished = true;
            }
            pb::CratePublicationState::Unspecified => return Err(Reason::Archive.into()),
        }
        if state == pb::PublicationState::NotStarted
            && entry_state != pb::CratePublicationState::Pending
        {
            return Err(Reason::Transition.into());
        }
    }
    if state == pb::PublicationState::Completed && unfinished {
        return Err(Reason::Incomplete.into());
    }
    Ok(())
}

pub(super) fn bind_archives(
    entries: &[pb::CrateArchive],
    names: &[String],
    release_version: &str,
) -> Result<(), Error> {
    if entries.len() != names.len() || names.is_empty() || names.len() > MAX_CRATES {
        return Err(Reason::Archive.into());
    }
    for (entry, name) in entries.iter().zip(names) {
        let mut expected = name.clone();
        expected.push('-');
        expected.push_str(release_version);
        expected.push_str(ARCHIVE_EXTENSION);
        if !crate_name(name) || entry.file != expected {
            return Err(Reason::Archive.into());
        }
    }
    Ok(())
}
