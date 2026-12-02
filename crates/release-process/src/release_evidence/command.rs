// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{
    ffi::OsString,
    io::{Read, Write},
    path::{Path, PathBuf},
};

use super::{
    codec, pb, storage, validation, ReleaseEvidenceError as Error,
    ReleaseEvidenceErrorReason as Reason, FORMAT_VERSION, MAX_CRATES, PREFLIGHT_WORKFLOW,
};

const MAX_ARGUMENT_BYTES: usize = 4096;

struct Options {
    names: Vec<String>,
    archives: Vec<pb::CrateArchive>,
    input: Option<PathBuf>,
    output: Option<PathBuf>,
}

fn next(values: &mut impl Iterator<Item = OsString>) -> Result<String, Error> {
    let value = values.next().ok_or(Error::new(Reason::Arguments))?;
    let value = value
        .into_string()
        .map_err(|_| Error::new(Reason::Arguments))?;
    if value.len() > MAX_ARGUMENT_BYTES {
        return Err(Reason::Limit.into());
    }
    Ok(value)
}

fn number<T: std::str::FromStr>(value: &str) -> Result<T, Error> {
    if value.is_empty()
        || !value.bytes().all(|byte| byte.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return Err(Reason::Arguments.into());
    }
    value.parse().map_err(|_| Error::new(Reason::Arguments))
}

fn options(values: &mut impl Iterator<Item = OsString>) -> Result<Options, Error> {
    let mut parsed = Options {
        names: Vec::new(),
        archives: Vec::new(),
        input: None,
        output: None,
    };
    parsed
        .names
        .try_reserve_exact(MAX_CRATES)
        .map_err(|_| Error::new(Reason::Limit))?;
    parsed
        .archives
        .try_reserve_exact(MAX_CRATES)
        .map_err(|_| Error::new(Reason::Limit))?;
    while let Some(option) = values.next() {
        match option.to_str() {
            Some("--crate") if parsed.names.len() < MAX_CRATES => {
                let name = next(values)?;
                if !validation::crate_name(&name) || parsed.names.contains(&name) {
                    return Err(Reason::Archive.into());
                }
                parsed.names.push(name);
            }
            Some("--archive-hex" | "--archive-base64") if parsed.archives.len() < MAX_CRATES => {
                let file = next(values)?;
                let encoded_digest = next(values)?;
                let digest = if option == "--archive-hex" {
                    reallyme_codec::hex::lower_hex_to_bytes(&encoded_digest)
                        .map_err(|_| Error::new(Reason::Archive))?
                } else {
                    reallyme_codec::base64::base64_to_bytes(&encoded_digest)
                        .map_err(|_| Error::new(Reason::Archive))?
                };
                let size_bytes = number(&next(values)?)?;
                let archive = pb::CrateArchive {
                    file,
                    sha256: digest,
                    size_bytes,
                    ..Default::default()
                };
                validation::archive(&archive)?;
                parsed.archives.push(archive);
            }
            Some("--input") if parsed.input.is_none() => {
                parsed.input = Some(PathBuf::from(next(values)?))
            }
            Some("--output") if parsed.output.is_none() => {
                parsed.output = Some(PathBuf::from(next(values)?))
            }
            _ => return Err(Reason::Arguments.into()),
        }
    }
    Ok(parsed)
}

fn input(options: &Options, reader: &mut dyn Read) -> Result<Vec<u8>, Error> {
    match options.input.as_deref() {
        Some(path) => storage::read_file(path),
        None => storage::read_stream(reader),
    }
}

fn publish(bytes: &[u8], options: &Options, output: &mut dyn Write) -> Result<(), Error> {
    if let Some(path) = options.output.as_deref() {
        storage::write(path, bytes, false)?;
    }
    output.write_all(bytes).map_err(|_| Error::new(Reason::Io))
}

fn identity(
    values: &mut impl Iterator<Item = OsString>,
) -> Result<(String, String, String), Error> {
    let repository = next(values)?;
    let commit = next(values)?;
    let version = next(values)?;
    if !validation::identity(&repository, &commit, &version) {
        return Err(Reason::Identity.into());
    }
    Ok((repository, commit, version))
}

/// Execute one bounded release-record operation with injected standard streams.
pub fn run(
    mut values: impl Iterator<Item = OsString>,
    reader: &mut dyn Read,
    output: &mut dyn Write,
) -> Result<(), Error> {
    let mode = next(&mut values)?;
    if mode == "toolchain-catalog-validate" {
        if values.next().is_some() {
            return Err(Reason::Arguments.into());
        }
        let mut bytes = Vec::new();
        reader
            .take(
                u64::try_from(super::MAX_RECORD_BYTES)
                    .map_err(|_| Error::new(Reason::Limit))?
                    .checked_add(1)
                    .ok_or(Error::new(Reason::Limit))?,
            )
            .read_to_end(&mut bytes)
            .map_err(|_| Error::new(Reason::Io))?;
        let record =
            super::toolchain_catalog::decode(&bytes).map_err(|_| Error::new(Reason::Record))?;
        return output
            .write_all(&codec::encode(&record)?)
            .map_err(|_| Error::new(Reason::Io));
    }
    if mode == "barretenberg-recipe-create" {
        return super::barretenberg_source::command(&mut values, output);
    }
    if mode == "provider-manifest-inspect" {
        return super::provider_manifest::command(&mut values, output);
    }
    if mode.starts_with("fixture-inventory-") {
        return super::fixture_inventory::command(&mode, &mut values, output);
    }
    if mode.starts_with("crs-receipt-") {
        return super::crs_download::command(&mode, &mut values, output);
    }
    if mode.starts_with("native-build-") {
        return super::native_build::command(&mode, &mut values, output);
    }
    if mode.starts_with("qualification-") {
        return super::qualification::command(&mode, &mut values, output);
    }
    match mode.as_str() {
        "attestation-create" | "attestation-validate" => {
            let (repository, source_commit, release_version) = identity(&mut values)?;
            let run_id: u64 = number(&next(&mut values)?)?;
            let run_attempt: u32 = number(&next(&mut values)?)?;
            if run_id == 0 || run_attempt == 0 {
                return Err(Reason::Identity.into());
            }
            let options = options(&mut values)?;
            let record = if mode == "attestation-create" {
                if options.input.is_some() {
                    return Err(Reason::Arguments.into());
                }
                pb::CratePreflightAttestation {
                    format_version: FORMAT_VERSION,
                    repository: repository.clone(),
                    workflow: PREFLIGHT_WORKFLOW.to_owned(),
                    run_id,
                    run_attempt,
                    source_commit: source_commit.clone(),
                    release_version: release_version.clone(),
                    crates: options.archives.clone(),
                    ..Default::default()
                }
            } else {
                codec::decode::<pb::CratePreflightAttestation>(&input(&options, reader)?)?
            };
            validation::attestation(&record)?;
            if record.repository != repository
                || record.source_commit != source_commit
                || record.release_version != release_version
                || record.run_id != run_id
                || record.run_attempt > run_attempt
            {
                return Err(Reason::Identity.into());
            }
            validation::bind_archives(&record.crates, &options.names, &release_version)?;
            if !options.archives.is_empty() && options.archives != record.crates {
                return Err(Reason::Digest.into());
            }
            publish(&codec::encode(&record)?, &options, output)
        }
        "attestation-inspect" => {
            let options = options(&mut values)?;
            if !options.names.is_empty() || !options.archives.is_empty() || options.output.is_some()
            {
                return Err(Reason::Arguments.into());
            }
            let record: pb::CratePreflightAttestation = codec::decode(&input(&options, reader)?)?;
            validation::attestation(&record)?;
            publish(&codec::encode(&record)?, &options, output)
        }
        "ledger-inspect" => {
            let options = options(&mut values)?;
            if !options.names.is_empty() || !options.archives.is_empty() || options.output.is_some()
            {
                return Err(Reason::Arguments.into());
            }
            let record: pb::CratePublicationLedger = codec::decode(&input(&options, reader)?)?;
            validation::ledger(&record)?;
            publish(&codec::encode(&record)?, &options, output)
        }
        "ledger-create" => {
            let (repository, source_commit, release_version) = identity(&mut values)?;
            let options = options(&mut values)?;
            if options.names.is_empty() || !options.archives.is_empty() || options.input.is_some() {
                return Err(Reason::Arguments.into());
            }
            let mut crates = Vec::new();
            crates
                .try_reserve_exact(options.names.len())
                .map_err(|_| Error::new(Reason::Limit))?;
            for (index, name) in options.names.iter().enumerate() {
                crates.push(pb::CratePublication {
                    name: name.clone(),
                    version: release_version.clone(),
                    publish_order: u32::try_from(index).map_err(|_| Error::new(Reason::Limit))?,
                    state: pb::CratePublicationState::Pending.into(),
                    ..Default::default()
                });
            }
            let record = pb::CratePublicationLedger {
                format_version: FORMAT_VERSION,
                repository,
                source_commit,
                release_version,
                state: pb::PublicationState::NotStarted.into(),
                crates,
                ..Default::default()
            };
            validation::ledger(&record)?;
            publish(&codec::encode(&record)?, &options, output)
        }
        "ledger-validate" => {
            let (repository, commit, version) = identity(&mut values)?;
            let options = options(&mut values)?;
            let record: pb::CratePublicationLedger = codec::decode(&input(&options, reader)?)?;
            validation::ledger(&record)?;
            validation::bind_archives(&options.archives, &options.names, &version)?;
            if record.repository != repository
                || record.source_commit != commit
                || record.release_version != version
            {
                return Err(Reason::Identity.into());
            }
            if record.state.as_known() != Some(pb::PublicationState::Completed)
                || record.crates.len() != options.archives.len()
            {
                return Err(Reason::Incomplete.into());
            }
            for ((entry, archive), name) in record
                .crates
                .iter()
                .zip(&options.archives)
                .zip(&options.names)
            {
                if entry.name != *name || entry.archive_sha256 != archive.sha256 {
                    return Err(Reason::Digest.into());
                }
            }
            publish(&codec::encode(&record)?, &options, output)
        }
        "ledger-update" => update(&mut values, output),
        _ => Err(Reason::Arguments.into()),
    }
}

fn update(
    values: &mut impl Iterator<Item = OsString>,
    output: &mut dyn Write,
) -> Result<(), Error> {
    let path = PathBuf::from(next(values)?);
    let mut record: pb::CratePublicationLedger = codec::decode(&storage::read_file(&path)?)?;
    validation::ledger(&record)?;
    match next(values)?.as_str() {
        "overall" => {
            let state = match next(values)?.as_str() {
                "in_progress"
                    if record.state.as_known() == Some(pb::PublicationState::NotStarted) =>
                {
                    pb::PublicationState::InProgress
                }
                "completed"
                    if record.state.as_known() == Some(pb::PublicationState::InProgress) =>
                {
                    pb::PublicationState::Completed
                }
                _ => return Err(Reason::Transition.into()),
            };
            record.state = state.into();
        }
        "crate" => {
            if record.state.as_known() != Some(pb::PublicationState::InProgress) {
                return Err(Reason::Transition.into());
            }
            let name = next(values)?;
            let state = next(values)?;
            let entry = record
                .crates
                .iter_mut()
                .find(|entry| entry.name == name)
                .ok_or(Error::new(Reason::Archive))?;
            match state.as_str() {
                "attempting"
                    if entry.state.as_known() == Some(pb::CratePublicationState::Pending) =>
                {
                    entry.state = pb::CratePublicationState::Attempting.into()
                }
                "published" | "verified_existing"
                    if entry.state.as_known() == Some(pb::CratePublicationState::Attempting) =>
                {
                    entry.archive_sha256 = reallyme_codec::hex::lower_hex_to_bytes(&next(values)?)
                        .map_err(|_| Error::new(Reason::Archive))?;
                    entry.state = if state == "published" {
                        pb::CratePublicationState::Published
                    } else {
                        pb::CratePublicationState::VerifiedExisting
                    }
                    .into();
                }
                _ => return Err(Reason::Transition.into()),
            }
        }
        _ => return Err(Reason::Arguments.into()),
    }
    if values.next().is_some() {
        return Err(Reason::Arguments.into());
    }
    validation::ledger(&record)?;
    let encoded = codec::encode(&record)?;
    storage::write(Path::new(&path), &encoded, true)?;
    output
        .write_all(&encoded)
        .map_err(|_| Error::new(Reason::Io))
}
