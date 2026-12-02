// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[cfg(unix)]
use std::fs::File;
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

use super::{
    ReleaseEvidenceError as Error, ReleaseEvidenceErrorReason as Reason, MAX_RECORD_BYTES,
};

static TEMPORARY_SEQUENCE: AtomicU64 = AtomicU64::new(0);
#[cfg(unix)]
const PRIVATE_RECORD_MODE: u32 = 0o600;

pub(super) fn read_stream(reader: &mut dyn Read) -> Result<Vec<u8>, Error> {
    let probe = MAX_RECORD_BYTES
        .checked_add(1)
        .ok_or(Error::new(Reason::Limit))?;
    let limit = u64::try_from(probe).map_err(|_| Error::new(Reason::Limit))?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(probe)
        .map_err(|_| Error::new(Reason::Limit))?;
    reader
        .take(limit)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::new(Reason::Io))?;
    if bytes.is_empty() || bytes.len() > MAX_RECORD_BYTES {
        return Err(Reason::Limit.into());
    }
    Ok(bytes)
}

pub(super) fn read_file(path: &Path) -> Result<Vec<u8>, Error> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    if fs::symlink_metadata(path)
        .map_err(|_| Error::new(Reason::Io))?
        .file_type()
        .is_symlink()
    {
        return Err(Reason::Io.into());
    }
    let mut file = options.open(path).map_err(|_| Error::new(Reason::Io))?;
    if !file
        .metadata()
        .map_err(|_| Error::new(Reason::Io))?
        .is_file()
    {
        return Err(Reason::Io.into());
    }
    read_stream(&mut file)
}

fn create_file(path: &Path) -> Result<std::fs::File, Error> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(PRIVATE_RECORD_MODE);
    }
    options.open(path).map_err(|_| Error::new(Reason::Io))
}

fn write_file(file: &mut std::fs::File, bytes: &[u8]) -> Result<(), Error> {
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| Error::new(Reason::Io))
}

pub(super) fn write(path: &Path, bytes: &[u8], replace: bool) -> Result<(), Error> {
    if bytes.is_empty() || bytes.len() > MAX_RECORD_BYTES {
        return Err(Reason::Limit.into());
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|_| Error::new(Reason::Io))?;
    if !replace {
        let mut file = create_file(path)?;
        write_file(&mut file, bytes)?;
    } else {
        // Each update publishes a fully flushed new record. A failed write
        // cannot replace the last valid progress record or expose partial JSON.
        let sequence = TEMPORARY_SEQUENCE
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                value.checked_add(1)
            })
            .map_err(|_| Error::new(Reason::Limit))?;
        let mut temporary = path.as_os_str().to_os_string();
        temporary.push(".tmp-");
        temporary.push(std::process::id().to_string());
        temporary.push("-");
        temporary.push(sequence.to_string());
        let temporary = Path::new(&temporary);
        let mut file = create_file(temporary)?;
        let written = write_file(&mut file, bytes);
        drop(file);
        let result =
            written.and_then(|()| fs::rename(temporary, path).map_err(|_| Error::new(Reason::Io)));
        if let Err(error) = result {
            match fs::remove_file(temporary) {
                Ok(()) => {}
                Err(cleanup) if cleanup.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(Reason::Io.into()),
            }
            return Err(error);
        }
    }
    #[cfg(unix)]
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| Error::new(Reason::Io))?;
    Ok(())
}
