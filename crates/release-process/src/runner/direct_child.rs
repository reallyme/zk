// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{
    io::{self, Read},
    process::{Child, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

use super::{spawn, time_left, Command, RELEASE_PROCESS_POLL_INTERVAL, VERSION_OUTPUT_PROBE_BYTES};

pub(super) fn run(
    mut process: Command,
    capture_stdout: bool,
    timeout: Duration,
) -> io::Result<(ExitStatus, Vec<u8>)> {
    process.stdout(if capture_stdout {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or(io::ErrorKind::TimedOut)?;
    let mut child = spawn(process)?;
    let result = collect(&mut child, deadline);
    if result.is_err() && child.try_wait()?.is_none() {
        child.kill()?;
        child.wait()?;
    }
    result
}

fn collect(child: &mut Child, deadline: Instant) -> io::Result<(ExitStatus, Vec<u8>)> {
    let reader = child
        .stdout
        .take()
        .map(|pipe| {
            thread::Builder::new().spawn(move || {
                let mut output = Vec::new();
                output
                    .try_reserve_exact(VERSION_OUTPUT_PROBE_BYTES)
                    .map_err(|_| io::ErrorKind::OutOfMemory)?;
                let limit = u64::try_from(VERSION_OUTPUT_PROBE_BYTES)
                    .map_err(|_| io::ErrorKind::InvalidData)?;
                pipe.take(limit).read_to_end(&mut output)?;
                Ok::<_, io::Error>(output)
            })
        })
        .transpose()?;
    let status = loop {
        let remaining = time_left(deadline)?;
        let status = if reader.as_ref().is_none_or(thread::JoinHandle::is_finished) {
            child.try_wait()?
        } else {
            None
        };
        if let Some(status) = status {
            break status;
        }
        thread::sleep(remaining.min(RELEASE_PROCESS_POLL_INTERVAL));
    };
    let output = match reader {
        Some(reader) => reader.join().map_err(|_| io::ErrorKind::Other)??,
        None => Vec::new(),
    };
    time_left(deadline)?;
    Ok((status, output))
}
