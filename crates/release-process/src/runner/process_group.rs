// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{
    io::{self, Read},
    os::{fd::OwnedFd, unix::net::UnixStream},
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
    let mut reader = if capture_stdout {
        let (reader, writer) = UnixStream::pair()?;
        reader.set_nonblocking(true)?;
        process.stdout(Stdio::from(OwnedFd::from(writer)));
        Some(reader)
    } else {
        process.stdout(Stdio::null());
        None
    };
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or(io::ErrorKind::TimedOut)?;
    let mut child = spawn(process)?;
    let pid = match libc::pid_t::try_from(child.id()) {
        Ok(pid) if pid > 0 => pid,
        _ => {
            child.kill()?;
            child.wait()?;
            return Err(io::ErrorKind::InvalidData.into());
        }
    };
    let stdout = match collect(pid, &mut reader, deadline) {
        Ok(stdout) => stdout,
        Err(error) if error.raw_os_error() == Some(libc::ECHILD) => {
            // An external reaper invalidated this process ID. It is unsafe to
            // signal a group after the leader's ID may have been reassigned.
            return Err(error);
        }
        Err(error) => {
            terminate_and_reap(pid, &mut child)?;
            return Err(error);
        }
    };
    // The leader has exited and any captured stdout reached EOF or the
    // rejection limit. These pinned tools finish their work before exiting.
    let status = child.wait()?;
    time_left(deadline)?;
    Ok((status, stdout))
}

fn collect(
    pid: libc::pid_t,
    reader: &mut Option<UnixStream>,
    deadline: Instant,
) -> io::Result<Vec<u8>> {
    let mut output = [0; VERSION_OUTPUT_PROBE_BYTES];
    let mut used = 0_usize;
    let mut exited = false;
    loop {
        time_left(deadline)?;
        if let Some(stream) = reader {
            match stream.read(&mut output[used..]) {
                Ok(read) => {
                    used = used.checked_add(read).ok_or(io::ErrorKind::InvalidData)?;
                    if read == 0 || used == output.len() {
                        *reader = None;
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => return Err(error),
            }
        }
        if !exited {
            exited = has_exited(pid)?;
        }
        let remaining = time_left(deadline)?;
        if exited && reader.is_none() {
            return copy_output(&output[..used]);
        }
        thread::sleep(remaining.min(RELEASE_PROCESS_POLL_INTERVAL));
    }
}

fn copy_output(bytes: &[u8]) -> io::Result<Vec<u8>> {
    let mut output = Vec::new();
    output
        .try_reserve_exact(bytes.len())
        .map_err(|_| io::ErrorKind::OutOfMemory)?;
    output.extend_from_slice(bytes);
    Ok(output)
}

#[allow(unsafe_code)]
fn has_exited(pid: libc::pid_t) -> io::Result<bool> {
    let id = libc::id_t::try_from(pid).map_err(|_| io::ErrorKind::InvalidData)?;
    // SAFETY: a zeroed siginfo_t is a valid writable C value. waitid writes
    // only this local value. P_PID scopes the query to the owned child.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let result = unsafe {
        libc::waitid(
            libc::P_PID,
            id,
            &raw mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    if result == 0 {
        // SAFETY: POSIX reports the child PID here, or leaves it zero when
        // WNOHANG finds no exit. WNOWAIT keeps that child waitable.
        return Ok(unsafe { info.si_pid() } == pid);
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::Interrupted {
        return Ok(false);
    }
    Err(error)
}

#[allow(unsafe_code)]
fn terminate_and_reap(pid: libc::pid_t, child: &mut Child) -> io::Result<ExitStatus> {
    // SAFETY: process_group(0) gave this child its own group with a positive
    // ID equal to its PID. No wait has reaped the child before this call.
    let result = unsafe { libc::killpg(pid, libc::SIGKILL) };
    if result != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            // Retain the error even if the direct-child fallback succeeds.
            child.kill()?;
            child.wait()?;
            return Err(error);
        }
    }
    child.wait()
}

#[cfg(test)]
#[path = "process_group/tests.rs"]
mod tests;
