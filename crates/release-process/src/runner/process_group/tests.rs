// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{
    io::{self, ErrorKind, Read},
    os::{fd::OwnedFd, unix::net::UnixStream},
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use super::{run, time_left, VERSION_OUTPUT_PROBE_BYTES};
use crate::{ReleaseCommand, ReleaseProcessErrorReason, ReleaseTool, ReleaseToolOperation};

#[test]
fn captures_exact_limit_and_rejects_the_next_byte() -> io::Result<()> {
    for count in [VERSION_OUTPUT_PROBE_BYTES - 1, VERSION_OUTPUT_PROBE_BYTES] {
        let mut command = Command::new("/usr/bin/head");
        command.arg("-c").arg(count.to_string()).arg("/dev/zero");
        let (status, output) = run(command, true, Duration::from_secs(3))?;
        assert_eq!(output, vec![0; count]);
        if count < VERSION_OUTPUT_PROBE_BYTES {
            assert!(status.success());
        }
    }
    Ok(())
}

#[test]
fn completed_leader_with_open_descendant_stdout_is_bounded() -> io::Result<()> {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", "/bin/sleep 5 & exit 0"]);
    let started = Instant::now();
    let result = run(command, true, Duration::from_millis(250));
    assert_eq!(
        result.err().map(|error| error.kind()),
        Some(ErrorKind::TimedOut)
    );
    assert!(started.elapsed() < Duration::from_secs(4));
    Ok(())
}

#[test]
fn a_timeout_stops_descendant_work_even_without_stdout_capture() -> io::Result<()> {
    // Use a socket as the completion oracle. A surviving descendant keeps
    // its inherited descriptor open. The timeout must close all writers.
    let (mut read, write) = UnixStream::pair()?;
    read.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut command = Command::new("/bin/sh");
    command.stderr(Stdio::from(OwnedFd::from(write)));
    command.args(["-c", "/bin/sleep 5 & wait"]);
    let Err(error) = run(command, false, Duration::from_millis(250)) else {
        return Err(ErrorKind::InvalidData.into());
    };
    let reason = super::super::process_io(
        &ReleaseCommand {
            tool: ReleaseTool::Barretenberg,
            operation: ReleaseToolOperation::Prove,
            executable: Path::new("/bin/sh").to_owned(),
            current_directory: None,
            arguments: Vec::new(),
            capture_stdout: false,
        },
        error,
    )
    .reason();
    assert_eq!(
        reason,
        ReleaseProcessErrorReason::ProcessTimedOut {
            tool: ReleaseTool::Barretenberg,
            operation: ReleaseToolOperation::Prove,
        }
    );
    assert_eq!(read.read(&mut [0])?, 0);
    Ok(())
}

#[test]
fn a_completed_result_observed_at_or_after_deadline_cannot_be_published() {
    assert_eq!(
        time_left(Instant::now()).err().map(|error| error.kind()),
        Some(ErrorKind::TimedOut)
    );
}
