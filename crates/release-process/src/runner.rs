// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

//! Bounded operating-system process execution.
//!
//! This module is the single audited production boundary allowed to construct
//! operating-system commands. Workspace Clippy policy denies process execution
//! everywhere else, including aliased `std::process` paths.

use std::{
    ffi::OsStr,
    io,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::unix::process::CommandExt;

use crate::process::crs_identity::require_modern_crs_identity;
use crate::{ReleaseCommand, ReleaseProcessError, ReleaseProcessErrorReason, ReleaseTool};

/// Maximum bytes accepted from a tool version query.
pub const MAX_RELEASE_TOOL_VERSION_OUTPUT_BYTES: usize = 4 * 1024;
const RELEASE_PROCESS_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const RELEASE_PROCESS_POLL_INTERVAL: Duration = Duration::from_millis(50);
const VERSION_OUTPUT_PROBE_BYTES: usize = MAX_RELEASE_TOOL_VERSION_OUTPUT_BYTES + 1;
const ALLOWED_ENVIRONMENT: &[&str] = &["PATH", "TMPDIR"];

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "runner/process_group.rs"]
mod process;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[path = "runner/direct_child.rs"]
mod process;

/// Non-debuggable bounded output returned by a process runner.
pub struct ReleaseProcessOutput {
    pub(crate) stdout: Vec<u8>,
}

/// Injectable process boundary used by release orchestration and tests.
pub trait ReleaseProcessRunner {
    /// Executes one typed command or returns a stable path-free error.
    fn run(&self, command: &ReleaseCommand) -> Result<ReleaseProcessOutput, ReleaseProcessError>;
}

/// Operating-system runner for the approved release commands.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemReleaseProcessRunner;

impl ReleaseProcessRunner for SystemReleaseProcessRunner {
    fn run(&self, command: &ReleaseCommand) -> Result<ReleaseProcessOutput, ReleaseProcessError> {
        require_modern_crs_identity(command)?;
        let mut process = Command::new(&command.executable);
        process.env_clear();
        for name in ALLOWED_ENVIRONMENT {
            if let Some(value) = std::env::var_os(name) {
                process.env(OsStr::new(name), value);
            }
        }
        // Nargo may use its isolated caller-provided home for source caching.
        // Barretenberg must see only the explicit -c CRS directory, never an
        // ambient ~/.bb-crs fallback when a required CRS file is absent.
        if command.tool == ReleaseTool::Nargo {
            if let Some(home) = std::env::var_os("HOME") {
                process.env("HOME", home);
            }
        }
        process.env("GIT_CONFIG_NOSYSTEM", "1");
        process.args(&command.arguments);
        if let Some(directory) = &command.current_directory {
            process.current_dir(directory);
        }
        process.stdin(Stdio::null()).stderr(Stdio::null());
        let (status, stdout) =
            process::run(process, command.capture_stdout, RELEASE_PROCESS_TIMEOUT)
                .map_err(|error| process_io(command, error))?;
        if stdout.len() > MAX_RELEASE_TOOL_VERSION_OUTPUT_BYTES {
            return Err(ReleaseProcessError::new(
                ReleaseProcessErrorReason::VersionOutputTooLarge(command.tool),
            ));
        }
        if !status.success() {
            return Err(ReleaseProcessError::new(
                ReleaseProcessErrorReason::ProcessFailed {
                    tool: command.tool,
                    operation: command.operation,
                },
            ));
        }
        Ok(ReleaseProcessOutput { stdout })
    }
}

fn spawn(mut process: Command) -> io::Result<Child> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    process.process_group(0);
    // Consume Command so it cannot retain a copy of the child's stdout.
    process.spawn()
}

fn time_left(deadline: Instant) -> io::Result<Duration> {
    let now = Instant::now();
    if now >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(deadline.duration_since(now))
}

fn process_io(command: &ReleaseCommand, error: std::io::Error) -> ReleaseProcessError {
    if error.kind() == std::io::ErrorKind::TimedOut {
        return ReleaseProcessError::new(ReleaseProcessErrorReason::ProcessTimedOut {
            tool: command.tool,
            operation: command.operation,
        });
    }
    ReleaseProcessError::new(ReleaseProcessErrorReason::ProcessIo {
        tool: command.tool,
        operation: command.operation,
        kind: error.kind(),
    })
}
