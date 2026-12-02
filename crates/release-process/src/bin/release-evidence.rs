// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Schema-owned release record adapter for CI orchestration.

use reallyme_zk_release_process::release_evidence::run;
use std::{
    io::{self, Write},
    process::ExitCode,
};

fn main() -> ExitCode {
    match run(
        std::env::args_os().skip(1),
        &mut io::stdin().lock(),
        &mut io::stdout().lock(),
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let reason = error.reason();
            if io::stderr()
                .lock()
                .write_all(reason.code().as_bytes())
                .is_err()
            {
                return ExitCode::FAILURE;
            }
            match reason.exit_code() {
                Ok(code) => ExitCode::from(code),
                Err(_) => ExitCode::FAILURE,
            }
        }
    }
}
