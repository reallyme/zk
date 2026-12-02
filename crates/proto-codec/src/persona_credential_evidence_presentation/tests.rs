// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(any(feature = "native", feature = "wasm"))]

include!("tests/fixture.rs");
include!("tests/cases.rs");

#[path = "tests/observations.rs"]
mod observations;

#[path = "tests/proof_transcript.rs"]
mod proof_transcript;

#[path = "tests/request_transcript.rs"]
mod request_transcript;

include!("tests/sdk_contracts.rs");
