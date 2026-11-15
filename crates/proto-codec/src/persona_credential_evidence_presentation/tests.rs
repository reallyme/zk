// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(any(feature = "native", feature = "wasm"))]

include!("tests/fixture.rs");
include!("tests/cases.rs");

#[path = "tests/request_transcript.rs"]
mod request_transcript;
