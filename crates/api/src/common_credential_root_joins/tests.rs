// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// This module is split into audit-sized include files so release-readiness
// can enforce source-size limits without changing the public Rust module path.
include!("tests/part_01.rs");
include!("tests/part_02.rs");
include!("tests/part_03.rs");

#[path = "tests/join_substitution.rs"]
mod join_substitution;
