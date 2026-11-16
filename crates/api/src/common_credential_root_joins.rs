// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// This module is split into audit-sized include files so release-readiness
// can enforce source-size limits without changing the public Rust module path.
include!("common_credential_root_joins/part_01.rs");
include!("common_credential_root_joins/part_02.rs");
include!("common_credential_root_joins/part_03.rs");
include!("common_credential_root_joins/part_04.rs");
include!("common_credential_root_joins/part_05.rs");

#[cfg(kani)]
#[path = "common_credential_root_joins/tests/proofs/mod.rs"]
mod proofs;
