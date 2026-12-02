// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// The native assembly barrier constrains compiler optimization without writing
// memory. Model only that fence; zeroizing writes and destructors still run.
#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
pub(super) fn optimization_barrier<T: ?Sized>(_: &T) {}
