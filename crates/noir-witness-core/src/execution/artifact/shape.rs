// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{WitnessError, OVERSIZED_ARTIFACT};

pub(super) const MAX_COLLECTION_DEPTH: u32 = 32;

pub(super) fn next_collection_depth(parent: u32) -> Result<u32, WitnessError> {
    if parent >= MAX_COLLECTION_DEPTH {
        return Err(OVERSIZED_ARTIFACT);
    }
    parent.checked_add(1).ok_or(OVERSIZED_ARTIFACT)
}

pub(super) struct CountBudget {
    remaining: u32,
}

impl CountBudget {
    pub(super) const fn new(limit: u32) -> Self {
        Self { remaining: limit }
    }

    pub(super) fn charge(&mut self, count: u32) -> Result<(), WitnessError> {
        self.remaining = self
            .remaining
            .checked_sub(count)
            .ok_or(OVERSIZED_ARTIFACT)?;
        Ok(())
    }
}

#[cfg(kani)]
#[path = "shape/tests/proofs.rs"]
mod proofs;
