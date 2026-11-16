// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::error::{WitnessError, WitnessErrorReason};

use super::witness_storage::{WitnessStorageBudget, MAX_WITNESS_STORAGE_UNITS};

// The compiled call graphs bound ACIR at 117,640 dispatches. Brillig can
// branch on witness values, so its separate limit leaves more headroom
// above the measured maximum of 127,684 steps across the pinned fixtures.
pub(super) const MAX_ACIR_STEPS: usize = 131_072;
const MAX_BRILLIG_STEPS: usize = 1_048_576;

pub(super) struct ExecutionBudget {
    pub(super) acir: RemainingSteps,
    pub(super) brillig: RemainingSteps,
    pub(super) storage: WitnessStorageBudget,
    #[cfg(test)]
    pub(super) peak_brillig_slots: usize,
}

impl ExecutionBudget {
    pub(super) const fn for_pinned_program() -> Self {
        Self::new(MAX_ACIR_STEPS, MAX_BRILLIG_STEPS)
    }

    pub(super) const fn new(acir: usize, brillig: usize) -> Self {
        Self {
            acir: RemainingSteps(acir),
            brillig: RemainingSteps(brillig),
            storage: WitnessStorageBudget::new(MAX_WITNESS_STORAGE_UNITS),
            #[cfg(test)]
            peak_brillig_slots: 0,
        }
    }

    #[cfg(test)]
    pub(super) const fn remaining(&self) -> (usize, usize) {
        (self.acir.0, self.brillig.0)
    }
}

pub(super) struct RemainingSteps(usize);

impl RemainingSteps {
    pub(super) fn run<T>(&mut self, step: impl FnOnce() -> T) -> Result<T, WitnessError> {
        self.0 = self.0.checked_sub(1).ok_or(WitnessError::new(
            WitnessErrorReason::ExecutionBudgetExceeded,
        ))?;
        Ok(step())
    }
}

pub(super) fn bounded_sum(
    current: usize,
    additional: usize,
    limit: usize,
) -> Result<usize, WitnessError> {
    current
        .checked_add(additional)
        .filter(|end| *end <= limit)
        .ok_or(WitnessError::new(
            WitnessErrorReason::ExecutionMemoryLimitExceeded,
        ))
}

#[cfg(kani)]
#[path = "budget/tests/proofs.rs"]
mod proofs;
