// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::error::{WitnessError, WitnessErrorReason};

use super::budget::bounded_sum;

// The pinned witnesses retain at most 90,408 fields. Reserve additional
// capacity for an instruction's possible outputs and active callers.
pub(super) const MAX_WITNESS_STORAGE_UNITS: usize = 262_144;
pub(super) const STORAGE_EXCEEDED: WitnessError =
    WitnessError::new(WitnessErrorReason::ExecutionMemoryLimitExceeded);

#[derive(Clone, Copy, Default)]
pub(super) struct FrameStorage {
    pub(super) insertions: usize,
    pub(super) temporary: usize,
}

#[must_use = "release the temporary storage after the ACVM frame is dropped"]
pub(super) struct FrameReservation {
    temporary: TemporaryStorage,
}

#[must_use = "release the reservation after the temporary storage is dropped"]
pub(super) struct TemporaryStorage(usize);

pub(super) struct WitnessStorageBudget {
    limit: usize,
    used: usize,
}

impl WitnessStorageBudget {
    pub(super) const fn new(limit: usize) -> Self {
        Self { limit, used: 0 }
    }

    pub(super) fn enter(
        &mut self,
        initial_fields: usize,
        frame: FrameStorage,
    ) -> Result<FrameReservation, WitnessError> {
        // A completed frame retains its witness map and a stack entry.
        // Even an empty map occupies a stack entry until serialization.
        let used = bounded_sum(self.used, 1, self.limit)?;
        let used = bounded_sum(used, initial_fields, self.limit)?;
        let used = bounded_sum(used, frame.insertions, self.limit)?;
        self.used = bounded_sum(used, frame.temporary, self.limit)?;
        Ok(FrameReservation {
            temporary: TemporaryStorage(frame.temporary),
        })
    }

    pub(super) fn leave(&mut self, reservation: FrameReservation) -> Result<(), WitnessError> {
        self.release(reservation.temporary)
    }

    pub(super) fn reserve(&mut self, units: usize) -> Result<TemporaryStorage, WitnessError> {
        self.used = bounded_sum(self.used, units, self.limit)?;
        Ok(TemporaryStorage(units))
    }

    pub(super) fn release(&mut self, reservation: TemporaryStorage) -> Result<(), WitnessError> {
        self.used = self
            .used
            .checked_sub(reservation.0)
            .ok_or(STORAGE_EXCEEDED)?;
        Ok(())
    }

    pub(super) const fn used(&self) -> usize {
        self.used
    }
}

#[cfg(kani)]
#[path = "witness_storage/tests/proofs.rs"]
mod proofs;
