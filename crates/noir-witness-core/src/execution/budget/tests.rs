// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::ExecutionBudget;

impl ExecutionBudget {
    pub(in crate::execution) const fn remaining(&self) -> (usize, usize) {
        (self.acir.0, self.brillig.0)
    }
}
