// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{bounded_sum, ExecutionBudget, RemainingSteps, WitnessErrorReason};

#[kani::proof]
fn resource_counts_require_the_complete_sum_to_fit() {
    let (base, additional, limit): (usize, usize, usize) = kani::any();
    let end = u128::try_from(base).unwrap() + u128::try_from(additional).unwrap();
    let expected = if end <= u128::try_from(limit).unwrap() {
        Ok(usize::try_from(end).unwrap())
    } else {
        Err(WitnessErrorReason::ExecutionMemoryLimitExceeded)
    };
    let actual = bounded_sum(base, additional, limit).map_err(|error| error.reason);
    assert_eq!(actual, expected);
    kani::cover!(additional > 0 && actual == Ok(limit));
    kani::cover!(additional == 1 && base == limit && actual.is_err());
    kani::cover!(additional == 1 && base == usize::MAX && actual.is_err());
}

#[kani::proof]
fn execution_step_requires_and_consumes_one_credit_before_running() {
    let initial: usize = kani::any();
    let outcome: Result<u8, u8> = if kani::any() {
        Ok(kani::any())
    } else {
        Err(kani::any())
    };
    let mut steps = RemainingSteps(initial);
    let mut called = false;
    let result = steps.run(|| {
        called = true;
        outcome
    });

    assert_eq!(called, initial != 0);
    assert_eq!(steps.0, initial.saturating_sub(1));
    assert_eq!(result.ok(), (initial != 0).then_some(outcome));
    assert_eq!(
        result.err().map(|error| error.reason),
        (initial == 0).then_some(WitnessErrorReason::ExecutionBudgetExceeded)
    );
    kani::cover!(initial == 0 && !called);
    kani::cover!(initial == 1 && called && outcome.is_err());
    kani::cover!(initial == usize::MAX && called);
}

#[kani::proof]
#[kani::unwind(6)]
fn mixed_dispatches_cannot_reset_or_borrow_from_the_other_executor_budget() {
    let (acir, brillig): (u8, u8) = kani::any();
    let capacities = [usize::from(acir), usize::from(brillig)];
    let mut budget = ExecutionBudget::new(capacities[0], capacities[1]);
    let mut calls = [0_usize; 2];
    let dispatches: [bool; 4] = kani::any();
    for acir_step in dispatches {
        let (steps, index) = if acir_step {
            (&mut budget.acir, 0)
        } else {
            (&mut budget.brillig, 1)
        };
        let can_run = calls[index] < capacities[index];
        let result = steps.run(|| calls[index] = calls[index].checked_add(1).unwrap());
        assert_eq!(result.is_ok(), can_run);
        assert_eq!(budget.acir.0, capacities[0] - calls[0]);
        assert_eq!(budget.brillig.0, capacities[1] - calls[1]);
    }
    kani::cover!(acir == 1 && brillig == 1 && calls[0] == 1 && calls[1] == 1);
    kani::cover!(acir == 0 && brillig == 2 && calls[0] == 0 && calls[1] == 2);
}
