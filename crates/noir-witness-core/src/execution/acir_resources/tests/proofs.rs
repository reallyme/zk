// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{circuit::opcodes::BlockId, native_types::Expression};

use super::{check_brillig_inputs, BrilligInputs, WitnessErrorReason as Reason, MAX_BRILLIG_SLOTS};

#[kani::proof]
#[kani::unwind(6)]
fn brillig_calldata_counts_each_block_and_scalar_against_one_limit() {
    let (first, second): (usize, usize) = kani::any();
    let second_present: bool = kani::any();
    let inputs = [
        BrilligInputs::MemoryArray(BlockId::new(0)),
        BrilligInputs::Single(Expression::default()),
        BrilligInputs::MemoryArray(BlockId::new(1)),
    ];
    let actual = check_brillig_inputs(&inputs, &Expression::default(), |id| match id {
        0 => Some(first),
        1 => second_present.then_some(second),
        _ => None,
    })
    .map_err(|error| error.reason);
    let total = u128::try_from(first).unwrap() + u128::try_from(second).unwrap() + 1;
    let limit = u128::try_from(MAX_BRILLIG_SLOTS).unwrap();
    let expected = if first >= MAX_BRILLIG_SLOTS {
        Err(Reason::ExecutionMemoryLimitExceeded)
    } else if !second_present {
        Err(Reason::CircuitExecutionFailed)
    } else if total > limit {
        Err(Reason::ExecutionMemoryLimitExceeded)
    } else {
        Ok((usize::try_from(total).unwrap(), 0))
    };
    assert_eq!(actual, expected);
    kani::cover!(first > 0 && second > 0 && actual == Ok((MAX_BRILLIG_SLOTS, 0)));
    kani::cover!(first > 0 && first < MAX_BRILLIG_SLOTS && second_present && actual.is_err());
    kani::cover!(actual == Err(Reason::CircuitExecutionFailed));
}
