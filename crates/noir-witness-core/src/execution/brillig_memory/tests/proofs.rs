// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::brillig::{HeapVector, MemoryAddress, Opcode};

use super::{
    BrilligMemory, CallStackChange, StackPointerWrite, WitnessErrorReason as Reason,
    MAX_BRILLIG_CALL_DEPTH, MAX_BRILLIG_SLOTS,
};

#[kani::proof]
fn call_and_return_preserve_the_stack_bound_before_dispatch() {
    let depth: usize = kani::any();
    let call: bool = kani::any();
    kani::assume(depth <= MAX_BRILLIG_CALL_DEPTH);
    let mut memory = BrilligMemory {
        call_depth: depth,
        ..BrilligMemory::default()
    };
    let change = if call {
        CallStackChange::Push
    } else {
        CallStackChange::Pop
    };
    let decision = memory.change_call_depth(change);
    match decision {
        Ok(_) if call => {
            assert!(depth < MAX_BRILLIG_CALL_DEPTH);
            assert_eq!(memory.call_depth(), depth + 1);
        }
        Ok(_) => {
            assert!(depth > 0);
            assert_eq!(memory.call_depth(), depth - 1);
        }
        Err(error) if call => {
            assert_eq!(depth, MAX_BRILLIG_CALL_DEPTH);
            assert_eq!(error.reason, Reason::ExecutionMemoryLimitExceeded);
            assert_eq!(memory.call_depth(), depth);
        }
        Err(error) => {
            assert_eq!(depth, 0);
            assert_eq!(error.reason, Reason::CircuitExecutionFailed);
            assert_eq!(memory.call_depth(), depth);
        }
    }
    assert!(memory.call_depth() <= MAX_BRILLIG_CALL_DEPTH);
    kani::cover!(call && depth == MAX_BRILLIG_CALL_DEPTH && decision.is_err());
    kani::cover!(!call && depth == MAX_BRILLIG_CALL_DEPTH && decision.is_ok());
    kani::cover!(!call && depth == 0 && decision.is_err());
}

#[kani::proof]
fn calldata_copy_requires_both_complete_spans_to_fit() {
    let (stack_pointer, destination, offset, count): (u32, u32, u32, u32) = kani::any();
    let relative: bool = kani::any();
    let mut memory = BrilligMemory {
        stack_pointer,
        ..BrilligMemory::default()
    };
    let opcode = Opcode::CalldataCopy {
        destination_address: if relative {
            MemoryAddress::Relative(destination)
        } else {
            MemoryAddress::Direct(destination)
        },
        size_address: MemoryAddress::Direct(0),
        offset_address: MemoryAddress::Direct(1),
    };
    let result = memory
        .preflight(&opcode, 2, |index| [count, offset].get(index).copied())
        .map_err(|error| error.reason);
    let capacity = u64::try_from(MAX_BRILLIG_SLOTS).unwrap();
    let start = u64::from(destination)
        + if relative {
            u64::from(stack_pointer)
        } else {
            0
        };
    let fits =
        start + u64::from(count) <= capacity && u64::from(offset) + u64::from(count) <= capacity;
    assert_eq!(result.is_ok(), fits);
    if result.is_err() {
        assert_eq!(result.err(), Some(Reason::ExecutionMemoryLimitExceeded));
    }
    kani::cover!(relative && result.is_ok() && start + u64::from(count) == capacity);
    kani::cover!(count == 0 && start > capacity && result.is_err());
    kani::cover!(relative && start > u64::from(u32::MAX) && result.is_err());
}

#[kani::proof]
fn indirect_store_checks_the_pointed_to_slot_before_dispatch() {
    let pointer: u32 = kani::any();
    let typed: bool = kani::any();
    let mut memory = BrilligMemory::default();
    let result = memory
        .preflight(
            &Opcode::Store {
                destination_pointer: MemoryAddress::Direct(1),
                source: MemoryAddress::Direct(2),
            },
            3,
            |index| (index == 1 && typed).then_some(pointer),
        )
        .map_err(|error| error.reason);
    let limit = u32::try_from(MAX_BRILLIG_SLOTS).unwrap();
    match result {
        Ok(write) => {
            assert!(typed && pointer < limit);
            assert_eq!(write == StackPointerWrite::Direct, pointer == 0);
        }
        Err(reason) if !typed => assert_eq!(reason, Reason::CircuitExecutionFailed),
        Err(reason) => {
            assert!(pointer >= limit);
            assert_eq!(reason, Reason::ExecutionMemoryLimitExceeded);
        }
    }
    assert_eq!(result.is_ok(), typed && pointer < limit);
    kani::cover!(typed && pointer == 0 && result.is_ok());
    kani::cover!(typed && pointer == limit && result.is_err());
}

#[kani::proof]
fn stack_pointer_cache_changes_only_on_a_direct_typed_write() {
    let starting: u32 = kani::any();
    let value: Option<u32> = if kani::any() { Some(kani::any()) } else { None };
    let direct: bool = kani::any();
    let write = if direct {
        StackPointerWrite::Direct
    } else {
        StackPointerWrite::Unchanged
    };
    let mut memory = BrilligMemory {
        stack_pointer: starting,
        ..BrilligMemory::default()
    };
    let mut observed = false;
    memory.observe_write(write, || {
        observed = true;
        value
    });
    assert_eq!(observed, direct);
    assert_eq!(
        memory.stack_pointer,
        if direct {
            value.unwrap_or(starting)
        } else {
            starting
        }
    );
    kani::cover!(direct && value.is_some_and(|pointer| pointer != starting));
    kani::cover!(!direct && value.is_some_and(|pointer| pointer != starting));
}

#[kani::proof]
fn empty_terminal_payload_does_not_read_its_pointer() {
    let initialized: usize = kani::any();
    kani::assume(initialized <= MAX_BRILLIG_SLOTS);
    let actual = check_terminal(initialized, |index| {
        assert_eq!(index, 1);
        Some(0)
    });
    assert_eq!(actual, Ok(()));
}

#[kani::proof]
fn nonempty_terminal_payload_rejects_operands_that_exceed_the_resource_limit() {
    let (pointer, count): (u32, u32) = kani::any();
    let capacity = u32::try_from(MAX_BRILLIG_SLOTS).unwrap();
    kani::assume(count > 0 && (pointer > capacity || count > capacity));
    let initialized: usize = kani::any();
    kani::assume(initialized <= MAX_BRILLIG_SLOTS);
    let actual = check_terminal(initialized, |index| [pointer, count].get(index).copied());
    assert_eq!(actual, Err(Reason::ExecutionMemoryLimitExceeded));
    kani::cover!(pointer == u32::MAX);
    kani::cover!(count == u32::MAX);
}

#[kani::proof]
fn nonempty_terminal_payload_checks_the_complete_span() {
    // The oversized-operand harness covers all larger u32 values. Here
    // the operands each fit, but together can exceed either boundary.
    let capacity = u16::try_from(MAX_BRILLIG_SLOTS).unwrap();
    let (pointer, count, initialized): (u16, u16, u16) = kani::any();
    kani::assume(pointer <= capacity && count > 0 && count <= capacity);
    kani::assume(initialized <= capacity);
    let operands = [u32::from(pointer), u32::from(count)];
    let actual = check_terminal(usize::from(initialized), |index| {
        operands.get(index).copied()
    });
    let end = u32::from(pointer) + u32::from(count);
    let expected = if end > u32::from(capacity) {
        Err(Reason::ExecutionMemoryLimitExceeded)
    } else if end > u32::from(initialized) {
        Err(Reason::CircuitExecutionFailed)
    } else {
        Ok(())
    };
    assert_eq!(actual, expected);
    kani::cover!(pointer > 0 && end == u32::from(initialized) && actual.is_ok());
    kani::cover!(actual == Err(Reason::CircuitExecutionFailed));
    kani::cover!(actual == Err(Reason::ExecutionMemoryLimitExceeded));
}

fn check_terminal(
    initialized: usize,
    read_u32: impl Fn(usize) -> Option<u32>,
) -> Result<(), Reason> {
    let payload = HeapVector {
        pointer: MemoryAddress::Direct(0),
        size: MemoryAddress::Direct(1),
    };
    // Stop and Trap share this guard. The native interpreter regression
    // exercises the dispatch of both instructions.
    BrilligMemory::default()
        .read_payload(payload, initialized, &read_u32)
        .map_err(|error| error.reason)
}
