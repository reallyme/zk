// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{
    brillig::{BitSize, HeapVector, IntegerBitSize, MemoryAddress, Opcode as BrilligOpcode},
    circuit::{
        brillig::BrilligInputs,
        opcodes::{BlockId, BlockType},
        Opcode,
    },
    native_types::{Expression, Witness},
};
use acvm::FieldElement;
use bn254_blackbox_solver::Bn254BlackBoxSolver;

use super::super::{
    acir_resources::{admit_program, MAX_ACIR_CALL_FIELDS, MAX_BLOCKS_AND_SLOTS_PER_FRAME},
    brillig_memory::MAX_BRILLIG_SLOTS,
    ExecutionBudget, ProgramExecutor,
};
use super::{
    budget::brillig_program, initial_witness, test_failure, ResourcePeaks, WitnessError,
    WitnessErrorReason,
};

#[test]
fn last_brillig_slot_is_writable_and_next_slot_is_rejected_before_growth(
) -> Result<(), WitnessError> {
    let limit = u32::try_from(MAX_BRILLIG_SLOTS).map_err(|_| test_failure())?;
    let last = limit.checked_sub(1).ok_or_else(test_failure)?;
    for (slot, expected_peak) in [(last, MAX_BRILLIG_SLOTS), (limit, 0)] {
        let size = MemoryAddress::Direct(1);
        let program = brillig_program(vec![
            u32_const(MemoryAddress::Direct(slot), 4),
            u32_const(size, 0),
            empty_stop(size),
        ]);
        let mut budget = ExecutionBudget::new(2, 4);
        let mut peaks = ResourcePeaks::default();
        let result = ProgramExecutor::new(&program, &Bn254BlackBoxSolver, &mut budget, &mut peaks)
            .execute(initial_witness(7));
        assert_eq!(
            result.err().map(|error| error.reason),
            (slot == limit).then_some(WitnessErrorReason::ExecutionMemoryLimitExceeded)
        );
        assert_eq!(peaks.brillig_slots, expected_peak);
    }
    Ok(())
}

#[test]
fn empty_calldata_copy_can_extend_memory_only_to_the_limit() -> Result<(), WitnessError> {
    let limit = u32::try_from(MAX_BRILLIG_SLOTS).map_err(|_| test_failure())?;
    let outside = limit.checked_add(1).ok_or_else(test_failure)?;
    let size = MemoryAddress::Direct(1);
    let offset = MemoryAddress::Direct(2);
    for (destination, expected_peak) in [(limit, MAX_BRILLIG_SLOTS), (outside, 3)] {
        let program = brillig_program(vec![
            u32_const(size, 0),
            u32_const(offset, 0),
            BrilligOpcode::CalldataCopy {
                destination_address: MemoryAddress::Direct(destination),
                size_address: size,
                offset_address: offset,
            },
            empty_stop(size),
        ]);
        let mut budget = ExecutionBudget::new(2, 5);
        let mut peaks = ResourcePeaks::default();
        let result = ProgramExecutor::new(&program, &Bn254BlackBoxSolver, &mut budget, &mut peaks)
            .execute(initial_witness(7));
        assert_eq!(
            result.err().map(|error| error.reason),
            (destination == outside).then_some(WitnessErrorReason::ExecutionMemoryLimitExceeded)
        );
        assert_eq!(peaks.brillig_slots, expected_peak);
    }
    Ok(())
}

#[test]
fn stop_and_trap_reject_payloads_that_extend_past_initialized_slots() -> Result<(), WitnessError> {
    let pointer = MemoryAddress::Direct(1);
    let size = MemoryAddress::Direct(2);
    let payload = HeapVector { pointer, size };
    for terminal in [
        BrilligOpcode::Stop {
            return_data: payload,
        },
        BrilligOpcode::Trap {
            revert_data: payload,
        },
    ] {
        let program = brillig_program(vec![u32_const(pointer, 3), u32_const(size, 1), terminal]);
        let mut budget = ExecutionBudget::new(2, 4);
        let mut peaks = ResourcePeaks::default();
        let result = ProgramExecutor::new(&program, &Bn254BlackBoxSolver, &mut budget, &mut peaks)
            .execute(initial_witness(7));
        assert_eq!(
            result.err().map(|error| error.reason),
            Some(WitnessErrorReason::CircuitExecutionFailed)
        );
        // The failed admission must leave the credits for resuming ACIR
        // and finalizing the Brillig result untouched.
        assert_eq!(budget.remaining(), (1, 1));
        assert_eq!(peaks.brillig_slots, 3);
    }
    Ok(())
}

#[test]
fn a_relative_alias_of_slot_zero_does_not_change_the_cached_stack_pointer(
) -> Result<(), WitnessError> {
    let limit = u32::try_from(MAX_BRILLIG_SLOTS).map_err(|_| test_failure())?;
    let size = MemoryAddress::Relative(1);
    let program = brillig_program(vec![
        u32_const(MemoryAddress::Relative(0), limit),
        u32_const(size, 0),
        empty_stop(size),
    ]);
    let mut budget = ExecutionBudget::new(2, 4);
    let mut peaks = ResourcePeaks::default();
    let stack = ProgramExecutor::new(&program, &Bn254BlackBoxSolver, &mut budget, &mut peaks)
        .execute(initial_witness(7))?;
    assert_eq!(stack.length(), 1);
    assert_eq!(peaks.brillig_slots, 2);
    Ok(())
}

#[test]
fn an_indirect_write_to_slot_zero_changes_the_following_relative_address(
) -> Result<(), WitnessError> {
    let limit = u32::try_from(MAX_BRILLIG_SLOTS).map_err(|_| test_failure())?;
    let pointer = MemoryAddress::Direct(1);
    let value = MemoryAddress::Direct(2);
    let program = brillig_program(vec![
        u32_const(pointer, 0),
        u32_const(value, limit),
        BrilligOpcode::Store {
            destination_pointer: pointer,
            source: value,
        },
        u32_const(MemoryAddress::Relative(0), 1),
    ]);
    let mut budget = ExecutionBudget::new(2, 4);
    let mut peaks = ResourcePeaks::default();
    let result = ProgramExecutor::new(&program, &Bn254BlackBoxSolver, &mut budget, &mut peaks)
        .execute(initial_witness(7));
    assert_eq!(
        result.err().map(|error| error.reason),
        Some(WitnessErrorReason::ExecutionMemoryLimitExceeded)
    );
    assert_eq!(peaks.brillig_slots, 3);
    Ok(())
}

#[test]
fn acir_admission_counts_the_full_width_of_memory_backed_calldata() -> Result<(), WitnessError> {
    let mut program = brillig_program(Vec::new());
    let main = program.functions.first_mut().ok_or_else(test_failure)?;
    let block_id = BlockId::new(0);
    let call = main.opcodes.first_mut().ok_or_else(test_failure)?;
    let Opcode::BrilligCall { inputs, .. } = call else {
        return Err(test_failure());
    };
    inputs.push(BrilligInputs::MemoryArray(block_id));
    main.opcodes.insert(
        0,
        Opcode::MemoryInit {
            block_id,
            init: vec![Witness::new(0); MAX_BRILLIG_SLOTS],
            block_type: BlockType::Memory,
        },
    );
    assert_eq!(admit_program(&program)?.brillig_inputs, MAX_BRILLIG_SLOTS);

    let call = program
        .functions
        .first_mut()
        .and_then(|main| main.opcodes.last_mut())
        .ok_or_else(test_failure)?;
    let Opcode::BrilligCall { inputs, .. } = call else {
        return Err(test_failure());
    };
    inputs.push(BrilligInputs::Single(Expression::from(FieldElement::from(
        0_u128,
    ))));
    let result = admit_program(&program);
    assert_eq!(
        result.err().map(|error| error.reason),
        Some(WitnessErrorReason::ExecutionMemoryLimitExceeded)
    );
    Ok(())
}

#[test]
fn acir_admission_reserves_space_for_even_an_empty_block() -> Result<(), WitnessError> {
    let mut program = brillig_program(Vec::new());
    let main = program.functions.first_mut().ok_or_else(test_failure)?;
    let slots = MAX_BLOCKS_AND_SLOTS_PER_FRAME
        .checked_sub(1)
        .ok_or_else(test_failure)?;
    main.opcodes = vec![Opcode::MemoryInit {
        block_id: BlockId::new(0),
        init: vec![Witness::new(0); slots],
        block_type: BlockType::Memory,
    }];
    assert_eq!(
        admit_program(&program)?.blocks_and_slots,
        MAX_BLOCKS_AND_SLOTS_PER_FRAME
    );
    program
        .functions
        .first_mut()
        .ok_or_else(test_failure)?
        .opcodes
        .push(Opcode::MemoryInit {
            block_id: BlockId::new(1),
            init: Vec::new(),
            block_type: BlockType::Memory,
        });
    assert_eq!(
        admit_program(&program).err().map(|err| err.reason),
        Some(WitnessErrorReason::ExecutionMemoryLimitExceeded)
    );
    Ok(())
}

#[test]
fn acir_admission_bounds_declared_return_witnesses() -> Result<(), WitnessError> {
    let limit = u32::try_from(MAX_ACIR_CALL_FIELDS).map_err(|_| test_failure())?;
    let mut program = brillig_program(Vec::new());
    let main = program.functions.first_mut().ok_or_else(test_failure)?;
    main.return_values.0 = (0..limit).map(Witness::new).collect();
    admit_program(&program)?;

    let main = program.functions.first_mut().ok_or_else(test_failure)?;
    main.return_values.0.insert(Witness::new(limit));
    assert_eq!(
        admit_program(&program).err().map(|error| error.reason),
        Some(WitnessErrorReason::ExecutionMemoryLimitExceeded)
    );
    Ok(())
}

fn u32_const(destination: MemoryAddress, value: u32) -> BrilligOpcode<FieldElement> {
    BrilligOpcode::Const {
        destination,
        bit_size: BitSize::Integer(IntegerBitSize::U32),
        value: FieldElement::from(u128::from(value)),
    }
}

fn empty_stop(size: MemoryAddress) -> BrilligOpcode<FieldElement> {
    BrilligOpcode::Stop {
        return_data: HeapVector {
            pointer: MemoryAddress::Direct(0),
            size,
        },
    }
}
