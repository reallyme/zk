// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{
    brillig::Opcode as BrilligOpcode,
    circuit::{
        opcodes::{BlockId, BlockType},
        Opcode, Program,
    },
    native_types::{Expression, Witness, WitnessMap},
};
use bn254_blackbox_solver::Bn254BlackBoxSolver;

use super::super::{
    brillig_memory::BRILLIG_STORAGE_UNITS,
    witness_storage::{WitnessStorageBudget, STORAGE_EXCEEDED},
    ExecutionBudget, InitialWitness, ProgramExecutor,
};
use super::{
    budget::brillig_program, calling_circuit, empty_returning_circuit, initial_witness,
    ResourcePeaks, WitnessError, WitnessErrorReason,
};

#[test]
fn brillig_reserves_storage_before_the_vm_can_be_constructed() {
    let program = brillig_program(vec![BrilligOpcode::Jump { location: 0 }]);
    // The initial field and its witness stack entry are still charged
    // when ACVM reaches the Brillig opcode.
    let mut short = ExecutionBudget::new(1, 1);
    short.storage = WitnessStorageBudget::new(BRILLIG_STORAGE_UNITS + 1);
    let result = ProgramExecutor::new(&program, &Bn254BlackBoxSolver, &mut short, ())
        .execute(initial_witness(7));
    assert_eq!(result.err(), Some(STORAGE_EXCEEDED));
    assert_eq!(short.remaining(), (1, 1));
    assert_eq!(short.storage.used(), 2);

    let mut exact = ExecutionBudget::new(1, 1);
    exact.storage = WitnessStorageBudget::new(BRILLIG_STORAGE_UNITS + 2);
    let mut peaks = ResourcePeaks::default();
    let result = ProgramExecutor::new(&program, &Bn254BlackBoxSolver, &mut exact, &mut peaks)
        .execute(initial_witness(7));
    assert_eq!(
        result.err().map(|error| error.reason),
        Some(WitnessErrorReason::ExecutionBudgetExceeded)
    );
    assert_eq!(peaks.witness_storage_units, BRILLIG_STORAGE_UNITS + 2);
    assert_eq!(exact.remaining(), (0, 0));
    assert_eq!(exact.storage.used(), 2);
}

#[test]
fn a_sibling_reuses_scratch_but_cannot_reuse_retained_witness_storage() -> Result<(), WitnessError>
{
    let mut main = calling_circuit("main", 1, Witness::new(2));
    main.opcodes.push(super::call_opcode(1, Witness::new(3)));
    let mut child = empty_returning_circuit("child", Witness::new(0));
    child.opcodes = vec![
        Opcode::MemoryInit {
            block_id: BlockId::new(0),
            block_type: BlockType::Memory,
            init: vec![Witness::new(0)],
        },
        Opcode::AssertZero(Expression::from(Witness::new(1))),
    ];
    let program = Program {
        functions: vec![main, child],
        unconstrained_functions: Vec::new(),
    };

    // The caller reserves 12 units. Each child retains three and uses two
    // temporarily, so the second child needs 12 + 3 + 3 + 2 in total.
    let mut exact = ExecutionBudget::new(10, 0);
    exact.storage = WitnessStorageBudget::new(20);
    let mut peaks = ResourcePeaks::default();
    let stack = ProgramExecutor::new(&program, &Bn254BlackBoxSolver, &mut exact, &mut peaks)
        .execute(initial_witness(7))?;
    assert_eq!(stack.length(), 3);
    assert_eq!(peaks.witness_storage_units, 20);
    assert_eq!(exact.remaining(), (2, 0));

    let mut short = ExecutionBudget::new(10, 0);
    short.storage = WitnessStorageBudget::new(19);
    let mut peaks = ResourcePeaks::default();
    let failure = ProgramExecutor::new(&program, &Bn254BlackBoxSolver, &mut short, &mut peaks)
        .execute(initial_witness(7));
    assert_eq!(failure.err(), Some(STORAGE_EXCEEDED));
    assert_eq!(peaks.witness_storage_units, 17);
    assert_eq!(short.remaining(), (5, 0));
    Ok(())
}

#[test]
fn a_call_cannot_reserve_a_smaller_result_than_its_callee_would_return() {
    let main = calling_circuit("main", 1, Witness::new(2));
    let mut child = empty_returning_circuit("child", Witness::new(0));
    child.return_values.0.insert(Witness::new(1));
    child
        .opcodes
        .push(Opcode::AssertZero(Expression::from(Witness::new(1))));
    let program = Program {
        functions: vec![main, child],
        unconstrained_functions: Vec::new(),
    };
    let mut budget = ExecutionBudget::new(3, 0);
    let failure = ProgramExecutor::new(&program, &Bn254BlackBoxSolver, &mut budget, ())
        .execute(initial_witness(7));
    assert_eq!(
        failure.err().map(|error| error.reason),
        Some(WitnessErrorReason::CircuitExecutionFailed)
    );
    assert_eq!(budget.remaining(), (2, 0));
}

#[test]
fn an_empty_initial_witness_still_requires_a_frame_record() {
    let main = Default::default();
    let program = Program {
        functions: vec![main],
        unconstrained_functions: Vec::new(),
    };
    let mut budget = ExecutionBudget::new(0, 0);
    budget.storage = WitnessStorageBudget::new(0);
    let input = InitialWitness {
        fields: 0,
        map: WitnessMap::new(),
    };
    let failure =
        ProgramExecutor::new(&program, &Bn254BlackBoxSolver, &mut budget, ()).execute(input);
    assert_eq!(failure.err(), Some(STORAGE_EXCEEDED));
}
