// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Write},
    path::Path,
};

use acir::{
    brillig::{BitSize, HeapVector, IntegerBitSize, MemoryAddress, Opcode as BrilligOpcode},
    circuit::{
        brillig::{BrilligBytecode, BrilligFunctionId},
        Opcode, Program,
    },
    native_types::{Expression, Witness, WitnessStack},
};
use acvm::FieldElement;
use bn254_blackbox_solver::Bn254BlackBoxSolver;
use noirc_abi::input_parser::Format;
use reallyme_zk_api::circuits::{ZkCircuitFamily, ZkCircuitRef, ZkCircuitStage};
use zeroize::Zeroizing;

use super::super::{
    acir_resources::admit_program, brillig_memory::MAX_BRILLIG_CALL_DEPTH, parse_program_artifact,
    AdmittedAbi, ExecutionBudget, ProgramExecutor,
};
use super::{
    all_circuits_v1_fixture_root_from_env, calling_circuit, empty_returning_circuit,
    initial_witness, single_file_with_extension, test_failure, CompiledProgramArtifactJson,
    ResourcePeaks, WitnessError, WitnessErrorReason,
};
use crate::input_cleanup::InputMapOwner;

#[test]
fn acir_caller_and_callee_use_one_budget_including_the_resume() -> Result<(), WitnessError> {
    let main = calling_circuit("main", 1, Witness::new(2));
    let mut child = empty_returning_circuit("child", Witness::new(0));
    child
        .opcodes
        .push(Opcode::AssertZero(Expression::from(FieldElement::from(
            0_u128,
        ))));
    let program = Program {
        functions: vec![main, child],
        unconstrained_functions: Vec::new(),
    };
    let mut exact = ExecutionBudget::new(3, 0);
    let stack = ProgramExecutor::new(&program, &Bn254BlackBoxSolver, &mut exact, ())
        .execute(initial_witness(7))?;
    assert_eq!(stack.length(), 2);
    assert_eq!(exact.remaining(), (0, 0));

    let mut short = ExecutionBudget::new(2, 0);
    let result = ProgramExecutor::new(&program, &Bn254BlackBoxSolver, &mut short, ())
        .execute(initial_witness(7));
    assert_eq!(
        result.err().map(|error| error.reason),
        Some(WitnessErrorReason::ExecutionBudgetExceeded)
    );
    Ok(())
}

#[test]
fn brillig_budget_spans_calls_and_includes_finalizing_each_stop() -> Result<(), WitnessError> {
    let length = MemoryAddress::direct(0);
    let mut program = brillig_program(vec![
        BrilligOpcode::Const {
            destination: length,
            bit_size: BitSize::Integer(IntegerBitSize::U32),
            value: FieldElement::from(0_u128),
        },
        BrilligOpcode::Stop {
            return_data: HeapVector {
                pointer: length,
                size: length,
            },
        },
    ]);
    let main = program.functions.first_mut().ok_or_else(test_failure)?;
    let second_call = main.opcodes.first().ok_or_else(test_failure)?.clone();
    main.opcodes.push(second_call);
    let mut exact = ExecutionBudget::new(4, 6);
    let stack = ProgramExecutor::new(&program, &Bn254BlackBoxSolver, &mut exact, ())
        .execute(initial_witness(7))?;
    assert_eq!(stack.length(), 1);
    assert_eq!(exact.remaining(), (0, 0));
    assert_eq!(exact.storage.used(), 2);

    let mut short = ExecutionBudget::new(4, 5);
    let result = ProgramExecutor::new(&program, &Bn254BlackBoxSolver, &mut short, ())
        .execute(initial_witness(7));
    assert_eq!(
        result.err().map(|error| error.reason),
        Some(WitnessErrorReason::ExecutionBudgetExceeded)
    );
    Ok(())
}

#[test]
fn brillig_budget_stops_a_repeated_jump() {
    let program = brillig_program(vec![BrilligOpcode::Jump { location: 0 }]);
    let mut budget = ExecutionBudget::new(1, 3);
    let result = ProgramExecutor::new(&program, &Bn254BlackBoxSolver, &mut budget, ())
        .execute(initial_witness(7));
    assert_eq!(
        result.err().map(|error| error.reason),
        Some(WitnessErrorReason::ExecutionBudgetExceeded)
    );
    assert_eq!(budget.remaining(), (0, 0));
}

#[test]
fn brillig_call_depth_limit_admits_exactly_the_bounded_stack() -> Result<(), WitnessError> {
    for depth in [MAX_BRILLIG_CALL_DEPTH, MAX_BRILLIG_CALL_DEPTH + 1] {
        let length = MemoryAddress::direct(0);
        let mut code = vec![
            BrilligOpcode::Const {
                destination: length,
                bit_size: BitSize::Integer(IntegerBitSize::U32),
                value: FieldElement::from(0_u128),
            },
            BrilligOpcode::Call { location: 3 },
            BrilligOpcode::Stop {
                return_data: HeapVector {
                    pointer: length,
                    size: length,
                },
            },
        ];
        // Each nested function calls the next and then returns to its
        // caller. The innermost return restores every saved address.
        for _ in 1..depth {
            let location = code.len().checked_add(2).ok_or_else(test_failure)?;
            code.extend([BrilligOpcode::Call { location }, BrilligOpcode::Return]);
        }
        code.push(BrilligOpcode::Return);
        let program = brillig_program(code);
        let mut peaks = ResourcePeaks::default();
        let mut budget = ExecutionBudget::new(2, 256);
        let result = ProgramExecutor::new(&program, &Bn254BlackBoxSolver, &mut budget, &mut peaks)
            .execute(initial_witness(7));
        assert_eq!(peaks.brillig_call_depth, MAX_BRILLIG_CALL_DEPTH);
        assert_eq!(budget.storage.used(), 2);
        if depth == MAX_BRILLIG_CALL_DEPTH {
            assert_eq!(result?.length(), 1);
        } else {
            assert_eq!(
                result.err().map(|error| error.reason),
                Some(WitnessErrorReason::ExecutionMemoryLimitExceeded)
            );
            assert!(budget.remaining().1 > 0);
        }
    }
    Ok(())
}

#[test]
fn brillig_return_with_no_caller_is_rejected_without_resuming_acir() {
    let program = brillig_program(vec![BrilligOpcode::Return]);
    let mut budget = ExecutionBudget::new(2, 2);
    let result = ProgramExecutor::new(&program, &Bn254BlackBoxSolver, &mut budget, ())
        .execute(initial_witness(7));
    assert_eq!(
        result.err().map(|error| error.reason),
        Some(WitnessErrorReason::CircuitExecutionFailed)
    );
    assert_eq!(budget.remaining(), (1, 1));
    assert_eq!(budget.storage.used(), 2);
}

#[test]
fn brillig_foreign_calls_remain_unavailable_with_budget_left() {
    let program = brillig_program(vec![BrilligOpcode::ForeignCall {
        function: "test".to_owned(),
        destinations: Vec::new(),
        destination_value_types: Vec::new(),
        inputs: Vec::new(),
        input_value_types: Vec::new(),
    }]);
    let mut budget = ExecutionBudget::new(2, 2);
    let result = ProgramExecutor::new(&program, &Bn254BlackBoxSolver, &mut budget, ())
        .execute(initial_witness(7));
    assert_eq!(
        result.err().map(|error| error.reason),
        Some(WitnessErrorReason::ForeignCallResolutionFailed)
    );
    assert_eq!(budget.remaining(), (1, 1));
}

#[test]
fn brillig_fallthrough_returns_a_typed_failure_before_finalizing() {
    let program = brillig_program(vec![BrilligOpcode::Const {
        destination: MemoryAddress::direct(0),
        bit_size: BitSize::Integer(IntegerBitSize::U32),
        value: FieldElement::from(0_u128),
    }]);
    let mut budget = ExecutionBudget::new(2, 2);
    let result = ProgramExecutor::new(&program, &Bn254BlackBoxSolver, &mut budget, ())
        .execute(initial_witness(7));
    assert_eq!(
        result.err().map(|error| error.reason),
        Some(WitnessErrorReason::CircuitExecutionFailed)
    );
    assert_eq!(budget.remaining(), (1, 1));
}

pub(super) fn brillig_program(bytecode: Vec<BrilligOpcode<FieldElement>>) -> Program<FieldElement> {
    let mut main = empty_returning_circuit("main", Witness::new(0));
    main.opcodes.push(Opcode::BrilligCall {
        id: BrilligFunctionId::new(0),
        inputs: Vec::new(),
        outputs: Vec::new(),
        predicate: Expression::from(FieldElement::from(1_u128)),
    });
    Program {
        functions: vec![main],
        unconstrained_functions: vec![BrilligBytecode {
            function_name: "hint".to_owned(),
            bytecode,
        }],
    }
}

#[test]
#[ignore = "requires canonical pinned Nargo artifacts and witnesses for all registered circuits"]
fn opt_in_pinned_execution_budget_witness_parity() -> Result<(), WitnessError> {
    let root = all_circuits_v1_fixture_root_from_env()?;
    let mut output = io::stdout().lock();
    let mut maxima = (0, 0, 0);
    for &circuit in ZkCircuitRef::ALL {
        let (acir, brillig, acir_bound) = measure_fixture(&root, circuit)?;
        maxima = (
            maxima.0.max(acir),
            maxima.1.max(brillig),
            maxima.2.max(acir_bound),
        );
        writeln!(
            output,
            "{circuit:?}: {acir} ACIR steps (bound {acir_bound}), {brillig} Brillig steps"
        )
        .map_err(|_| test_failure())?;
    }
    writeln!(
        output,
        "{} registered circuits, maximum {} ACIR steps (bound {}) and {} Brillig steps",
        ZkCircuitRef::ALL.len(),
        maxima.0,
        maxima.2,
        maxima.1
    )
    .map_err(|_| test_failure())
}

fn measure_fixture(
    root: &Path,
    circuit: ZkCircuitRef,
) -> Result<(usize, usize, usize), WitnessError> {
    let family = root
        .join(circuit.credential_hash_algorithm.source_dir())
        .join("families")
        .join(circuit.family.source_dir());
    let stage = family.join(circuit.stage.source_dir());
    let input_file = if circuit.family == ZkCircuitFamily::CommonCredentialRootV1
        && circuit.stage == ZkCircuitStage::PublicSession
    {
        family.join("session_fixtures/public/Prover.toml")
    } else {
        stage.join("Prover.toml")
    };
    let json = fs::read(single_file_with_extension(&stage, "json")?).map_err(|_| test_failure())?;
    let artifact = parse_program_artifact(CompiledProgramArtifactJson::try_from_bytes(&json)?)?;
    let resources = admit_program(&artifact.bytecode)?;
    writeln!(
        io::stdout(),
        "ACIR resources: {} terms, {} blocks and slots, {} input and {} output Brillig fields",
        resources.expression_terms,
        resources.blocks_and_slots,
        resources.brillig_inputs,
        resources.brillig_outputs
    )
    .map_err(|_| test_failure())?;
    let fixture = Zeroizing::new(fs::read_to_string(input_file).map_err(|_| test_failure())?);
    let input = InputMapOwner::new(
        Format::Toml
            .parse(fixture.as_str(), &artifact.abi)
            .map_err(|_| test_failure())?,
    );
    let witness = AdmittedAbi::new(&artifact.abi)?.encode(input.as_map())?;
    let initial_fields = witness.fields;
    drop(input);
    let mut budget = ExecutionBudget::for_pinned_program();
    let initial = budget.remaining();
    let acir_bound = static_acir_bound(
        &artifact.bytecode,
        0,
        &mut BTreeSet::new(),
        &mut BTreeMap::new(),
    )?;
    assert!(acir_bound <= initial.0);
    let mut peaks = ResourcePeaks::default();
    let solved = ProgramExecutor::new(
        &artifact.bytecode,
        &Bn254BlackBoxSolver,
        &mut budget,
        &mut peaks,
    )
    .execute(witness)?;

    let encoded = Zeroizing::new(
        fs::read(single_file_with_extension(&stage, "gz")?).map_err(|_| test_failure())?,
    );
    let mut expected = WitnessStack::<FieldElement>::deserialize(encoded.as_slice())
        .map_err(|_| test_failure())?;
    if solved != expected {
        return Err(test_failure());
    }
    let mut retained_units = expected.length();
    while let Some(frame) = expected.pop() {
        retained_units = retained_units
            .checked_add(frame.witness.into_iter().count())
            .ok_or_else(test_failure)?;
    }
    assert!(retained_units <= peaks.witness_storage_units);
    let remaining = budget.remaining();
    writeln!(
        io::stdout(),
        "Peak Brillig slots: {}, peak Brillig call depth: {}",
        peaks.brillig_slots,
        peaks.brillig_call_depth
    )
    .map_err(|_| test_failure())?;
    writeln!(
        io::stdout(),
        "Initial ABI fields: {initial_fields}, final retained ACVM units: {retained_units}, peak reserved ACVM storage units: {}",
        peaks.witness_storage_units
    )
    .map_err(|_| test_failure())?;
    let acir = initial
        .0
        .checked_sub(remaining.0)
        .ok_or_else(test_failure)?;
    assert!(acir <= acir_bound);
    Ok((
        acir,
        initial
            .1
            .checked_sub(remaining.1)
            .ok_or_else(test_failure)?,
        acir_bound,
    ))
}

fn static_acir_bound(
    program: &Program<FieldElement>,
    function: usize,
    active: &mut BTreeSet<usize>,
    reviewed: &mut BTreeMap<usize, usize>,
) -> Result<usize, WitnessError> {
    if let Some(&bound) = reviewed.get(&function) {
        return Ok(bound);
    }
    if !active.insert(function) {
        return Err(test_failure());
    }
    let circuit = program.functions.get(function).ok_or_else(test_failure)?;
    // Count both dispatches for every call, even if its predicate can skip
    // it. Each call site contributes the full cost of its child separately.
    let mut bound = circuit.opcodes.len();
    for opcode in &circuit.opcodes {
        let extra = match opcode {
            Opcode::Call { id, .. } => static_acir_bound(program, id.as_usize(), active, reviewed)?
                .checked_add(1)
                .ok_or_else(test_failure)?,
            Opcode::BrilligCall { .. } => 1,
            _ => 0,
        };
        bound = bound.checked_add(extra).ok_or_else(test_failure)?;
    }
    active.remove(&function);
    reviewed.insert(function, bound);
    Ok(bound)
}
