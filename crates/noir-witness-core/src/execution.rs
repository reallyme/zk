// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{
    brillig::Opcode as BrilligOpcode,
    circuit::{Circuit, Opcode, Program},
    native_types::{WitnessMap, WitnessStack},
};
use acvm::{
    pwg::{ACVMStatus, BrilligSolver, BrilligSolverStatus, StepResult, ACVM},
    FieldElement,
};
use bn254_blackbox_solver::Bn254BlackBoxSolver;
use noirc_abi::{input_parser::Format, Abi, AbiParameter, InputMap};

use crate::domain::{CompiledProgramArtifactJson, SerializedWitnessStack};
use crate::error::{WitnessError, WitnessErrorReason};
use crate::input_cleanup::{wipe_parser_error, InputMapOwner};
use crate::witness_serialization::serialize_witness_stack;

mod acir_resources;
mod artifact;
mod brillig_memory;
mod budget;
mod initial_witness;
mod witness_storage;

use self::artifact::parse_program_artifact;
use self::brillig_memory::{BrilligMemory, BRILLIG_STORAGE_UNITS};
use self::budget::ExecutionBudget;
use self::initial_witness::{AdmittedAbi, InitialWitness};
use self::witness_storage::FrameStorage;

const MAX_ACIR_CALL_DEPTH: usize = 32;
type WitnessVm<'a> = ACVM<'a, FieldElement, Bn254BlackBoxSolver>;

pub(crate) fn generate_witness(
    artifact_json: CompiledProgramArtifactJson<'_>,
    expected_parameters: &[AbiParameter],
    input_map: InputMap,
) -> Result<SerializedWitnessStack, WitnessError> {
    let input_map = InputMapOwner::new(input_map);
    let artifact = parse_program_artifact(artifact_json)?;
    validate_artifact_abi(&artifact.abi, expected_parameters)?;
    let initial_witness = AdmittedAbi::new(&artifact.abi)?.encode(input_map.as_map())?;
    drop(input_map);

    let witness_stack = execute_pinned_program(&artifact.bytecode, initial_witness)?;

    serialize_witness_stack(&witness_stack)
}

pub fn generate_witness_from_artifact_json_and_toml(
    artifact_json: CompiledProgramArtifactJson<'_>,
    prover_toml: &str,
) -> Result<SerializedWitnessStack, WitnessError> {
    let artifact = parse_program_artifact(artifact_json)?;
    let admitted_abi = AdmittedAbi::new(&artifact.abi)?;
    let input_map = Format::Toml
        .parse(prover_toml, &artifact.abi)
        .map_err(|mut error| {
            wipe_parser_error(&mut error);
            WitnessError::new(WitnessErrorReason::AbiEncodingFailed)
        })?;
    let input_map = InputMapOwner::new(input_map);
    let initial_witness = admitted_abi.encode(input_map.as_map())?;
    drop(input_map);

    let witness_stack = execute_pinned_program(&artifact.bytecode, initial_witness)?;

    serialize_witness_stack(&witness_stack)
}

fn execute_pinned_program(
    program: &Program<acvm::FieldElement>,
    initial_witness: InitialWitness,
) -> Result<WitnessStack<acvm::FieldElement>, WitnessError> {
    let blackbox_solver = Bn254BlackBoxSolver;
    let mut budget = ExecutionBudget::for_pinned_program();
    let executor = ProgramExecutor::new(program, &blackbox_solver, &mut budget, ());
    executor.execute(initial_witness)
}

trait ExecutionObserver {
    fn observe_brillig_storage(&mut self, usage: impl FnOnce() -> (usize, usize));
    fn observe_witness_storage(&mut self, units: usize);
}

// Production uses a zero-sized observer. The Brillig measurement is lazy so
// the executor only reads the post-step memory length when it is requested.
impl ExecutionObserver for () {
    fn observe_brillig_storage(&mut self, _: impl FnOnce() -> (usize, usize)) {}

    fn observe_witness_storage(&mut self, _: usize) {}
}

struct ProgramExecutor<'a, Observer> {
    program: &'a Program<acvm::FieldElement>,
    blackbox_solver: &'a Bn254BlackBoxSolver,
    budget: &'a mut ExecutionBudget,
    observer: Observer,
    frame_storage: Vec<FrameStorage>,
    witness_stack: WitnessStack<acvm::FieldElement>,
}

impl<'a, Observer: ExecutionObserver> ProgramExecutor<'a, Observer> {
    const MAIN_FUNCTION_INDEX: usize = 0;

    fn new(
        program: &'a Program<acvm::FieldElement>,
        blackbox_solver: &'a Bn254BlackBoxSolver,
        budget: &'a mut ExecutionBudget,
        observer: Observer,
    ) -> Self {
        Self {
            program,
            blackbox_solver,
            budget,
            observer,
            frame_storage: Vec::new(),
            witness_stack: WitnessStack::default(),
        }
    }

    fn execute(
        mut self,
        initial_witness: InitialWitness,
    ) -> Result<WitnessStack<acvm::FieldElement>, WitnessError> {
        self.frame_storage = acir_resources::admit_program(self.program)?.frames;
        let mut active_functions = Vec::new();
        let main_witness = self.execute_circuit(
            Self::MAIN_FUNCTION_INDEX,
            initial_witness,
            &mut active_functions,
        )?;
        self.witness_stack.push(0, main_witness);
        Ok(self.witness_stack)
    }

    fn execute_circuit(
        &mut self,
        function_index: usize,
        initial_witness: InitialWitness,
        active_functions: &mut Vec<usize>,
    ) -> Result<WitnessMap<acvm::FieldElement>, WitnessError> {
        let execution_failed = WitnessError::new(WitnessErrorReason::CircuitExecutionFailed);
        if active_functions.len() >= MAX_ACIR_CALL_DEPTH
            || active_functions.contains(&function_index)
        {
            return Err(execution_failed);
        }
        let circuit = self
            .program
            .functions
            .get(function_index)
            .ok_or(execution_failed)?;
        let storage = self
            .frame_storage
            .get(function_index)
            .ok_or(execution_failed)?;
        let reservation = self
            .budget
            .storage
            .enter(initial_witness.fields, *storage)?;
        self.observer
            .observe_witness_storage(self.budget.storage.used());
        active_functions.push(function_index);
        let result = self.execute_frame(circuit, initial_witness.map, active_functions);
        active_functions.pop();
        self.budget.storage.leave(reservation)?;
        result
    }

    fn execute_frame(
        &mut self,
        circuit: &'a Circuit<FieldElement>,
        initial_witness: WitnessMap<FieldElement>,
        active_functions: &mut Vec<usize>,
    ) -> Result<WitnessMap<FieldElement>, WitnessError> {
        let execution_failed = WitnessError::new(WitnessErrorReason::CircuitExecutionFailed);
        let mut acvm = ACVM::new(
            self.blackbox_solver,
            &circuit.opcodes,
            initial_witness,
            &self.program.unconstrained_functions,
            // The caller receives a redacted typed failure. Avoid asking
            // ACVM to assemble and clone a private assertion payload.
            &[],
        );

        let mut status = acvm.get_status().clone();
        loop {
            status = match status {
                ACVMStatus::InProgress => self.step_acir(&mut acvm)?,
                ACVMStatus::Solved => return Ok(acvm.finalize()),
                ACVMStatus::Failure(_) => return Err(execution_failed),
                ACVMStatus::RequiresForeignCall(_) => {
                    return Err(WitnessError::new(
                        WitnessErrorReason::ForeignCallResolutionFailed,
                    ));
                }
                ACVMStatus::RequiresAcirCall(call_info) => {
                    let Some(Opcode::Call {
                        id,
                        inputs,
                        outputs,
                        ..
                    }) = acvm.opcodes().get(acvm.instruction_pointer())
                    else {
                        return Err(execution_failed);
                    };
                    let child_index = call_info.id.as_usize();
                    let child_circuit = self
                        .program
                        .functions
                        .get(child_index)
                        .ok_or(execution_failed)?;
                    // The caller's reservation is based on its input and
                    // output descriptors. Check the result width before
                    // running the callee or materializing its outputs.
                    if *id != call_info.id || child_circuit.return_values.0.len() != outputs.len() {
                        return Err(execution_failed);
                    }
                    let child_witness = self.execute_circuit(
                        child_index,
                        InitialWitness {
                            map: call_info.initial_witness,
                            fields: inputs.len(),
                        },
                        active_functions,
                    )?;
                    let child_outputs =
                        return_values_for_child_call(child_circuit, &child_witness)?;
                    acvm.resolve_pending_acir_call(child_outputs);
                    self.witness_stack
                        .push(call_info.id.as_u32(), child_witness);
                    acvm.get_status().clone()
                }
            };
        }
    }

    fn step_acir(
        &mut self,
        acvm: &mut WitnessVm<'a>,
    ) -> Result<ACVMStatus<FieldElement>, WitnessError> {
        let execution_failed = WitnessError::new(WitnessErrorReason::CircuitExecutionFailed);
        let opcode = acvm
            .opcodes()
            .get(acvm.instruction_pointer())
            .ok_or(execution_failed)?;
        let Opcode::BrilligCall { id, .. } = opcode else {
            return self.budget.acir.run(|| acvm.solve_opcode());
        };
        let bytecode = &self
            .program
            .unconstrained_functions
            .get(id.as_usize())
            .ok_or(execution_failed)?
            .bytecode;
        // step_into_brillig constructs calldata. Reserve before dispatch,
        // including when the VM later discovers the predicate skips the call.
        let reservation = self.budget.storage.reserve(BRILLIG_STORAGE_UNITS)?;
        self.observer
            .observe_witness_storage(self.budget.storage.used());
        let result = self.solve_brillig_call(acvm, bytecode);
        self.budget.storage.release(reservation)?;
        result
    }

    fn solve_brillig_call(
        &mut self,
        acvm: &mut WitnessVm<'a>,
        bytecode: &[BrilligOpcode<FieldElement>],
    ) -> Result<ACVMStatus<FieldElement>, WitnessError> {
        let execution_failed = WitnessError::new(WitnessErrorReason::CircuitExecutionFailed);
        let mut solver = match self.budget.acir.run(|| acvm.step_into_brillig())? {
            StepResult::Status(status) => return Ok(status),
            StepResult::IntoBrillig(solver) => solver,
        };
        let mut memory = BrilligMemory::default();
        loop {
            let program_counter = solver.program_counter();
            let opcode = bytecode.get(program_counter).ok_or(execution_failed)?;
            let status = self.budget.brillig.run(|| {
                let write = memory.preflight(opcode, solver.get_memory().len(), |index| {
                    read_brillig_u32(&solver, index)
                })?;
                // This boundary returns a payload-free error. Executing Trap
                // would ask ACVM to decode private data we immediately discard.
                if matches!(opcode, BrilligOpcode::Trap { .. }) {
                    return Err(execution_failed);
                }
                let status = solver.step().map_err(|_| execution_failed)?;
                memory.observe_write(write, || read_brillig_u32(&solver, 0));
                Ok::<_, WitnessError>(status)
            })??;
            self.observer
                .observe_brillig_storage(|| (solver.get_memory().len(), memory.call_depth()));
            match status {
                BrilligSolverStatus::InProgress => {}
                BrilligSolverStatus::ForeignCallWait(_) => {
                    return Err(WitnessError::new(
                        WitnessErrorReason::ForeignCallResolutionFailed,
                    ));
                }
                BrilligSolverStatus::Finished => {
                    // The pinned ACVM finalizer resumes the solver once. A
                    // Stop leaves the counter at the same terminal opcode,
                    // so that resume executes exactly one charged Brillig step.
                    if !matches!(opcode, BrilligOpcode::Stop { .. })
                        || solver.program_counter() != program_counter
                    {
                        return Err(execution_failed);
                    }
                    return self.budget.acir.run(|| {
                        self.budget
                            .brillig
                            .run(|| acvm.finish_brillig_with_solver(solver))
                    })?;
                }
            }
        }
    }
}

fn read_brillig_u32(
    solver: &BrilligSolver<'_, FieldElement, Bn254BlackBoxSolver>,
    index: usize,
) -> Option<u32> {
    solver
        .get_memory()
        .get(index)
        .and_then(|&value| u32::try_from(value).ok())
}

fn return_values_for_child_call(
    child_circuit: &Circuit<acvm::FieldElement>,
    child_witness: &WitnessMap<acvm::FieldElement>,
) -> Result<Vec<acvm::FieldElement>, WitnessError> {
    let mut output_values = Vec::new();
    let return_witnesses = &child_circuit.return_values.0;
    output_values
        .try_reserve_exact(return_witnesses.len())
        .map_err(|_| WitnessError::new(WitnessErrorReason::CircuitExecutionFailed))?;
    for return_witness in return_witnesses {
        let return_value = child_witness
            .get_index(return_witness.witness_index())
            .ok_or(WitnessError::new(
                WitnessErrorReason::CircuitExecutionFailed,
            ))?;
        output_values.push(*return_value);
    }
    Ok(output_values)
}

pub(crate) fn validate_artifact_abi(
    artifact_abi: &Abi,
    expected_parameters: &[AbiParameter],
) -> Result<(), WitnessError> {
    if artifact_abi.parameters.len() != expected_parameters.len() {
        return Err(WitnessError::new(WitnessErrorReason::ArtifactAbiMismatch));
    }

    for (actual, expected) in artifact_abi
        .parameters
        .iter()
        .zip(expected_parameters.iter())
    {
        if actual.name != expected.name
            || actual.visibility != expected.visibility
            || actual.typ != expected.typ
        {
            return Err(WitnessError::new(WitnessErrorReason::ArtifactAbiMismatch));
        }
    }

    if artifact_abi.return_type.is_some() {
        return Err(WitnessError::new(WitnessErrorReason::ArtifactAbiMismatch));
    }

    Ok(())
}

#[cfg(test)]
mod tests;
