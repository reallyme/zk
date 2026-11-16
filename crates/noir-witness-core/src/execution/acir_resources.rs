// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;

use acir::{
    circuit::{
        brillig::{BrilligInputs, BrilligOutputs},
        opcodes::{BlackBoxFuncCall, MemOpKind},
        Opcode, Program,
    },
    native_types::Expression,
    AcirField,
};
use acvm::FieldElement;

use crate::error::{WitnessError, WitnessErrorReason};

use super::{
    brillig_memory::MAX_BRILLIG_SLOTS,
    budget::{bounded_sum, MAX_ACIR_STEPS},
    witness_storage::{FrameStorage, MAX_WITNESS_STORAGE_UNITS, STORAGE_EXCEEDED},
};

// Round the pinned maxima of 33 terms and 5,868 block entries and slots
// up to the next powers of two. These operand sizes are static in ACIR.
const MAX_EXPRESSION_TERMS_PER_OPCODE: usize = 64;
pub(super) const MAX_BLOCKS_AND_SLOTS_PER_FRAME: usize = 8192;
pub(super) const MAX_ACIR_CALL_FIELDS: usize = 512;
const POSEIDON2_STATE_FIELDS: usize = 4;

#[derive(Default)]
pub(super) struct AcirResources {
    pub(super) expression_terms: usize,
    pub(super) blocks_and_slots: usize,
    pub(super) brillig_inputs: usize,
    pub(super) brillig_outputs: usize,
    pub(super) frames: Vec<FrameStorage>,
}

pub(super) fn admit_program(
    program: &Program<FieldElement>,
) -> Result<AcirResources, WitnessError> {
    let mut report = AcirResources::default();
    let mut program_items = bounded_sum(0, program.functions.len(), MAX_ACIR_STEPS)?;
    report
        .frames
        .try_reserve_exact(program.functions.len())
        .map_err(|_| STORAGE_EXCEEDED)?;
    for circuit in &program.functions {
        program_items = bounded_sum(program_items, circuit.opcodes.len(), MAX_ACIR_STEPS)?;
        // `PublicInputs::indices` allocates an index vector. Count the
        // existing set so admission itself never builds that vector.
        bounded_sum(0, circuit.return_values.0.len(), MAX_ACIR_CALL_FIELDS)?;
        let mut block_sizes = BTreeMap::new();
        let mut storage = 0;
        let mut call_results = 0;
        let mut pending_call = 0;
        let mut insertions = 0;
        for opcode in &circuit.opcodes {
            let writes = match opcode {
                Opcode::AssertZero(expression) => {
                    report.expression_terms =
                        report.expression_terms.max(add_terms(0, expression)?);
                    // The pinned expression solver can solve one unknown.
                    1
                }
                Opcode::MemoryInit { block_id, init, .. } => {
                    // Reserving even an empty block costs a map entry.
                    storage = bounded_sum(storage, 1, MAX_BLOCKS_AND_SLOTS_PER_FRAME)?;
                    storage = bounded_sum(storage, init.len(), MAX_BLOCKS_AND_SLOTS_PER_FRAME)?;
                    block_sizes.insert(block_id.as_u32(), init.len());
                    0
                }
                Opcode::MemoryOp { op, .. } => usize::from(matches!(op.operation, MemOpKind::Read)),
                Opcode::Call {
                    inputs,
                    outputs,
                    predicate,
                    ..
                } => {
                    bounded_sum(inputs.len(), outputs.len(), MAX_ACIR_CALL_FIELDS)?;
                    report.expression_terms = report.expression_terms.max(add_terms(0, predicate)?);
                    // ACVM retains each completed result and clones the
                    // one call status that may be pending in this frame.
                    call_results = bounded_sum(call_results, 1, MAX_WITNESS_STORAGE_UNITS)?;
                    call_results =
                        bounded_sum(call_results, outputs.len(), MAX_WITNESS_STORAGE_UNITS)?;
                    let input_map = bounded_sum(1, inputs.len(), MAX_WITNESS_STORAGE_UNITS)?;
                    let snapshots = input_map.checked_mul(2).ok_or(STORAGE_EXCEEDED)?;
                    pending_call = pending_call.max(snapshots);
                    outputs.len()
                }
                Opcode::BrilligCall {
                    inputs,
                    outputs,
                    predicate,
                    ..
                } => {
                    let (input_slots, terms) = check_brillig_inputs(inputs, predicate, |block| {
                        block_sizes.get(&block).copied()
                    })?;
                    let output_slots = check_brillig_outputs(outputs)?;
                    report.expression_terms = report.expression_terms.max(terms);
                    report.brillig_inputs = report.brillig_inputs.max(input_slots);
                    report.brillig_outputs = report.brillig_outputs.max(output_slots);
                    output_slots
                }
                Opcode::BlackBoxFuncCall(operation) => check_black_box(operation)?,
            };
            insertions = bounded_sum(insertions, writes, MAX_WITNESS_STORAGE_UNITS)?;
        }
        report.blocks_and_slots = report.blocks_and_slots.max(storage);
        let temporary = bounded_sum(storage, call_results, MAX_WITNESS_STORAGE_UNITS)?;
        report.frames.push(FrameStorage {
            insertions,
            temporary: bounded_sum(temporary, pending_call, MAX_WITNESS_STORAGE_UNITS)?,
        });
    }
    Ok(report)
}

fn add_terms(current: usize, expr: &Expression<FieldElement>) -> Result<usize, WitnessError> {
    let current = bounded_sum(
        current,
        expr.mul_terms.len(),
        MAX_EXPRESSION_TERMS_PER_OPCODE,
    )?;
    bounded_sum(
        current,
        expr.linear_combinations.len(),
        MAX_EXPRESSION_TERMS_PER_OPCODE,
    )
}

fn check_brillig_inputs(
    inputs: &[BrilligInputs<FieldElement>],
    predicate: &Expression<FieldElement>,
    block_width: impl Fn(u32) -> Option<usize>,
) -> Result<(usize, usize), WitnessError> {
    // Limit the descriptors as well as the flattened fields. An empty
    // array still incurs dispatch work during calldata construction.
    bounded_sum(0, inputs.len(), MAX_BRILLIG_SLOTS)?;
    let mut slots = 0;
    let mut terms = add_terms(0, predicate)?;
    for input in inputs {
        match input {
            BrilligInputs::Single(expr) => {
                slots = bounded_sum(slots, 1, MAX_BRILLIG_SLOTS)?;
                terms = add_terms(terms, expr)?;
            }
            BrilligInputs::Array(exprs) => {
                slots = bounded_sum(slots, exprs.len(), MAX_BRILLIG_SLOTS)?;
                for expr in exprs {
                    terms = add_terms(terms, expr)?;
                }
            }
            BrilligInputs::MemoryArray(block) => {
                // ACIR memory writes update slots without changing the
                // block length established by the preceding initialization.
                let width = block_width(block.as_u32()).ok_or(WitnessError::new(
                    WitnessErrorReason::CircuitExecutionFailed,
                ))?;
                slots = bounded_sum(slots, width, MAX_BRILLIG_SLOTS)?;
            }
        }
    }
    Ok((slots, terms))
}

fn check_brillig_outputs(outputs: &[BrilligOutputs]) -> Result<usize, WitnessError> {
    bounded_sum(0, outputs.len(), MAX_BRILLIG_SLOTS)?;
    let mut slots = 0;
    for output in outputs {
        let width = match output {
            BrilligOutputs::Simple(_) => 1,
            BrilligOutputs::Array(witnesses) => witnesses.len(),
        };
        slots = bounded_sum(slots, width, MAX_BRILLIG_SLOTS)?;
    }
    Ok(slots)
}

fn check_black_box(operation: &BlackBoxFuncCall<FieldElement>) -> Result<usize, WitnessError> {
    match operation {
        BlackBoxFuncCall::AND { num_bits, .. } | BlackBoxFuncCall::XOR { num_bits, .. }
            if *num_bits <= FieldElement::max_num_bits() =>
        {
            Ok(1)
        }
        BlackBoxFuncCall::RANGE { num_bits, .. } if *num_bits <= FieldElement::max_num_bits() => {
            Ok(0)
        }
        // These operations have fixed operand and result sizes in the pinned type.
        BlackBoxFuncCall::Sha256Compression { outputs, .. } => Ok(outputs.len()),
        BlackBoxFuncCall::EcdsaSecp256r1 { .. } => Ok(1),
        BlackBoxFuncCall::Poseidon2Permutation { inputs, outputs }
            if inputs.len() == POSEIDON2_STATE_FIELDS
                && outputs.len() == POSEIDON2_STATE_FIELDS =>
        {
            Ok(outputs.len())
        }
        _ => Err(WitnessError::new(
            WitnessErrorReason::UnsupportedAcirBlackBox,
        )),
    }
}

#[cfg(kani)]
#[path = "acir_resources/tests/proofs.rs"]
mod proofs;
