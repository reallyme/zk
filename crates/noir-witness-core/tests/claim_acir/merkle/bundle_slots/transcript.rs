// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{
    circuit::{
        opcodes::{BlackBoxFuncCall, BlockId, BlockType, MemOpKind},
        Opcode,
    },
    native_types::Witness,
    AcirField, FieldElement as F,
};

use crate::{
    constraints::bundle_selectors,
    layout::{BUNDLE_SLOTS, CLAIM_VALUE_BYTES},
    merkle::{
        affine::{Affine, Values},
        bindings::expiry_bytes,
        equations::Equations,
        inner::bundle_memory::{Evaluator, Transition},
    },
};

use super::{
    aliases, case_facts,
    digest::{BundleInputs, BUNDLE_HEADER_BYTES, ENTRY_HEADER_BYTES},
    digest_range,
    facts::{self, Constants, Premises},
    ClaimAcirError, ClaimMembershipInputs, Reason, SLOT_COUNT,
};

const DOMAIN: &[u8] = b"BUNDLE1";

pub(super) struct Cut {
    pub(super) buffer: BlockId,
    pub(super) capacity: usize,
    pub(super) last_write: usize,
    pub(super) length_end: usize,
    pub(super) length: Witness,
    pub(super) length_offset: u32,
}

pub(super) fn check(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    inputs: BundleInputs<'_>,
    cut: Cut,
) -> Result<(), ClaimAcirError> {
    let invalid = ClaimAcirError(Reason::InvalidBundleMemoryTrace);
    let premises = Premises::new(opcodes);
    let selectors = bundle_selectors(opcodes, inputs.count)?;
    let cases = (1..=BUNDLE_SLOTS)
        .map(|count| case_facts(&premises, inputs.count, &selectors.inactive, count))
        .collect::<Result<Vec<_>, _>>()?;
    let (init_at, init, stages) = locate(opcodes, &cut, cases.last().ok_or(invalid)?)?;
    let first_cursor = stages.first().ok_or(invalid)?.cursor;
    let request = inputs.request.map(digest_range);
    let [challenge, audience, transaction] = request;
    let expiry = expiry_bytes(equations, inputs.expiry)?;
    let request_symbols: Values = challenge?
        .into_iter()
        .chain(audience?)
        .chain(transaction?)
        .chain(expiry)
        .map(|byte| (byte, Affine::witness(byte)))
        .collect();
    let mut header: Vec<_> = DOMAIN.iter().copied().map(byte).collect();
    let [challenge, audience, transaction] = inputs.request.map(digest_range);
    for witness in challenge?
        .into_iter()
        .chain(audience?)
        .chain(transaction?)
        .chain(expiry)
    {
        header.push(Affine::witness(witness));
    }
    let ranges: Vec<_> = opcodes
        .iter()
        .filter(|opcode| {
            matches!(
                opcode,
                Opcode::BlackBoxFuncCall(BlackBoxFuncCall::RANGE { .. })
            )
        })
        .cloned()
        .collect();
    for (count, known) in (1..=BUNDLE_SLOTS).zip(&cases) {
        let values: Values = known
            .iter()
            .map(|(&witness, &value)| (witness, Affine::constant(value)))
            .collect();
        let mut expected_header = header.clone();
        expected_header.extend(count.to_be_bytes().into_iter().map(byte));
        let initial = shape_trace(opcodes, init_at, init_at, &ranges, known)?;
        let initial_evaluator = Evaluator::new(&initial);
        let first = inputs.slots.first().ok_or(invalid)?;
        for length in 1..=CLAIM_VALUE_BYTES {
            let mut symbols = request_symbols.clone();
            let mut initial_values = values.clone();
            let entry = entry(first, length, &mut symbols, &mut initial_values)?;
            initial_values.extend(symbols.clone());
            let mut expected = expected_header.clone();
            expected.extend(entry);
            if expected.len() > cut.capacity {
                return Err(invalid);
            }
            expected.resize(cut.capacity, Affine::default());
            let next = cursor_after_first(length).ok_or(invalid)?;
            if count == 1 && length == 1 {
                let mut swapped = init.to_vec();
                let second = DOMAIN.len().checked_add(1).ok_or(invalid)?;
                if swapped.get(second).is_none() {
                    return Err(ClaimAcirError(Reason::InvalidMutation));
                }
                swapped.swap(DOMAIN.len(), second);
                assert!(!initial_evaluator.initial(
                    initial_values.clone(),
                    &symbols,
                    &swapped,
                    &expected,
                    (first_cursor, Affine::constant(F::from(next))),
                ));
            }
            if !initial_evaluator.initial(
                initial_values,
                &symbols,
                init,
                &expected,
                (first_cursor, Affine::constant(F::from(next))),
            ) {
                return Err(memory_error(count, 0, length));
            }
        }
        for (index, stage) in stages.iter().enumerate() {
            let slot = index.checked_add(1).ok_or(invalid)?;
            let slot_id = u32::try_from(slot).map_err(|_| invalid)?;
            let active = slot_id < count;
            let (end, next_cursor, offset) = stages
                .get(slot)
                .map_or((cut.length_end, cut.length, cut.length_offset), |next| {
                    (next.start, next.cursor, 0)
                });
            let trace = shape_trace(opcodes, stage.start, end, &ranges, known)?;
            let stage_premises = Premises::new(&trace);
            let evaluator = Evaluator::new(&trace);
            let lengths = if active { 1..=CLAIM_VALUE_BYTES } else { 0..=0 };
            let slot_inputs = inputs.slots.get(slot).ok_or(invalid)?;
            let max_entry = ENTRY_HEADER_BYTES
                .checked_add(CLAIM_VALUE_BYTES)
                .ok_or(invalid)?;
            let max_cursor = max_entry
                .checked_mul(slot_id)
                .and_then(|prior| prior.checked_add(BUNDLE_HEADER_BYTES))
                .and_then(|limit| usize::try_from(limit).ok())
                .ok_or(invalid)?;
            for length in lengths {
                let mut symbols = Values::new();
                let mut scalar_inputs = known.clone();
                scalar_inputs.insert(slot_inputs.value_length, F::from(length));
                let scalars = stage_premises
                    .refine(scalar_inputs)
                    .ok_or_else(|| memory_error(count, slot_id, length))?;
                let mut state: Values = scalars
                    .into_iter()
                    .map(|(witness, value)| (witness, Affine::constant(value)))
                    .collect();
                let mut next = Affine::witness(stage.cursor);
                let appended = if active {
                    let delta = ENTRY_HEADER_BYTES.checked_add(length).ok_or(invalid)?;
                    next.add_scaled(&Affine::constant(F::from(delta)), F::one());
                    entry(slot_inputs, length, &mut symbols, &mut state)?
                } else {
                    Vec::new()
                };
                state.extend(symbols.clone());
                state.insert(stage.cursor, Affine::witness(stage.cursor));
                next.add_scaled(&Affine::constant(F::from(offset)), F::one());
                let transition = Transition {
                    values: state,
                    byte_symbols: &symbols,
                    buffer: cut.buffer,
                    scratch: stage.scratch,
                    original_init: (slot_id == 1).then_some(init),
                    capacity: cut.capacity,
                    cursor: stage.cursor,
                    min_cursor: usize::try_from(BUNDLE_HEADER_BYTES).map_err(|_| invalid)?,
                    max_cursor,
                    next_cursor: (next_cursor, next),
                    appended: &appended,
                };
                if count == 2 && slot_id == 1 && length == 1 {
                    let mut changed = trace.to_vec();
                    let first_name_write = changed
                        .iter_mut()
                        .find_map(|opcode| match opcode {
                            Opcode::MemoryOp { block_id, op }
                                if *block_id == cut.buffer && op.operation == MemOpKind::Write =>
                            {
                                Some(op)
                            }
                            _ => None,
                        })
                        .ok_or(ClaimAcirError(Reason::InvalidMutation))?;
                    first_name_write.value =
                        Witness(slot_inputs.name_start.checked_add(1).ok_or(invalid)?);
                    assert!(!Evaluator::new(&changed).transition(Transition {
                        values: transition.values.clone(),
                        next_cursor: transition.next_cursor.clone(),
                        ..transition
                    }));
                }
                if !evaluator.transition(transition) {
                    return Err(memory_error(count, slot_id, length));
                }
            }
        }
    }
    Ok(())
}

struct Stage {
    start: usize,
    scratch: BlockId,
    cursor: Witness,
}

type Writes<'a> = (usize, &'a [Witness], [Stage; SLOT_COUNT - 1]);

fn locate<'a>(
    opcodes: &'a [Opcode<F>],
    cut: &Cut,
    all_active: &Constants,
) -> Result<Writes<'a>, ClaimAcirError> {
    let invalid = ClaimAcirError(Reason::InvalidBundleMemoryTrace);
    let prefix = opcodes.get(..cut.last_write).ok_or(invalid)?;
    let initializers: Vec<_> = prefix
        .iter()
        .enumerate()
        .filter_map(|(position, opcode)| match opcode {
            Opcode::MemoryInit {
                block_type: BlockType::Memory,
                block_id,
                init,
            } if init.len() == cut.capacity => Some((position, *block_id, init.as_slice())),
            _ => None,
        })
        .collect();
    let [(init_at, buffer, init), scratch @ ..] = initializers.as_slice() else {
        return Err(invalid);
    };
    if *buffer != cut.buffer || scratch.len() != SLOT_COUNT - 1 {
        return Err(invalid);
    }
    let mut stages = Vec::new();
    let mut previous_write = *init_at;
    for (index, &(scratch_init, scratch_block, _)) in scratch.iter().enumerate() {
        let after = previous_write.checked_add(1).ok_or(invalid)?;
        let (base_index, address) = prefix
            .get(after..scratch_init)
            .ok_or(invalid)?
            .iter()
            .enumerate()
            .find_map(|(relative, opcode)| match opcode {
                Opcode::MemoryOp { block_id, op }
                    if *block_id == cut.buffer && op.operation == MemOpKind::Read =>
                {
                    Some((relative, op.index))
                }
                _ => None,
            })
            .ok_or(invalid)?;
        let start = after.checked_add(base_index).ok_or(invalid)?;
        let cursor = prefix
            .get(..start)
            .ok_or(invalid)?
            .iter()
            .rev()
            .find_map(|opcode| {
                let Opcode::AssertZero(expr) = facts::specialize(opcode, all_active) else {
                    return None;
                };
                let ([], [(a, left), (b, right)]) = (
                    expr.mul_terms.as_slice(),
                    expr.linear_combinations.as_slice(),
                ) else {
                    return None;
                };
                if expr.q_c.is_zero() && !a.is_zero() && *a == -*b {
                    if *left == address {
                        return Some(*right);
                    }
                    if *right == address {
                        return Some(*left);
                    }
                }
                None
            })
            .ok_or(invalid)?;
        let end = scratch
            .get(index.checked_add(1).ok_or(invalid)?)
            .map_or(cut.last_write, |next| next.0);
        let final_write = prefix
            .get(scratch_init..end)
            .ok_or(invalid)?
            .iter()
            .rposition(|opcode| {
                matches!(opcode, Opcode::MemoryOp { block_id, op }
                if *block_id == cut.buffer && op.operation == MemOpKind::Write)
            })
            .ok_or(invalid)?;
        previous_write = scratch_init.checked_add(final_write).ok_or(invalid)?;
        stages.push(Stage {
            start,
            scratch: scratch_block,
            cursor,
        });
    }
    Ok((*init_at, init, stages.try_into().map_err(|_| invalid)?))
}

fn shape_trace(
    opcodes: &[Opcode<F>],
    start: usize,
    end: usize,
    ranges: &[Opcode<F>],
    facts: &Constants,
) -> Result<Vec<Opcode<F>>, ClaimAcirError> {
    let invalid = ClaimAcirError(Reason::InvalidBundleMemoryTrace);
    let mut trace = ranges.to_vec();
    // Only arithmetic premises precede the current memory cut. Their
    // use does not assume any previous unproved memory operation.
    trace.extend(
        opcodes
            .get(..start)
            .ok_or(invalid)?
            .iter()
            .filter(|opcode| matches!(opcode, Opcode::AssertZero(_)))
            .map(|opcode| facts::specialize(opcode, facts)),
    );
    trace.extend(
        opcodes
            .get(start..end)
            .ok_or(invalid)?
            .iter()
            .map(|opcode| facts::specialize(opcode, facts)),
    );
    Ok(aliases::expand_divisions(trace))
}

fn entry(
    inputs: &ClaimMembershipInputs,
    length: u32,
    symbols: &mut Values,
    values: &mut Values,
) -> Result<Vec<Affine>, ClaimAcirError> {
    let invalid = ClaimAcirError(Reason::InvalidBundleMemoryTrace);
    let name = digest_range(inputs.name_start)?;
    let end = inputs
        .value_start
        .checked_add(CLAIM_VALUE_BYTES)
        .ok_or(invalid)?;
    let used = inputs.value_start.checked_add(length).ok_or(invalid)?;
    let mut expected = Vec::new();
    let mut extend = |witness: Witness| {
        let value = Affine::witness(witness);
        symbols.insert(witness, value.clone());
        expected.push(value);
    };
    for witness in name {
        extend(witness);
    }
    expected.extend(length.to_be_bytes().into_iter().map(byte));
    for index in inputs.value_start..used {
        let witness = Witness(index);
        let value = Affine::witness(witness);
        symbols.insert(witness, value.clone());
        expected.push(value);
    }
    values.insert(inputs.value_length, Affine::constant(F::from(length)));
    values.extend((used..end).map(|index| (Witness(index), Affine::default())));
    Ok(expected)
}

fn cursor_after_first(length: u32) -> Option<u32> {
    BUNDLE_HEADER_BYTES
        .checked_add(ENTRY_HEADER_BYTES)?
        .checked_add(length)
}

fn byte(value: u8) -> Affine {
    Affine::constant(F::from(u32::from(value)))
}

fn memory_error(count: u32, slot: u32, length: u32) -> ClaimAcirError {
    ClaimAcirError(Reason::InvalidBundleMemory {
        count,
        slot,
        length,
    })
}
