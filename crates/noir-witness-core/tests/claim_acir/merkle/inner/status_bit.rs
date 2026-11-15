// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{
    circuit::{
        opcodes::{BlockType, MemOpKind},
        Opcode,
    },
    native_types::{Expression, Witness},
    AcirField, FieldElement as F,
};

use super::{
    inference::{Inference, Program},
    Affine, ClaimAcirError, ClaimAcirErrorReason, Equations, Values,
};
use crate::merkle::{
    affine::{reduce, solve_linear, solve_single_unknown},
    digest_range,
    equations::DIVISION_BOUND_BITS,
    sha,
};

const CHUNK_INDEX_BITS: u32 = 8;
const SHIFT_BITS: u32 = 3;
const BYTE_BITS: u32 = 8;

struct SelectedByte {
    opcode: usize,
    value: Witness,
    shift: Witness,
}

pub(crate) fn prove(
    opcodes: &[Opcode<F>],
    status_index: Witness,
    chunk_start: u32,
) -> Result<(), ClaimAcirError> {
    prove_selection(opcodes, status_index, chunk_start).map(|_| ())
}

fn prove_selection(
    opcodes: &[Opcode<F>],
    status_index: Witness,
    chunk_start: u32,
) -> Result<usize, ClaimAcirError> {
    if F::modulus().bits() <= DIVISION_BOUND_BITS {
        return Err(ClaimAcirError(ClaimAcirErrorReason::UnsupportedField));
    }
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidPreparedStatusChunkRead);
    let equations = Equations::new(opcodes);
    let selected = locate_selected_byte(opcodes, &equations, status_index, chunk_start)?;
    let end = sha::compression_positions(opcodes)
        .find(|position| *position > selected.opcode)
        .ok_or(invalid)?;
    let start = selected.opcode.checked_add(1).ok_or(invalid)?;
    let selection = opcodes.get(start..end).ok_or(invalid)?;
    let bits = shift_bits(selection, &equations, selected.shift).ok_or(invalid)?;
    let program = Program::new(selection);
    let symbols = Values::new();
    let byte_value = Affine::witness(selected.value);
    let mut first_parity_check = None;
    for shift in 0..BYTE_BITS {
        let mut values = equations.constants.clone();
        values.insert(selected.shift, Affine::constant(F::from(shift)));
        values.insert(selected.value, byte_value.clone());
        // The proved binary decomposition fixes these three controls.
        for (position, bit) in (0..SHIFT_BITS).zip(bits) {
            values.insert(bit, Affine::constant(F::from((shift >> position) & 1)));
        }
        let mut inference = Inference::new(&program, values, &symbols);
        let divisor = 1_u32 << shift;
        let mut proved = None;
        for opcode in selection {
            if let Opcode::AssertZero(expression) = opcode {
                let parity_check = right_shift_quotient(
                    expression,
                    &inference.values,
                    &equations,
                    &byte_value,
                    divisor,
                )
                .and_then(|quotient| even_constraint(selection, &equations, quotient));
                if parity_check.is_some() {
                    proved = parity_check;
                    break;
                }
            }
            if !inference.visit(opcode) {
                return Err(invalid);
            }
        }
        let proved = proved.ok_or(ClaimAcirError(
            ClaimAcirErrorReason::MissingPreparedStatusBitCheck { shift },
        ))?;
        if first_parity_check.is_none() {
            first_parity_check = Some(start.checked_add(proved).ok_or(invalid)?);
        }
    }
    first_parity_check.ok_or(invalid)
}

pub(crate) fn check_mutation(
    opcodes: &[Opcode<F>],
    status_index: Witness,
    chunk_start: u32,
) -> Result<(), ClaimAcirError> {
    let parity = prove_selection(opcodes, status_index, chunk_start)?;
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidMutation);
    let mut changed = opcodes.to_vec();
    *changed.get_mut(parity).ok_or(invalid)? = Opcode::AssertZero(Expression::zero());
    assert_eq!(
        prove(&changed, status_index, chunk_start),
        Err(ClaimAcirError(
            ClaimAcirErrorReason::MissingPreparedStatusBitCheck { shift: 0 }
        )),
    );
    Ok(())
}

fn shift_bits(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    shift: Witness,
) -> Option<[Witness; 3]> {
    opcodes.iter().find_map(|opcode| {
        let Opcode::AssertZero(expression) = opcode else {
            return None;
        };
        if !expression.mul_terms.is_empty()
            || !expression.q_c.is_zero()
            || expression.linear_combinations.len() != 4
        {
            return None;
        }
        let (scale, _) = expression
            .linear_combinations
            .iter()
            .find(|(coefficient, witness)| *witness == shift && !coefficient.is_zero())?;
        let mut bits = [None; 3];
        for (coefficient, witness) in &expression.linear_combinations {
            if *witness == shift {
                continue;
            }
            let position = [1_u32, 2, 4]
                .into_iter()
                .position(|weight| *coefficient == -*scale * F::from(weight))?;
            if !equations.fits(*witness, 1) || bits[position].replace(*witness).is_some() {
                return None;
            }
        }
        let [low, mid, high] = bits;
        Some([low?, mid?, high?])
    })
}

fn right_shift_quotient(
    expression: &Expression<F>,
    values: &Values,
    equations: &Equations<'_>,
    byte: &Affine,
    divisor: u32,
) -> Option<Witness> {
    let (known, unknowns) = reduce(expression, values)?;
    let [left, right] = *unknowns.as_slice() else {
        return None;
    };
    // The specialized equation must be byte = divisor * q + r. Both
    // outputs are bytes. The additional range equation places r below
    // the divisor, making this the unique integer quotient.
    for ((quotient, quotient_weight), (remainder, remainder_weight)) in
        [(left, right), (right, left)]
    {
        if quotient_weight != remainder_weight * F::from(divisor)
            || solve_linear(remainder_weight, &known) != *byte
            || !equations.fits(quotient, BYTE_BITS)
            || !equations.fits(remainder, BYTE_BITS)
        {
            continue;
        }
        let remainder_value = Affine::witness(remainder);
        let mut bound_values = values.clone();
        bound_values.insert(remainder, remainder_value.clone());
        let mut bound = Affine::constant(F::from(divisor - 1));
        bound.add_scaled(&remainder_value, -F::one());
        if equations.assertions.iter().any(|candidate| {
            candidate.mul_terms.is_empty()
                && solve_single_unknown(candidate, &bound_values).is_some_and(
                    |(difference, result)| equations.fits(difference, BYTE_BITS) && result == bound,
                )
        }) {
            return Some(quotient);
        }
    }
    None
}

fn even_constraint(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    quotient: Witness,
) -> Option<usize> {
    let quotient_value = Affine::witness(quotient);
    let mut values = equations.constants.clone();
    values.insert(quotient, quotient_value.clone());
    let mut half = Affine::default();
    half.add_scaled(&quotient_value, F::one() / F::from(2_u32));
    opcodes.iter().position(|opcode| {
        let Opcode::AssertZero(expression) = opcode else {
            return false;
        };
        expression.mul_terms.is_empty()
            && solve_single_unknown(expression, &values).is_some_and(|(upper_bits, result)| {
                equations.fits(upper_bits, BYTE_BITS - 1) && result == half
            })
    })
}

fn locate_selected_byte(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    status_index: Witness,
    chunk_start: u32,
) -> Result<SelectedByte, ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidPreparedStatusChunkRead);
    let chunk = digest_range(chunk_start)?;
    if !equations.fits(status_index, u64::BITS)
        || !chunk.iter().all(|byte| equations.fits(*byte, BYTE_BITS))
    {
        return Err(ClaimAcirError(
            ClaimAcirErrorReason::MissingPreparedStatusChunkRange,
        ));
    }
    let (init_opcode, block) = opcodes
        .iter()
        .enumerate()
        .find_map(|(position, opcode)| match opcode {
            Opcode::MemoryInit {
                block_id,
                init,
                block_type: BlockType::Memory,
            } if init.as_slice() == chunk => Some((position, *block_id)),
            _ => None,
        })
        .ok_or(ClaimAcirError(
            ClaimAcirErrorReason::MissingPreparedStatusChunkMemory,
        ))?;
    let mut accesses = opcodes
        .iter()
        .enumerate()
        .filter_map(|(position, opcode)| match opcode {
            Opcode::MemoryOp { block_id, op } if *block_id == block => Some((position, op)),
            _ => None,
        });
    let (opcode, read) = accesses.next().ok_or(invalid)?;
    if init_opcode >= opcode
        || read.operation != MemOpKind::Read
        || accesses.next().is_some()
        || opcodes.iter().filter(|opcode| matches!(opcode, Opcode::MemoryInit { block_id, .. } if *block_id == block)).count() != 1
    {
        return Err(invalid);
    }
    let division = equations
        .divisions(status_index, CHUNK_INDEX_BITS)
        .filter(|part| memory_index_matches(opcodes, equations, part.remainder, read.index))
        .flat_map(|chunk_index| equations.divisions(chunk_index.remainder, SHIFT_BITS))
        .next()
        .ok_or(ClaimAcirError(
            ClaimAcirErrorReason::MissingPreparedStatusChunkIndex,
        ))?;
    Ok(SelectedByte {
        opcode,
        value: read.value,
        shift: division.remainder,
    })
}

fn memory_index_matches(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    offset: Witness,
    address: Witness,
) -> bool {
    // The memory read bounds its address to this 32-entry table. A separate
    // ACIR range check bounds the remainder. The unique quotient therefore
    // selects the byte that contains the authenticated index's bit.
    let offset_value = Affine::witness(offset);
    let address_value = Affine::witness(address);
    let values = Values::from([
        (offset, offset_value.clone()),
        (address, address_value.clone()),
    ]);
    let mut expected = offset_value;
    expected.add_scaled(&address_value, -F::from(BYTE_BITS));
    opcodes.iter().any(|opcode| {
        let Opcode::AssertZero(expression) = opcode else {
            return false;
        };
        expression.mul_terms.is_empty()
            && solve_single_unknown(expression, &values).is_some_and(|(remainder, result)| {
                equations.fits(remainder, SHIFT_BITS) && result == expected
            })
    })
}
