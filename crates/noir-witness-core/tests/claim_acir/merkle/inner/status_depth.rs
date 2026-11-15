// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{
    circuit::Opcode,
    native_types::{Expression, Witness},
    AcirField, FieldElement as F,
};

use super::{
    inference::{Inference, Program},
    Affine, ClaimAcirError, ClaimAcirErrorReason, Equations, Values,
};
use crate::merkle::{
    affine::solve_single_unknown, equations::DIVISION_BOUND_BITS,
    prepared_status::MAX_STATUS_LENGTH,
};

const CHUNK_BITS: u64 = 256;
const CHUNK_RADIX_BITS: u32 = 8;
const MAX_CHUNKS: u64 = MAX_STATUS_LENGTH.div_ceil(CHUNK_BITS);

pub(crate) fn prove(
    opcodes: &[Opcode<F>],
    length: Witness,
    path_length: Witness,
) -> Result<usize, ClaimAcirError> {
    if F::modulus().bits() <= DIVISION_BOUND_BITS {
        return Err(ClaimAcirError(ClaimAcirErrorReason::UnsupportedField));
    }
    let equations = Equations::new(opcodes);
    let invalid = ClaimAcirError(ClaimAcirErrorReason::MissingPreparedStatusChunkCount);
    let length_value = Affine::witness(length);
    let mut numerator = Affine::constant(F::from(CHUNK_BITS - 1));
    numerator.add_scaled(&length_value, F::one());
    let values = Values::from([(length, length_value)]);
    let (start, chunks) = opcodes
        .iter()
        .enumerate()
        .find_map(|(position, opcode)| {
            let Opcode::AssertZero(expression) = opcode else {
                return None;
            };
            if !expression.mul_terms.is_empty() {
                return None;
            }
            let (sum, value) = solve_single_unknown(expression, &values)?;
            if value != numerator {
                return None;
            }
            let division = equations.divisions(sum, CHUNK_RADIX_BITS).next()?;
            Some((position, division.quotient))
        })
        .ok_or(invalid)?;
    // The preceding status contract bounds the length to 1..=1,000,000.
    // The constrained numerator is therefore an unsigned integer far below
    // the modulus. Its bounded radix division gives ceil(length / 256).
    let binding = opcodes
        .iter()
        .enumerate()
        .skip(start)
        .find_map(|(position, opcode)| match opcode {
            Opcode::AssertZero(expression)
                if expression
                    .linear_combinations
                    .iter()
                    .any(|(coefficient, witness)| {
                        *witness == path_length && !coefficient.is_zero()
                    }) =>
            {
                Some(position)
            }
            _ => None,
        })
        .ok_or(ClaimAcirError(
            ClaimAcirErrorReason::MissingPreparedStatusPathDepth { chunks: 1 },
        ))?;
    let segment = opcodes.get(start..=binding).ok_or(invalid)?;
    let program = Program::new(segment);
    let byte_symbols = Values::new();
    for count in 1..=MAX_CHUNKS {
        let mut values = equations.constants.clone();
        values.insert(chunks, Affine::constant(F::from(count)));
        let mut inference = Inference::new(&program, values, &byte_symbols);
        let complete = segment.iter().all(|opcode| inference.visit(opcode));
        let expected = F::from(count.next_power_of_two().trailing_zeros());
        if !complete
            || inference.values.get(&path_length).and_then(Affine::scalar) != Some(expected)
        {
            return Err(ClaimAcirError(
                ClaimAcirErrorReason::MissingPreparedStatusPathDepth { chunks: count },
            ));
        }
    }
    Ok(binding)
}

pub(crate) fn check_mutation(
    opcodes: &[Opcode<F>],
    length: Witness,
    path_length: Witness,
    binding: usize,
) -> Result<(), ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidMutation);
    let mut changed = opcodes.to_vec();
    *changed.get_mut(binding).ok_or(invalid)? = Opcode::AssertZero(Expression::zero());
    assert!(matches!(
        prove(&changed, length, path_length),
        Err(ClaimAcirError(
            ClaimAcirErrorReason::MissingPreparedStatusPathDepth { .. }
        ))
    ));
    Ok(())
}
