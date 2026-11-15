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
use crate::merkle::{affine::reduce, sha};

const REVOCATION: u8 = 1;
const SUSPENSION: u8 = 2;

pub(crate) fn check(opcodes: &[Opcode<F>], purpose: Witness) -> Result<(), ClaimAcirError> {
    let checked = prove(opcodes, purpose)?;
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidMutation);
    let mut changed = opcodes.to_vec();
    *changed.get_mut(checked).ok_or(invalid)? = Opcode::AssertZero(Expression::zero());
    assert_eq!(
        prove(&changed, purpose),
        Err(ClaimAcirError(
            ClaimAcirErrorReason::MissingStatusPurposeCheck { value: 0 }
        ))
    );
    Ok(())
}

fn prove(opcodes: &[Opcode<F>], purpose: Witness) -> Result<usize, ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::MissingStatusPurposeCheck { value: 0 });
    let end = sha::compression_positions(opcodes).next().ok_or(invalid)?;
    let prefix = opcodes.get(..end).ok_or(invalid)?;
    let equations = Equations::new(opcodes);
    if !equations.fits(purpose, u8::BITS) {
        return Err(ClaimAcirError(ClaimAcirErrorReason::MissingByteRange));
    }
    let start = prefix
        .iter()
        .position(|opcode| {
            matches!(opcode, Opcode::AssertZero(expr)
            if expr.mul_terms.iter().any(|(_, x, y)| *x == purpose || *y == purpose))
        })
        .ok_or(invalid)?;
    let segment = opcodes.get(start..end).ok_or(invalid)?;
    let program = Program::new(segment);
    let symbols = Values::new();
    let mut zero_check = None;
    for value in (0..=u8::MAX).filter(|value| !matches!(*value, REVOCATION | SUSPENSION)) {
        let mut values = equations.constants.clone();
        values.insert(purpose, Affine::constant(F::from(u32::from(value))));
        let mut inference = Inference::new(&program, values, &symbols);
        // With a fixed byte, the inverse equations fix the equality
        // indicators. A nonzero residual proves that value impossible.
        let mut rejection = None;
        for (position, opcode) in segment.iter().enumerate() {
            if let Opcode::AssertZero(expr) = opcode {
                if reduce(expr, &inference.values).is_some_and(|(known, unknowns)| {
                    unknowns.is_empty() && known.scalar().is_some_and(|scalar| !scalar.is_zero())
                }) {
                    rejection = Some(position);
                    break;
                }
            }
            if !inference.visit(opcode) {
                break;
            }
        }
        let rejection = rejection.ok_or(ClaimAcirError(
            ClaimAcirErrorReason::MissingStatusPurposeCheck { value },
        ))?;
        if value == 0 {
            zero_check = start.checked_add(rejection);
        }
    }
    zero_check.ok_or(invalid)
}
