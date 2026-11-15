// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{
    circuit::{
        opcodes::{BlackBoxFuncCall, FunctionInput},
        Opcode,
    },
    native_types::{Expression, Witness},
    AcirField, FieldElement as F,
};

use super::{
    affine::{solve_single_unknown, Affine},
    bindings::{expiry_bytes, Preimage},
    digest_range,
    equations::{Equations, DIVISION_BOUND_BITS},
    prepared_authorization::{required_signature, Signer},
    prepared_binding::find_sha_digest,
    sha, ClaimAcirError, ClaimAcirErrorReason, BYTE_BITS,
};

const TAG: &[u8] = b"BINDVLD1";
const SHA_BLOCKS: usize = 3;
const PREPARED_FROM: Witness = Witness(160);
const PREPARED_UNTIL: Witness = Witness(161);
pub(super) const MAX_STATUS_LENGTH: u64 = 1_000_000;

#[derive(Clone, Copy)]
pub(crate) struct SignedStatusInputs {
    pub(crate) envelope: u32,
    pub(crate) root: u32,
    pub(crate) issuer: Signer,
    pub(crate) valid_from: Witness,
    pub(crate) valid_until: Witness,
    pub(crate) status_index: Witness,
    pub(crate) url_hash: u32,
    pub(crate) list_id: u32,
    pub(crate) purpose: Witness,
    pub(crate) scope: StatusScope,
}

#[derive(Clone, Copy)]
pub(crate) enum StatusScope {
    SignedValidity,
    CurrentState {
        length: Witness,
    },
    IssuerStatus {
        length: Witness,
        now: Witness,
        expires: Witness,
    },
}

struct StatusWindow {
    start: Witness,
    end: Witness,
    strict_order: bool,
    strict_end: bool,
}

impl StatusScope {
    fn window(self) -> StatusWindow {
        match self {
            Self::IssuerStatus { now, expires, .. } => StatusWindow {
                start: now,
                end: expires,
                strict_order: false,
                strict_end: true,
            },
            Self::SignedValidity | Self::CurrentState { .. } => StatusWindow {
                start: PREPARED_FROM,
                end: PREPARED_UNTIL,
                strict_order: true,
                strict_end: false,
            },
        }
    }

    fn list_length(self) -> Option<Witness> {
        match self {
            Self::SignedValidity => None,
            Self::CurrentState { length } | Self::IssuerStatus { length, .. } => Some(length),
        }
    }
}

pub(crate) fn prove(
    opcodes: &[Opcode<F>],
    inputs: SignedStatusInputs,
) -> Result<(), ClaimAcirError> {
    if F::modulus().bits() <= DIVISION_BOUND_BITS {
        return Err(ClaimAcirError(ClaimAcirErrorReason::UnsupportedField));
    }
    let equations = Equations::new(opcodes);
    let (_, _, expected_digest) = required_signature(opcodes, &equations, inputs.issuer)
        .map_err(|_| ClaimAcirError(ClaimAcirErrorReason::InvalidSignedStatusSignature))?;
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidSignedStatusBinding);
    let stage =
        find_sha_digest(opcodes, &equations, &expected_digest, SHA_BLOCKS).map_err(|_| invalid)?;
    let before = opcodes.get(..stage.end).ok_or(invalid)?;
    let envelope = digest_range(inputs.envelope)?;
    let root = digest_range(inputs.root)?;
    if envelope
        .iter()
        .chain(&root)
        .any(|byte| !equations.fits(*byte, BYTE_BITS))
    {
        return Err(invalid);
    }
    let from = expiry_bytes(&equations, inputs.valid_from)?;
    let until = expiry_bytes(&equations, inputs.valid_until)?;
    let url = digest_range(inputs.url_hash)?;
    let list = digest_range(inputs.list_id)?;
    let index = expiry_bytes(&equations, inputs.status_index)?;
    let purpose = [inputs.purpose];
    let expected = Preimage::new(
        TAG,
        [
            &envelope[..],
            &root,
            &from,
            &until,
            &url,
            &list,
            &index,
            &purpose,
        ],
    );
    let mut values = equations.constants.clone();
    values.extend(expected.symbols.clone());
    if !sha::verify_hash(before, &stage, values, &expected.symbols, &expected.bytes) {
        return Err(invalid);
    }
    prove_intervals(opcodes, &equations, inputs)?;
    prove_status_index(opcodes, &equations, inputs)?;
    Ok(())
}

fn prove_intervals(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    inputs: SignedStatusInputs,
) -> Result<(), ClaimAcirError> {
    let window = inputs.scope.window();
    for (lower, upper, strict, missing) in [
        (
            inputs.valid_from,
            inputs.valid_until,
            true,
            ClaimAcirErrorReason::MissingIssuerIntervalOrder,
        ),
        (
            window.start,
            window.end,
            window.strict_order,
            ClaimAcirErrorReason::MissingStatusWindowOrder,
        ),
        (
            inputs.valid_from,
            window.start,
            false,
            ClaimAcirErrorReason::MissingStatusStartContainment,
        ),
        (
            window.end,
            inputs.valid_until,
            window.strict_end,
            ClaimAcirErrorReason::MissingStatusEndContainment,
        ),
    ] {
        comparison_constraint(
            opcodes,
            equations,
            Operand::Witness(lower),
            Operand::Witness(upper),
            strict,
        )
        .ok_or(ClaimAcirError(missing))?;
    }
    Ok(())
}

fn prove_status_index(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    inputs: SignedStatusInputs,
) -> Result<(), ClaimAcirError> {
    let list_bound = match inputs.scope.list_length() {
        None => Operand::Literal(MAX_STATUS_LENGTH),
        Some(length) => {
            let bounded = comparison_constraint(
                opcodes,
                equations,
                Operand::Witness(length),
                Operand::Literal(MAX_STATUS_LENGTH),
                false,
            )
            .is_some();
            let positive = nonzero(opcodes, equations, length)
                || comparison_constraint(
                    opcodes,
                    equations,
                    Operand::Literal(0),
                    Operand::Witness(length),
                    true,
                )
                .is_some();
            if !bounded || !positive {
                return Err(ClaimAcirError(
                    ClaimAcirErrorReason::MissingSignedStatusListBounds,
                ));
            }
            Operand::Witness(length)
        }
    };
    comparison_constraint(
        opcodes,
        equations,
        Operand::Witness(inputs.status_index),
        list_bound,
        true,
    )
    .ok_or(ClaimAcirError(
        ClaimAcirErrorReason::MissingSignedStatusIndexBound,
    ))?;
    Ok(())
}

fn nonzero(opcodes: &[Opcode<F>], equations: &Equations<'_>, input: Witness) -> bool {
    if !equations.fits(input, u64::BITS) {
        return false;
    }
    opcodes.iter().any(|opcode| {
        let Opcode::AssertZero(expression) = opcode else {
            return false;
        };
        let [(coefficient, left, right)] = expression.mul_terms.as_slice() else {
            return false;
        };
        if coefficient.is_zero() || (*left != input && *right != input) {
            return false;
        }
        // A product containing the input equals a nonzero constant after
        // substituting values fixed by other equations.
        expression
            .linear_combinations
            .iter()
            .try_fold(expression.q_c, |constant, (coefficient, witness)| {
                Some(constant + *coefficient * equations.constants.get(witness)?.scalar()?)
            })
            .is_some_and(|constant| !constant.is_zero())
    })
}

#[derive(Clone, Copy)]
pub(super) enum Operand {
    Witness(Witness),
    Literal(u64),
}

pub(super) fn comparison_constraint(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    lower: Operand,
    upper: Operand,
    strict: bool,
) -> Option<usize> {
    unsigned_comparison(opcodes, equations, u64::BITS, lower, upper, strict)
}

pub(super) fn unsigned_comparison(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    bits: u32,
    lower: Operand,
    upper: Operand,
    strict: bool,
) -> Option<usize> {
    let radix = 1_u128.checked_shl(bits)?;
    if F::modulus().bits() <= u64::from(bits.checked_add(2)?) {
        return None;
    }
    let mut values = equations.constants.clone();
    let mut operand_value = |operand| match operand {
        Operand::Witness(witness) if equations.fits(witness, bits) => {
            let value = Affine::witness(witness);
            values.insert(witness, value.clone());
            Some(value)
        }
        Operand::Witness(_) => None,
        Operand::Literal(value) if u128::from(value) < radix => {
            Some(Affine::constant(F::from(value)))
        }
        Operand::Literal(_) => None,
    };
    let lower_value = operand_value(lower)?;
    let upper_value = operand_value(upper)?;

    // For ordinary unsigned values, order follows from a nonnegative
    // (upper - lower - strict) or from a (lower - upper + radix - 1 + strict)
    // that fits in the same width. The field modulus exceeds the magnitude of the
    // resulting integer equality.
    let gap = u128::from(strict);
    let mut nonnegative = Affine::constant(-F::from(gap));
    nonnegative.add_scaled(&upper_value, F::one());
    nonnegative.add_scaled(&lower_value, -F::one());
    let mut bounded_below_radix =
        Affine::constant(F::from(radix.checked_sub(1)?.checked_add(gap)?));
    bounded_below_radix.add_scaled(&lower_value, F::one());
    bounded_below_radix.add_scaled(&upper_value, -F::one());
    opcodes.iter().position(|opcode| {
        let Opcode::AssertZero(expression) = opcode else {
            return false;
        };
        expression.mul_terms.is_empty()
            && solve_single_unknown(expression, &values).is_some_and(|(remainder, value)| {
                equations.fits(remainder, bits)
                    && (value == nonnegative || value == bounded_below_radix)
            })
    })
}

pub(crate) fn check_mutations(
    opcodes: &[Opcode<F>],
    inputs: SignedStatusInputs,
) -> Result<(), ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidMutation);
    let (position, _, _) = required_signature(opcodes, &Equations::new(opcodes), inputs.issuer)?;
    let mut wrong_issuer = opcodes.to_vec();
    let Some(Opcode::BlackBoxFuncCall(BlackBoxFuncCall::EcdsaSecp256r1 { public_key_x, .. })) =
        wrong_issuer.get_mut(position)
    else {
        return Err(invalid);
    };
    let wrong_key = match inputs.scope {
        StatusScope::IssuerStatus { .. } => inputs.list_id,
        _ => 64,
    };
    *public_key_x.first_mut().ok_or(invalid)? = FunctionInput::Witness(Witness(wrong_key));
    assert_eq!(
        prove(&wrong_issuer, inputs),
        Err(ClaimAcirError(
            ClaimAcirErrorReason::InvalidSignedStatusSignature
        )),
    );

    // Exchange the list ID and URL in the candidate statement while
    // inspecting the same constraints. Both are public 32-byte arguments.
    let swapped = SignedStatusInputs {
        list_id: inputs.url_hash,
        url_hash: inputs.list_id,
        ..inputs
    };
    assert_eq!(
        prove(opcodes, swapped),
        Err(ClaimAcirError(
            ClaimAcirErrorReason::InvalidSignedStatusBinding
        ))
    );

    let containment = comparison_constraint(
        opcodes,
        &Equations::new(opcodes),
        Operand::Witness(inputs.valid_from),
        Operand::Witness(inputs.scope.window().start),
        false,
    )
    .ok_or(invalid)?;
    let mut wrong_window = opcodes.to_vec();
    *wrong_window.get_mut(containment).ok_or(invalid)? = Opcode::AssertZero(Expression::zero());
    assert_eq!(
        prove(&wrong_window, inputs),
        Err(ClaimAcirError(
            ClaimAcirErrorReason::MissingStatusStartContainment
        )),
    );
    let upper = inputs
        .scope
        .list_length()
        .map_or(Operand::Literal(MAX_STATUS_LENGTH), Operand::Witness);
    let index_bound = comparison_constraint(
        opcodes,
        &Equations::new(opcodes),
        Operand::Witness(inputs.status_index),
        upper,
        true,
    )
    .ok_or(invalid)?;
    let mut unbounded_index = opcodes.to_vec();
    *unbounded_index.get_mut(index_bound).ok_or(invalid)? = Opcode::AssertZero(Expression::zero());
    assert_eq!(
        prove(&unbounded_index, inputs),
        Err(ClaimAcirError(
            ClaimAcirErrorReason::MissingSignedStatusIndexBound
        )),
    );
    Ok(())
}
