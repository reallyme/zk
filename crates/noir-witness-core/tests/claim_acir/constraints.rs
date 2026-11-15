// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::{BTreeMap, HashSet};

use acir::{
    circuit::{
        opcodes::{BlackBoxFuncCall, FunctionInput},
        Opcode,
    },
    native_types::{Expression, Witness},
    AcirField, FieldElement,
};

use super::{
    error::{ClaimAcirError, ClaimAcirErrorReason},
    layout::{
        ClaimMembershipInputs, BUNDLE_SLOTS, BYTE_BITS, CLAIM_TREE_DEPTH, CLAIM_TREE_LEAVES,
        CLAIM_VALUE_BYTES, INTEGER_BITS,
    },
};

const U32_RADIX: u128 = 1_u128 << INTEGER_BITS;
const BOOLEAN_BITS: u32 = 1;
const LINEAR_DIFFERENCE_BITS: u32 = 34;

pub(super) fn prove_shape(
    opcodes: &[Opcode<FieldElement>],
    inputs: &ClaimMembershipInputs,
) -> Result<(), ClaimAcirError> {
    prove_shapes_with_consequences(opcodes, &[], std::slice::from_ref(inputs))
}

pub(super) fn prove_shapes_with_consequences(
    opcodes: &[Opcode<FieldElement>],
    consequences: &[Opcode<FieldElement>],
    inputs: &[ClaimMembershipInputs],
) -> Result<(), ClaimAcirError> {
    // After range and constant substitution, moving all terms of a selected
    // comparison to one side gives a signed integer of magnitude below 2^34.
    // A modulus at least that large makes zero the only possible multiple.
    if FieldElement::modulus().bits() <= u64::from(LINEAR_DIFFERENCE_BITS) {
        return Err(ClaimAcirError(ClaimAcirErrorReason::UnsupportedField));
    }
    let constraints = Constraints::collect(opcodes.iter().chain(consequences));
    inputs
        .iter()
        .try_for_each(|slot| prove_slot(&constraints, slot))
}

fn prove_slot(
    constraints: &Constraints<'_>,
    inputs: &ClaimMembershipInputs,
) -> Result<(), ClaimAcirError> {
    let length = inputs.value_length;
    require(
        constraints.has_range(length, INTEGER_BITS),
        ClaimAcirErrorReason::MissingLengthRange,
    )?;
    require(
        constraints.is_nonzero(length),
        ClaimAcirErrorReason::MissingNonzeroLength,
    )?;

    // r = 64 - len with a 32-bit r implies len <= 64.
    require(
        constraints.has_bounded_comparison(
            length,
            InputSign::Negative,
            U32_RADIX + u128::from(CLAIM_VALUE_BYTES),
            1,
        ),
        ClaimAcirErrorReason::MissingMaximumLength,
    )?;
    require(
        constraints.is_constant(inputs.path_length, FieldElement::from(CLAIM_TREE_DEPTH)),
        ClaimAcirErrorReason::MissingPathDepth,
    )?;
    require(
        constraints.has_range(inputs.index, INTEGER_BITS),
        ClaimAcirErrorReason::MissingIndexRange,
    )?;

    // r = index + 2^32 - 64 with a 32-bit r implies index < 64.
    require(
        constraints.has_bounded_comparison(
            inputs.index,
            InputSign::Positive,
            U32_RADIX - u128::from(CLAIM_TREE_LEAVES),
            0,
        ),
        ClaimAcirErrorReason::MissingIndexBound,
    )?;

    for position in 0..CLAIM_VALUE_BYTES {
        let byte = Witness(
            inputs
                .value_start
                .checked_add(position)
                .ok_or(ClaimAcirError(ClaimAcirErrorReason::InvalidAbi))?,
        );
        require(
            constraints.has_range(byte, BYTE_BITS),
            ClaimAcirErrorReason::MissingByteRange,
        )?;
        // len >= 1 already excludes the only case where byte zero is padding.
        if position == 0 {
            continue;
        }
        // r = 2^32 + position - len - 2^32 * flag. With len and r
        // bounded to 32 bits and flag Boolean, position >= len forces
        // flag = 1. The field equation byte * flag = 0 then forces byte = 0.
        let has_padding = constraints
            .quotients(
                length,
                InputSign::Negative,
                U32_RADIX + u128::from(position),
            )
            .any(|flag| {
                constraints.has_range(flag, BOOLEAN_BITS)
                    && constraints.product_equals(byte, flag, FieldElement::zero())
            });
        require(
            has_padding,
            ClaimAcirErrorReason::MissingPadding { position },
        )?;
    }
    Ok(())
}

pub(super) fn bundle_selectors(
    opcodes: &[Opcode<FieldElement>],
    count: Witness,
) -> Result<BundleSelectors, ClaimAcirError> {
    if FieldElement::modulus().bits() <= u64::from(LINEAR_DIFFERENCE_BITS) {
        return Err(ClaimAcirError(ClaimAcirErrorReason::UnsupportedField));
    }
    let constraints = Constraints::collect(opcodes);
    require(
        constraints.has_range(count, INTEGER_BITS) && constraints.is_nonzero(count),
        ClaimAcirErrorReason::InvalidBundleCount,
    )?;
    let upper_bound = constraints
        .quotients(
            count,
            InputSign::Negative,
            U32_RADIX + u128::from(BUNDLE_SLOTS),
        )
        .find(|&quotient| constraints.is_constant(quotient, FieldElement::one()))
        .ok_or(ClaimAcirError(ClaimAcirErrorReason::InvalidBundleCount))?;
    let mut selectors = Vec::new();
    for slot in 1..BUNDLE_SLOTS {
        let start = selectors.len();
        // With bounded count and remainder, the quotient of
        // 2^32 + slot - count is one exactly when the slot is inactive.
        selectors.extend(
            constraints
                .quotients(count, InputSign::Negative, U32_RADIX + u128::from(slot))
                .filter(|witness| constraints.has_range(*witness, BOOLEAN_BITS))
                .map(|witness| (witness, slot)),
        );
        require(
            selectors.len() > start,
            ClaimAcirErrorReason::MissingBundleSlotSelector { slot },
        )?;
    }
    Ok(BundleSelectors {
        upper_bound,
        inactive: selectors,
    })
}

pub(super) struct BundleSelectors {
    pub(super) upper_bound: Witness,
    pub(super) inactive: Vec<(Witness, u32)>,
}
fn require(condition: bool, reason: ClaimAcirErrorReason) -> Result<(), ClaimAcirError> {
    if condition {
        Ok(())
    } else {
        Err(ClaimAcirError(reason))
    }
}

#[derive(Clone, Copy)]
enum InputSign {
    Positive,
    Negative,
}

#[derive(Default)]
struct Constraints<'a> {
    ranges: BTreeMap<Witness, u32>,
    constants: BTreeMap<Witness, HashSet<FieldElement>>,
    linear: Vec<&'a Expression<FieldElement>>,
    products: BTreeMap<(Witness, Witness), HashSet<FieldElement>>,
}

impl<'a> Constraints<'a> {
    fn collect(opcodes: impl IntoIterator<Item = &'a Opcode<FieldElement>>) -> Self {
        let mut constraints = Self::default();
        for opcode in opcodes {
            match opcode {
                Opcode::BlackBoxFuncCall(BlackBoxFuncCall::RANGE {
                    input: FunctionInput::Witness(witness),
                    num_bits,
                }) => {
                    let bound = constraints.ranges.entry(*witness).or_insert(*num_bits);
                    *bound = (*bound).min(*num_bits);
                }
                Opcode::AssertZero(expression) => constraints.record_equality(expression),
                // Every satisfying assignment also satisfies this subset.
                // Hints and all unrelated opcodes contribute no premises.
                _ => {}
            }
        }
        constraints
    }

    fn record_equality(&mut self, expression: &'a Expression<FieldElement>) {
        match (
            expression.mul_terms.as_slice(),
            expression.linear_combinations.as_slice(),
        ) {
            ([], [(coefficient, witness)]) if !coefficient.is_zero() => {
                let value = solve_term(expression.q_c, *coefficient);
                self.constants.entry(*witness).or_default().insert(value);
            }
            ([], [_, _, _]) => self.linear.push(expression),
            ([(coefficient, left, right)], []) if !coefficient.is_zero() => {
                let value = solve_term(expression.q_c, *coefficient);
                self.products
                    .entry(ordered_pair(*left, *right))
                    .or_default()
                    .insert(value);
            }
            _ => {}
        }
    }

    fn has_range(&self, witness: Witness, bits: u32) -> bool {
        self.ranges
            .get(&witness)
            .is_some_and(|actual| *actual <= bits)
    }

    fn is_constant(&self, witness: Witness, value: FieldElement) -> bool {
        self.constants
            .get(&witness)
            .is_some_and(|values| values.contains(&value))
    }

    fn product_equals(&self, left: Witness, right: Witness, value: FieldElement) -> bool {
        self.products
            .get(&ordered_pair(left, right))
            .is_some_and(|values| values.contains(&value))
    }

    fn is_nonzero(&self, witness: Witness) -> bool {
        self.products.iter().any(|((left, right), values)| {
            (*left == witness || *right == witness) && values.iter().any(|value| !value.is_zero())
        })
    }

    fn has_bounded_comparison(
        &self,
        input: Witness,
        input_sign: InputSign,
        constant: u128,
        quotient: u32,
    ) -> bool {
        self.quotients(input, input_sign, constant)
            .any(|witness| self.is_constant(witness, FieldElement::from(quotient)))
    }

    // Check the entire polynomial up to nonzero scaling. A matching term
    // alone is insufficient because extra terms can absorb a failed bound.
    fn quotients(
        &self,
        input: Witness,
        input_sign: InputSign,
        constant: u128,
    ) -> impl Iterator<Item = Witness> + '_ {
        let expected_constant = FieldElement::from(constant);
        self.linear.iter().filter_map(move |expression| {
            let (coefficient, _) = expression
                .linear_combinations
                .iter()
                .find(|(_, witness)| *witness == input)?;
            if coefficient.is_zero() {
                return None;
            }
            let scale = match input_sign {
                InputSign::Positive => *coefficient,
                InputSign::Negative => -*coefficient,
            };
            if expression.q_c != expected_constant * scale {
                return None;
            }

            let quotient = term_witness(expression, -FieldElement::from(U32_RADIX) * scale)?;
            // In a descending comparison the input and remainder have
            // equal coefficients. Identify the remainder among other terms.
            let remainder = expression
                .linear_combinations
                .iter()
                .find_map(|(term, witness)| {
                    (*witness != input && *term == -scale).then_some(*witness)
                })?;
            if input == quotient
                || input == remainder
                || quotient == remainder
                || !self.has_range(remainder, INTEGER_BITS)
            {
                return None;
            }
            Some(quotient)
        })
    }
}

fn term_witness(
    expression: &Expression<FieldElement>,
    coefficient: FieldElement,
) -> Option<Witness> {
    expression
        .linear_combinations
        .iter()
        .find(|(term, _)| *term == coefficient)
        .map(|(_, witness)| *witness)
}

fn solve_term(constant: FieldElement, coefficient: FieldElement) -> FieldElement {
    if constant.is_zero() {
        return constant;
    }
    if coefficient == FieldElement::one() {
        return -constant;
    }
    if coefficient == -FieldElement::one() {
        return constant;
    }
    -constant * coefficient.inverse()
}

fn ordered_pair(left: Witness, right: Witness) -> (Witness, Witness) {
    (left.min(right), left.max(right))
}
