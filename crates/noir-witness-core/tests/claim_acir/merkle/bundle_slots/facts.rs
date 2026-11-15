// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::{BTreeMap, VecDeque};

use acir::{
    circuit::{
        brillig::BrilligInputs,
        opcodes::{BlackBoxFuncCall, FunctionInput},
        Opcode,
    },
    native_types::{Expression, Witness},
    AcirField, FieldElement as F,
};

use crate::merkle::equations::{RangeBounds, DIVISION_BOUND_BITS};

pub(super) type Constants = BTreeMap<Witness, F>;

// Only these algebraic constraints are needed for the slot rules. No
// witness-generation hint, hash output, or memory operation supplies a fact.
pub(super) struct Premises<'a> {
    rules: Vec<&'a Opcode<F>>,
    dependents: BTreeMap<Witness, Vec<&'a Opcode<F>>>,
    ranges: RangeBounds,
}

impl<'a> Premises<'a> {
    pub(super) fn new(opcodes: &'a [Opcode<F>]) -> Self {
        let mut premises = Self {
            rules: Vec::new(),
            dependents: BTreeMap::new(),
            ranges: RangeBounds::from_opcodes(opcodes),
        };
        for opcode in opcodes {
            let mut depend_on =
                |witness| premises.dependents.entry(witness).or_default().push(opcode);
            match opcode {
                Opcode::AssertZero(expression) => {
                    for &(_, witness) in &expression.linear_combinations {
                        depend_on(witness);
                    }
                    for &(_, left, right) in &expression.mul_terms {
                        depend_on(left);
                        depend_on(right);
                    }
                }
                Opcode::BlackBoxFuncCall(BlackBoxFuncCall::AND {
                    lhs,
                    rhs,
                    num_bits,
                    output,
                }) if *num_bits <= u32::BITS => {
                    for input in [lhs, rhs] {
                        if let FunctionInput::Witness(witness) = input {
                            depend_on(*witness);
                        }
                    }
                    depend_on(*output);
                }
                _ => continue,
            }
            premises.rules.push(opcode);
        }
        premises
    }

    pub(super) fn derive(
        &self,
        assumptions: impl IntoIterator<Item = (Witness, F)>,
    ) -> Option<Constants> {
        let pending = self.rules.iter().copied().collect();
        self.close(Constants::new(), pending, assumptions, None)
    }

    pub(super) fn refine(&self, facts: Constants) -> Option<Constants> {
        let pending = self.rules.iter().copied().collect();
        self.close(facts, pending, [], Some(&self.ranges))
    }

    pub(super) fn contradicted_by(
        &self,
        facts: &Constants,
        assumptions: impl IntoIterator<Item = (Witness, F)>,
    ) -> bool {
        self.close(facts.clone(), VecDeque::new(), assumptions, None)
            .is_none()
    }

    pub(super) fn assertions(&self, facts: &Constants) -> Vec<Opcode<F>> {
        // Keep the original equations as premises too. For example, the
        // unspecialized radix equation and the inferred quotient together
        // imply the integer bound that the ordinary claim checker expects.
        let mut implied: Vec<_> = facts
            .iter()
            .map(|(&witness, &value)| {
                let mut expression = Expression::from(witness);
                expression.q_c = -value;
                Opcode::AssertZero(expression)
            })
            .collect();
        implied.extend(self.rules.iter().filter_map(|opcode| {
            let Opcode::AssertZero(expression) = opcode else {
                return None;
            };
            if !uses_known(expression, facts) {
                return None;
            }
            let reduced = substitute(expression, facts);
            (!reduced.is_const()).then_some(Opcode::AssertZero(reduced))
        }));
        implied
    }

    fn close(
        &self,
        facts: Constants,
        pending: VecDeque<&'a Opcode<F>>,
        assumptions: impl IntoIterator<Item = (Witness, F)>,
        ranges: Option<&RangeBounds>,
    ) -> Option<Constants> {
        let mut state = State {
            facts,
            pending,
            dependents: &self.dependents,
            ranges,
        };
        for (witness, value) in assumptions {
            state.force(witness, value)?;
        }
        while let Some(rule) = state.pending.pop_front() {
            state.apply(rule)?;
        }
        Some(state.facts)
    }
}

struct State<'a, 'rules> {
    facts: Constants,
    pending: VecDeque<&'rules Opcode<F>>,
    dependents: &'a BTreeMap<Witness, Vec<&'rules Opcode<F>>>,
    ranges: Option<&'a RangeBounds>,
}

impl State<'_, '_> {
    fn force(&mut self, witness: Witness, value: F) -> Option<()> {
        if let Some(previous) = self.facts.get(&witness) {
            return (*previous == value).then_some(());
        }
        self.facts.insert(witness, value);
        if let Some(positions) = self.dependents.get(&witness) {
            self.pending.extend(positions.iter().copied());
        }
        Some(())
    }

    fn apply(&mut self, rule: &Opcode<F>) -> Option<()> {
        match rule {
            Opcode::AssertZero(expression) => {
                if !expression.is_const()
                    && !uses_known(expression, &self.facts)
                    && !(expression.mul_terms.is_empty()
                        && expression.linear_combinations.len() == 1)
                {
                    return Some(());
                }
                let reduced = substitute(expression, &self.facts);
                match (
                    reduced.mul_terms.as_slice(),
                    reduced.linear_combinations.as_slice(),
                ) {
                    ([], []) => reduced.q_c.is_zero().then_some(()),
                    ([], [(coefficient, witness)]) => {
                        let value = if reduced.q_c.is_zero() || *coefficient == F::one() {
                            -reduced.q_c
                        } else if *coefficient == -F::one() {
                            reduced.q_c
                        } else {
                            -reduced.q_c / *coefficient
                        };
                        self.force(*witness, value)
                    }
                    ([], [left, right]) => {
                        if let Some([(quotient, high), (remainder, low)]) =
                            self.ranges.and_then(|ranges| {
                                bounded_division(*left, *right, reduced.q_c, ranges).or_else(|| {
                                    bounded_division(*right, *left, reduced.q_c, ranges)
                                })
                            })
                        {
                            self.force(quotient, high)?;
                            self.force(remainder, low)?;
                        }
                        Some(())
                    }
                    _ => Some(()),
                }
            }
            Opcode::BlackBoxFuncCall(BlackBoxFuncCall::AND {
                lhs,
                rhs,
                num_bits,
                output,
            }) => {
                let Some(shift) = u32::BITS.checked_sub(*num_bits) else {
                    return Some(());
                };
                let mask = u32::MAX.checked_shr(shift).unwrap_or_default();
                if self.facts.get(output).copied() == Some(F::from(mask)) {
                    // An all-one bounded AND output implies that every bit
                    // of both operands is one. This reverses the byte OR
                    // tree used by Noir to enforce zero-filled arrays.
                    self.force_input(*lhs, F::from(mask))?;
                    self.force_input(*rhs, F::from(mask))?;
                }
                if let (Some(lhs), Some(rhs)) = (self.input(*lhs), self.input(*rhs)) {
                    let lhs = lhs.try_to_u32().filter(|value| *value <= mask)?;
                    let rhs = rhs.try_to_u32().filter(|value| *value <= mask)?;
                    self.force(*output, F::from(lhs & rhs))?;
                }
                Some(())
            }
            _ => Some(()),
        }
    }

    fn force_input(&mut self, input: FunctionInput<F>, value: F) -> Option<()> {
        match input {
            FunctionInput::Witness(witness) => self.force(witness, value),
            FunctionInput::Constant(constant) => (constant == value).then_some(()),
        }
    }

    fn input(&self, input: FunctionInput<F>) -> Option<F> {
        match input {
            FunctionInput::Witness(witness) => self.facts.get(&witness).copied(),
            FunctionInput::Constant(constant) => Some(constant),
        }
    }
}

fn bounded_division(
    (q, quotient): (F, Witness),
    (r, remainder): (F, Witness),
    constant: F,
    ranges: &RangeBounds,
) -> Option<[(Witness, F); 2]> {
    if F::modulus().bits() <= DIVISION_BOUND_BITS || !ranges.fits(quotient, u64::BITS) {
        return None;
    }
    let scaled = |value: F| {
        if r == F::one() {
            value
        } else if r == -F::one() {
            -value
        } else {
            value / r
        }
    };
    let radix = scaled(q)
        .try_to_u64()
        .filter(|value| *value > 1 && value.is_power_of_two())?;
    if !ranges.fits(remainder, radix.trailing_zeros()) {
        return None;
    }
    // Both the bounded radix expansion and the canonical numerator fit
    // below 2^128, so the field equation fixes the ordinary divmod.
    let numerator = scaled(-constant).try_into_u128()?;
    let radix = u128::from(radix);
    Some([
        (quotient, F::from(numerator / radix)),
        (remainder, F::from(numerator % radix)),
    ])
}

pub(super) fn specialize(opcode: &Opcode<F>, constants: &Constants) -> Opcode<F> {
    match opcode {
        Opcode::AssertZero(expression) if uses_known(expression, constants) => {
            Opcode::AssertZero(substitute(expression, constants))
        }
        Opcode::BrilligCall { inputs, .. } => {
            // The hint locates digest byte candidates. Specializing it can
            // expose a branch's underlying state witness. The checker still
            // derives its digest encoding from the arithmetic constraints.
            let mut changed = opcode.clone();
            if let Opcode::BrilligCall {
                inputs: changed_inputs,
                ..
            } = &mut changed
            {
                for (source, target) in inputs.iter().zip(changed_inputs) {
                    if let BrilligInputs::Single(expression) = source {
                        *target = BrilligInputs::Single(substitute(expression, constants));
                    }
                }
            }
            changed
        }
        _ => opcode.clone(),
    }
}

pub(super) fn constant_assertions(facts: &Constants) -> impl Iterator<Item = Opcode<F>> + '_ {
    facts.iter().map(|(&witness, &value)| {
        let mut expression = Expression::from(witness);
        expression.q_c = -value;
        Opcode::AssertZero(expression)
    })
}

fn uses_known(expression: &Expression<F>, constants: &Constants) -> bool {
    expression
        .linear_combinations
        .iter()
        .any(|(_, witness)| constants.contains_key(witness))
        || expression
            .mul_terms
            .iter()
            .any(|(_, left, right)| constants.contains_key(left) || constants.contains_key(right))
}

fn substitute(expression: &Expression<F>, constants: &Constants) -> Expression<F> {
    let mut reduced = Expression {
        q_c: expression.q_c,
        ..Expression::default()
    };
    for &(coefficient, witness) in &expression.linear_combinations {
        match constants.get(&witness) {
            Some(value) => reduced.q_c += coefficient * *value,
            None => add_linear(&mut reduced, coefficient, witness),
        }
    }
    for &(coefficient, left, right) in &expression.mul_terms {
        match (constants.get(&left), constants.get(&right)) {
            (Some(left), Some(right)) => reduced.q_c += coefficient * *left * *right,
            (Some(left), None) => add_linear(&mut reduced, coefficient * *left, right),
            (None, Some(right)) => add_linear(&mut reduced, coefficient * *right, left),
            (None, None) if !coefficient.is_zero() => {
                reduced.push_multiplication_term(coefficient, left, right)
            }
            (None, None) => {}
        }
    }
    reduced
        .linear_combinations
        .retain(|(coefficient, _)| !coefficient.is_zero());
    reduced
}

fn add_linear(expression: &mut Expression<F>, coefficient: F, witness: Witness) {
    if let Some((total, _)) = expression
        .linear_combinations
        .iter_mut()
        .find(|(_, term)| *term == witness)
    {
        *total += coefficient;
    } else if !coefficient.is_zero() {
        expression.push_addition_term(coefficient, witness);
    }
}

pub(super) fn guarded_constant_position(
    opcodes: &[Opcode<F>],
    constants: &Constants,
    target: Witness,
    value: F,
) -> Option<usize> {
    let mut without_target = constants.clone();
    without_target.remove(&target);
    opcodes.iter().position(|opcode| {
        let Opcode::AssertZero(expression) = opcode else {
            return false;
        };
        if !expression
            .mul_terms
            .iter()
            .any(|(_, left, right)| *left == target || *right == target)
        {
            return false;
        }
        let reduced = substitute(expression, &without_target);
        reduced.mul_terms.is_empty()
            && matches!(reduced.linear_combinations.as_slice(), [(coefficient, witness)]
                if *witness == target && reduced.q_c == -*coefficient * value)
    })
}
