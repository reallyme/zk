// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;

use acir::{
    circuit::{opcodes::FunctionInput, Opcode},
    native_types::{Expression, Witness},
    AcirField, FieldElement as F,
};

/// An affine field expression in the current digest, sibling, or hash state.
/// Symbols are ACIR witnesses whose values are already available at this cut.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Affine {
    constant: F,
    terms: BTreeMap<Symbol, F>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Symbol {
    Witness(Witness),
    WordByte { word: Witness, position: u32 },
    BundleByte(usize),
    RelativeBundleByte(usize),
}

impl Affine {
    pub(super) fn bundle_byte(offset: usize) -> Self {
        Self {
            constant: F::zero(),
            terms: BTreeMap::from([(Symbol::BundleByte(offset), F::one())]),
        }
    }

    pub(super) fn relative_bundle_byte(offset: usize) -> Self {
        Self {
            constant: F::zero(),
            terms: BTreeMap::from([(Symbol::RelativeBundleByte(offset), F::one())]),
        }
    }

    pub(super) fn offset_from(&self, base: Witness) -> Option<usize> {
        if self.terms.len() != 1 || self.terms.get(&Symbol::Witness(base)) != Some(&F::one()) {
            return None;
        }
        usize::try_from(self.constant.try_to_u32()?).ok()
    }

    pub(super) fn constant(value: F) -> Self {
        Self {
            constant: value,
            terms: BTreeMap::new(),
        }
    }

    pub(super) fn witness(witness: Witness) -> Self {
        Self {
            constant: F::zero(),
            terms: BTreeMap::from([(Symbol::Witness(witness), F::one())]),
        }
    }

    pub(super) fn word(word: Witness) -> Self {
        // A compression output is an arbitrary u32. Represent its unique
        // bytes directly so bounded decompositions can recover each one.
        let terms = (0..4)
            .zip([1_u32, 256, 65_536, 16_777_216])
            .map(|(position, weight)| (Symbol::WordByte { word, position }, F::from(weight)))
            .collect();
        Self {
            constant: F::zero(),
            terms,
        }
    }

    pub(super) fn word_bytes(word: Witness) -> [Self; 4] {
        [3, 2, 1, 0].map(|position| Self {
            constant: F::zero(),
            terms: BTreeMap::from([(Symbol::WordByte { word, position }, F::one())]),
        })
    }

    pub(super) fn add_scaled(&mut self, other: &Self, coefficient: F) {
        self.constant += other.constant * coefficient;
        for (&witness, &value) in &other.terms {
            let term = self.terms.entry(witness).or_insert(F::zero());
            *term += value * coefficient;
            if term.is_zero() {
                self.terms.remove(&witness);
            }
        }
    }

    fn product(left: &Self, right: &Self) -> Option<Self> {
        let (coefficient, value) = match (left.scalar(), right.scalar()) {
            (Some(coefficient), _) => (coefficient, right),
            (_, Some(coefficient)) => (coefficient, left),
            _ => return None,
        };
        let mut result = Self::default();
        result.add_scaled(value, coefficient);
        Some(result)
    }

    pub(super) fn scalar(&self) -> Option<F> {
        self.terms.is_empty().then_some(self.constant)
    }

    // Determine which lanes of a word can be nonzero. Only a byte
    // multiplied by a byte-place weight can be treated as byte-aligned.
    fn occupied_bytes(&self, byte_symbols: &Values) -> Option<u32> {
        let mut mask = self.constant.try_to_u32()?;
        for (symbol, coefficient) in &self.terms {
            if let Symbol::Witness(witness) = symbol {
                if !byte_symbols.contains_key(witness) {
                    return None;
                }
            }
            let weight = coefficient.try_to_u32()?;
            if ![1, 256, 65_536, 16_777_216].contains(&weight) {
                return None;
            }
            let byte_mask = weight.checked_mul(u32::from(u8::MAX))?;
            if mask & byte_mask != 0 {
                return None;
            }
            mask |= byte_mask;
        }
        Some(mask)
    }

    pub(super) fn split(&self, shift: u32, byte_symbols: &Values) -> Option<(Self, Self)> {
        let radix = 1_u64.checked_shl(shift)?;
        if let Some(value) = self.scalar() {
            let value = value.try_to_u64()?;
            return Some((
                Self::constant(F::from(value / radix)),
                Self::constant(F::from(value % radix)),
            ));
        }
        self.occupied_bytes(byte_symbols)?;
        let constant = self.constant.try_to_u64()?;
        let mut quotient = Self::constant(F::from(constant / radix));
        let mut remainder = Self::constant(F::from(constant % radix));
        for (&symbol, weight) in &self.terms {
            let weight = weight.try_to_u64()?;
            if weight >= radix {
                if weight % radix != 0 {
                    return None;
                }
                quotient.terms.insert(symbol, F::from(weight / radix));
            } else {
                if weight.checked_mul(u64::from(u8::MAX))? >= radix {
                    return None;
                }
                remainder.terms.insert(symbol, F::from(weight));
            }
        }
        Some((quotient, remainder))
    }
}

pub(super) type Values = BTreeMap<Witness, Affine>;

pub(super) fn evaluate(input: FunctionInput<F>, values: &Values) -> Option<Affine> {
    match input {
        FunctionInput::Constant(value) => Some(Affine::constant(value)),
        FunctionInput::Witness(witness) => values.get(&witness).cloned(),
    }
}

/// Use only consequences of AssertZero. This treats a missing or unsupported
/// definition as unknown and never supplies a default witness value.
pub(super) fn solve_single_unknown(
    expression: &Expression<F>,
    values: &Values,
) -> Option<(Witness, Affine)> {
    if expression.mul_terms.is_empty() && expression.linear_combinations.len() > 8 {
        let unknown_count = expression
            .linear_combinations
            .iter()
            .filter(|(_, witness)| !values.contains_key(witness))
            .take(2)
            .count();
        if unknown_count > 1 {
            return None;
        }
    }
    let (result, unknown) = reduce(expression, values)?;
    let mut nonzero = unknown.into_iter();
    let (witness, coefficient) = nonzero.next()?;
    if nonzero.next().is_some() {
        return None;
    }
    Some((witness, solve_linear(coefficient, &result)))
}

/// Substitute established values, retaining linear terms in unresolved
/// witnesses. A product with a scalar factor is still linear in its witness.
pub(super) fn reduce(
    expression: &Expression<F>,
    values: &Values,
) -> Option<(Affine, Vec<(Witness, F)>)> {
    let mut result = Affine::constant(expression.q_c);
    let mut unknown: Vec<(Witness, F)> = Vec::new();
    let mut add_unknown = |witness: Witness, coefficient: F| {
        if !coefficient.is_zero() {
            if let Some((_, total)) = unknown.iter_mut().find(|(entry, _)| *entry == witness) {
                *total += coefficient;
            } else {
                unknown.push((witness, coefficient));
            }
        }
    };
    for &(coefficient, witness) in &expression.linear_combinations {
        match values.get(&witness) {
            Some(value) => result.add_scaled(value, coefficient),
            None => add_unknown(witness, coefficient),
        }
    }
    for &(coefficient, left, right) in &expression.mul_terms {
        let left_value = values.get(&left);
        let right_value = values.get(&right);
        match (left_value, right_value) {
            (Some(left), Some(right)) => {
                result.add_scaled(&Affine::product(left, right)?, coefficient)
            }
            (Some(value), None) => add_unknown(right, value.scalar()? * coefficient),
            (None, Some(value)) => add_unknown(left, value.scalar()? * coefficient),
            (None, None) => return None,
        }
    }
    unknown.retain(|(_, coefficient)| !coefficient.is_zero());
    Some((result, unknown))
}

pub(super) fn solve_linear(coefficient: F, result: &Affine) -> Affine {
    let scale = if coefficient == F::one() || coefficient == -F::one() {
        -coefficient
    } else {
        -coefficient.inverse()
    };
    let mut solved = Affine::default();
    solved.add_scaled(result, scale);
    solved
}

pub(super) fn prove_packing(opcodes: &[Opcode<F>], values: &mut Values, byte_symbols: &Values) {
    use acir::circuit::opcodes::BlackBoxFuncCall;

    // The compiler emits an AND of complemented byte lanes. De Morgan's
    // law reduces it to a packed sum when the lanes are disjoint.
    let ranges = super::equations::RangeBounds::from_opcodes(opcodes);
    for _ in 0..2 {
        // A compiler-generated product can precede the linear equation
        // that gives its use, or vice versa. Only use known operands.
        for opcode in opcodes {
            let solved = match opcode {
                Opcode::AssertZero(expression) => solve_single_unknown(expression, values)
                    .or_else(|| eliminate_zero_quotient(expression, values, byte_symbols, &ranges)),
                Opcode::BlackBoxFuncCall(BlackBoxFuncCall::AND {
                    lhs,
                    rhs,
                    num_bits,
                    output,
                }) => bit_and(*lhs, *rhs, *num_bits, values, byte_symbols)
                    .map(|value| (*output, value)),
                _ => None,
            };
            if let Some((witness, value)) = solved {
                values.entry(witness).or_insert(value);
            }
        }
    }
}

pub(super) fn bit_and(
    lhs: FunctionInput<F>,
    rhs: FunctionInput<F>,
    bits: u32,
    values: &Values,
    byte_symbols: &Values,
) -> Option<Affine> {
    if bits > u32::BITS {
        return None;
    }
    let mask = (1_u64.checked_shl(bits)?).checked_sub(1)?;
    let left = evaluate(lhs, values)?;
    let right = evaluate(rhs, values)?;
    if let Some((left, right)) = left
        .scalar()
        .and_then(|value| value.try_to_u64())
        .zip(right.scalar().and_then(|value| value.try_to_u64()))
    {
        return (left <= mask && right <= mask).then(|| Affine::constant(F::from(left & right)));
    }
    // The compiler emits an AND of complemented byte lanes. De Morgan's
    // law reduces it to a packed sum when the lanes are disjoint.
    if bits != u32::BITS {
        return None;
    }
    let all_bits = Affine::constant(F::from(u32::MAX));
    let complement = |input: &Affine| {
        let mut result = all_bits.clone();
        result.add_scaled(input, -F::one());
        result
    };
    let (left, right) = (complement(&left), complement(&right));
    if left.occupied_bytes(byte_symbols)? & right.occupied_bytes(byte_symbols)? != 0 {
        return None;
    }
    let mut value = all_bits;
    value.add_scaled(&left, -F::one());
    value.add_scaled(&right, -F::one());
    Some(value)
}

pub(super) fn evaluates_nonzero(expression: &Expression<F>, values: &Values) -> bool {
    let mut result = Affine::constant(expression.q_c);
    for &(coefficient, witness) in &expression.linear_combinations {
        let Some(value) = values.get(&witness) else {
            return false;
        };
        result.add_scaled(value, coefficient);
    }
    for &(coefficient, left, right) in &expression.mul_terms {
        let left = values.get(&left);
        let right = values.get(&right);
        if left.and_then(Affine::scalar) == Some(F::zero())
            || right.and_then(Affine::scalar) == Some(F::zero())
        {
            continue;
        }
        let Some(value) = left
            .zip(right)
            .and_then(|(left, right)| Affine::product(left, right))
        else {
            return false;
        };
        result.add_scaled(&value, coefficient);
    }
    result.scalar().is_some_and(|value| !value.is_zero())
}

fn eliminate_zero_quotient(
    expression: &Expression<F>,
    values: &Values,
    byte_symbols: &Values,
    ranges: &super::equations::RangeBounds,
) -> Option<(Witness, Affine)> {
    // For fixed SHA-256 packing, Noir sometimes lowers a byte shift to
    // shifted = 2^32 * q + r. A byte-aligned shifted value fits in a u32,
    // so r < 2^32 forces q = 0 and r = shifted.
    if !expression.q_c.is_zero() || !expression.mul_terms.is_empty() {
        return None;
    }
    let [_, _, _] = expression.linear_combinations.as_slice() else {
        return None;
    };
    let &(scale, input) = expression
        .linear_combinations
        .iter()
        .find(|(_, witness)| values.contains_key(witness))?;
    if scale.is_zero() {
        return None;
    }
    let shifted = values.get(&input)?;
    let radix = F::from(1_u128 << u32::BITS);
    let &(coefficient, quotient) =
        expression
            .linear_combinations
            .iter()
            .find(|(coefficient, witness)| {
                *witness != input
                    && ranges.fits(*witness, u32::BITS)
                    && !coefficient.is_zero()
                    && (*coefficient == radix || *coefficient == -radix)
            })?;
    let norm = if coefficient == radix {
        F::one()
    } else {
        -F::one()
    };
    let &(_, remainder) =
        expression
            .linear_combinations
            .iter()
            .find(|(coefficient, witness)| {
                *witness != input && *witness != quotient && *coefficient == norm
            })?;
    if !ranges.fits(remainder, u32::BITS) {
        return None;
    }
    let mut normalized = Affine::default();
    normalized.add_scaled(shifted, -scale * norm);
    normalized.occupied_bytes(byte_symbols)?;
    Some((remainder, normalized))
}
