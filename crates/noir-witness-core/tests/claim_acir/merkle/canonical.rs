// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{
    circuit::Opcode,
    native_types::{Expression, Witness},
    AcirField, FieldElement as F,
};

use super::{
    affine::{solve_single_unknown, Affine, Values},
    equations::RangeBounds,
    Digest, BYTE_BITS, DIGEST_LEN,
};

const RADIX: u32 = 256;

#[derive(Clone, Copy)]
enum ByteOrder {
    Equal,
    Above,
}

#[derive(Clone, Copy)]
struct Comparison {
    byte: Witness,
    equal: Witness,
    at_least: Option<Witness>,
    limit: u8,
}

/// Prove that the radix limbs lie below the field modulus. The compiler's
/// comparator uses only byte equality and byte-versus-constant comparisons.
/// Each possible first differing byte yields one lexicographic case, and the
/// all-equal case must also be impossible. The arithmetic in each case is
/// over small Booleans, except for the separate bounded quotient equations.
pub(super) fn prove(opcodes: &[Opcode<F>], big_endian: &Digest) -> bool {
    let Ok(modulus): Result<[u8; DIGEST_LEN], _> = F::modulus().to_bytes_be().try_into() else {
        return false;
    };
    let assertions: Vec<_> = opcodes
        .iter()
        .filter_map(|opcode| match opcode {
            Opcode::AssertZero(expression) => Some(expression),
            _ => None,
        })
        .collect();

    let ranges = RangeBounds::from_opcodes(opcodes);
    let mut comparisons = Vec::new();
    for (&byte, limit) in big_endian.iter().zip(modulus) {
        let Some(equal) = equality_indicator(&assertions, byte, limit) else {
            return false;
        };
        let at_least = if limit <= 1 {
            None
        } else {
            let Some(flag) = byte_threshold(&assertions, &ranges, byte, limit) else {
                return false;
            };
            Some(flag)
        };
        comparisons.push(Comparison {
            byte,
            equal,
            at_least,
            limit,
        });
    }

    // A first difference above the modulus, or equality at every position,
    // would give a noncanonical encoding. Seed only branch consequences.
    for differing in 0..=DIGEST_LEN {
        let mut values = Values::new();
        let mut differing_byte = None;
        for (position, comparison) in comparisons.iter().enumerate() {
            let order = if position < differing {
                Some(ByteOrder::Equal)
            } else if position == differing {
                differing_byte = Some(*comparison);
                Some(ByteOrder::Above)
            } else {
                None
            };
            if let Some(order) = order {
                assume_order(&mut values, *comparison, order);
            }
        }
        let proved =
            if let Some(comparison) = differing_byte.filter(|comparison| comparison.limit == 1) {
                // Noir special-cases the last threshold at one. Split on its
                // byte values so the resulting product equations stay linear.
                (2..=u8::MAX).all(|byte| {
                    let mut case = values.clone();
                    case.insert(comparison.byte, Affine::constant(F::from(u32::from(byte))));
                    contradiction(&assertions, &mut case)
                })
            } else {
                contradiction(&assertions, &mut values)
            };
        if !proved {
            return false;
        }
    }
    true
}

fn assume_order(values: &mut Values, comparison: Comparison, order: ByteOrder) {
    match order {
        ByteOrder::Equal => {
            values.insert(
                comparison.byte,
                Affine::constant(F::from(u32::from(comparison.limit))),
            );
            values.insert(comparison.equal, Affine::constant(F::one()));
        }
        ByteOrder::Above => {
            values.insert(comparison.equal, Affine::constant(F::zero()));
        }
    }
    if let Some(flag) = comparison.at_least {
        values.insert(flag, Affine::constant(F::one()));
    }
}

fn equality_indicator(assertions: &[&Expression<F>], byte: Witness, limit: u8) -> Option<Witness> {
    let limit = F::from(u32::from(limit));
    for expression in assertions {
        if !expression.q_c.is_zero() {
            continue;
        }
        let [(coefficient, left, right)] = expression.mul_terms.as_slice() else {
            continue;
        };
        if coefficient.is_zero() {
            continue;
        }
        let Some(equal) = other_witness(byte, *left, *right) else {
            continue;
        };
        let terms = expression.linear_combinations.as_slice();
        if if limit.is_zero() {
            !terms.is_empty()
        } else {
            !matches!(terms, [(c,w)] if *c == -*coefficient * limit && *w == equal)
        } {
            continue;
        }
        if assertions
            .iter()
            .any(|candidate| indicator_definition(candidate, byte, limit, equal))
        {
            return Some(equal);
        }
    }
    None
}

fn indicator_definition(
    expression: &Expression<F>,
    byte: Witness,
    limit: F,
    equal: Witness,
) -> bool {
    let [(coefficient, left, right)] = expression.mul_terms.as_slice() else {
        return false;
    };
    if coefficient.is_zero() || expression.q_c != -*coefficient {
        return false;
    }
    let Some(inverse) = other_witness(byte, *left, *right) else {
        return false;
    };
    let terms = expression.linear_combinations.as_slice();
    if limit.is_zero() {
        return matches!(terms, [(c,w)] if c == coefficient && *w == equal);
    }
    terms.len() == 2
        && terms.contains(&(*coefficient, equal))
        && terms.contains(&(-*coefficient * limit, inverse))
}

fn byte_threshold(
    assertions: &[&Expression<F>],
    ranges: &RangeBounds,
    byte: Witness,
    limit: u8,
) -> Option<Witness> {
    let constant = F::from(RADIX.checked_sub(u32::from(limit))?);
    for expression in assertions {
        if !expression.mul_terms.is_empty() || expression.linear_combinations.len() != 3 {
            continue;
        }
        let terms = &expression.linear_combinations;
        let Some(&(coefficient, _)) = terms.iter().find(|(_, witness)| *witness == byte) else {
            continue;
        };
        if coefficient.is_zero() || expression.q_c != constant * coefficient {
            continue;
        }
        let Some(&(_, flag)) = terms
            .iter()
            .find(|(c, w)| *w != byte && *c == -F::from(RADIX) * coefficient)
        else {
            continue;
        };
        let Some(&(_, remainder)) = terms
            .iter()
            .find(|(c, w)| *w != byte && *w != flag && *c == -coefficient)
        else {
            continue;
        };
        if ranges.fits(flag, 1) && ranges.fits(remainder, BYTE_BITS) {
            return Some(flag);
        }
    }
    None
}

fn other_witness(known: Witness, left: Witness, right: Witness) -> Option<Witness> {
    match (left == known, right == known) {
        (true, false) => Some(right),
        (false, true) => Some(left),
        _ => None,
    }
}

fn contradiction(assertions: &[&Expression<F>], values: &mut Values) -> bool {
    loop {
        let before = values.len();
        for expression in assertions {
            if let Some((witness, value)) = solve_single_unknown(expression, values) {
                values.entry(witness).or_insert(value);
            }
            if super::affine::evaluates_nonzero(expression, values) {
                return true;
            }
        }
        if values.len() == before {
            return false;
        }
    }
}
