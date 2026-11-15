// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;

use acir::{
    circuit::Opcode,
    native_types::{Expression, Witness},
    AcirField, FieldElement as F,
};

use crate::merkle::equations::RangeBounds;

// Noir splits some guarded radix equations through extra field witnesses.
// Eliminate scaled aliases while preserving the bounded quotient and
// remainder witnesses used by the digest decoder.
pub(super) fn expand_divisions(opcodes: Vec<Opcode<F>>) -> Vec<Opcode<F>> {
    let ranges = RangeBounds::from_opcodes(&opcodes);
    let mut aliases = BTreeMap::new();
    for opcode in &opcodes {
        let Opcode::AssertZero(expression) = opcode else {
            continue;
        };
        let [(a, x), (b, y)] = expression.linear_combinations.as_slice() else {
            continue;
        };
        if !expression.mul_terms.is_empty()
            || !expression.q_c.is_zero()
            || a.is_zero()
            || b.is_zero()
        {
            continue;
        }
        let (target, scale, input, coefficient) = if x > y {
            (*x, *a, *y, -*b)
        } else {
            (*y, *b, *x, -*a)
        };
        if target != input && !ranges.fits(target, u64::BITS) {
            let factor = if scale == F::one() {
                coefficient
            } else if scale == -F::one() {
                -coefficient
            } else {
                coefficient / scale
            };
            aliases.entry(target).or_insert((input, factor));
        }
    }

    opcodes
        .into_iter()
        .flat_map(|opcode| {
            let consequence = division(&opcode, &aliases);
            [Some(opcode), consequence].into_iter().flatten()
        })
        .collect()
}

fn division(opcode: &Opcode<F>, aliases: &BTreeMap<Witness, (Witness, F)>) -> Option<Opcode<F>> {
    let Opcode::AssertZero(expression) = opcode else {
        return None;
    };
    let [_, _, _] = expression.linear_combinations.as_slice() else {
        return None;
    };
    if !expression.mul_terms.is_empty() || !expression.q_c.is_zero() {
        return None;
    }
    let mut changed = false;
    let mut terms = BTreeMap::<Witness, F>::new();
    for &(mut coefficient, mut witness) in &expression.linear_combinations {
        while let Some(&(input, factor)) = aliases.get(&witness) {
            // Every alias strictly decreases the witness ID.
            witness = input;
            coefficient = factor * coefficient;
            changed = true;
        }
        *terms.entry(witness).or_insert(F::zero()) += coefficient;
    }
    if !changed || terms.len() != 3 || terms.values().any(AcirField::is_zero) {
        return None;
    }
    Some(Opcode::AssertZero(Expression {
        linear_combinations: terms
            .into_iter()
            .map(|(witness, coefficient)| (coefficient, witness))
            .collect(),
        ..Expression::default()
    }))
}
