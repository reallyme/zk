// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{
    circuit::Opcode,
    native_types::{Expression, Witness},
    AcirField, FieldElement as F,
};

use crate::{
    constraints::{bundle_selectors, prove_shapes_with_consequences, BundleSelectors},
    layout::{
        ClaimMembershipInputs, BUNDLE_SLOTS, CLAIM_TREE_DEPTH, CLAIM_VALUE_BYTES, SALT_BYTES,
    },
};

use super::{digest_range, ClaimAcirError, ClaimAcirErrorReason as Reason, HashLane, DIGEST_BYTES};

#[path = "bundle_slots/aliases.rs"]
mod aliases;
#[path = "bundle_slots/digest.rs"]
pub(crate) mod digest;
#[path = "bundle_slots/facts.rs"]
mod facts;
#[path = "bundle_slots/membership.rs"]
mod membership;
#[path = "bundle_slots/ordering.rs"]
mod ordering;
#[path = "bundle_slots/transcript.rs"]
mod transcript;

use facts::{Constants, Premises};
use ordering::Ordering;

pub(crate) const SLOT_COUNT: usize = 4;

pub(crate) fn check(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    count: Witness,
    slots: &[ClaimMembershipInputs; SLOT_COUNT],
) -> Result<(), ClaimAcirError> {
    let selectors = bundle_selectors(opcodes, count)?;
    let premises = Premises::new(opcodes);
    let ordering = Ordering::read(opcodes, slots)?;
    let mut cases = Vec::new();
    for selected in 1..=BUNDLE_SLOTS {
        let facts = case_facts(&premises, count, &selectors.inactive, selected)?;
        check_case(opcodes, &premises, &facts, selected, slots)?;
        ordering.check(&premises, &facts, selected)?;
        cases.push(facts);
    }

    check_mutations(opcodes, &premises, &ordering, count, &selectors, slots)?;
    membership::check(lane, opcodes, &premises, slots, &cases)
}

fn check_mutations(
    opcodes: &[Opcode<F>],
    premises: &Premises<'_>,
    ordering: &Ordering,
    count: Witness,
    selectors: &BundleSelectors,
    slots: &[ClaimMembershipInputs; SLOT_COUNT],
) -> Result<(), ClaimAcirError> {
    let invalid = ClaimAcirError(Reason::InvalidMutation);
    let upper = opcodes.iter().position(|opcode| {
        matches!(opcode, Opcode::AssertZero(expr) if expr.mul_terms.is_empty() && matches!(
            expr.linear_combinations.as_slice(), [(coefficient, witness)]
            if *witness == selectors.upper_bound && !coefficient.is_zero() && expr.q_c == -*coefficient
        ))
    }).ok_or(invalid)?;
    let changed = without_assertion(opcodes, upper)?;
    assert!(matches!(
        bundle_selectors(&changed, count),
        Err(ClaimAcirError(Reason::InvalidBundleCount))
    ));

    let one = case_facts(premises, count, &selectors.inactive, 1)?;
    let two = case_facts(premises, count, &selectors.inactive, 2)?;
    let assertion = ordering
        .assertion_position(opcodes, &one, &two)
        .ok_or(invalid)?;
    let changed = without_assertion(opcodes, assertion)?;
    let changed_premises = Premises::new(&changed);
    let mutated = case_facts(&changed_premises, count, &selectors.inactive, 2)?;
    assert!(matches!(
        ordering.check(&changed_premises, &mutated, 2),
        Err(ClaimAcirError(Reason::MissingBundleNameOrdering {
            count: 2,
            slot: 1,
            ..
        }))
    ));

    // An inactive path must be constrained all the way down to the final
    // sibling byte. Removing its guarded zero equation must fail the proof.
    let last = slots.last().ok_or(ClaimAcirError(Reason::InvalidAbi))?;
    let path_end = CLAIM_TREE_DEPTH
        .checked_mul(DIGEST_BYTES)
        .and_then(|length| last.path_start.checked_add(length))
        .ok_or(ClaimAcirError(Reason::InvalidAbi))?;
    let byte = Witness(
        path_end
            .checked_sub(1)
            .ok_or(ClaimAcirError(Reason::InvalidAbi))?,
    );
    let assertion =
        facts::guarded_constant_position(opcodes, &one, byte, F::zero()).ok_or(invalid)?;
    let changed = without_assertion(opcodes, assertion)?;
    let premises = Premises::new(&changed);
    let mutated = case_facts(&premises, count, &selectors.inactive, 1)?;
    assert_eq!(
        check_case(&changed, &premises, &mutated, 1, slots),
        Err(ClaimAcirError(Reason::MissingInactiveBundleZero {
            count: 1,
            slot: BUNDLE_SLOTS - 1,
            witness: byte.0,
        }))
    );
    Ok(())
}

fn without_assertion(
    opcodes: &[Opcode<F>],
    position: usize,
) -> Result<Vec<Opcode<F>>, ClaimAcirError> {
    let mut changed = opcodes.to_vec();
    *changed
        .get_mut(position)
        .ok_or(ClaimAcirError(Reason::InvalidMutation))? = Opcode::AssertZero(Expression::zero());
    Ok(changed)
}

fn case_facts(
    premises: &Premises<'_>,
    count: Witness,
    selectors: &[(Witness, u32)],
    selected: u32,
) -> Result<Constants, ClaimAcirError> {
    let assignments = std::iter::once((count, F::from(selected))).chain(
        selectors
            .iter()
            .map(|&(selector, slot)| (selector, F::from(slot >= selected))),
    );
    premises
        .derive(assignments)
        .ok_or(ClaimAcirError(Reason::ContradictoryBundleCase {
            count: selected,
        }))
}

fn check_case(
    opcodes: &[Opcode<F>],
    premises: &Premises<'_>,
    facts: &Constants,
    selected: u32,
    slots: &[ClaimMembershipInputs; SLOT_COUNT],
) -> Result<(), ClaimAcirError> {
    let consequences = premises.assertions(facts);
    let active_end = usize::try_from(selected).map_err(|_| ClaimAcirError(Reason::InvalidAbi))?;
    let active = slots
        .get(..active_end)
        .ok_or(ClaimAcirError(Reason::InvalidAbi))?;
    prove_shapes_with_consequences(opcodes, &consequences, active)?;
    for (slot, inputs) in (0..BUNDLE_SLOTS).zip(slots) {
        let name = digest_range(inputs.name_start)?;
        let salt = witnesses(inputs.salt_start, SALT_BYTES)?;
        if slot < selected {
            for region in [&name[..], &salt] {
                if !premises.contradicted_by(facts, region.iter().map(|&byte| (byte, F::zero()))) {
                    let witness = region.first().ok_or(ClaimAcirError(Reason::InvalidAbi))?;
                    return Err(ClaimAcirError(Reason::MissingActiveBundleNonzero {
                        count: selected,
                        slot,
                        witness: witness.0,
                    }));
                }
            }
        } else {
            let value = witnesses(inputs.value_start, CLAIM_VALUE_BYTES)?;
            let path_bytes = CLAIM_TREE_DEPTH
                .checked_mul(DIGEST_BYTES)
                .ok_or(ClaimAcirError(Reason::InvalidAbi))?;
            let path = witnesses(inputs.path_start, path_bytes)?;
            let inactive = [inputs.value_length, inputs.index, inputs.path_length]
                .into_iter()
                .chain(name)
                .chain(salt)
                .chain(value)
                .chain(path);
            for witness in inactive {
                if facts.get(&witness) != Some(&F::zero()) {
                    return Err(ClaimAcirError(Reason::MissingInactiveBundleZero {
                        count: selected,
                        slot,
                        witness: witness.0,
                    }));
                }
            }
        }
    }
    Ok(())
}

fn witnesses(start: u32, length: u32) -> Result<Vec<Witness>, ClaimAcirError> {
    let end = start
        .checked_add(length)
        .ok_or(ClaimAcirError(Reason::InvalidAbi))?;
    Ok((start..end).map(Witness).collect())
}
