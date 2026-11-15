// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{
    circuit::{opcodes::BlackBoxFuncCall, Opcode},
    native_types::Expression,
    AcirField, FieldElement as F,
};

use crate::{
    layout::{CLAIM_TREE_DEPTH, CLAIM_VALUE_BYTES},
    merkle::{
        affine::{prove_packing, Affine, Values},
        equations::Equations,
        inner, prove_hash_chain, sha, Digest, Stage,
    },
};

use super::{
    aliases,
    facts::{self, Constants, Premises},
    ClaimAcirError, ClaimMembershipInputs, HashLane, Reason, DIGEST_BYTES, SLOT_COUNT,
};

// Candidate hash cuts in Noir 1.0.0. SHA emits two compressions for each
// claim digest, leaf, and node. Poseidon emits 88 permutations for the
// variable-length claim and 22 for each leaf and node after constant
// prefix folding. The checker verifies each selected input and the
// final equality to the slot's credential root.
pub(super) const SHA_BLOCKS_PER_SLOT: usize = 16;
pub(super) const POSEIDON_PERMUTATIONS_PER_SLOT: usize = 242;
pub(super) const SHA_BUNDLE_BLOCKS: usize = 9;
pub(super) const POSEIDON_BUNDLE_PERMUTATIONS: usize = 515;

pub(super) fn check(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    premises: &Premises<'_>,
    slots: &[ClaimMembershipInputs; SLOT_COUNT],
    cases: &[Constants],
) -> Result<(), ClaimAcirError> {
    let invalid = ClaimAcirError(Reason::InvalidHashTrace);
    let positions: Vec<_> = match lane {
        HashLane::Sha256 => sha::compression_positions(opcodes).collect(),
        HashLane::Poseidon2 => opcodes
            .iter()
            .enumerate()
            .filter_map(|(position, opcode)| {
                matches!(
                    opcode,
                    Opcode::BlackBoxFuncCall(BlackBoxFuncCall::Poseidon2Permutation { .. })
                )
                .then_some(position)
            })
            .collect(),
    };
    let (hashes_per_slot, bundle_hashes) = match lane {
        HashLane::Sha256 => (SHA_BLOCKS_PER_SLOT, SHA_BUNDLE_BLOCKS),
        HashLane::Poseidon2 => (POSEIDON_PERMUTATIONS_PER_SLOT, POSEIDON_BUNDLE_PERMUTATIONS),
    };
    let hashes = SLOT_COUNT.checked_mul(hashes_per_slot).ok_or(invalid)?;
    let first = positions.len().checked_sub(hashes).ok_or(invalid)?;
    let bundle = *positions
        .get(first.checked_sub(bundle_hashes).ok_or(invalid)?)
        .ok_or(invalid)?;
    // The compiler shares the earlier length and direction decompositions.
    // Retain their field equations without replaying bundle memory or hashes.
    let earlier = opcodes.get(..bundle).ok_or(invalid)?;
    let ranges: Vec<_> = opcodes
        .iter()
        .filter(|opcode| {
            matches!(
                opcode,
                Opcode::BlackBoxFuncCall(BlackBoxFuncCall::RANGE { .. })
            )
        })
        .cloned()
        .collect();

    for (slot, inputs) in slots.iter().enumerate() {
        // Retain only facts common to every allowed count that activates
        // this slot. In particular, a matching count from one fixture
        // cannot authorize specialization for another count.
        let active = cases.get(slot..).ok_or(invalid)?;
        let (initial, others) = active.split_first().ok_or(invalid)?;
        let mut shared = initial.clone();
        shared.retain(|witness, value| others.iter().all(|case| case.get(witness) == Some(value)));
        let shared = premises.refine(shared).ok_or(invalid)?;
        if shared.get(&inputs.path_length) != Some(&F::from(CLAIM_TREE_DEPTH)) {
            return Err(ClaimAcirError(Reason::MissingPathDepth));
        }
        let start_hash = slot
            .checked_mul(hashes_per_slot)
            .and_then(|skip| first.checked_add(skip))
            .ok_or(invalid)?;
        let start = positions
            .get(start_hash.checked_sub(1).ok_or(invalid)?)
            .and_then(|previous| previous.checked_add(1))
            .ok_or(invalid)?;
        let end_hash = start_hash.checked_add(hashes_per_slot).ok_or(invalid)?;
        let end = positions.get(end_hash).copied().unwrap_or(opcodes.len());
        let region = opcodes.get(start..end).ok_or(invalid)?;
        let mut trace = ranges.clone();
        trace.extend(
            earlier
                .iter()
                .filter(|opcode| matches!(opcode, Opcode::AssertZero(_)))
                .map(|opcode| facts::specialize(opcode, &shared)),
        );
        trace.extend(region.iter().map(|opcode| match (lane, opcode) {
            // The SHA variable-length digest locator uses the original
            // two-branch word expression to find the output bytes.
            (HashLane::Sha256, Opcode::BrilligCall { .. }) => opcode.clone(),
            _ => facts::specialize(opcode, &shared),
        }));
        trace.extend(facts::constant_assertions(&shared));
        let trace = aliases::expand_divisions(trace);
        let equations = Equations::new(&trace);
        let result = prove_hash_chain(lane, &trace, &equations, inputs);
        assert!(
            result.is_ok(),
            "{lane:?} bundle slot {slot} hash chain: {:?}",
            result.as_ref().err()
        );
        let (inner, root) = result?;
        let committed = super::digest_range(inputs.root_start)?;
        assert_eq!(
            check_root(&trace, &equations, &root, committed),
            Ok(()),
            "{lane:?} bundle slot {slot} root equality"
        );
        assert_eq!(
            inner::prove_known_nonzero(lane, &trace, inputs, &inner, 1..=CLAIM_VALUE_BYTES),
            Ok(()),
            "{lane:?} bundle slot {slot} variable claim digest",
        );
        if slot.checked_add(1) == Some(SLOT_COUNT) {
            check_mutations(lane, trace, inputs, &inner, &root, committed)?;
        }
    }
    Ok(())
}

fn check_mutations(
    lane: HashLane,
    mut trace: Vec<Opcode<F>>,
    inputs: &ClaimMembershipInputs,
    inner: &super::super::InnerStage,
    root: &Stage,
    committed: Digest,
) -> Result<(), ClaimAcirError> {
    let invalid = ClaimAcirError(Reason::InvalidMutation);
    let first = committed.first().ok_or(invalid)?;
    let assertion = trace
        .get_mut(root.end..)
        .ok_or(invalid)?
        .iter_mut()
        .find(|opcode| {
            matches!(opcode, Opcode::AssertZero(expression)
            if expression.mul_terms.is_empty() && expression.q_c.is_zero()
                && matches!(expression.linear_combinations.as_slice(), [(a, x), (b, y)]
                    if !a.is_zero() && *a == -*b && (x == first || y == first)))
        })
        .ok_or(invalid)?;
    *assertion = Opcode::AssertZero(Expression::zero());
    assert_eq!(
        check_root(&trace, &Equations::new(&trace), root, committed),
        Err(ClaimAcirError(Reason::MissingRootEquality { position: 0 }))
    );

    let init = trace
        .iter_mut()
        .find_map(|opcode| match opcode {
            Opcode::MemoryInit { init, .. } => Some(init),
            _ => None,
        })
        .ok_or(invalid)?;
    let [first, second, ..] = init.as_mut_slice() else {
        return Err(invalid);
    };
    std::mem::swap(first, second);
    assert_eq!(
        inner::prove_known_nonzero(
            lane,
            &trace,
            inputs,
            inner,
            std::iter::once(CLAIM_VALUE_BYTES)
        ),
        Err(ClaimAcirError(Reason::InvalidClaimDigest {
            length: CLAIM_VALUE_BYTES
        }))
    );
    Ok(())
}

fn check_root(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    root: &Stage,
    committed: Digest,
) -> Result<(), ClaimAcirError> {
    let suffix = opcodes
        .get(root.end..)
        .ok_or(ClaimAcirError(Reason::InvalidHashTrace))?;
    let symbols: Values = root
        .digest
        .into_iter()
        .map(|witness| (witness, Affine::witness(witness)))
        .collect();
    let mut inferred = equations.constants.clone();
    inferred.extend(symbols.clone());
    prove_packing(suffix, &mut inferred, &symbols);
    for (position, (digest, committed)) in
        (0..DIGEST_BYTES).zip(root.digest.into_iter().zip(committed))
    {
        if inferred.get(&committed) != symbols.get(&digest) {
            return Err(ClaimAcirError(Reason::MissingRootEquality { position }));
        }
    }
    Ok(())
}
