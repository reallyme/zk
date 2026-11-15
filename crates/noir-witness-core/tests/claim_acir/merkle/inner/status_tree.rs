// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeSet;

use acir::{
    circuit::{brillig::BrilligOutputs, opcodes::BlackBoxFuncCall, Opcode},
    native_types::{Expression, Witness},
    AcirField, FieldElement as F,
};

use super::{
    inference::{Inference, Program},
    Affine, ClaimAcirError, ClaimAcirErrorReason, Equations, Values,
};
use crate::{
    layout::{BYTE_BITS, DIGEST_BYTES, DIGEST_LEN},
    merkle::{
        affine::{prove_packing, reduce, solve_single_unknown},
        bindings::expiry_bytes,
        digest_range,
        equations::DIVISION_BOUND_BITS,
        prepared_binding::find_sha_digest,
        sha, Digest, Stage,
    },
};

const LEAF_TAG: &[u8] = b"RMCSL1";
const NODE_TAG: &[u8] = b"RMCSN1";
const ROOT_TAG: &[u8] = b"RMCSR1";
const CHUNK_INDEX_SHIFT: u32 = 8;
pub(crate) const PATH_DEPTH: u32 = 12;

#[derive(Clone, Copy)]
pub(crate) struct Inputs {
    pub(crate) root_start: u32,
    pub(crate) list_length: Witness,
    pub(crate) status_index: Witness,
    pub(crate) chunk_start: u32,
    pub(crate) path_length: Witness,
    pub(crate) path_start: u32,
}

struct Trace {
    leaf: usize,
    nodes: Vec<[usize; 2]>,
    root: Stage,
}

struct Direction {
    bits: BTreeSet<Witness>,
    zero_flags: BTreeSet<Witness>,
}

struct Level {
    start: usize,
    hashes: [usize; 2],
    sibling: Digest,
    symbols: Values,
    direction: Direction,
}

pub(crate) fn prove(opcodes: &[Opcode<F>], inputs: Inputs) -> Result<(), ClaimAcirError> {
    if F::modulus().bits() <= DIVISION_BOUND_BITS {
        return Err(ClaimAcirError(ClaimAcirErrorReason::UnsupportedField));
    }
    let equations = Equations::new(opcodes);
    let trace = trace(opcodes, &equations, inputs.root_start)?;
    let chunk = digest_range(inputs.chunk_start)?;
    let leaf_values = byte_values(&equations, &chunk)?;
    let mut values = equations.constants.clone();
    values.extend(leaf_values.clone());
    let leaf = tagged(LEAF_TAG, chunk.map(Affine::witness));
    let leaf_prefix = opcodes.get(..trace.leaf).ok_or(invalid_trace())?;
    // The leaf inputs precede this compression. The packing pass reads
    // their defining equations without evaluating an unrelated memory access.
    prove_packing(leaf_prefix, &mut values, &leaf_values);
    let leaf_words = hash_one_block(opcodes.get(trace.leaf), &values, &leaf).ok_or(
        ClaimAcirError(ClaimAcirErrorReason::InvalidPreparedStatusTreeLeaf),
    )?;

    let length_bytes = expiry_bytes(&equations, inputs.list_length)?;
    let length_symbols = byte_values(&equations, &length_bytes)?;
    let start = trace.leaf.checked_add(1).ok_or(invalid_trace())?;
    let mut next = start;
    let levels = trace
        .nodes
        .iter()
        .zip(0..PATH_DEPTH)
        .map(|(&hashes, level)| {
            let offset = level
                .checked_mul(DIGEST_BYTES)
                .and_then(|offset| inputs.path_start.checked_add(offset))
                .ok_or(invalid_trace())?;
            let sibling = digest_range(offset)?;
            let start = next;
            let [_, last] = hashes;
            next = last.checked_add(1).ok_or(invalid_trace())?;
            Ok(Level {
                start,
                hashes,
                sibling,
                symbols: byte_values(&equations, &sibling)?,
                direction: direction(&equations, inputs.status_index, level)?,
            })
        })
        .collect::<Result<Vec<_>, ClaimAcirError>>()?;
    let root_position = *trace.root.hashes.first().ok_or(invalid_trace())?;
    let merkle = Program::new(opcodes);
    let no_bytes = Values::new();

    // The status depth proof fixes the path to a depth in 0..=12.
    // Split each active step on its own chunk index bit, keeping only
    // facts common to both cases for the next step. Compression outputs
    // stand for arbitrary u32 words throughout the induction.
    for depth in 0..=PATH_DEPTH {
        let mut values = equations.constants.clone();
        values.insert(inputs.path_length, Affine::constant(F::from(depth)));
        let mut current = install_words(&mut values, leaf_words);
        for (level, node) in (0..PATH_DEPTH).zip(&levels) {
            let reason = ClaimAcirError(ClaimAcirErrorReason::InvalidPreparedStatusTreeNode {
                depth,
                level,
            });
            if level < depth {
                (values, current) = node.active(&merkle, values, &current).ok_or(reason)?;
            } else {
                (values, _) = node.walk(&merkle, values, &no_bytes, None).ok_or(reason)?;
            }
        }
        let mut inference = Inference::new(&merkle, values, &length_symbols);
        inference.values.extend(length_symbols.clone());
        visit(&mut inference, opcodes, next, root_position).ok_or(invalid_trace())?;
        let first_inactive = usize::try_from(depth).map_err(|_| invalid_trace())?;
        let inactive_levels = levels.get(first_inactive..).ok_or(invalid_trace())?;
        for (level, node) in (depth..PATH_DEPTH).zip(inactive_levels) {
            let zero =
                |witness| inference.values.get(witness).and_then(Affine::scalar) == Some(F::zero());
            if !node.direction.bits.iter().any(zero) || !node.sibling.iter().all(zero) {
                return Err(ClaimAcirError(
                    ClaimAcirErrorReason::InvalidPreparedStatusTreePadding { depth, level },
                ));
            }
        }
        let root = tagged(
            ROOT_TAG,
            length_bytes.into_iter().map(Affine::witness).chain(current),
        );
        hash_one_block(opcodes.get(root_position), &inference.values, &root).ok_or(
            ClaimAcirError(ClaimAcirErrorReason::InvalidPreparedStatusTreeRoot { depth }),
        )?;
    }
    Ok(())
}

impl Level {
    fn active(
        &self,
        program: &Program<'_>,
        values: Values,
        current: &[Affine; DIGEST_LEN],
    ) -> Option<(Values, [Affine; DIGEST_LEN])> {
        let sibling = self.sibling.map(Affine::witness);
        let prove_order = |mut values: Values, current_on_left: bool| {
            values.extend(self.symbols.clone());
            for (witnesses, bit) in [
                (&self.direction.bits, !current_on_left),
                (&self.direction.zero_flags, current_on_left),
            ] {
                values.extend(
                    witnesses
                        .iter()
                        .map(|&witness| (witness, Affine::constant(F::from(bit)))),
                );
            }
            let (left, right) = if current_on_left {
                (current, &sibling)
            } else {
                (&sibling, current)
            };
            let padded = sha::padded_message(&tagged(NODE_TAG, left.iter().chain(right).cloned()))?;
            let ([first, last], []) = padded.as_chunks::<{ sha::BLOCK_BYTES }>() else {
                return None;
            };
            self.walk(program, values, &self.symbols, Some([first, last]))
        };
        let (mut left, digest) = prove_order(values.clone(), true)?;
        let (right, _) = prove_order(values, false)?;
        left.retain(|witness, value| right.get(witness) == Some(value));
        Some((left, digest))
    }

    fn walk(
        &self,
        program: &Program<'_>,
        values: Values,
        symbols: &Values,
        blocks: Option<[&[Affine; sha::BLOCK_BYTES]; 2]>,
    ) -> Option<(Values, [Affine; DIGEST_LEN])> {
        let opcodes = program.opcodes;
        let [first, last] = self.hashes;
        let mut inference = Inference::new(program, values, symbols);
        visit(&mut inference, opcodes, self.start, first)?;
        let initial = initial_state();
        let first_words = sha::compression(
            opcodes.get(first),
            &inference.values,
            blocks.map(|[first, _]| (first, &initial)),
        )?;
        let chaining = first_words.map(Affine::word);
        install_words(&mut inference.values, first_words);
        visit(&mut inference, opcodes, first.checked_add(1)?, last)?;
        let words = sha::compression(
            opcodes.get(last),
            &inference.values,
            blocks.map(|[_, last]| (last, &chaining)),
        )?;
        let digest = install_words(&mut inference.values, words);
        Some((inference.values, digest))
    }
}

fn invalid_trace() -> ClaimAcirError {
    ClaimAcirError(ClaimAcirErrorReason::InvalidPreparedStatusTreeTrace)
}

fn trace(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    root: u32,
) -> Result<Trace, ClaimAcirError> {
    let root = find_sha_digest(opcodes, equations, &digest_range(root)?, 1)
        .map_err(|_| invalid_trace())?;
    let position = *root.hashes.first().ok_or(invalid_trace())?;
    let earlier = opcodes.get(..position).ok_or(invalid_trace())?;
    let hashes: Vec<_> = sha::compression_positions(earlier).collect();
    let nodes_count = usize::try_from(PATH_DEPTH).map_err(|_| invalid_trace())?;
    let count = nodes_count.checked_mul(2).ok_or(invalid_trace())?;
    let nodes_start = hashes.len().checked_sub(count).ok_or(invalid_trace())?;
    let leaf_index = nodes_start.checked_sub(1).ok_or(invalid_trace())?;
    let leaf = *hashes.get(leaf_index).ok_or(invalid_trace())?;
    let (nodes, []) = hashes
        .get(nodes_start..)
        .ok_or(invalid_trace())?
        .as_chunks::<2>()
    else {
        return Err(invalid_trace());
    };
    Ok(Trace {
        leaf,
        nodes: nodes.to_vec(),
        root,
    })
}

fn byte_values(equations: &Equations<'_>, bytes: &[Witness]) -> Result<Values, ClaimAcirError> {
    if bytes.iter().any(|byte| !equations.fits(*byte, BYTE_BITS)) {
        return Err(ClaimAcirError(ClaimAcirErrorReason::MissingByteRange));
    }
    Ok(bytes
        .iter()
        .map(|byte| (*byte, Affine::witness(*byte)))
        .collect())
}

fn direction(
    equations: &Equations<'_>,
    status_index: Witness,
    level: u32,
) -> Result<Direction, ClaimAcirError> {
    let low_words: BTreeSet<_> = equations
        .divisions(status_index, CHUNK_INDEX_SHIFT)
        .flat_map(|division| equations.divisions(division.quotient, u32::BITS))
        .map(|division| division.remainder)
        .collect();
    // The proved status bounds keep floor(status_index/256) below 2^32,
    // so the bounded cast to u32 leaves the chunk index unchanged.
    let bits = low_words
        .iter()
        .flat_map(|word| equations.direction_bits(*word, level))
        .collect();
    let zero_flags: BTreeSet<_> = low_words
        .iter()
        .flat_map(|word| equations.direction_flags(*word, level))
        .collect();
    if zero_flags.is_empty() {
        return Err(ClaimAcirError(ClaimAcirErrorReason::MissingDirection {
            level,
        }));
    }
    Ok(Direction { bits, zero_flags })
}

fn tagged(tag: &[u8], bytes: impl IntoIterator<Item = Affine>) -> Vec<Affine> {
    tag.iter()
        .map(|byte| Affine::constant(F::from(u32::from(*byte))))
        .chain(bytes)
        .collect()
}

fn initial_state() -> [Affine; sha::STATE_WORDS] {
    sha::INITIAL_STATE.map(|word| Affine::constant(F::from(word)))
}

fn install_words(values: &mut Values, words: [Witness; sha::STATE_WORDS]) -> [Affine; DIGEST_LEN] {
    let mut digest = std::array::from_fn(|_| Affine::default());
    for (word, bytes) in words
        .into_iter()
        .zip(digest.as_chunks_mut::<{ sha::WORD_BYTES }>().0)
    {
        values.insert(word, Affine::word(word));
        *bytes = Affine::word_bytes(word);
    }
    digest
}

fn visit(
    inference: &mut Inference<'_>,
    opcodes: &[Opcode<F>],
    start: usize,
    end: usize,
) -> Option<()> {
    for opcode in opcodes.get(start..end)? {
        if let Opcode::BrilligCall {
            predicate, outputs, ..
        } = opcode
        {
            if reduce(predicate, &inference.values).is_some_and(|(value, unknown)| {
                unknown.is_empty() && value.scalar() == Some(F::zero())
            }) {
                // An inactive decomposition may leave its outputs
                // unconstrained. Keep them arbitrary so the later carry
                // must cancel them without assuming the hint returns zero.
                for output in outputs {
                    if let BrilligOutputs::Simple(witness) = output {
                        inference
                            .values
                            .entry(*witness)
                            .or_insert_with(|| Affine::witness(*witness));
                    }
                }
            }
        }
        if !inference.visit(opcode) {
            return None;
        }
    }
    Some(())
}

fn hash_one_block(
    opcode: Option<&Opcode<F>>,
    values: &Values,
    message: &[Affine],
) -> Option<[Witness; sha::STATE_WORDS]> {
    let padded = sha::padded_message(message)?;
    let ([block], []) = padded.as_chunks::<{ sha::BLOCK_BYTES }>() else {
        return None;
    };
    sha::compression(opcode, values, Some((block, &initial_state())))
}

pub(crate) fn check_mutations(opcodes: &[Opcode<F>], inputs: Inputs) -> Result<(), ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidMutation);
    let equations = Equations::new(opcodes);
    let trace = trace(opcodes, &equations, inputs.root_start)?;
    let &[first, last] = trace.nodes.first().ok_or(invalid)?;
    let root = *trace.root.hashes.first().ok_or(invalid)?;
    for (position, first_word, second_word, reason) in [
        (
            first,
            1,
            2,
            ClaimAcirErrorReason::InvalidPreparedStatusTreeNode { depth: 1, level: 0 },
        ),
        (
            root,
            1,
            2,
            ClaimAcirErrorReason::InvalidPreparedStatusTreeRoot { depth: 0 },
        ),
    ] {
        let mut changed = opcodes.to_vec();
        let Some(Opcode::BlackBoxFuncCall(BlackBoxFuncCall::Sha256Compression {
            inputs: block,
            ..
        })) = changed.get_mut(position)
        else {
            return Err(invalid);
        };
        // Reorder the first child bytes, or two words of the length encoding.
        block.swap(first_word, second_word);
        assert_eq!(prove(&changed, inputs), Err(ClaimAcirError(reason)));
    }

    let mut changed = opcodes.to_vec();
    let first_sibling = Witness(inputs.path_start);
    let padding = changed
        .get_mut(last..)
        .ok_or(invalid)?
        .iter_mut()
        .find(|opcode| {
            matches!(opcode, Opcode::AssertZero(expr)
                if expr.q_c.is_zero() && expr.linear_combinations.is_empty()
                    && matches!(expr.mul_terms.as_slice(), [(a, l, r)]
                        if !a.is_zero() && (*l == first_sibling || *r == first_sibling)))
        })
        .ok_or(invalid)?;
    *padding = Opcode::AssertZero(Expression::zero());
    assert_eq!(
        prove(&changed, inputs),
        Err(ClaimAcirError(
            ClaimAcirErrorReason::InvalidPreparedStatusTreePadding { depth: 0, level: 0 },
        ))
    );

    let mut changed = opcodes.to_vec();
    let first_byte = *trace.root.digest.first().ok_or(invalid)?;
    let byte = Affine::witness(first_byte);
    let public = Witness(inputs.root_start);
    let values = Values::from([(first_byte, byte.clone())]);
    let equality = changed
        .get_mut(trace.root.end..)
        .ok_or(invalid)?
        .iter_mut()
        .find(|opcode| {
            matches!(opcode, Opcode::AssertZero(expr)
                if solve_single_unknown(expr, &values) == Some((public, byte.clone())))
        })
        .ok_or(invalid)?;
    *equality = Opcode::AssertZero(Expression::zero());
    assert_eq!(prove(&changed, inputs), Err(invalid_trace()));
    Ok(())
}
