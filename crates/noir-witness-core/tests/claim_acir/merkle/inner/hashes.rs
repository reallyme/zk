// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeSet;

use acir::{
    circuit::{
        opcodes::{BlackBoxFuncCall, FunctionInput},
        Opcode,
    },
    native_types::Witness,
    AcirField, FieldElement as F,
};

use super::{
    super::{
        affine::{evaluate, Affine, Values},
        poseidon::{IV_SHIFT, RATE, STATE_LEN},
        sha::{pack_word, padded_message, BLOCK_BYTES, INITIAL_STATE, WORD_BYTES},
        InnerStage,
    },
    HashLane, Inference, Program,
};

pub(super) fn prove(
    lane: HashLane,
    program: &Program<'_>,
    inference: Inference<'_>,
    stage: &InnerStage,
    preimage: &[Affine],
) -> bool {
    match lane {
        HashLane::Poseidon2 => poseidon(program, inference, stage, preimage),
        HashLane::Sha256 => sha(program, inference, stage, preimage),
    }
}

fn poseidon(
    program: &Program<'_>,
    mut inference: Inference<'_>,
    stage: &InnerStage,
    preimage: &[Affine],
) -> bool {
    let Some(iv) = u128::try_from(preimage.len())
        .ok()
        .and_then(|length| length.checked_shl(IV_SHIFT))
    else {
        return false;
    };
    let mut state = [
        Affine::default(),
        Affine::default(),
        Affine::default(),
        Affine::constant(F::from(iv)),
    ];
    let mut expected = preimage.chunks(RATE).peekable();
    for (position, opcode) in program.opcodes.iter().enumerate() {
        if let Opcode::BlackBoxFuncCall(BlackBoxFuncCall::Poseidon2Permutation {
            inputs,
            outputs,
        }) = opcode
        {
            if position < stage.first_hash {
                continue;
            }
            let follows = expected.peek().is_some_and(|chunk| {
                let mut absorbed = state.clone();
                for (slot, byte) in absorbed.iter_mut().zip(*chunk) {
                    slot.add_scaled(byte, F::one());
                }
                matches_inputs(inputs, &absorbed, &inference.values)
            });
            // The compiler issues permutations for both sides of runtime
            // decisions. Advance only on inputs determined by the sponge.
            // A skipped output remains an independent field element.
            let Some(outputs) =
                bind_outputs::<STATE_LEN>(outputs, Affine::witness, &mut inference.values)
            else {
                return false;
            };
            if follows {
                expected.next();
                state = outputs;
            }
        } else if !inference.visit(opcode) {
            return false;
        }
    }
    expected.next().is_none()
        && stage
            .field_output
            .and_then(|witness| inference.values.get(&witness))
            == state.first()
}

fn sha(
    program: &Program<'_>,
    mut inference: Inference<'_>,
    stage: &InnerStage,
    preimage: &[Affine],
) -> bool {
    let Some(padded) = padded_message(preimage) else {
        return false;
    };
    let (blocks, _) = padded.as_chunks::<BLOCK_BYTES>();
    let mut blocks = blocks.iter();
    let mut state = INITIAL_STATE.map(|word| Affine::constant(F::from(word)));
    for (position, opcode) in program.opcodes.iter().enumerate() {
        if let Opcode::BlackBoxFuncCall(BlackBoxFuncCall::Sha256Compression {
            inputs,
            hash_values,
            outputs,
        }) = opcode
        {
            if position < stage.first_hash {
                continue;
            }
            if let Some(block) = blocks.next() {
                if !matches_inputs(hash_values.as_ref(), &state, &inference.values) {
                    return false;
                }
                for (input, bytes) in inputs.iter().zip(block.as_chunks::<WORD_BYTES>().0) {
                    if evaluate(*input, &inference.values) != Some(pack_word(bytes)) {
                        return false;
                    }
                }
                let Some(outputs) =
                    bind_outputs(outputs.as_ref(), Affine::word, &mut inference.values)
                else {
                    return false;
                };
                state = outputs;
            } else if bind_outputs::<{ INITIAL_STATE.len() }>(
                outputs.as_ref(),
                Affine::word,
                &mut inference.values,
            )
            .is_none()
            {
                return false;
            }
        } else if !inference.visit(opcode) {
            return false;
        }
    }

    // The final word mux and its byte decompositions occur after the
    // compression opcodes. Match the resulting witnesses used by LEAF1.
    blocks.next().is_none()
        && stage
            .digest
            .as_chunks::<WORD_BYTES>()
            .0
            .iter()
            .zip(&state)
            .all(|(bytes, word)| {
                let words: Option<Vec<_>> = bytes
                    .iter()
                    .map(|byte| inference.values.get(byte).cloned())
                    .collect();
                let Some(words): Option<[Affine; WORD_BYTES]> =
                    words.and_then(|bytes| bytes.try_into().ok())
                else {
                    return false;
                };
                pack_word(&words) == *word
            })
}

fn matches_inputs(inputs: &[FunctionInput<F>], expected: &[Affine], values: &Values) -> bool {
    inputs.len() == expected.len()
        && inputs
            .iter()
            .zip(expected)
            .all(|(input, expected)| evaluate(*input, values).as_ref() == Some(expected))
}

fn bind_outputs<const N: usize>(
    outputs: &[Witness],
    symbol: fn(Witness) -> Affine,
    values: &mut Values,
) -> Option<[Affine; N]> {
    let outputs: &[Witness; N] = outputs.try_into().ok()?;
    if outputs.iter().copied().collect::<BTreeSet<_>>().len() != N
        || outputs.iter().any(|output| values.contains_key(output))
    {
        return None;
    }
    let symbolic = outputs.map(symbol);
    values.extend(outputs.iter().copied().zip(symbolic.iter().cloned()));
    Some(symbolic)
}
