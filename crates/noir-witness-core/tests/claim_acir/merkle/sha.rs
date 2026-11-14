// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{
    circuit::{
        brillig::{BrilligInputs, BrilligOutputs},
        opcodes::BlackBoxFuncCall,
        Opcode,
    },
    native_types::Witness,
    AcirField, FieldElement as F,
};

use super::{
    affine::{evaluate, prove_packing, Affine, Values},
    equations::Equations,
    ClaimAcirError, ClaimAcirErrorReason, Digest, Stage, BYTE_BITS, HASH_COUNT, PREIMAGE_LEN,
};

const WORD_BYTES: usize = 4;
const STATE_WORDS: usize = 8;
const BLOCK_BYTES: usize = 64;
const PADDED_BYTES: usize = 2 * BLOCK_BYTES;
const BYTE_RADIX: u32 = 256;
const HALF_WORD_RADIX: u32 = 65_536;
const HIGH_BYTE_RADIX: u32 = 16_777_216;
const INITIAL_STATE: [u32; STATE_WORDS] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

pub(super) fn trace(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
) -> Result<[Stage; HASH_COUNT], ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidHashTrace);
    let hashes: Vec<_> = opcodes
        .iter()
        .enumerate()
        .filter_map(|(index, opcode)| {
            matches!(
                opcode,
                Opcode::BlackBoxFuncCall(BlackBoxFuncCall::Sha256Compression { .. })
            )
            .then_some(index)
        })
        .collect();
    let start = hashes.len().checked_sub(HASH_COUNT * 2).ok_or(invalid)?;
    let mut stages = Vec::new();
    let (pairs, remainder) = hashes.get(start..).ok_or(invalid)?.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(invalid);
    }
    for [first, second] in pairs {
        let Some(Opcode::BlackBoxFuncCall(BlackBoxFuncCall::Sha256Compression { outputs, .. })) =
            opcodes.get(*second)
        else {
            return Err(invalid);
        };
        let digest = digest_bytes(outputs.as_ref(), equations)?;
        stages.push(Stage {
            end: second.checked_add(1).ok_or(invalid)?,
            digest,
            hashes: vec![*first, *second],
            inner: if stages.is_empty() {
                Some(inner_cut(opcodes.get(..*first).ok_or(invalid)?, equations)?)
            } else {
                None
            },
        });
    }
    stages.try_into().map_err(|_| invalid)
}

fn inner_cut(opcodes: &[Opcode<F>], equations: &Equations<'_>) -> Result<Digest, ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidDigestEncoding);
    let last_hash = opcodes
        .iter()
        .rposition(|opcode| {
            matches!(
                opcode,
                Opcode::BlackBoxFuncCall(BlackBoxFuncCall::Sha256Compression { .. })
            )
        })
        .ok_or(invalid)?;
    let start = last_hash.checked_add(1).ok_or(invalid)?;
    let mut word_parts = Vec::new();
    for opcode in opcodes.get(start..).ok_or(invalid)? {
        let Opcode::BrilligCall {
            inputs, outputs, ..
        } = opcode
        else {
            continue;
        };
        let (
            [BrilligInputs::Single(word), BrilligInputs::Single(radix)],
            [BrilligOutputs::Simple(quotient), BrilligOutputs::Simple(remainder)],
        ) = (inputs.as_slice(), outputs.as_slice())
        else {
            continue;
        };
        // Use the hint only to locate candidate witnesses for the inner
        // digest boundary. The variable-length hash is outside this proof.
        if word.mul_terms.len() != 2 {
            continue;
        }
        let Some(radix) = radix.to_const().and_then(F::try_to_u32) else {
            continue;
        };
        word_parts.push((word, radix, *quotient, *remainder));
    }
    let mut bytes = Vec::new();
    for (word, radix, high, _) in &word_parts {
        if *radix != HIGH_BYTE_RADIX {
            continue;
        }
        let upper_half = word_parts
            .iter()
            .find(|(candidate, radix, _, _)| *candidate == *word && *radix == HALF_WORD_RADIX)
            .map(|(_, _, quotient, _)| *quotient)
            .ok_or(invalid)?;
        let upper = equations
            .divisions(upper_half, BYTE_BITS)
            .next()
            .ok_or(invalid)?
            .remainder;
        let mut low_parts = word_parts
            .iter()
            .filter(|(candidate, radix, _, _)| *candidate == *word && *radix == BYTE_RADIX);
        let (_, _, penultimate_input, _) = low_parts.next().ok_or(invalid)?;
        let (_, _, _, low) = low_parts.next().ok_or(invalid)?;
        let lower = equations
            .divisions(*penultimate_input, BYTE_BITS)
            .next()
            .ok_or(invalid)?
            .remainder;
        bytes.extend([*high, upper, lower, *low]);
    }
    bytes.try_into().map_err(|_| invalid)
}

fn digest_bytes(
    words: &[Witness; STATE_WORDS],
    equations: &Equations<'_>,
) -> Result<Digest, ClaimAcirError> {
    let mut digest = Vec::new();
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidDigestEncoding);
    // The black box supplies u32 words. Each subsequent radix division
    // has bounded operands, including all quotients and remainders.
    // The pinned lowering uses a separate quotient/remainder pair for the
    // low byte. Any change in which witness is consumed is checked at the
    // next hash input and at the final root equality.
    for &word in words {
        let high = equations
            .divisions(word, 24)
            .map(|d| d.quotient)
            .find(|w| equations.fits(*w, 8))
            .ok_or(invalid)?;
        let upper = equations
            .divisions(word, 16)
            .flat_map(|d| equations.divisions(d.quotient, 8))
            .map(|d| d.remainder)
            .next()
            .ok_or(invalid)?;
        let lower = equations
            .divisions(word, 8)
            .flat_map(|d| equations.divisions(d.quotient, 8))
            .map(|d| d.remainder)
            .next()
            .ok_or(invalid)?;
        let low = equations
            .divisions(word, 8)
            .filter_map(|d| {
                // The other extraction also supplies the quotient used
                // to obtain the next higher byte.
                (!equations.divisions(d.quotient, 8).any(|_| true)).then_some(d.remainder)
            })
            .next()
            .ok_or(invalid)?;
        digest.extend([high, upper, lower, low]);
    }
    digest.try_into().map_err(|_| invalid)
}

pub(super) fn verify_hash(
    before: &[Opcode<F>],
    stage: &Stage,
    mut values: Values,
    byte_symbols: &Values,
    preimage: &[Affine],
) -> bool {
    let Some(start) = stage.end.checked_sub(before.len()) else {
        return false;
    };
    let mut padded = preimage.to_vec();
    padded.push(Affine::constant(F::from(0x80_u32)));
    let bit_count = u64::try_from(PREIMAGE_LEN)
        .ok()
        .and_then(|bytes| bytes.checked_mul(8));
    let Some(bit_count) = bit_count else {
        return false;
    };
    let length = bit_count.to_be_bytes();
    let Some(length_offset) = PADDED_BYTES.checked_sub(length.len()) else {
        return false;
    };
    if padded.len() > length_offset {
        return false;
    }
    padded.resize(length_offset, Affine::default());
    padded.extend(length.map(|byte| Affine::constant(F::from(u32::from(byte)))));

    let mut state = INITIAL_STATE.map(|word| Affine::constant(F::from(word)));
    let mut cursor = 0;
    let (blocks, tail) = padded.as_chunks::<BLOCK_BYTES>();
    if !tail.is_empty() || blocks.len() != stage.hashes.len() {
        return false;
    }
    for (block, &hash_position) in blocks.iter().zip(&stage.hashes) {
        let Some(position) = hash_position.checked_sub(start) else {
            return false;
        };
        let Some(segment) = before.get(cursor..position) else {
            return false;
        };
        prove_packing(segment, &mut values, byte_symbols);
        let Some(Opcode::BlackBoxFuncCall(BlackBoxFuncCall::Sha256Compression {
            inputs,
            hash_values,
            outputs,
        })) = before.get(position)
        else {
            return false;
        };
        if !hash_values
            .iter()
            .zip(&state)
            .all(|(input, expected)| evaluate(*input, &values).as_ref() == Some(expected))
            || !inputs
                .iter()
                .zip(block.as_chunks::<WORD_BYTES>().0)
                .all(|(input, bytes)| {
                    let mut expected = Affine::default();
                    for byte in bytes {
                        let previous = expected;
                        expected = byte.clone();
                        expected.add_scaled(&previous, F::from(BYTE_RADIX));
                    }
                    evaluate(*input, &values) == Some(expected)
                })
        {
            return false;
        }
        if outputs
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != STATE_WORDS
            || outputs.iter().any(|output| values.contains_key(output))
        {
            return false;
        }
        for (slot, &output) in state.iter_mut().zip(outputs.iter()) {
            *slot = Affine::witness(output);
            values.insert(output, slot.clone());
        }
        let Some(next) = position.checked_add(1) else {
            return false;
        };
        cursor = next;
    }
    true
}
