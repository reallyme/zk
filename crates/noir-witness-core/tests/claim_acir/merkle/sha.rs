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
use acvm::blackbox_solver::sha256_compression;

use super::{
    affine::{evaluate, prove_packing, Affine, Values},
    equations::Equations,
    ClaimAcirError, ClaimAcirErrorReason, Digest, InnerStage, Stage, BYTE_BITS, HASH_COUNT,
};

pub(super) const WORD_BYTES: usize = 4;
pub(super) const STATE_WORDS: usize = 8;
pub(super) const BLOCK_BYTES: usize = 64;
pub(super) const BYTE_RADIX: u32 = 256;
const HALF_WORD_RADIX: u32 = 65_536;
const HIGH_BYTE_RADIX: u32 = 16_777_216;
pub(super) const INITIAL_STATE: [u32; STATE_WORDS] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

pub(super) fn trace(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
) -> Result<(InnerStage, [Stage; HASH_COUNT]), ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidHashTrace);
    let hashes: Vec<_> = compression_positions(opcodes).collect();
    let start = hashes.len().checked_sub(HASH_COUNT * 2).ok_or(invalid)?;
    let leaf_start = *hashes.get(start).ok_or(invalid)?;
    let first_hash = *hashes
        .get(start.checked_sub(2).ok_or(invalid)?)
        .ok_or(invalid)?;
    let inner = InnerStage {
        first_hash,
        leaf_start,
        digest: inner_cut(opcodes.get(..leaf_start).ok_or(invalid)?, equations)?,
        field_output: None,
    };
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
        });
    }
    Ok((inner, stages.try_into().map_err(|_| invalid)?))
}

pub(super) fn compression_positions(opcodes: &[Opcode<F>]) -> impl Iterator<Item = usize> + '_ {
    opcodes.iter().enumerate().filter_map(|(index, opcode)| {
        matches!(
            opcode,
            Opcode::BlackBoxFuncCall(BlackBoxFuncCall::Sha256Compression { .. })
        )
        .then_some(index)
    })
}

pub(super) fn ordered_stages<const N: usize>(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    start: usize,
    block_counts: [usize; N],
) -> Result<[Stage; N], ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidHashTrace);
    let mut positions = compression_positions(opcodes).skip_while(|position| *position < start);
    let mut stages = Vec::new();
    for count in block_counts {
        let hashes: Vec<_> = positions.by_ref().take(count).collect();
        if hashes.len() != count {
            return Err(invalid);
        }
        let last = *hashes.last().ok_or(invalid)?;
        let Some(Opcode::BlackBoxFuncCall(BlackBoxFuncCall::Sha256Compression { outputs, .. })) =
            opcodes.get(last)
        else {
            return Err(invalid);
        };
        stages.push(Stage {
            end: last.checked_add(1).ok_or(invalid)?,
            digest: digest_bytes(outputs, equations)?,
            hashes,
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
        let Some(radix) = radix.to_const().and_then(F::try_to_u32) else {
            continue;
        };
        word_parts.push((word, radix, *quotient, *remainder));
    }
    // Each mux word starts with a 24-bit division. Some guarded paths
    // put the same word in a fresh witness before dividing it again.
    // The hint only locates candidate bytes. The digest checker proves
    // the selected bytes from the constrained compression outputs.
    let boundaries: Vec<_> = word_parts
        .iter()
        .enumerate()
        .filter_map(|(position, (word, radix, _, _))| {
            (*radix == HIGH_BYTE_RADIX && word.mul_terms.len() == 2).then_some(position)
        })
        .chain([word_parts.len()])
        .collect();
    let mut bytes = Vec::new();
    for window in boundaries.windows(2) {
        let [start, end] = window else {
            return Err(invalid);
        };
        let [(_, _, high, _), rest @ ..] = word_parts.get(*start..*end).ok_or(invalid)? else {
            return Err(invalid);
        };
        let (word, _, upper_half, _) = rest
            .iter()
            .find(|(_, radix, _, _)| *radix == HALF_WORD_RADIX)
            .ok_or(invalid)?;
        let upper = equations
            .divisions(*upper_half, BYTE_BITS)
            .next()
            .ok_or(invalid)?
            .remainder;
        let mut low_parts = rest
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

pub(super) fn digest_bytes(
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
    let Some(padded) = padded_message(preimage) else {
        return false;
    };

    let mut cursor = 0;
    let (blocks, tail) = padded.as_chunks::<BLOCK_BYTES>();
    if !tail.is_empty() || stage.hashes.is_empty() {
        return false;
    }
    let Some(folded) = blocks.len().checked_sub(stage.hashes.len()) else {
        return false;
    };
    let Some((constant_prefix, emitted)) = blocks.split_at_checked(folded) else {
        return false;
    };
    // The compiler can fold initial blocks whose bytes are all constant.
    // Recompute their chaining state from the statement's exact constants.
    let Some(initial) = constant_state(constant_prefix) else {
        return false;
    };
    let mut state = initial.map(|word| Affine::constant(F::from(word)));
    for (block, &hash_position) in emitted.iter().zip(&stage.hashes) {
        let Some(position) = hash_position.checked_sub(start) else {
            return false;
        };
        let Some(segment) = before.get(cursor..position) else {
            return false;
        };
        prove_packing(segment, &mut values, byte_symbols);
        let Some(outputs) = compression(before.get(position), &values, Some((block, &state)))
        else {
            return false;
        };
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

pub(super) fn digest_constants(message: &[u8]) -> Option<DigestBytes> {
    let bytes: Vec<_> = message
        .iter()
        .map(|byte| Affine::constant(F::from(u32::from(*byte))))
        .collect();
    let padded = padded_message(&bytes)?;
    let (blocks, []) = padded.as_chunks::<BLOCK_BYTES>() else {
        return None;
    };
    let words = constant_state(blocks)?;
    words
        .into_iter()
        .flat_map(u32::to_be_bytes)
        .collect::<Vec<_>>()
        .try_into()
        .ok()
}

type DigestBytes = [u8; WORD_BYTES * STATE_WORDS];

fn constant_state(blocks: &[[Affine; BLOCK_BYTES]]) -> Option<[u32; STATE_WORDS]> {
    let mut state = INITIAL_STATE;
    for block in blocks {
        let mut words = [0_u32; BLOCK_BYTES / WORD_BYTES];
        for (word, bytes) in words.iter_mut().zip(block.as_chunks::<WORD_BYTES>().0) {
            *word = pack_word(bytes).scalar()?.try_to_u32()?;
        }
        sha256_compression(&mut state, &words);
    }
    Some(state)
}

pub(super) fn compression(
    opcode: Option<&Opcode<F>>,
    values: &Values,
    expected: Option<(&[Affine; BLOCK_BYTES], &[Affine; STATE_WORDS])>,
) -> Option<[Witness; STATE_WORDS]> {
    let Opcode::BlackBoxFuncCall(BlackBoxFuncCall::Sha256Compression {
        inputs,
        hash_values,
        outputs,
    }) = opcode?
    else {
        return None;
    };
    if let Some((block, state)) = expected {
        if !hash_values
            .iter()
            .zip(state)
            .all(|(input, expected)| evaluate(*input, values).as_ref() == Some(expected))
            || !inputs
                .iter()
                .zip(block.as_chunks::<WORD_BYTES>().0)
                .all(|(input, bytes)| evaluate(*input, values) == Some(pack_word(bytes)))
        {
            return None;
        }
    }
    let words = **outputs;
    if words
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>()
        .len()
        != STATE_WORDS
        || words.iter().any(|output| values.contains_key(output))
    {
        return None;
    }
    Some(words)
}

pub(super) fn padded_message(preimage: &[Affine]) -> Option<Vec<Affine>> {
    let bit_count = u64::try_from(preimage.len()).ok()?.checked_mul(8)?;
    let length = bit_count.to_be_bytes();
    let appended = 1_usize.checked_add(length.len())?;
    let blocks = preimage.len().checked_add(appended)?.div_ceil(BLOCK_BYTES);
    let length_offset = blocks.checked_mul(BLOCK_BYTES)?.checked_sub(length.len())?;
    let mut padded = preimage.to_vec();
    padded.push(Affine::constant(F::from(0x80_u32)));
    padded.resize(length_offset, Affine::default());
    padded.extend(length.map(|byte| Affine::constant(F::from(u32::from(byte)))));
    Some(padded)
}

pub(super) fn pack_word(bytes: &[Affine; WORD_BYTES]) -> Affine {
    let mut word = Affine::default();
    for byte in bytes {
        let previous = word;
        word = byte.clone();
        word.add_scaled(&previous, F::from(BYTE_RADIX));
    }
    word
}
