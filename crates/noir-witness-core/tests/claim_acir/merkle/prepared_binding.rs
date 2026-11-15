// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{
    circuit::{
        opcodes::{BlackBoxFuncCall, FunctionInput},
        Opcode,
    },
    native_types::{Expression, Witness},
    AcirField, FieldElement as F,
};

use super::{
    affine::{evaluate, Affine},
    bindings::{expiry_bytes, Preimage},
    canonical, digest_range,
    equations::{Equations, DIVISION_BOUND_BITS},
    poseidon, sha, ClaimAcirError, ClaimAcirErrorReason, Digest, HashLane, Stage, BYTE_BITS,
};
use std::collections::BTreeSet;

const PREPARED_BINDING_TAG: &[u8] = b"PRECB2";
const FIELD_DIGEST_BYTES: usize = 32;
const PREPARED_PREIMAGE_BYTES: usize =
    PREPARED_BINDING_TAG.len() + 9 * FIELD_DIGEST_BYTES + 2 * size_of::<u64>();
const SHA_SUFFIX_BYTES: usize = 1 + size_of::<u64>();
const SHA_BLOCKS: usize = (PREPARED_PREIMAGE_BYTES + SHA_SUFFIX_BYTES).div_ceil(sha::BLOCK_BYTES);
const PUBLIC_BYTE_PREFIX_END: u32 = 160;

pub(crate) fn prove(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    hidden_field_starts: [u32; 4],
) -> Result<(), ClaimAcirError> {
    if F::modulus().bits() <= DIVISION_BOUND_BITS {
        return Err(ClaimAcirError(ClaimAcirErrorReason::UnsupportedField));
    }
    let equations = Equations::new(opcodes);
    let [envelope, root, subject_x, subject_y] = hidden_field_starts;
    let public_binding = digest_range(162)?;
    let fields = [
        digest_range(0)?,
        digest_range(32)?,
        digest_range(envelope)?,
        digest_range(root)?,
        digest_range(subject_x)?,
        digest_range(subject_y)?,
        digest_range(64)?,
        digest_range(96)?,
        digest_range(128)?,
    ];
    let from = expiry_bytes(&equations, Witness(160))?;
    let until = expiry_bytes(&equations, Witness(161))?;
    let preimage = Preimage::new(
        PREPARED_BINDING_TAG,
        fields
            .iter()
            .map(|bytes| bytes.as_slice())
            .chain([&from[..], &until]),
    );
    let signature_key_bytes = signature_key_bytes(opcodes, &equations);
    if let Some(byte) = unbounded_prepared_byte(&equations, &signature_key_bytes, &preimage) {
        return Err(ClaimAcirError(
            ClaimAcirErrorReason::MissingPreparedBindingInputRange { witness: byte.0 },
        ));
    }
    let (stage, canonical_end) = match lane {
        HashLane::Sha256 => (
            find_sha_digest(opcodes, &equations, &public_binding, SHA_BLOCKS)?,
            None,
        ),
        HashLane::Poseidon2 => find_poseidon_digest(opcodes, &equations, &public_binding)?,
    };
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidPreparedBindingHash);
    let trace = opcodes.get(..stage.end).ok_or(invalid)?;
    let mut values = equations.constants.clone();
    values.extend(preimage.symbols.clone());
    let valid = match lane {
        HashLane::Sha256 => {
            sha::verify_hash(trace, &stage, values, &preimage.symbols, &preimage.bytes)
        }
        HashLane::Poseidon2 => poseidon::verify_hash(trace, &stage, values, &preimage.bytes),
    };
    if !valid {
        return Err(invalid);
    }
    if let Some(end) = canonical_end {
        let constraints = opcodes.get(stage.end..end).ok_or(invalid)?;
        if !canonical::prove(constraints, &stage.digest) {
            return Err(ClaimAcirError(ClaimAcirErrorReason::InvalidDigestEncoding));
        }
    }
    Ok(())
}

pub(super) fn unbounded_prepared_byte(
    equations: &Equations<'_>,
    signature_key_bytes: &BTreeSet<Witness>,
    preimage: &Preimage,
) -> Option<Witness> {
    // The raw ABI bounds the first five public byte arrays. A private input
    // requires its own range constraint or a required P-256 key byte operand.
    preimage.symbols.keys().copied().find(|byte| {
        byte.0 >= PUBLIC_BYTE_PREFIX_END
            && !equations.fits(*byte, BYTE_BITS)
            && !signature_key_bytes.contains(byte)
    })
}

pub(super) fn signature_key_bytes(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
) -> BTreeSet<Witness> {
    opcodes
        .iter()
        .filter_map(|opcode| {
            let Opcode::BlackBoxFuncCall(BlackBoxFuncCall::EcdsaSecp256r1 {
                public_key_x,
                public_key_y,
                predicate,
                output,
                ..
            }) = opcode
            else {
                return None;
            };
            // The verifier enforces byte widths inside the signature opcode.
            // Rely only on a signature check that is enabled and must succeed.
            if evaluate(*predicate, &equations.constants).and_then(|value| value.scalar())
                != Some(F::one())
                || equations.constants.get(output).and_then(Affine::scalar) != Some(F::one())
            {
                return None;
            }
            Some(public_key_x.iter().chain(public_key_y.iter()))
        })
        .flatten()
        .filter_map(|input| match input {
            FunctionInput::Witness(witness) => Some(*witness),
            FunctionInput::Constant(_) => None,
        })
        .collect()
}

pub(super) fn find_sha_digest(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    public: &Digest,
    block_count: usize,
) -> Result<Stage, ClaimAcirError> {
    let missing = ClaimAcirError(ClaimAcirErrorReason::MissingPreparedBindingDigest);
    let hashes: Vec<_> = sha::compression_positions(opcodes).collect();
    for (index, &last) in hashes.iter().enumerate().rev() {
        let Some(Opcode::BlackBoxFuncCall(BlackBoxFuncCall::Sha256Compression { outputs, .. })) =
            opcodes.get(last)
        else {
            return Err(missing);
        };
        let Ok(digest) = sha::digest_bytes(outputs.as_ref(), equations) else {
            continue;
        };
        if equal_digests(equations, &digest, public) {
            let offset = index.checked_add(1).ok_or(missing)?;
            let start = offset.checked_sub(block_count).ok_or(missing)?;
            return Ok(Stage {
                end: last.checked_add(1).ok_or(missing)?,
                digest,
                hashes: hashes.get(start..offset).ok_or(missing)?.to_vec(),
            });
        }
    }
    Err(missing)
}

pub(super) fn find_poseidon_digest(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    public: &Digest,
) -> Result<(Stage, Option<usize>), ClaimAcirError> {
    let missing = ClaimAcirError(ClaimAcirErrorReason::MissingPreparedBindingDigest);
    let stages = poseidon::collect_stages(opcodes, equations)?;
    let position = stages
        .iter()
        .position(|stage| equal_digests(equations, &stage.digest, public))
        .ok_or(missing)?;
    let end = stages
        .get(position.checked_add(1).ok_or(missing)?)
        .and_then(|stage| stage.hashes.first())
        .copied()
        .unwrap_or(opcodes.len());
    let stage = stages.into_iter().nth(position).ok_or(missing)?;
    Ok((stage, Some(end)))
}

fn equal_digests(equations: &Equations<'_>, left: &Digest, right: &Digest) -> bool {
    left.iter()
        .zip(right)
        .all(|(left, right)| equations.equal(*left, *right))
}

pub(crate) fn check_equality_mutation(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    hidden_field_starts: [u32; 4],
) -> Result<(), ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidMutation);
    let last_binding_byte = Witness(193);
    let mut changed = opcodes.to_vec();
    let equality = changed.iter_mut().find(|opcode| {
        matches!(opcode, Opcode::AssertZero(expr)
            if expr.q_c.is_zero() && expr.mul_terms.is_empty()
                && matches!(expr.linear_combinations.as_slice(), [(a, left), (b, right)]
                    if !a.is_zero() && *a == -*b && (*left == last_binding_byte || *right == last_binding_byte)))
    }).ok_or(invalid)?;
    *equality = Opcode::AssertZero(Expression::zero());
    assert_eq!(
        prove(lane, &changed, hidden_field_starts),
        Err(ClaimAcirError(
            ClaimAcirErrorReason::MissingPreparedBindingDigest
        )),
    );
    Ok(())
}
