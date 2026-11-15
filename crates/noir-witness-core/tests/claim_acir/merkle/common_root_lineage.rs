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

use crate::layout::{DIGEST_BYTES, DIGEST_LEN, SALT_BYTES};

use super::{
    affine::{evaluate, Affine},
    bindings::Preimage,
    digest_range,
    equations::{Equations, DIVISION_BOUND_BITS},
    inner::locate_nonzero_salt_check,
    prepared_authorization::{required_signature, Signer},
    sha, ClaimAcirError, ClaimAcirErrorReason, Digest, HashLane, Stage, BYTE_BITS,
};

#[path = "common_root_lineage/membership.rs"]
mod membership;

const EXTRACT_DOMAIN: &[u8] = b"ReallyMe/common-credential-root/v1/HKDF-Extract";
const ROOT_TAG: &[u8] = b"BINDMRK1";
const CONTEXT_TAG: &[u8] = b"RMCTX1";
const INNER_PAD: u8 = 0x36;
const OUTER_PAD: u8 = 0x5c;
const FIRST_EXPAND_BLOCK: u8 = 1;

// The compiler folds the first compression of each extract hash because
// the fixed extract key and both pad constants are known at compile time.
const SHA_PREFIX_BLOCKS: [usize; 8] = [3, 1, 1, 2, 4, 4, 2, 2];

#[derive(Clone, Copy)]
pub(crate) struct Inputs {
    pub(crate) wallet_root: u32,
    pub(crate) envelope: u32,
    pub(crate) claim_root: u32,
    pub(crate) issuer: Signer,
    pub(crate) subject: [u32; 2],
    pub(crate) did_hash: u32,
    pub(crate) relationship_nonce: u32,
    pub(crate) claim_salt: u32,
    pub(crate) leaf_index: Witness,
    pub(crate) path_length: Witness,
    pub(crate) path_start: u32,
}

struct Trace {
    signature_result: Witness,
    extract_state: usize,
    first_key_xor: usize,
    claim_salt_rule: usize,
    root_equality: usize,
}

enum HmacKey<'a> {
    Constant(&'a [u8; DIGEST_LEN]),
    Masked(&'a Digest),
}

pub(crate) fn check(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    inputs: Inputs,
) -> Result<(), ClaimAcirError> {
    use ClaimAcirErrorReason::{
        InvalidLineageContext, InvalidLineageExpand, InvalidLineageExtract,
        InvalidLineageRootBinding, InvalidLineageRootEquality, InvalidLineageRootSignature,
        MissingLineageClaimSalt, MissingLineageSlotZero,
    };

    let trace = prove(lane, opcodes, inputs)?;
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidMutation);
    let mut wrong_extract = opcodes.to_vec();
    let Some(Opcode::BlackBoxFuncCall(BlackBoxFuncCall::Sha256Compression { hash_values, .. })) =
        wrong_extract.get_mut(trace.extract_state)
    else {
        return Err(invalid);
    };
    *hash_values.first_mut().ok_or(invalid)? = FunctionInput::Constant(F::zero());
    assert_eq!(
        prove(lane, &wrong_extract, inputs).map(|_| ()),
        Err(ClaimAcirError(InvalidLineageExtract))
    );

    let mut wrong_expand = opcodes.to_vec();
    let Some(Opcode::BlackBoxFuncCall(BlackBoxFuncCall::XOR { lhs, rhs, .. })) =
        wrong_expand.get_mut(trace.first_key_xor)
    else {
        return Err(invalid);
    };
    let equations = Equations::new(opcodes);
    let folded_pad = |value| {
        evaluate(value, &equations.constants).and_then(|value| value.scalar())
            == Some(F::from(u32::from(INNER_PAD)))
    };
    if folded_pad(*rhs) {
        *rhs = FunctionInput::Constant(F::zero());
    } else if folded_pad(*lhs) {
        *lhs = FunctionInput::Constant(F::zero());
    } else {
        return Err(invalid);
    }
    assert_eq!(
        prove(lane, &wrong_expand, inputs).map(|_| ()),
        Err(ClaimAcirError(InvalidLineageExpand))
    );

    let wrong_context = Inputs {
        relationship_nonce: inputs.did_hash,
        ..inputs
    };
    assert_eq!(
        prove(lane, opcodes, wrong_context).map(|_| ()),
        Err(ClaimAcirError(InvalidLineageContext))
    );
    let wrong_envelope = Inputs {
        envelope: inputs.claim_root,
        ..inputs
    };
    assert_eq!(
        prove(lane, opcodes, wrong_envelope).map(|_| ()),
        Err(ClaimAcirError(InvalidLineageRootBinding))
    );

    for (witness, value, reason) in [
        (
            trace.signature_result,
            F::one(),
            InvalidLineageRootSignature,
        ),
        (inputs.leaf_index, F::zero(), MissingLineageSlotZero),
    ] {
        let mut changed = opcodes.to_vec();
        let constraint = changed
            .iter_mut()
            .find(|opcode| {
                matches!(opcode, Opcode::AssertZero(expr)
                if expr.mul_terms.is_empty()
                    && matches!(expr.linear_combinations.as_slice(), [(a, w)]
                        if *w == witness && !a.is_zero() && expr.q_c == -*a * value))
            })
            .ok_or(invalid)?;
        *constraint = Opcode::AssertZero(Expression::zero());
        assert_eq!(
            prove(lane, &changed, inputs).map(|_| ()),
            Err(ClaimAcirError(reason))
        );
    }
    for (position, reason) in [
        (trace.claim_salt_rule, MissingLineageClaimSalt),
        (trace.root_equality, InvalidLineageRootEquality),
    ] {
        let mut changed = opcodes.to_vec();
        *changed.get_mut(position).ok_or(invalid)? = Opcode::AssertZero(Expression::zero());
        assert_eq!(
            prove(lane, &changed, inputs).map(|_| ()),
            Err(ClaimAcirError(reason))
        );
    }
    Ok(())
}

fn prove(lane: HashLane, opcodes: &[Opcode<F>], inputs: Inputs) -> Result<Trace, ClaimAcirError> {
    use ClaimAcirErrorReason::{
        InvalidLineageContext, InvalidLineageExpand, InvalidLineageExtract,
        InvalidLineageRootBinding, InvalidLineageRootSignature, MissingLineageClaimSalt,
    };
    if F::modulus().bits() <= DIVISION_BOUND_BITS {
        return Err(ClaimAcirError(ClaimAcirErrorReason::UnsupportedField));
    }
    let equations = Equations::new(opcodes);
    check_private_byte_ranges(&equations, inputs)?;
    let [_, extract_inner, extract_outer, root_binding, _, context, expand_inner, expand_outer] =
        sha::ordered_stages(opcodes, &equations, 0, SHA_PREFIX_BLOCKS)?;

    let envelope = digest_range(inputs.envelope)?;
    let claim_root = digest_range(inputs.claim_root)?;
    let (_, signature_result, signed_digest) =
        required_signature(opcodes, &equations, inputs.issuer)
            .map_err(|_| ClaimAcirError(InvalidLineageRootSignature))?;
    verify_sha(
        opcodes,
        &equations,
        &root_binding,
        &Preimage::new(ROOT_TAG, [&envelope[..], &claim_root]),
        InvalidLineageRootBinding,
    )?;
    if !root_binding
        .digest
        .iter()
        .zip(signed_digest)
        .all(|(&expected, actual)| equations.equal(expected, actual))
    {
        return Err(ClaimAcirError(InvalidLineageRootBinding));
    }

    let wallet_root = digest_range(inputs.wallet_root)?;
    let extract_salt =
        sha::digest_constants(EXTRACT_DOMAIN).ok_or(ClaimAcirError(InvalidLineageExtract))?;
    for (stage, pad, message) in [
        (&extract_inner, INNER_PAD, &wallet_root),
        (&extract_outer, OUTER_PAD, &extract_inner.digest),
    ] {
        let padded = hmac_preimage(HmacKey::Constant(&extract_salt), pad, message, false);
        verify_sha(opcodes, &equations, stage, &padded, InvalidLineageExtract)?;
    }

    let issuer_x = digest_range(inputs.issuer.x)?;
    let issuer_y = digest_range(inputs.issuer.y)?;
    let [subject_x, subject_y] = inputs.subject.map(digest_range);
    let did = digest_range(inputs.did_hash)?;
    let nonce = digest_range(inputs.relationship_nonce)?;
    let transcript = Preimage::new(
        CONTEXT_TAG,
        [
            &issuer_x[..],
            &issuer_y,
            &did,
            &subject_x?,
            &subject_y?,
            &nonce,
        ],
    );
    verify_sha(
        opcodes,
        &equations,
        &context,
        &transcript,
        InvalidLineageContext,
    )?;

    let mut first_key_xor = None;
    for (stage, pad, message, counter) in [
        (&expand_inner, INNER_PAD, &context.digest, true),
        (&expand_outer, OUTER_PAD, &expand_inner.digest, false),
    ] {
        let before = *stage
            .hashes
            .first()
            .ok_or(ClaimAcirError(InvalidLineageExpand))?;
        let (key, first) = xor_key(opcodes, &equations, before, &extract_outer.digest, pad)
            .ok_or(ClaimAcirError(InvalidLineageExpand))?;
        first_key_xor.get_or_insert(first);
        let padded = hmac_preimage(HmacKey::Masked(&key), pad, message, counter);
        verify_sha(opcodes, &equations, stage, &padded, InvalidLineageExpand)?;
    }

    let salt_end = inputs
        .claim_salt
        .checked_add(SALT_BYTES)
        .ok_or(ClaimAcirError(MissingLineageClaimSalt))?;
    let salt: Vec<_> = (inputs.claim_salt..salt_end).map(Witness).collect();
    let before = *root_binding
        .hashes
        .first()
        .ok_or(ClaimAcirError(MissingLineageClaimSalt))?;
    let salt_check = opcodes
        .get(..before)
        .ok_or(ClaimAcirError(MissingLineageClaimSalt))?;
    for private_input in [&wallet_root, &did, &nonce] {
        locate_nonzero_salt_check(salt_check, &equations.constants, private_input)
            .ok_or(ClaimAcirError(InvalidLineageContext))?;
    }
    let claim_salt_rule = locate_nonzero_salt_check(salt_check, &equations.constants, &salt)
        .ok_or(ClaimAcirError(MissingLineageClaimSalt))?;
    let root_equality = membership::verify(
        lane,
        opcodes,
        &equations,
        inputs,
        membership::DerivedClaim {
            context: context.digest,
            tag: expand_outer.digest,
            salt: &salt,
            start: expand_outer.end,
        },
    )?;
    Ok(Trace {
        signature_result,
        extract_state: *extract_inner
            .hashes
            .first()
            .ok_or(ClaimAcirError(InvalidLineageExtract))?,
        first_key_xor: first_key_xor.ok_or(ClaimAcirError(InvalidLineageExpand))?,
        claim_salt_rule,
        root_equality,
    })
}

fn check_private_byte_ranges(
    equations: &Equations<'_>,
    inputs: Inputs,
) -> Result<(), ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::MissingByteRange);
    let [x, y] = inputs.subject;
    let fields = [
        (inputs.envelope, DIGEST_BYTES),
        (inputs.claim_root, DIGEST_BYTES),
        (inputs.wallet_root, DIGEST_BYTES),
        (x, DIGEST_BYTES),
        (y, DIGEST_BYTES),
        (inputs.did_hash, DIGEST_BYTES),
        (inputs.relationship_nonce, DIGEST_BYTES),
        (inputs.claim_salt, SALT_BYTES),
    ];
    for (start, length) in fields {
        let end = start.checked_add(length).ok_or(invalid)?;
        if !(start..end)
            .map(Witness)
            .all(|byte| equations.fits(byte, BYTE_BITS))
        {
            return Err(invalid);
        }
    }
    Ok(())
}

fn verify_sha(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    stage: &Stage,
    preimage: &Preimage,
    reason: ClaimAcirErrorReason,
) -> Result<(), ClaimAcirError> {
    let invalid = ClaimAcirError(reason);
    let before = opcodes.get(..stage.end).ok_or(invalid)?;
    let mut values = equations.constants.clone();
    values.extend(preimage.symbols.clone());
    sha::verify_hash(before, stage, values, &preimage.symbols, &preimage.bytes)
        .then_some(())
        .ok_or(invalid)
}

fn xor_key(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    before: usize,
    key: &Digest,
    pad: u8,
) -> Option<(Digest, usize)> {
    let mut bytes = Vec::new();
    let mut first = None;
    for &byte in key {
        let (position, output) = opcodes.get(..before)?.iter().enumerate().find_map(
            |(index, opcode)| {
                let Opcode::BlackBoxFuncCall(BlackBoxFuncCall::XOR {
                    lhs,
                    rhs,
                    num_bits,
                    output,
                }) = opcode
                else {
                    return None;
                };
                let key_part =
                    |input| matches!(input, FunctionInput::Witness(w) if equations.equal(byte, w));
                let pad_part = |input| {
                    evaluate(input, &equations.constants).and_then(|value| value.scalar())
                        == Some(F::from(u32::from(pad)))
                };
                (*num_bits == BYTE_BITS
                    && ((key_part(*lhs) && pad_part(*rhs)) || (key_part(*rhs) && pad_part(*lhs))))
                .then_some((index, *output))
            },
        )?;
        bytes.push(output);
        first.get_or_insert(position);
    }
    Some((bytes.try_into().ok()?, first?))
}

fn hmac_preimage(key: HmacKey<'_>, pad: u8, message: &Digest, counter: bool) -> Preimage {
    let mut preimage = match key {
        HmacKey::Constant(key) => {
            let mut preimage = Preimage::new(b"", std::iter::empty());
            preimage
                .bytes
                .extend(key.iter().map(|byte| byte_constant(byte ^ pad)));
            preimage
        }
        HmacKey::Masked(key) => Preimage::new(b"", [&key[..]]),
    };
    preimage.bytes.resize(sha::BLOCK_BYTES, byte_constant(pad));
    let mut tail = Preimage::new(b"", [&message[..]]);
    if counter {
        tail.bytes.push(byte_constant(FIRST_EXPAND_BLOCK));
    }
    preimage.bytes.append(&mut tail.bytes);
    preimage.symbols.append(&mut tail.symbols);
    preimage
}

fn byte_constant(value: u8) -> Affine {
    Affine::constant(F::from(u32::from(value)))
}
