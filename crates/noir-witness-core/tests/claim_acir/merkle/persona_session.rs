// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{
    circuit::{opcodes::BlackBoxFuncCall, Opcode},
    native_types::{Expression, Witness},
    AcirField, FieldElement as F,
};

use super::{
    bindings::{expiry_bytes, Preimage},
    canonical, digest_range,
    equations::{Equations, DIVISION_BOUND_BITS},
    poseidon,
    prepared_authorization::{required_signature, Signer},
    prepared_binding::{find_poseidon_digest, find_sha_digest, signature_key_bytes},
    sha, ClaimAcirError, ClaimAcirErrorReason as Reason, Digest, HashLane, BYTE_BITS,
};

#[derive(Clone, Copy)]
pub(crate) enum Persona {
    Public,
    Private,
}

impl Persona {
    const fn tags(self) -> (&'static [u8], &'static [u8]) {
        match self {
            Self::Public => (b"PERS1", b"PSESB1"),
            Self::Private => (b"PERS2", b"PSESB2"),
        }
    }

    const fn other(self) -> Self {
        match self {
            Self::Public => Self::Private,
            Self::Private => Self::Public,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Inputs {
    pub(crate) persona: Persona,
    pub(crate) coordinates: [u32; 2],
    pub(crate) request: [u32; 3],
    pub(crate) expiry: Witness,
    pub(crate) binding: u32,
}

pub(crate) fn check_binding(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    inputs: Inputs,
) -> Result<(), ClaimAcirError> {
    let equations = equations(opcodes)?;
    let (_, tag) = inputs.persona.tags();
    prove_binding(lane, opcodes, &equations, inputs, tag)?;
    let (_, other_tag) = inputs.persona.other().tags();
    assert_eq!(
        prove_binding(lane, opcodes, &equations, inputs, other_tag),
        Err(ClaimAcirError(Reason::InvalidPersonaSessionBinding))
    );
    Ok(())
}

pub(crate) fn check(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    inputs: Inputs,
    signature: u32,
) -> Result<(), ClaimAcirError> {
    check_binding(lane, opcodes, inputs)?;
    let (tag, _) = inputs.persona.tags();
    let (position, output) = prove_signature(lane, opcodes, inputs, signature, tag)?;
    let (other_tag, _) = inputs.persona.other().tags();
    assert_eq!(
        prove_signature(lane, opcodes, inputs, signature, other_tag),
        Err(ClaimAcirError(Reason::InvalidPersonaSessionTranscript))
    );
    check_signature_mutations(lane, opcodes, inputs, signature, position, output, tag)
}

fn equations(opcodes: &[Opcode<F>]) -> Result<Equations<'_>, ClaimAcirError> {
    if F::modulus().bits() <= DIVISION_BOUND_BITS {
        return Err(ClaimAcirError(Reason::UnsupportedField));
    }
    Ok(Equations::new(opcodes))
}

fn prove_binding(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    inputs: Inputs,
    tag: &[u8],
) -> Result<(), ClaimAcirError> {
    let [x, y] = inputs.coordinates.map(digest_range);
    let [challenge, audience, transaction] = inputs.request.map(digest_range);
    let expiry = expiry_bytes(equations, inputs.expiry)?;
    let preimage = Preimage::new(
        tag,
        [
            &x?[..],
            &y?,
            &challenge?,
            &audience?,
            &transaction?,
            &expiry,
        ],
    );
    prove_digest(
        lane,
        opcodes,
        equations,
        &digest_range(inputs.binding)?,
        &preimage,
        Reason::InvalidPersonaSessionBinding,
    )
}

fn prove_signature(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    inputs: Inputs,
    signature: u32,
    tag: &[u8],
) -> Result<(usize, Witness), ClaimAcirError> {
    let equations = equations(opcodes)?;
    let [x, y] = inputs.coordinates;
    let invalid = ClaimAcirError(Reason::InvalidPersonaSessionSignature);
    let (position, output, signed) =
        required_signature(opcodes, &equations, Signer { x, y, signature }).map_err(|_| invalid)?;
    let [challenge, audience, transaction] = inputs.request.map(digest_range);
    let expiry = expiry_bytes(&equations, inputs.expiry)?;
    let preimage = Preimage::new(tag, [&challenge?[..], &audience?, &transaction?, &expiry]);
    prove_digest(
        lane,
        opcodes.get(..position).ok_or(invalid)?,
        &equations,
        &signed,
        &preimage,
        Reason::InvalidPersonaSessionTranscript,
    )?;
    Ok((position, output))
}

fn prove_digest(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    digest: &Digest,
    preimage: &Preimage,
    reason: Reason,
) -> Result<(), ClaimAcirError> {
    let invalid = ClaimAcirError(reason);
    let (stage, canonical_end) = match lane {
        HashLane::Sha256 => {
            // One marker byte and the eight-byte message bit length follow
            // the fixed transcript before rounding to compression blocks.
            const SHA_PADDING: usize = 9;
            const SHA_BLOCK_BYTES: usize = 64;
            let blocks = preimage
                .bytes
                .len()
                .checked_add(SHA_PADDING)
                .ok_or(invalid)?
                .div_ceil(SHA_BLOCK_BYTES);
            (
                find_sha_digest(opcodes, equations, digest, blocks).map_err(|_| invalid)?,
                None,
            )
        }
        HashLane::Poseidon2 => {
            find_poseidon_digest(opcodes, equations, digest).map_err(|_| invalid)?
        }
    };
    let key_bytes = signature_key_bytes(opcodes, equations);
    if preimage
        .symbols
        .keys()
        .any(|byte| !equations.fits(*byte, BYTE_BITS) && !key_bytes.contains(byte))
    {
        return Err(ClaimAcirError(Reason::MissingByteRange));
    }
    let before = opcodes.get(..stage.end).ok_or(invalid)?;
    let mut values = equations.constants.clone();
    values.extend(preimage.symbols.clone());
    let matches = match lane {
        HashLane::Sha256 => {
            sha::verify_hash(before, &stage, values, &preimage.symbols, &preimage.bytes)
        }
        HashLane::Poseidon2 => poseidon::verify_hash(before, &stage, values, &preimage.bytes),
    };
    if !matches {
        return Err(invalid);
    }
    if let Some(end) = canonical_end {
        if !canonical::prove(opcodes.get(stage.end..end).ok_or(invalid)?, &stage.digest) {
            return Err(invalid);
        }
    }
    Ok(())
}

fn check_signature_mutations(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    inputs: Inputs,
    signature: u32,
    position: usize,
    output: Witness,
    tag: &[u8],
) -> Result<(), ClaimAcirError> {
    let invalid = ClaimAcirError(Reason::InvalidMutation);
    let mut changed = opcodes.to_vec();
    let Some(Opcode::BlackBoxFuncCall(BlackBoxFuncCall::EcdsaSecp256r1 { hashed_message, .. })) =
        changed.get_mut(position)
    else {
        return Err(invalid);
    };
    hashed_message.swap(0, 1);
    assert_eq!(
        prove_signature(lane, &changed, inputs, signature, tag),
        Err(ClaimAcirError(Reason::InvalidPersonaSessionTranscript))
    );

    let mut changed = opcodes.to_vec();
    let equality = changed
        .iter_mut()
        .find(|opcode| {
            matches!(opcode,
                Opcode::AssertZero(expr) if expr.mul_terms.is_empty() && matches!(
                    expr.linear_combinations.as_slice(), [(coefficient, witness)]
                    if *witness == output && !coefficient.is_zero() && expr.q_c == -*coefficient
                )
            )
        })
        .ok_or(invalid)?;
    *equality = Opcode::AssertZero(Expression::zero());
    assert_eq!(
        prove_signature(lane, &changed, inputs, signature, tag),
        Err(ClaimAcirError(Reason::InvalidPersonaSessionSignature))
    );
    Ok(())
}
