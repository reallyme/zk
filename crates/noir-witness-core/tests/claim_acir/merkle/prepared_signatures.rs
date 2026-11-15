// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeSet;

use acir::{
    circuit::{opcodes::BlackBoxFuncCall, Opcode},
    native_types::{Expression, Witness},
    AcirField, FieldElement as F,
};

use super::{
    affine::{Affine, Values},
    bindings::Preimage,
    canonical, digest_range,
    equations::{Equations, DIVISION_BOUND_BITS},
    poseidon,
    prepared_authorization::{check_compressed_prefix, required_signature, Signer},
    prepared_binding::{
        find_poseidon_digest, find_sha_digest, signature_key_bytes, unbounded_prepared_byte,
    },
    sha, ClaimAcirError, ClaimAcirErrorReason, Digest, HashLane, DIGEST_BYTES,
};

const SUBJECT_TAG: &[u8] = b"BINDSUB1";
const CLAIM_ROOT_TAG: &[u8] = b"BINDMRK1";
const LINK_TAG: &[u8] = b"LINK1";
const ISSUER_X: u32 = 0;
const ISSUER_Y: u32 = DIGEST_BYTES;
const ISSUER_TRANSCRIPT_BLOCKS: usize = 2;
const HOLDER_LINK_BLOCKS: usize = 1;

#[derive(Clone, Copy, Debug)]
pub(crate) enum Edge {
    Envelope {
        envelope: u32,
        signature: u32,
    },
    Subject {
        envelope: u32,
        subject: [u32; 2],
        signature: u32,
    },
    ClaimRoot {
        envelope: u32,
        root: u32,
        signature: u32,
    },
    SubjectLink {
        subject: Signer,
        target: [u32; 2],
    },
}

pub(crate) fn prove(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    edge: Edge,
) -> Result<(), ClaimAcirError> {
    locate_verified_edge(lane, opcodes, edge).map(|_| ())
}

fn locate_verified_edge(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    edge: Edge,
) -> Result<(usize, Witness), ClaimAcirError> {
    if F::modulus().bits() <= DIVISION_BOUND_BITS {
        return Err(ClaimAcirError(ClaimAcirErrorReason::UnsupportedField));
    }
    let equations = Equations::new(opcodes);
    let signer = match edge {
        Edge::SubjectLink { subject, .. } => subject,
        Edge::Envelope { signature, .. }
        | Edge::Subject { signature, .. }
        | Edge::ClaimRoot { signature, .. } => Signer {
            x: ISSUER_X,
            y: ISSUER_Y,
            signature,
        },
    };
    let signature_error = match edge {
        Edge::SubjectLink { .. } => ClaimAcirErrorReason::InvalidPreparedSubjectLink,
        _ => ClaimAcirErrorReason::InvalidPreparedIssuerSignature,
    };
    let (position, result, digest) = required_signature(opcodes, &equations, signer)
        .map_err(|_| ClaimAcirError(signature_error))?;
    let prefix = opcodes
        .get(..position)
        .ok_or(ClaimAcirError(signature_error))?;
    let key_bytes = signature_key_bytes(opcodes, &equations);
    let valid = match edge {
        // The canonical envelope supplied to this stage is already hashed.
        Edge::Envelope { envelope, .. } => digest
            .iter()
            .zip(digest_range(envelope)?)
            .all(|(actual, expected)| equations.equal(*actual, expected)),
        Edge::Subject {
            envelope,
            subject: [x, y],
            ..
        } => {
            let envelope = digest_range(envelope)?;
            let x = digest_range(x)?;
            let y = digest_range(y)?;
            let signed = Preimage::new(SUBJECT_TAG, [&envelope[..], &x, &y]);
            verify_issuer_digest(prefix, &equations, &key_bytes, &digest, &signed)
        }
        Edge::ClaimRoot { envelope, root, .. } => {
            let envelope = digest_range(envelope)?;
            let root = digest_range(root)?;
            let signed = Preimage::new(CLAIM_ROOT_TAG, [&envelope[..], &root]);
            verify_issuer_digest(prefix, &equations, &key_bytes, &digest, &signed)
        }
        Edge::SubjectLink { target, .. } => {
            verify_subject_link(lane, prefix, &equations, &key_bytes, &digest, target)?
        }
    };
    if !valid {
        return Err(ClaimAcirError(
            ClaimAcirErrorReason::InvalidPreparedSignatureDigest,
        ));
    }
    Ok((position, result))
}

fn verify_issuer_digest(
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    key_bytes: &BTreeSet<Witness>,
    digest: &Digest,
    preimage: &Preimage,
) -> bool {
    let Ok(stage) = find_sha_digest(opcodes, equations, digest, ISSUER_TRANSCRIPT_BLOCKS) else {
        return false;
    };
    let Some(before) = opcodes.get(..stage.end) else {
        return false;
    };
    let Some(values) = input_values(equations, key_bytes, preimage) else {
        return false;
    };
    sha::verify_hash(before, &stage, values, &preimage.symbols, &preimage.bytes)
}

fn verify_subject_link(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    equations: &Equations<'_>,
    key_bytes: &BTreeSet<Witness>,
    digest: &Digest,
    [x, y]: [u32; 2],
) -> Result<bool, ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidPreparedSignatureDigest);
    let x = digest_range(x)?;
    let y = digest_range(y)?;
    let last_y = *y.last().ok_or(invalid)?;
    let stage = match lane {
        HashLane::Sha256 => {
            find_sha_digest(opcodes, equations, digest, HOLDER_LINK_BLOCKS).map_err(|_| invalid)?
        }
        HashLane::Poseidon2 => {
            let (stage, _) =
                find_poseidon_digest(opcodes, equations, digest).map_err(|_| invalid)?;
            // A different byte representation of the same field element
            // could give the P-256 opcode a different signed message.
            if !canonical::prove(opcodes.get(stage.end..).ok_or(invalid)?, &stage.digest) {
                return Err(invalid);
            }
            stage
        }
    };
    let before = opcodes.get(..stage.end).ok_or(invalid)?;
    let mut signed = Preimage::new(LINK_TAG, [&x[..]]);
    let values = input_values(equations, key_bytes, &signed).ok_or(invalid)?;
    signed.bytes.insert(LINK_TAG.len(), Affine::default());
    Ok(check_compressed_prefix(
        equations,
        last_y,
        |prefix, control, value| {
            let mut bytes = signed.bytes.clone();
            let Some(slot) = bytes.get_mut(LINK_TAG.len()) else {
                return false;
            };
            *slot = prefix;
            let mut values = values.clone();
            values.insert(control, value);
            match lane {
                HashLane::Sha256 => {
                    sha::verify_hash(before, &stage, values, &signed.symbols, &bytes)
                }
                HashLane::Poseidon2 => poseidon::verify_hash(before, &stage, values, &bytes),
            }
        },
    ))
}

fn input_values(
    equations: &Equations<'_>,
    key_bytes: &BTreeSet<Witness>,
    preimage: &Preimage,
) -> Option<Values> {
    if unbounded_prepared_byte(equations, key_bytes, preimage).is_some() {
        return None;
    }
    let mut values = equations.constants.clone();
    values.extend(preimage.symbols.clone());
    Some(values)
}

pub(crate) fn check_mutations(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    edge: Edge,
) -> Result<(), ClaimAcirError> {
    let (position, result) = locate_verified_edge(lane, opcodes, edge)?;
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidMutation);
    let mut changed = opcodes.to_vec();
    let Some(Opcode::BlackBoxFuncCall(BlackBoxFuncCall::EcdsaSecp256r1 { hashed_message, .. })) =
        changed.get_mut(position)
    else {
        return Err(invalid);
    };
    hashed_message.swap(0, 1);
    assert_eq!(
        prove(lane, &changed, edge),
        Err(ClaimAcirError(
            ClaimAcirErrorReason::InvalidPreparedSignatureDigest,
        ))
    );

    let mut changed = opcodes.to_vec();
    let assertion = changed
        .iter_mut()
        .find(|opcode| {
            matches!(opcode, Opcode::AssertZero(expr)
            if expr.mul_terms.is_empty() && matches!(expr.linear_combinations.as_slice(),
                [(coefficient, witness)] if *witness == result && !coefficient.is_zero()
                    && expr.q_c == -*coefficient))
        })
        .ok_or(invalid)?;
    *assertion = Opcode::AssertZero(Expression::zero());
    let rejection = match edge {
        Edge::SubjectLink { .. } => ClaimAcirErrorReason::InvalidPreparedSubjectLink,
        _ => ClaimAcirErrorReason::InvalidPreparedIssuerSignature,
    };
    assert_eq!(prove(lane, &changed, edge), Err(ClaimAcirError(rejection)));
    Ok(())
}
