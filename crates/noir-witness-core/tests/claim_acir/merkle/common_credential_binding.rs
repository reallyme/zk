// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{circuit::Opcode, native_types::Witness, AcirField, FieldElement as F};

use super::{
    bindings::{expiry_bytes, Preimage},
    canonical, digest_range,
    equations::{Equations, DIVISION_BOUND_BITS},
    poseidon,
    prepared_binding::{find_poseidon_digest, find_sha_digest, signature_key_bytes},
    sha, ClaimAcirError, ClaimAcirErrorReason, HashLane, BYTE_BITS,
};

const TAG: &[u8] = b"CREDB1";
const SHA_BLOCKS: usize = 4;

#[derive(Clone, Copy)]
pub(crate) struct Inputs {
    pub(crate) issuer: [u32; 2],
    pub(crate) envelope: u32,
    pub(crate) root: u32,
    pub(crate) request: [u32; 3],
    pub(crate) expiry: Witness,
    pub(crate) public_binding: u32,
}

pub(crate) fn check(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    inputs: Inputs,
) -> Result<(), ClaimAcirError> {
    prove(lane, opcodes, inputs)?;
    assert_eq!(
        prove(
            lane,
            opcodes,
            Inputs {
                envelope: inputs.root,
                root: inputs.envelope,
                ..inputs
            }
        ),
        Err(invalid())
    );
    Ok(())
}

fn prove(lane: HashLane, opcodes: &[Opcode<F>], inputs: Inputs) -> Result<(), ClaimAcirError> {
    if F::modulus().bits() <= DIVISION_BOUND_BITS {
        return Err(ClaimAcirError(ClaimAcirErrorReason::UnsupportedField));
    }
    let equations = Equations::new(opcodes);
    let expected = digest_range(inputs.public_binding)?;
    let (stage, canonical_end) = match lane {
        HashLane::Sha256 => (
            find_sha_digest(opcodes, &equations, &expected, SHA_BLOCKS).map_err(|_| invalid())?,
            None,
        ),
        HashLane::Poseidon2 => {
            find_poseidon_digest(opcodes, &equations, &expected).map_err(|_| invalid())?
        }
    };
    let [issuer_x, issuer_y] = inputs.issuer.map(digest_range);
    let [challenge, audience, transaction] = inputs.request.map(digest_range);
    let fields = [
        issuer_x?,
        issuer_y?,
        digest_range(inputs.envelope)?,
        digest_range(inputs.root)?,
        challenge?,
        audience?,
        transaction?,
    ];
    let expiry = expiry_bytes(&equations, inputs.expiry)?;
    let preimage = Preimage::new(
        TAG,
        fields
            .iter()
            .map(|bytes| bytes.as_slice())
            .chain([&expiry[..]]),
    );
    let key_bytes = signature_key_bytes(opcodes, &equations);
    if preimage
        .symbols
        .keys()
        .any(|byte| !equations.fits(*byte, BYTE_BITS) && !key_bytes.contains(byte))
    {
        return Err(ClaimAcirError(ClaimAcirErrorReason::MissingByteRange));
    }
    let before = opcodes.get(..stage.end).ok_or(invalid())?;
    let mut values = equations.constants.clone();
    values.extend(preimage.symbols.clone());
    let valid = match lane {
        HashLane::Sha256 => {
            sha::verify_hash(before, &stage, values, &preimage.symbols, &preimage.bytes)
        }
        HashLane::Poseidon2 => poseidon::verify_hash(before, &stage, values, &preimage.bytes),
    };
    if !valid {
        return Err(invalid());
    }
    if let Some(end) = canonical_end {
        let suffix = opcodes.get(stage.end..end).ok_or(invalid())?;
        if !canonical::prove(suffix, &stage.digest) {
            return Err(invalid());
        }
    }
    Ok(())
}

fn invalid() -> ClaimAcirError {
    ClaimAcirError(ClaimAcirErrorReason::InvalidCommonCredentialBinding)
}
