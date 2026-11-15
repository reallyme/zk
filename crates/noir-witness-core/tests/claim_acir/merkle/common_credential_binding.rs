// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{circuit::Opcode, native_types::Witness, FieldElement as F};

use super::{
    bindings::{expiry_bytes, Preimage},
    digest_range,
    equations::Equations,
    fixed_transcript, ClaimAcirError, ClaimAcirErrorReason, HashLane,
};

const TAG: &[u8] = b"CREDB1";
const INVALID: ClaimAcirErrorReason = ClaimAcirErrorReason::InvalidCommonCredentialBinding;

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
    let equations = fixed_transcript::equations(opcodes)?;
    let public = digest_range(inputs.public_binding)?;
    let original = preimage(&equations, inputs)?;
    fixed_transcript::check_output_equality(lane, opcodes, &public, &original, INVALID)?;
    let swapped = preimage(
        &equations,
        Inputs {
            envelope: inputs.root,
            root: inputs.envelope,
            ..inputs
        },
    )?;
    assert_eq!(
        fixed_transcript::prove(lane, opcodes, &equations, &public, &swapped, INVALID).map(|_| ()),
        Err(ClaimAcirError(INVALID))
    );
    Ok(())
}

fn preimage(equations: &Equations<'_>, inputs: Inputs) -> Result<Preimage, ClaimAcirError> {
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
    let expiry = expiry_bytes(equations, inputs.expiry)?;
    Ok(Preimage::new(
        TAG,
        fields
            .iter()
            .map(|bytes| bytes.as_slice())
            .chain([&expiry[..]]),
    ))
}
