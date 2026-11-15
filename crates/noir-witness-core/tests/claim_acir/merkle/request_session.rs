// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{circuit::Opcode, native_types::Witness, FieldElement as F};

use super::{
    bindings::{expiry_bytes, Preimage},
    digest_range, fixed_transcript,
    inner::locate_nonzero_salt_check,
    prepared_authorization::Signer,
    signed_transcript::{self, Message},
    ClaimAcirError, ClaimAcirErrorReason as Reason, HashLane,
};

#[derive(Clone, Copy)]
pub(crate) enum Authority {
    Subject,
    PublicPersona,
    PrivatePersona,
}

impl Authority {
    const fn tags(self) -> (&'static [u8], &'static [u8]) {
        match self {
            Self::Subject => (b"SESS1", b"SESSB1"),
            Self::PublicPersona => (b"PERS1", b"PSESB1"),
            Self::PrivatePersona => (b"PERS2", b"PSESB2"),
        }
    }

    const fn alternate(self) -> Self {
        match self {
            Self::Subject | Self::PrivatePersona => Self::PublicPersona,
            Self::PublicPersona => Self::PrivatePersona,
        }
    }

    const fn invalid_binding(self) -> Reason {
        match self {
            Self::Subject => Reason::InvalidSubjectSessionBinding,
            Self::PublicPersona | Self::PrivatePersona => Reason::InvalidPersonaSessionBinding,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Inputs {
    pub(crate) authority: Authority,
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
    let equations = fixed_transcript::equations(opcodes)?;
    let [x, y] = inputs.coordinates.map(digest_range);
    let [challenge, audience, transaction] = inputs.request.map(digest_range);
    let expiry = expiry_bytes(&equations, inputs.expiry)?;
    let fields = [
        &x?[..],
        &y?,
        &challenge?,
        &audience?,
        &transaction?,
        &expiry,
    ];
    let public = digest_range(inputs.binding)?;
    let (_, tag) = inputs.authority.tags();
    let reason = inputs.authority.invalid_binding();
    fixed_transcript::check_output_equality(
        lane,
        opcodes,
        &public,
        &Preimage::new(tag, fields),
        reason,
    )?;
    let (_, alternate) = inputs.authority.alternate().tags();
    assert_eq!(
        fixed_transcript::prove(
            lane,
            opcodes,
            &equations,
            &public,
            &Preimage::new(alternate, fields),
            reason,
        )
        .map(|_| ()),
        Err(ClaimAcirError(reason))
    );
    Ok(())
}

pub(crate) fn check_nonzero_request(
    opcodes: &[Opcode<F>],
    request: [u32; 3],
) -> Result<(), ClaimAcirError> {
    let equations = fixed_transcript::equations(opcodes)?;
    for input in request {
        locate_nonzero_salt_check(opcodes, &equations.constants, &digest_range(input)?)
            .ok_or(ClaimAcirError(Reason::MissingNonzeroRequestField))?;
    }
    Ok(())
}

pub(crate) fn check(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    inputs: Inputs,
    signature: u32,
) -> Result<(), ClaimAcirError> {
    check_binding(lane, opcodes, inputs)?;
    check_nonzero_request(opcodes, inputs.request)?;
    let equations = fixed_transcript::equations(opcodes)?;
    let [x, y] = inputs.coordinates;
    let signer = Signer { x, y, signature };
    let [challenge, audience, transaction] = inputs.request.map(digest_range);
    let expiry = expiry_bytes(&equations, inputs.expiry)?;
    let fields = [&challenge?[..], &audience?, &transaction?, &expiry];
    let (tag, _) = inputs.authority.tags();
    signed_transcript::check(
        opcodes,
        signer,
        Message::Hash(lane, &Preimage::new(tag, fields)),
    )?;
    let (alternate, _) = inputs.authority.alternate().tags();
    assert_eq!(
        signed_transcript::prove(
            opcodes,
            signer,
            Message::Hash(lane, &Preimage::new(alternate, fields))
        ),
        Err(ClaimAcirError(Reason::InvalidSignedTranscript))
    );
    Ok(())
}
