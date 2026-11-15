// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{circuit::Opcode, native_types::Witness, FieldElement as F};

use super::{
    bindings::{expiry_bytes, Preimage},
    common_credential_binding, digest_range, fixed_transcript,
    inner::locate_nonzero_salt_check,
    prepared_authorization::Signer,
    request_session,
    signed_transcript::{self, Message},
    ClaimAcirError, ClaimAcirErrorReason as Reason, HashLane,
};

const ENVELOPE_BINDING_TAG: &[u8] = b"ENVB1";
const ROOT_SIGNATURE_TAG: &[u8] = b"BINDMRK1";
const SUBJECT_SIGNATURE_TAG: &[u8] = b"BINDSUB1";

pub(crate) struct IssuerInputs {
    pub(crate) signer: Signer,
    pub(crate) envelope: u32,
    pub(crate) request: [u32; 3],
    pub(crate) expiry: Witness,
    pub(crate) envelope_binding: u32,
}

pub(crate) struct Root {
    pub(crate) witness_start: u32,
    pub(crate) credential_binding: u32,
}

pub(crate) fn check_subject_binding(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    issuer: Signer,
    envelope: u32,
    subject: [u32; 2],
) -> Result<(), ClaimAcirError> {
    let envelope = digest_range(envelope)?;
    let [x, y] = subject.map(digest_range);
    let message = Preimage::new(SUBJECT_SIGNATURE_TAG, [&envelope[..], &x?, &y?]);
    signed_transcript::check(opcodes, issuer, Message::Hash(lane, &message))
}

pub(crate) fn check_issuer(
    lane: HashLane,
    opcodes: &[Opcode<F>],
    inputs: IssuerInputs,
    root: Option<Root>,
) -> Result<(), ClaimAcirError> {
    let equations = fixed_transcript::equations(opcodes)?;
    let issuer = [inputs.signer.x, inputs.signer.y];
    let [x, y] = issuer.map(digest_range);
    let envelope = digest_range(inputs.envelope)?;
    let [challenge, audience, transaction] = inputs.request.map(digest_range);
    let expiry = expiry_bytes(&equations, inputs.expiry)?;
    let binding = Preimage::new(
        ENVELOPE_BINDING_TAG,
        [
            &x?[..],
            &y?,
            &envelope,
            &challenge?,
            &audience?,
            &transaction?,
            &expiry,
        ],
    );
    request_session::check_nonzero_request(opcodes, inputs.request)?;
    locate_nonzero_salt_check(opcodes, &equations.constants, &envelope)
        .ok_or(ClaimAcirError(Reason::MissingNonzeroEnvelope))?;
    fixed_transcript::check_output_equality(
        lane,
        opcodes,
        &digest_range(inputs.envelope_binding)?,
        &binding,
        Reason::InvalidEnvelopeBinding,
    )?;

    match root {
        None => signed_transcript::check(opcodes, inputs.signer, Message::Digest(&envelope)),
        Some(root) => {
            let root_bytes = digest_range(root.witness_start)?;
            locate_nonzero_salt_check(opcodes, &equations.constants, &root_bytes)
                .ok_or(ClaimAcirError(Reason::MissingNonzeroCredentialRoot))?;
            let transcript = Preimage::new(ROOT_SIGNATURE_TAG, [&envelope[..], &root_bytes]);
            signed_transcript::check(opcodes, inputs.signer, Message::Hash(lane, &transcript))?;
            common_credential_binding::check(
                lane,
                opcodes,
                common_credential_binding::Inputs {
                    issuer,
                    envelope: inputs.envelope,
                    root: root.witness_start,
                    request: inputs.request,
                    expiry: inputs.expiry,
                    public_binding: root.credential_binding,
                },
            )
        }
    }
}
