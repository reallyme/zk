// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{circuit::Circuit, native_types::Witness, FieldElement};
use noirc_abi::Abi;

use crate::{
    error::NonzeroInput,
    layout::SIGNATURE_BYTES,
    merkle::{
        input_guards::InputGuards,
        request_session::{self, Authority, Inputs},
    },
    ClaimAcirError,
};

use super::{hash_lane, invalid_abi, Field, Lane, Probe, Stage, Width};

pub(super) fn check(
    lane: Lane,
    stage: Stage,
    abi: &Abi,
    circuit: &Circuit<FieldElement>,
    public_count: u32,
    public: &Probe,
    guards: &InputGuards<'_>,
) -> Result<(), ClaimAcirError> {
    let mut private = abi.parameters.iter().filter(|param| !param.is_public());
    let signature_bytes = usize::try_from(SIGNATURE_BYTES).map_err(|_| invalid_abi())?;
    let (authority, coordinates, signature, signature_name) = match stage {
        Stage::PublicSession => (
            Authority::PublicPersona,
            [
                public.witness_start("pk_persona_x")?,
                public.witness_start("pk_persona_y")?,
            ],
            public_count,
            "persona_fresh_sig",
        ),
        Stage::Session => {
            for expected in super::PERSONA {
                let arg = private.next().ok_or(invalid_abi())?;
                if !expected.matches(&arg.name, &arg.typ) {
                    return Err(invalid_abi());
                }
            }
            let y = public_count
                .checked_add(crate::layout::DIGEST_BYTES)
                .ok_or(invalid_abi())?;
            let signature = y
                .checked_add(crate::layout::DIGEST_BYTES)
                .ok_or(invalid_abi())?;
            (
                Authority::PrivatePersona,
                [public_count, y],
                signature,
                "persona_sig",
            )
        }
        _ => return Err(invalid_abi()),
    };
    let expected_signature = Field {
        name: signature_name,
        width: Width::Bytes(signature_bytes),
    };
    let arg = private.next().ok_or(invalid_abi())?;
    let end = signature
        .checked_add(SIGNATURE_BYTES)
        .ok_or(invalid_abi())?;
    if !expected_signature.matches(&arg.name, &arg.typ)
        || private.next().is_some()
        || !circuit
            .private_parameters
            .iter()
            .copied()
            .eq((public_count..end).map(Witness))
    {
        return Err(invalid_abi());
    }
    guards.check_key(NonzeroInput::PersonaKey, coordinates)?;
    request_session::check(
        hash_lane(lane)?,
        &circuit.opcodes,
        Inputs {
            authority,
            coordinates,
            request: public.request()?,
            expiry: Witness(public.witness_start("expiry_unix")?),
            binding: public.witness_start("session_binding")?,
        },
        signature,
    )
}
