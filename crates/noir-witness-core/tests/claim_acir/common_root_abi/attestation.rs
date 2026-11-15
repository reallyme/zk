// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{circuit::Circuit, native_types::Witness, FieldElement};
use noirc_abi::Abi;

use crate::{
    layout::SIGNATURE_BYTES,
    merkle::{common_root_attestation, common_root_joins, prepared_authorization::Signer},
    ClaimAcirError,
};

use super::{invalid_abi, Field, Probe, Width};

pub(super) fn check(
    abi: &Abi,
    circuit: &Circuit<FieldElement>,
    count: u32,
    public: &Probe,
) -> Result<(), ClaimAcirError> {
    let signature_bytes = usize::try_from(SIGNATURE_BYTES).map_err(|_| invalid_abi())?;
    let [root, issued, expires, epoch, signature, salt] = private_fields(
        abi,
        circuit,
        count,
        [
            Field::digest("root"),
            Field::u64("attestation_issued_unix"),
            Field::u64("attestation_expires_unix"),
            Field {
                name: "attestation_epoch",
                width: Width::U32,
            },
            Field {
                name: "attestation_signature",
                width: Width::Bytes(signature_bytes),
            },
            Field::digest("join_salt"),
        ],
    )?;
    let inputs = common_root_attestation::Inputs {
        authority: Signer {
            x: public.witness_start("reallyme_x")?,
            y: public.witness_start("reallyme_y")?,
            signature,
        },
        policy: public.witness_start("assurance_policy_id")?,
        issued: Witness(issued),
        expires: Witness(expires),
        epoch: Witness(epoch),
        request_at: Witness(public.witness_start("request_unix")?),
        presentation_expires: Witness(public.witness_start("presentation_expiry_unix")?),
        joins: join_inputs(public, root, salt)?,
    };
    common_root_attestation::check(&circuit.opcodes, inputs)
}

pub(super) fn check_status_joins(
    abi: &Abi,
    circuit: &Circuit<FieldElement>,
    count: u32,
    public: &Probe,
) -> Result<(), ClaimAcirError> {
    let [root, id, salt] = private_fields(
        abi,
        circuit,
        count,
        [
            Field::digest("root"),
            Field::digest("attestation_id"),
            Field::digest("join_salt"),
        ],
    )?;
    common_root_joins::check_status_joins(&circuit.opcodes, join_inputs(public, root, salt)?, id)
        .map(|_| ())
}

fn join_inputs(
    public: &Probe,
    root: u32,
    salt: u32,
) -> Result<common_root_joins::Inputs, ClaimAcirError> {
    Ok(common_root_joins::Inputs {
        root,
        salt,
        request: public.request()?,
        root_join: public.witness_start("root_join")?,
        attestation_join: public.witness_start("attestation_join")?,
    })
}

fn private_fields<const N: usize>(
    abi: &Abi,
    circuit: &Circuit<FieldElement>,
    start: u32,
    fields: [Field; N],
) -> Result<[u32; N], ClaimAcirError> {
    let invalid = invalid_abi();
    let mut private = abi
        .parameters
        .iter()
        .filter(|argument| !argument.is_public());
    let mut starts = [0; N];
    let mut cursor = start;
    for (field, offset) in fields.into_iter().zip(&mut starts) {
        let parameter = private.next().ok_or(invalid)?;
        if !field.matches(&parameter.name, &parameter.typ) {
            return Err(invalid);
        }
        *offset = cursor;
        let count = match field.width {
            Width::Bytes(count) => u32::try_from(count).map_err(|_| invalid)?,
            Width::Byte | Width::U32 | Width::U64 => 1,
        };
        cursor = cursor.checked_add(count).ok_or(invalid)?;
    }
    if !circuit
        .private_parameters
        .iter()
        .copied()
        .take_while(|witness| witness.0 < cursor)
        .eq((start..cursor).map(Witness))
    {
        return Err(invalid);
    }
    Ok(starts)
}
