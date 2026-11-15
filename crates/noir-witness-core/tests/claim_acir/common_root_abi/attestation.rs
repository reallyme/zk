// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{circuit::Circuit, native_types::Witness, FieldElement};
use noirc_abi::{Abi, AbiType};

use crate::{
    error::NonzeroInput,
    layout::{DIGEST_BYTES, SIGNATURE_BYTES},
    merkle::{
        common_root_attestation, common_root_joins, inner::status_tree, input_guards::InputGuards,
        prepared_authorization::Signer,
    },
    ClaimAcirError,
};

use super::{invalid_abi, Field, Probe, Width};

pub(super) fn check(
    abi: &Abi,
    circuit: &Circuit<FieldElement>,
    count: u32,
    public: &Probe,
    guards: &InputGuards<'_>,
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
    guards.check_key(
        NonzeroInput::AttestationAuthorityKey,
        [inputs.authority.x, inputs.authority.y],
    )?;
    guards.check_digests([
        (NonzeroInput::WalletRoot, root),
        (NonzeroInput::AssurancePolicy, inputs.policy),
    ])?;
    common_root_attestation::check(&circuit.opcodes, inputs)
}

pub(super) fn check_active_set(
    abi: &Abi,
    circuit: &Circuit<FieldElement>,
    count: u32,
    public: &Probe,
    guards: &InputGuards<'_>,
) -> Result<(), ClaimAcirError> {
    let invalid = invalid_abi();
    let [root, id, salt, index, length] = private_fields(
        abi,
        circuit,
        count,
        [
            Field::digest("root"),
            Field::digest("attestation_id"),
            Field::digest("join_salt"),
            Field {
                name: "status_index",
                width: Width::U32,
            },
            Field {
                name: "status_path_len",
                width: Width::U32,
            },
        ],
    )?;
    let path = abi
        .parameters
        .iter()
        .filter(|argument| !argument.is_public())
        .nth(5)
        .ok_or(invalid)?;
    if path.name != "status_path"
        || !matches!(&path.typ, AbiType::Array { length, typ }
            if *length == status_tree::ACTIVE_SET_DEPTH && Field::digest("status_path").matches("status_path", typ))
    {
        return Err(invalid);
    }
    let path_start = length.checked_add(1).ok_or(invalid)?;
    let path_end = status_tree::ACTIVE_SET_DEPTH
        .checked_mul(DIGEST_BYTES)
        .and_then(|len| path_start.checked_add(len))
        .ok_or(invalid)?;
    if !circuit
        .private_parameters
        .iter()
        .copied()
        .filter(|witness| witness.0 >= path_start)
        .eq((path_start..path_end).map(Witness))
    {
        return Err(invalid);
    }
    let active_status_root = public.witness_start("active_status_root")?;
    guards.check_digests([
        (NonzeroInput::WalletRoot, root),
        (NonzeroInput::AttestationId, id),
        (NonzeroInput::ActiveStatusRoot, active_status_root),
    ])?;
    let after_status = common_root_joins::check_status_joins(
        &circuit.opcodes,
        join_inputs(public, root, salt)?,
        id,
    )?;
    let membership = circuit.opcodes.get(..after_status).ok_or(invalid)?;
    status_tree::check_active_set(
        membership,
        status_tree::ActiveSetInputs {
            root_start: active_status_root,
            attestation_id: id,
            status_index: Witness(index),
            path_length: Witness(length),
            path_start,
        },
    )
}

fn join_inputs(
    public: &Probe,
    root: u32,
    salt: u32,
) -> Result<common_root_joins::Inputs, ClaimAcirError> {
    Ok(common_root_joins::Inputs {
        root: common_root_joins::RootJoinInputs {
            root_start: root,
            salt,
            request: public.request()?,
            public_join: public.witness_start("root_join")?,
        },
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
