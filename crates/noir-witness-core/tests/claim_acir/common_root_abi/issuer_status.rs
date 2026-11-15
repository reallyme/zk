// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{circuit::Circuit, native_types::Witness, FieldElement};
use noirc_abi::{Abi, AbiType};
use reallyme_zk_api::circuits::ZkCredentialHashAlgorithm as Lane;

use crate::{
    error::NonzeroInput,
    layout::{DIGEST_BYTES, SIGNATURE_BYTES},
    merkle::{
        common_credential_binding,
        inner::{status_bit, status_depth, status_purpose, status_tree},
        input_guards::InputGuards,
        prepared_authorization::Signer,
        signed_status::{self, SignedStatusInputs, StatusScope},
    },
    ClaimAcirError,
};

use super::{hash_lane, invalid_abi, Field, Probe, Width};

pub(super) fn check(
    lane: Lane,
    abi: &Abi,
    circuit: &Circuit<FieldElement>,
    count: u32,
    public: &Probe,
    guards: &InputGuards<'_>,
) -> Result<(), ClaimAcirError> {
    let [envelope, root, signature, from, until, index, chunk, length] =
        private_fields(abi, circuit, count)?;
    let path_start = length.checked_add(1).ok_or(invalid_abi())?;
    let status_index = Witness(index);
    let path_length = Witness(length);
    let list_length = Witness(public.witness_start("status_length")?);
    let issuer = [
        public.witness_start("issuer_x")?,
        public.witness_start("issuer_y")?,
    ];
    guards.check_key(NonzeroInput::IssuerKey, issuer)?;
    guards.check_digests([
        (NonzeroInput::EnvelopeHash, envelope),
        (NonzeroInput::ClaimsRoot, root),
    ])?;
    let [x, y] = issuer;
    let now = Witness(public.witness_start("verifier_now")?);
    let expiry = Witness(public.witness_start("presentation_expiry")?);
    let signed = SignedStatusInputs {
        envelope,
        root,
        issuer: Signer { x, y, signature },
        valid_from: Witness(from),
        valid_until: Witness(until),
        status_index,
        url_hash: public.witness_start("status_url_hash")?,
        list_id: public.witness_start("status_list_id")?,
        purpose: Witness(public.witness_start("status_purpose")?),
        scope: StatusScope::IssuerStatus {
            length: list_length,
            now,
            expires: expiry,
        },
    };

    let opcodes = &circuit.opcodes;
    signed_status::prove(opcodes, signed)?;
    signed_status::check_mutations(opcodes, signed)?;
    status_purpose::check(opcodes, signed.purpose)?;
    status_bit::prove(opcodes, status_index, chunk)?;
    status_bit::check_mutation(opcodes, status_index, chunk)?;
    let depth_binding = status_depth::prove(opcodes, list_length, path_length)?;
    status_depth::check_mutation(opcodes, list_length, path_length, depth_binding)?;
    let tree = status_tree::Inputs {
        root_start: public.witness_start("status_root")?,
        list_length,
        status_index,
        chunk_start: chunk,
        path_length,
        path_start,
    };
    status_tree::prove(opcodes, tree)?;
    status_tree::check_mutations(opcodes, tree)?;

    common_credential_binding::check(
        hash_lane(lane)?,
        opcodes,
        common_credential_binding::Inputs {
            issuer,
            envelope,
            root,
            request: public.request()?,
            expiry,
            public_binding: public.witness_start("credential_binding")?,
        },
    )
}

fn private_fields(
    abi: &Abi,
    circuit: &Circuit<FieldElement>,
    first: u32,
) -> Result<[u32; 8], ClaimAcirError> {
    let invalid = invalid_abi();
    let mut private = abi.parameters.iter().filter(|field| !field.is_public());
    let witness = private.next().ok_or(invalid)?;
    let AbiType::Struct { fields, .. } = &witness.typ else {
        return Err(invalid);
    };
    if witness.name != "witness" || private.next().is_some() {
        return Err(invalid);
    }
    let [prefix @ .., (path, path_type)] = fields.as_slice() else {
        return Err(invalid);
    };
    if path != "path"
        || !matches!(path_type, AbiType::Array { length, typ }
        if *length == status_tree::PATH_DEPTH && Field::digest("path").matches("path", typ))
    {
        return Err(invalid);
    }
    let signature_len = usize::try_from(SIGNATURE_BYTES).map_err(|_| invalid)?;
    let components = [
        Field::digest("envelope_hash"),
        Field::digest("claims_root"),
        Field {
            name: "issuer_validity_status_signature",
            width: Width::Bytes(signature_len),
        },
        Field::u64("valid_from"),
        Field::u64("valid_until"),
        Field::u64("status_index"),
        Field::digest("status_chunk"),
        Field {
            name: "path_len",
            width: Width::U32,
        },
    ];
    if prefix.len() != components.len() {
        return Err(invalid);
    }
    let mut cursor = first;
    let mut starts = [0; 8];
    for (((name, typ), field), start) in prefix.iter().zip(components).zip(&mut starts) {
        if !field.matches(name, typ) {
            return Err(invalid);
        }
        *start = cursor;
        let width = match field.width {
            Width::Bytes(bytes) => u32::try_from(bytes).map_err(|_| invalid)?,
            Width::Byte | Width::U32 | Width::U64 => 1,
        };
        cursor = cursor.checked_add(width).ok_or(invalid)?;
    }
    let end = status_tree::PATH_DEPTH
        .checked_mul(DIGEST_BYTES)
        .and_then(|fields| cursor.checked_add(fields))
        .ok_or(invalid)?;
    if !circuit
        .private_parameters
        .iter()
        .copied()
        .eq((first..end).map(Witness))
    {
        return Err(invalid);
    }
    Ok(starts)
}
