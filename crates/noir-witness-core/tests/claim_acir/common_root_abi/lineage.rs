// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{circuit::Circuit, native_types::Witness, FieldElement};
use noirc_abi::{Abi, AbiType};
use reallyme_zk_api::circuits::ZkCredentialHashAlgorithm as Lane;

use crate::{
    layout::{DIGEST_BYTES, SIGNATURE_BYTES},
    merkle::{
        common_credential_binding,
        common_root_joins::{self, RootJoinInputs},
        common_root_subject_join::{self, SubjectJoinInputs},
    },
    ClaimAcirError,
};

use super::{hash_lane, invalid_abi, Field, Probe, Width};

pub(super) fn check_bindings(
    lane: Lane,
    abi: &Abi,
    circuit: &Circuit<FieldElement>,
    public_count: u32,
    public: &Probe,
) -> Result<(), ClaimAcirError> {
    let mut private = abi
        .parameters
        .iter()
        .filter(|parameter| !parameter.is_public());
    for expected in [Field::digest("root"), Field::digest("join_salt")] {
        let parameter = private.next().ok_or(invalid_abi())?;
        if !expected.matches(&parameter.name, &parameter.typ) {
            return Err(invalid_abi());
        }
    }
    let witness = private.next().ok_or(invalid_abi())?;
    let AbiType::Struct { fields, .. } = &witness.typ else {
        return Err(invalid_abi());
    };
    if witness.name != "witness" || private.next().is_some() {
        return Err(invalid_abi());
    }
    let join_salt = public_count
        .checked_add(DIGEST_BYTES)
        .ok_or(invalid_abi())?;
    let mut cursor = join_salt.checked_add(DIGEST_BYTES).ok_or(invalid_abi())?;
    let mut take_bytes = |index: usize, name, bytes| {
        let (actual_name, actual_type) = fields.get(index).ok_or(invalid_abi())?;
        let width = Width::Bytes(usize::try_from(bytes).map_err(|_| invalid_abi())?);
        if !(Field { name, width }).matches(actual_name, actual_type) {
            return Err(invalid_abi());
        }
        let start = cursor;
        cursor = cursor.checked_add(bytes).ok_or(invalid_abi())?;
        Ok(start)
    };
    let envelope = take_bytes(0, "envelope_hash", DIGEST_BYTES)?;
    let root = take_bytes(1, "merkle_root", DIGEST_BYTES)?;
    take_bytes(2, "issuer_root_bind_sig", SIGNATURE_BYTES)?;
    let subject = [
        take_bytes(3, "subject_x", DIGEST_BYTES)?,
        take_bytes(4, "subject_y", DIGEST_BYTES)?,
    ];
    if !circuit
        .private_parameters
        .iter()
        .copied()
        .take_while(|witness| witness.0 < cursor)
        .eq((public_count..cursor).map(Witness))
    {
        return Err(invalid_abi());
    }
    let request = public.request()?;
    common_root_joins::check_lineage_root(
        &circuit.opcodes,
        RootJoinInputs {
            root_start: public_count,
            salt: join_salt,
            request,
            public_join: public.witness_start("root_join")?,
        },
    )?;
    common_root_subject_join::check(
        &circuit.opcodes,
        SubjectJoinInputs {
            public_count,
            public_join: public.witness_start("subject_join")?,
            subject,
            join_salt,
            request,
        },
    )?;
    common_credential_binding::check(
        hash_lane(lane)?,
        &circuit.opcodes,
        common_credential_binding::Inputs {
            issuer: [
                public.witness_start("issuer_x")?,
                public.witness_start("issuer_y")?,
            ],
            envelope,
            root,
            request,
            expiry: Witness(public.witness_start("expiry_unix")?),
            public_binding: public.witness_start("credential_binding")?,
        },
    )
}
