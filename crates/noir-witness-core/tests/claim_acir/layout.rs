// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{circuit::Circuit, native_types::Witness, FieldElement};
use noirc_abi::{Abi, AbiType, AbiVisibility, Sign};

use super::error::{ClaimAcirError, ClaimAcirErrorReason};

pub(super) const CLAIM_VALUE_BYTES: u32 = 64;
pub(super) const CLAIM_TREE_DEPTH: u32 = 6;
pub(super) const CLAIM_TREE_LEAVES: u32 = 64;
pub(super) const BYTE_BITS: u32 = 8;
pub(super) const INTEGER_BITS: u32 = 32;

pub(super) const DIGEST_BYTES: u32 = 32;
pub(super) const DIGEST_LEN: usize = 32;
pub(super) const SIGNATURE_BYTES: u32 = 64;
pub(super) const SALT_BYTES: u32 = 16;
pub(super) const EXPIRY_BITS: u32 = 64;
pub(super) const BUNDLE_SLOTS: u32 = 4;

pub(super) struct BindingInputs {
    pub(super) issuer_x: u32,
    pub(super) issuer_y: u32,
    pub(super) challenge: u32,
    pub(super) audience: u32,
    pub(super) transaction: u32,
    pub(super) expiry: Witness,
    pub(super) session: u32,
    pub(super) credential: u32,
    pub(super) envelope: u32,
    pub(super) signature: u32,
    pub(super) subject_x: u32,
    pub(super) subject_y: u32,
}

pub(super) struct ClaimInputs {
    pub(super) membership: ClaimMembershipInputs,
    pub(super) binding: BindingInputs,
}

pub(super) struct ClaimMembershipInputs {
    pub(super) value_length: Witness,
    pub(super) value_start: u32,
    pub(super) index: Witness,
    pub(super) path_length: Witness,
    pub(super) name_start: u32,
    pub(super) root_start: u32,
    pub(super) salt_start: u32,
    pub(super) path_start: u32,
}

impl ClaimMembershipInputs {
    pub(super) fn from_abi_tail(
        abi: &Abi,
        circuit: &Circuit<FieldElement>,
        value_length: Witness,
        value_start: u32,
        name_start: u32,
        root_start: u32,
        salt_start: u32,
    ) -> Result<Self, ClaimAcirError> {
        let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidAbi);
        let mut private = abi
            .parameters
            .iter()
            .filter(|param| !param.is_public())
            .rev();
        for (name, shape) in [
            ("path", Shape::Path),
            ("path_len", Shape::Unsigned(INTEGER_BITS)),
            ("index", Shape::Unsigned(INTEGER_BITS)),
            ("salt", Shape::Bytes(SALT_BYTES)),
        ] {
            let field = private.next().ok_or(invalid)?;
            if field.name != name || !shape.matches(&field.typ) {
                return Err(invalid);
            }
        }
        let index = salt_start.checked_add(SALT_BYTES).ok_or(invalid)?;
        let path_length = index.checked_add(1).ok_or(invalid)?;
        let path_start = path_length.checked_add(1).ok_or(invalid)?;
        let end = Shape::Path
            .field_count()
            .and_then(|len| path_start.checked_add(len))
            .ok_or(invalid)?;
        if !circuit
            .private_parameters
            .iter()
            .copied()
            .filter(|witness| witness.0 >= salt_start)
            .eq((salt_start..end).map(Witness))
        {
            return Err(invalid);
        }
        Ok(Self {
            value_length,
            value_start,
            index: Witness(index),
            path_length: Witness(path_length),
            name_start,
            root_start,
            salt_start,
            path_start,
        })
    }
}

impl ClaimInputs {
    pub(super) fn from_abi(
        abi: &Abi,
        circuit: &Circuit<FieldElement>,
    ) -> Result<Self, ClaimAcirError> {
        let starts = read_offsets(abi, circuit, &CLAIM_ABI)?;
        let [issuer_x, issuer_y, challenge, audience, transaction, expiry, session, credential, value_length, value_start, name_start, envelope, root_start, signature, subject_x, subject_y, salt_start, index, path_length, path_start] =
            starts;
        Ok(Self {
            membership: ClaimMembershipInputs {
                value_length: Witness(value_length),
                value_start,
                index: Witness(index),
                path_length: Witness(path_length),
                name_start,
                root_start,
                salt_start,
                path_start,
            },
            binding: BindingInputs {
                issuer_x,
                issuer_y,
                challenge,
                audience,
                transaction,
                expiry: Witness(expiry),
                session,
                credential,
                envelope,
                signature,
                subject_x,
                subject_y,
            },
        })
    }
}

pub(super) fn read_offsets<const N: usize>(
    abi: &Abi,
    circuit: &Circuit<FieldElement>,
    spec: &[Parameter; N],
) -> Result<[u32; N], ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidAbi);
    if abi.return_type.is_some() || !circuit.return_values.0.is_empty() || abi.parameters.len() != N
    {
        return Err(invalid);
    }

    let mut offset = 0_u32;
    let mut public_witnesses = circuit.public_parameters.0.iter().copied();
    let mut private_witnesses = circuit.private_parameters.iter().copied();
    let mut starts = [0; N];

    // Noir's ABI assigns witnesses by flattening parameters in declaration
    // order. Check that order against both ACIR argument sets, including
    // visibility, before interpreting any witness as a claim input.
    for ((expected, actual), start) in spec.iter().zip(&abi.parameters).zip(&mut starts) {
        if actual.name != expected.name
            || actual.visibility != expected.visibility
            || !expected.shape.matches(&actual.typ)
        {
            return Err(invalid);
        }
        *start = offset;

        let end = offset
            .checked_add(expected.shape.field_count().ok_or(invalid)?)
            .ok_or(invalid)?;
        let witnesses = if actual.is_public() {
            &mut public_witnesses
        } else {
            &mut private_witnesses
        };
        for witness in (offset..end).map(Witness) {
            if witnesses.next() != Some(witness) {
                return Err(invalid);
            }
        }
        offset = end;
    }

    if public_witnesses.next().is_some() || private_witnesses.next().is_some() {
        return Err(invalid);
    }
    Ok(starts)
}

#[derive(Clone, Copy)]
pub(super) enum Shape {
    Unsigned(u32),
    Bytes(u32),
    Path,
    Array(u32, &'static Shape),
}

impl Shape {
    fn matches(self, actual: &AbiType) -> bool {
        match (self, actual) {
            (
                Self::Unsigned(expected),
                AbiType::Integer {
                    sign: Sign::Unsigned,
                    width,
                },
            ) => expected == *width,
            (Self::Bytes(expected), AbiType::Array { length, typ }) => {
                expected == *length && Self::Unsigned(BYTE_BITS).matches(typ)
            }
            (Self::Path, AbiType::Array { length, typ }) => {
                CLAIM_TREE_DEPTH == *length && Self::Bytes(DIGEST_BYTES).matches(typ)
            }
            (Self::Array(expected, element), AbiType::Array { length, typ }) => {
                expected == *length && element.matches(typ)
            }
            _ => false,
        }
    }

    fn field_count(self) -> Option<u32> {
        match self {
            Self::Unsigned(_) => Some(1),
            Self::Bytes(length) => Some(length),
            Self::Path => CLAIM_TREE_DEPTH.checked_mul(DIGEST_BYTES),
            Self::Array(length, element) => length.checked_mul(element.field_count()?),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Parameter {
    name: &'static str,
    visibility: AbiVisibility,
    shape: Shape,
}

pub(super) const fn public(name: &'static str, shape: Shape) -> Parameter {
    Parameter {
        name,
        visibility: AbiVisibility::Public,
        shape,
    }
}

pub(super) const fn private(name: &'static str, shape: Shape) -> Parameter {
    Parameter {
        name,
        visibility: AbiVisibility::Private,
        shape,
    }
}

// This is the statement's ABI, independent of opcode indexes and debug labels.
const CLAIM_ABI: [Parameter; 20] = [
    public("pk_issuer_x", Shape::Bytes(DIGEST_BYTES)),
    public("pk_issuer_y", Shape::Bytes(DIGEST_BYTES)),
    public("challenge", Shape::Bytes(DIGEST_BYTES)),
    public("audience_hash", Shape::Bytes(DIGEST_BYTES)),
    public("transaction_data_hash", Shape::Bytes(DIGEST_BYTES)),
    public("expiry_unix", Shape::Unsigned(EXPIRY_BITS)),
    public("session_binding", Shape::Bytes(DIGEST_BYTES)),
    public("credential_binding", Shape::Bytes(DIGEST_BYTES)),
    public("val_len", Shape::Unsigned(INTEGER_BITS)),
    public("val_pub", Shape::Bytes(CLAIM_VALUE_BYTES)),
    public("name_hash", Shape::Bytes(DIGEST_BYTES)),
    private("envelope_hash", Shape::Bytes(DIGEST_BYTES)),
    private("merkle_root", Shape::Bytes(DIGEST_BYTES)),
    private("issuer_subject_bind_sig", Shape::Bytes(SIGNATURE_BYTES)),
    private("pk_subject_x", Shape::Bytes(DIGEST_BYTES)),
    private("pk_subject_y", Shape::Bytes(DIGEST_BYTES)),
    private("salt", Shape::Bytes(SALT_BYTES)),
    private("index", Shape::Unsigned(INTEGER_BITS)),
    private("path_len", Shape::Unsigned(INTEGER_BITS)),
    private("path", Shape::Path),
];
