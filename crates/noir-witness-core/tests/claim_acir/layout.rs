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
const SIGNATURE_BYTES: u32 = 64;
pub(super) const SALT_BYTES: u32 = 16;
const EXPIRY_BITS: u32 = 64;

pub(super) struct ClaimInputs {
    pub(super) value_length: Witness,
    pub(super) value_start: u32,
    pub(super) index: Witness,
    pub(super) path_length: Witness,
    pub(super) name_start: u32,
    pub(super) root_start: u32,
    pub(super) salt_start: u32,
    pub(super) path_start: u32,
}

impl ClaimInputs {
    pub(super) fn from_abi(
        abi: &Abi,
        circuit: &Circuit<FieldElement>,
    ) -> Result<Self, ClaimAcirError> {
        let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidAbi);
        if abi.return_type.is_some()
            || !circuit.return_values.0.is_empty()
            || abi.parameters.len() != CLAIM_ABI.len()
        {
            return Err(invalid);
        }

        let mut offset = 0_u32;
        let mut public_witnesses = circuit.public_parameters.0.iter().copied();
        let mut private_witnesses = circuit.private_parameters.iter().copied();
        let mut value_length = None;
        let mut value_start = None;
        let mut index = None;
        let mut path_length = None;
        let mut name_start = None;
        let mut root_start = None;
        let mut salt_start = None;
        let mut path_start = None;

        // Noir's ABI assigns witnesses by flattening parameters in declaration
        // order. Check that order against both ACIR argument sets, including
        // visibility, before interpreting any witness as a claim input.
        for (expected, actual) in CLAIM_ABI.iter().zip(&abi.parameters) {
            if actual.name != expected.name
                || actual.visibility != expected.visibility
                || !expected.shape.matches(&actual.typ)
            {
                return Err(invalid);
            }
            match expected.name {
                "val_len" => value_length = Some(Witness(offset)),
                "val_pub" => value_start = Some(offset),
                "index" => index = Some(Witness(offset)),
                "path_len" => path_length = Some(Witness(offset)),
                "name_hash" => name_start = Some(offset),
                "merkle_root" => root_start = Some(offset),
                "salt" => salt_start = Some(offset),
                "path" => path_start = Some(offset),
                _ => {}
            }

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
        Ok(Self {
            value_length: value_length.ok_or(invalid)?,
            value_start: value_start.ok_or(invalid)?,
            index: index.ok_or(invalid)?,
            path_length: path_length.ok_or(invalid)?,
            name_start: name_start.ok_or(invalid)?,
            root_start: root_start.ok_or(invalid)?,
            salt_start: salt_start.ok_or(invalid)?,
            path_start: path_start.ok_or(invalid)?,
        })
    }
}

#[derive(Clone, Copy)]
enum Shape {
    Unsigned(u32),
    Bytes(u32),
    Path,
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
            _ => false,
        }
    }

    fn field_count(self) -> Option<u32> {
        match self {
            Self::Unsigned(_) => Some(1),
            Self::Bytes(length) => Some(length),
            Self::Path => CLAIM_TREE_DEPTH.checked_mul(DIGEST_BYTES),
        }
    }
}

struct Parameter {
    name: &'static str,
    visibility: AbiVisibility,
    shape: Shape,
}

const fn public(name: &'static str, shape: Shape) -> Parameter {
    Parameter {
        name,
        visibility: AbiVisibility::Public,
        shape,
    }
}

const fn private(name: &'static str, shape: Shape) -> Parameter {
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
