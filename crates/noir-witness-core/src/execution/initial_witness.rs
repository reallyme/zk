// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::native_types::WitnessMap;
use acvm::FieldElement;
use noirc_abi::{Abi, AbiType, InputMap};

use crate::error::{WitnessError, WitnessErrorReason};
use crate::input_cleanup::wipe_abi_error;

use super::{budget::bounded_sum, witness_storage::STORAGE_EXCEEDED};

const MAX_INITIAL_FIELDS: usize = 8_192;
const MAX_INITIAL_VALUES: usize = 16_384;
const MAX_ABI_TYPE_DEPTH: usize = 32;

pub(super) struct InitialWitness {
    pub(super) map: WitnessMap<FieldElement>,
    pub(super) fields: usize,
}

pub(super) struct AdmittedAbi<'a> {
    abi: &'a Abi,
    fields: usize,
}

impl<'a> AdmittedAbi<'a> {
    pub(super) fn new(abi: &'a Abi) -> Result<Self, WitnessError> {
        let mut size = InputSize::default();
        for parameter in &abi.parameters {
            size = size.combine(type_size(&parameter.typ, 0)?)?;
        }
        Ok(Self {
            abi,
            fields: size.fields,
        })
    }

    pub(super) fn encode(&self, inputs: &InputMap) -> Result<InitialWitness, WitnessError> {
        // Successful Noir encoding checks every input type, then enumerates
        // these field elements into the initial map at consecutive indexes.
        let map = self.abi.encode(inputs, None).map_err(|mut error| {
            wipe_abi_error(&mut error);
            WitnessError::new(WitnessErrorReason::AbiEncodingFailed)
        })?;
        Ok(InitialWitness {
            map,
            fields: self.fields,
        })
    }
}

#[derive(Default)]
struct InputSize {
    fields: usize,
    values: usize,
}

impl InputSize {
    fn combine(self, other: Self) -> Result<Self, WitnessError> {
        Ok(Self {
            fields: bounded_sum(self.fields, other.fields, MAX_INITIAL_FIELDS)?,
            values: bounded_sum(self.values, other.values, MAX_INITIAL_VALUES)?,
        })
    }

    fn array(self, elements: usize) -> Result<Self, WitnessError> {
        let fields = self.fields.checked_mul(elements).ok_or(STORAGE_EXCEEDED)?;
        let values = self.values.checked_mul(elements).ok_or(STORAGE_EXCEEDED)?;
        // An array of empty structs can demand many values even when none
        // of them contributes any witness fields.
        Ok(Self {
            fields: bounded_sum(0, fields, MAX_INITIAL_FIELDS)?,
            values: bounded_sum(1, values, MAX_INITIAL_VALUES)?,
        })
    }
}

fn type_size(typ: &AbiType, parent_depth: usize) -> Result<InputSize, WitnessError> {
    let depth = bounded_sum(parent_depth, 1, MAX_ABI_TYPE_DEPTH)?;
    let unit = InputSize {
        fields: 0,
        values: 1,
    };
    match typ {
        AbiType::Field | AbiType::Integer { .. } | AbiType::Boolean => Ok(InputSize {
            fields: 1,
            values: 1,
        }),
        AbiType::String { length } => Ok(InputSize {
            fields: bounded_sum(0, abi_length(*length)?, MAX_INITIAL_FIELDS)?,
            values: 1,
        }),
        AbiType::Array { length, typ } => type_size(typ, depth)?.array(abi_length(*length)?),
        AbiType::Tuple { fields } => fields
            .iter()
            .try_fold(unit, |size, field| size.combine(type_size(field, depth)?)),
        AbiType::Struct { fields, .. } => fields.iter().try_fold(unit, |size, (_, field)| {
            size.combine(type_size(field, depth)?)
        }),
    }
}

fn abi_length(length: u32) -> Result<usize, WitnessError> {
    usize::try_from(length).map_err(|_| STORAGE_EXCEEDED)
}

#[cfg(kani)]
#[path = "initial_witness/tests/proofs.rs"]
mod proofs;
#[cfg(test)]
mod tests;
