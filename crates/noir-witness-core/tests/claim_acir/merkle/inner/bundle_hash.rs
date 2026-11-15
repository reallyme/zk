// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::ops::RangeInclusive;

use acir::{
    circuit::{opcodes::BlockId, Opcode},
    native_types::Witness,
    FieldElement as F,
};

use crate::merkle::{ClaimAcirErrorReason as Reason, Digest};

use super::{
    hashes, Affine, ClaimAcirError, Equations, HashLane, Inference, InnerStage, Program, Values,
};

#[derive(Clone)]
pub(crate) struct Inputs {
    pub(crate) buffer: BlockId,
    pub(crate) capacity: usize,
    pub(crate) output: Digest,
    pub(crate) field_output: Option<Witness>,
    pub(crate) length: Witness,
    pub(crate) length_offset: u32,
    pub(crate) first_hash: usize,
    pub(crate) allowed_lengths: RangeInclusive<u32>,
}

pub(in crate::merkle) fn check(
    lane: HashLane,
    trace: &[Opcode<F>],
    equations: &Equations<'_>,
    inputs: Inputs,
) -> Result<(), ClaimAcirError> {
    let program = Program::new(trace);
    let bytes: Vec<_> = (0..inputs.capacity).map(Affine::bundle_byte).collect();
    let no_witness_symbols = Values::new();
    let stage = InnerStage {
        first_hash: inputs.first_hash,
        leaf_start: trace.len(),
        digest: inputs.output,
        field_output: inputs.field_output,
    };
    for length in inputs.allowed_lengths {
        let invalid = ClaimAcirError(Reason::InvalidBundleHash { length });
        let mut values = equations.constants.clone();
        values.insert(
            inputs.length,
            Affine::constant(F::from(
                length.checked_add(inputs.length_offset).ok_or(invalid)?,
            )),
        );
        let length_usize = usize::try_from(length).map_err(|_| invalid)?;
        let preimage = bytes.get(..length_usize).ok_or(invalid)?;
        let inference = Inference::new(&program, values, &no_witness_symbols)
            .with_memory(inputs.buffer, &bytes);
        if !hashes::prove(lane, &program, inference, &stage, preimage) {
            return Err(invalid);
        }
    }
    Ok(())
}
