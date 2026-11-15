// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{
    circuit::Opcode,
    native_types::{Expression, Witness},
    FieldElement as F,
};

use super::{
    affine::Affine, digest_range, equations::Equations, inner::locate_input_contradiction, sha,
    ClaimAcirError, ClaimAcirErrorReason as Reason, LINEAGE_NAME,
};

pub(crate) fn check(
    opcodes: &[Opcode<F>],
    subject_x: u32,
    persona_x: u32,
    name: u32,
) -> Result<(), ClaimAcirError> {
    check_subject_separation(opcodes, subject_x, persona_x)?;

    let invalid = Reason::MissingReservedLineageNameRejection;
    let reserved = sha::digest_constants(LINEAGE_NAME).ok_or(ClaimAcirError(invalid))?;
    check_rejection(
        opcodes,
        digest_range(name)?
            .into_iter()
            .zip(reserved.map(|byte| Affine::constant(F::from(u32::from(byte))))),
        invalid,
    )
}

pub(crate) fn check_subject_separation(
    opcodes: &[Opcode<F>],
    subject_x: u32,
    persona_x: u32,
) -> Result<(), ClaimAcirError> {
    let subject = digest_range(subject_x)?;
    let persona = digest_range(persona_x)?;
    // Each pair shares one independent byte. The contradiction must hold
    // for every equal coordinate, including two distinct keys with the
    // same x-coordinate.
    let equal_coordinates = subject.iter().zip(persona).flat_map(|(&left, right)| {
        [
            (left, Affine::witness(left)),
            (right, Affine::witness(left)),
        ]
    });
    check_rejection(
        opcodes,
        equal_coordinates,
        Reason::MissingPersonaSubjectSeparation,
    )
}

fn check_rejection(
    opcodes: &[Opcode<F>],
    inputs: impl Iterator<Item = (Witness, Affine)> + Clone,
    reason: Reason,
) -> Result<(), ClaimAcirError> {
    let equations = Equations::new(opcodes);
    let position = locate_input_contradiction(opcodes, &equations.constants, inputs.clone())
        .ok_or(ClaimAcirError(reason))?;
    let mut mutated = opcodes.to_vec();
    let assertion = mutated
        .get_mut(position)
        .ok_or(ClaimAcirError(Reason::InvalidMutation))?;
    *assertion = Opcode::AssertZero(Expression::zero());
    let equations = Equations::new(&mutated);
    assert!(locate_input_contradiction(&mutated, &equations.constants, inputs).is_none());
    Ok(())
}
