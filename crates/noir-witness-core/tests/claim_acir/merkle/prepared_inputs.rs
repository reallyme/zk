// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{
    circuit::Opcode,
    native_types::{Expression, Witness},
    FieldElement as F,
};

use crate::error::PreparedInput;

use super::{
    affine::Affine,
    digest_range,
    equations::Equations,
    inner::locate_input_contradiction,
    signed_status::{comparison_constraint, Operand},
    ClaimAcirError, ClaimAcirErrorReason as Reason,
};

// Each prepared stage starts with the same public ABI prefix. The parent
// checker establishes this layout and provides the private ABI offsets.
const ISSUER: [u32; 2] = [0, 32];
const HOLDER: [u32; 2] = [64, 96];
const TOKEN_NONCE: u32 = 128;
const PREPARED_FROM: Witness = Witness(160);
const PREPARED_UNTIL: Witness = Witness(161);

pub(crate) fn check_shared(
    opcodes: &[Opcode<F>],
    [envelope, root, subject_x, subject_y]: [u32; 4],
) -> Result<(), ClaimAcirError> {
    let prefix = before_memory(opcodes);
    let equations = Equations::new(prefix);
    for (role, key) in [
        (PreparedInput::IssuerKey, ISSUER),
        (PreparedInput::HolderKey, HOLDER),
        (PreparedInput::SubjectKey, [subject_x, subject_y]),
    ] {
        check_nonzero(prefix, &equations, key, role)?;
    }
    for (role, field) in [
        (PreparedInput::EnvelopeHash, envelope),
        (PreparedInput::ClaimsRoot, root),
        (PreparedInput::TokenNonce, TOKEN_NONCE),
    ] {
        check_nonzero(prefix, &equations, [field], role)?;
    }
    check_interval(opcodes)
}

pub(crate) fn check_claim_roles(
    opcodes: &[Opcode<F>],
    subject_x: u32,
    hidden_persona: Option<[u32; 2]>,
) -> Result<(), ClaimAcirError> {
    let prefix = before_memory(opcodes);
    let equations = Equations::new(prefix);
    let [holder_x, _] = HOLDER;
    let persona_x = match hidden_persona {
        Some([persona_x, persona_y]) => {
            check_nonzero(
                prefix,
                &equations,
                [persona_x, persona_y],
                PreparedInput::PersonaKey,
            )?;
            check_distinct_x(
                prefix,
                &equations,
                holder_x,
                persona_x,
                Reason::MissingPreparedHolderPersonaSeparation,
            )?;
            persona_x
        }
        None => holder_x,
    };
    check_distinct_x(
        prefix,
        &equations,
        subject_x,
        persona_x,
        Reason::MissingPersonaSubjectSeparation,
    )
}

fn before_memory(opcodes: &[Opcode<F>]) -> &[Opcode<F>] {
    let end = opcodes
        .iter()
        .position(|opcode| matches!(opcode, Opcode::MemoryInit { .. }))
        .unwrap_or(opcodes.len());
    &opcodes[..end]
}

fn check_nonzero<const N: usize>(
    prefix: &[Opcode<F>],
    equations: &Equations<'_>,
    starts: [u32; N],
    role: PreparedInput,
) -> Result<(), ClaimAcirError> {
    let mut input = Vec::new();
    for start in starts {
        input.extend(digest_range(start)?);
    }
    let all_zero = input.iter().map(|&byte| (byte, Affine::default()));
    check_rejection(
        prefix,
        equations,
        all_zero,
        Reason::MissingPreparedNonzeroInput(role),
    )
}

fn check_distinct_x(
    prefix: &[Opcode<F>],
    equations: &Equations<'_>,
    left: u32,
    right: u32,
    missing: Reason,
) -> Result<(), ClaimAcirError> {
    // Both coordinates share one symbol per byte position. Other inputs,
    // including both y coordinates, are left unconstrained.
    let equal = digest_range(left)?
        .into_iter()
        .zip(digest_range(right)?)
        .flat_map(|(x, y)| [(x, Affine::witness(x)), (y, Affine::witness(x))]);
    check_rejection(prefix, equations, equal, missing)
}

fn check_rejection(
    prefix: &[Opcode<F>],
    equations: &Equations<'_>,
    inputs: impl Iterator<Item = (Witness, Affine)> + Clone,
    missing: Reason,
) -> Result<(), ClaimAcirError> {
    let assertion = locate_input_contradiction(prefix, &equations.constants, inputs.clone())
        .ok_or(ClaimAcirError(missing))?;
    let changed = without_assertion(prefix, assertion)?;
    let changed_equations = Equations::new(&changed);
    if locate_input_contradiction(&changed, &changed_equations.constants, inputs).is_some() {
        return Err(ClaimAcirError(Reason::InvalidMutation));
    }
    Ok(())
}

fn check_interval(opcodes: &[Opcode<F>]) -> Result<(), ClaimAcirError> {
    let find = |opcodes| {
        comparison_constraint(
            opcodes,
            &Equations::new(opcodes),
            Operand::Witness(PREPARED_FROM),
            Operand::Witness(PREPARED_UNTIL),
            true,
        )
    };
    // A bounded remainder for the strict comparison rules out equal and
    // reversed endpoints, even at the top of the unsigned 64-bit range.
    let assertion = find(opcodes).ok_or(ClaimAcirError(Reason::MissingPreparedIntervalOrder))?;
    if find(&without_assertion(opcodes, assertion)?).is_some() {
        return Err(ClaimAcirError(Reason::InvalidMutation));
    }
    Ok(())
}

fn without_assertion(
    opcodes: &[Opcode<F>],
    position: usize,
) -> Result<Vec<Opcode<F>>, ClaimAcirError> {
    let mut changed = opcodes.to_vec();
    let Some(assertion @ Opcode::AssertZero(_)) = changed.get_mut(position) else {
        return Err(ClaimAcirError(Reason::InvalidMutation));
    };
    *assertion = Opcode::AssertZero(Expression::zero());
    Ok(changed)
}
