// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{circuit::Opcode, native_types::Witness, FieldElement as F};

use crate::error::NonzeroInput;

use super::{
    equations::Equations,
    input_guards::{without_assertion, InputGuards},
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
    let guards = InputGuards::new(opcodes);
    guards.check_key(NonzeroInput::IssuerKey, ISSUER)?;
    guards.check_key(NonzeroInput::HolderKey, HOLDER)?;
    guards.check_key(NonzeroInput::SubjectKey, [subject_x, subject_y])?;
    guards.check_digests([
        (NonzeroInput::EnvelopeHash, envelope),
        (NonzeroInput::ClaimsRoot, root),
        (NonzeroInput::TokenNonce, TOKEN_NONCE),
    ])?;
    check_interval(opcodes)
}

pub(crate) fn check_claim_roles(
    opcodes: &[Opcode<F>],
    subject_x: u32,
    hidden_persona: Option<[u32; 2]>,
) -> Result<(), ClaimAcirError> {
    let guards = InputGuards::new(opcodes);
    let [holder_x, _] = HOLDER;
    let persona_x = match hidden_persona {
        Some([persona_x, persona_y]) => {
            guards.check_key(NonzeroInput::PersonaKey, [persona_x, persona_y])?;
            guards.check_distinct_x(
                holder_x,
                persona_x,
                Reason::MissingPreparedHolderPersonaSeparation,
            )?;
            persona_x
        }
        None => holder_x,
    };
    guards.check_distinct_x(
        subject_x,
        persona_x,
        Reason::MissingPersonaSubjectSeparation,
    )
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
