// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{
    circuit::Opcode,
    native_types::{Expression, Witness},
    FieldElement as F,
};

use crate::error::NonzeroInput;

use super::{
    affine::Affine, digest_range, equations::Equations, inner::locate_input_contradiction,
    ClaimAcirError, ClaimAcirErrorReason as Reason,
};

pub(crate) struct InputGuards<'a> {
    prefix: &'a [Opcode<F>],
    equations: Equations<'a>,
}

impl<'a> InputGuards<'a> {
    pub(crate) fn new(opcodes: &'a [Opcode<F>]) -> Self {
        // Check the emitted input predicates without relying on the
        // subsequent hash and path memory operations.
        let end = opcodes
            .iter()
            .position(|opcode| matches!(opcode, Opcode::MemoryInit { .. }))
            .unwrap_or(opcodes.len());
        let prefix = &opcodes[..end];
        Self {
            prefix,
            equations: Equations::new(prefix),
        }
    }

    pub(crate) fn check_request(
        &self,
        [challenge, audience, transaction]: [u32; 3],
    ) -> Result<(), ClaimAcirError> {
        self.check_digests([
            (NonzeroInput::Challenge, challenge),
            (NonzeroInput::AudienceHash, audience),
            (NonzeroInput::TransactionDataHash, transaction),
        ])
    }

    pub(crate) fn check_digests<const N: usize>(
        &self,
        inputs: [(NonzeroInput, u32); N],
    ) -> Result<(), ClaimAcirError> {
        for (role, start) in inputs {
            self.check_nonzero(digest_range(start)?, role)?;
        }
        Ok(())
    }

    pub(crate) fn check_key(
        &self,
        role: NonzeroInput,
        [x, y]: [u32; 2],
    ) -> Result<(), ClaimAcirError> {
        // The circuit requires at least one nonzero byte across the key.
        // Setting both coordinates to zero checks the whole predicate.
        self.check_nonzero(digest_range(x)?.into_iter().chain(digest_range(y)?), role)
    }

    pub(crate) fn check_claim_credential(
        &self,
        issuer: [u32; 2],
        subject: [u32; 2],
        envelope: u32,
        root: u32,
    ) -> Result<(), ClaimAcirError> {
        self.check_key(NonzeroInput::IssuerKey, issuer)?;
        self.check_key(NonzeroInput::SubjectKey, subject)?;
        self.check_digests([
            (NonzeroInput::EnvelopeHash, envelope),
            (NonzeroInput::ClaimsRoot, root),
        ])
    }

    pub(super) fn check_distinct_x(
        &self,
        left: u32,
        right: u32,
        missing: Reason,
    ) -> Result<(), ClaimAcirError> {
        // Both coordinates share one symbol per byte position. Other
        // inputs, including both y coordinates, are left unconstrained.
        let equal = digest_range(left)?
            .into_iter()
            .zip(digest_range(right)?)
            .flat_map(|(x, y)| [(x, Affine::witness(x)), (y, Affine::witness(x))]);
        self.check_rejection(equal, missing)
    }

    fn check_nonzero(
        &self,
        input: impl IntoIterator<Item = Witness, IntoIter: Clone>,
        role: NonzeroInput,
    ) -> Result<(), ClaimAcirError> {
        let all_zero = input.into_iter().map(|byte| (byte, Affine::default()));
        self.check_rejection(all_zero, Reason::MissingNonzeroInput(role))
    }

    fn check_rejection(
        &self,
        inputs: impl Iterator<Item = (Witness, Affine)> + Clone,
        missing: Reason,
    ) -> Result<(), ClaimAcirError> {
        let assertion =
            locate_input_contradiction(self.prefix, &self.equations.constants, inputs.clone())
                .ok_or(ClaimAcirError(missing))?;
        let changed = without_assertion(self.prefix, assertion)?;
        let equations = Equations::new(&changed);
        if locate_input_contradiction(&changed, &equations.constants, inputs).is_some() {
            return Err(ClaimAcirError(Reason::InvalidMutation));
        }
        Ok(())
    }
}

pub(super) fn without_assertion(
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
