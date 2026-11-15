// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Typed public-statement decoding for structurally complete proof bundles.

use crate::{
    bundle::joins::{require_optional_consistent, StatementJoins},
    claim_bundle::{ZkClaimProofBundle, ZkClaimedStatement},
    errors::{ZkError, ZkErrorReason},
};
use zeroize::Zeroizing;

impl ZkClaimProofBundle {
    /// Decodes the typed statement claimed by the structurally complete bundle.
    ///
    /// This performs ABI and cross-stage consistency checks only. The value
    /// becomes verified exclusively after an injected bundle verifier accepts
    /// every proof plus active binding, issuer trust, and presentation-time
    /// policy. Credential validity and status remain separate unsupported
    /// requirements in the v1 claim proof bundles.
    pub fn decode_claimed_statement(&self) -> Result<ZkClaimedStatement, ZkError> {
        let mut joins = StatementJoins::default();
        for stage_proof in self.stage_proofs() {
            let circuit_ref = stage_proof.proof().circuit_ref();
            let decoded = self
                .session_binding()
                .decode_and_validate(circuit_ref, stage_proof.proof().public_inputs())?;
            joins.observe(&decoded)?;
        }

        joins.into_statement()
    }

    /// Decodes the claimed session-link commitment from the bundle.
    ///
    /// This is structural public-input decoding only. Callers must not treat
    /// the value as verified until an injected bundle verifier accepts the
    /// complete proof bundle for the active request.
    pub fn session_link_commitment(&self) -> Result<[u8; 32], ZkError> {
        let mut commitment = Zeroizing::new(None);
        for stage_proof in self.stage_proofs() {
            let circuit_ref = stage_proof.proof().circuit_ref();
            let decoded = self
                .session_binding()
                .decode_and_validate(circuit_ref, stage_proof.proof().public_inputs())?;
            require_optional_consistent(&mut *commitment, decoded.session_binding())?;
        }
        commitment.ok_or(ZkError::new(ZkErrorReason::InvalidProofEncoding))
    }
}
