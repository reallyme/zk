// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::errors::ZkError;

use super::{
    evidence_rejected, rejected, ZkPersonaCredentialEvidencePresentationError as Error,
    ZkPersonaCredentialEvidencePresentationReason as Reason,
};

#[cfg(kani)]
#[path = "stages/tests/proofs.rs"]
mod proofs;

pub(super) struct Stages<T> {
    pub(super) issuer_envelope: T,
    pub(super) claim_root: T,
    pub(super) signed_validity: T,
    pub(super) selected_claim: T,
    pub(super) current_state: T,
}

impl<W> Stages<Option<W>> {
    /// The objects produced by decoding the signed packages are the only
    /// inputs to stage verification. The same verified result is passed
    /// to holder authentication and returned after replay consumption.
    pub(super) fn verify_and_authenticate<D, C, S, V>(
        self,
        encode_credential: impl FnOnce(&W, &W, &W, &W) -> Result<C, ZkError>,
        status_bytes: impl FnOnce(&W) -> S,
        mut convert: impl FnMut(W) -> Result<D, ZkError>,
        verify: impl FnOnce(Stages<D>) -> Result<V, ZkError>,
        authenticate: impl FnOnce(&V, &C, &S) -> Result<(), Error>,
    ) -> Result<V, Error> {
        let issuer_envelope = required(self.issuer_envelope)?;
        let claim_root = required(self.claim_root)?;
        let signed_validity = required(self.signed_validity)?;
        let selected_claim = required(self.selected_claim)?;
        // Serialize with the original owners still live. The converter
        // then consumes exactly those owners in the same slot order.
        let evidence = encode_credential(
            &issuer_envelope,
            &claim_root,
            &signed_validity,
            &selected_claim,
        )
        .map_err(evidence_rejected)?;
        let issuer_envelope = convert(issuer_envelope).map_err(evidence_rejected)?;
        let claim_root = convert(claim_root).map_err(evidence_rejected)?;
        let signed_validity = convert(signed_validity).map_err(evidence_rejected)?;
        let selected_claim = convert(selected_claim).map_err(evidence_rejected)?;
        let current_state = required(self.current_state)?;
        let status = status_bytes(&current_state);
        let current_state = convert(current_state).map_err(evidence_rejected)?;
        let verified = verify(Stages {
            issuer_envelope,
            claim_root,
            signed_validity,
            selected_claim,
            current_state,
        })
        .map_err(evidence_rejected)?;
        authenticate(&verified, &evidence, &status)?;
        Ok(verified)
    }
}

fn required<T>(field: Option<T>) -> Result<T, Error> {
    field.ok_or_else(|| rejected(Reason::InvalidEncoding))
}
