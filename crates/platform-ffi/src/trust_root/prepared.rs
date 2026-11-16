// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    circuits::{ZkCircuitFamily, ZkCircuitRef},
    errors::{ZkError, ZkErrorReason},
    proofs::ZkProofSuite,
};
use reallyme_zk_artifacts::{ArtifactBytes, ArtifactKind, VerifiedArtifactBytes};
use reallyme_zk_proto_codec::release::ReleasePersonaCredentialEvidenceArtifactPin;

use super::{common_root::verify_pinned_key, select_exact_pin, AdmittedReleaseIndex};

#[cfg(kani)]
#[path = "prepared/tests/proofs.rs"]
mod proofs;

/// The exact prepared program and VK authorized by the admitted index.
pub(crate) struct PinnedPreparedArtifact(ReleasePersonaCredentialEvidenceArtifactPin);

impl AdmittedReleaseIndex {
    pub(crate) fn prepared_artifact(
        &self,
        circuit_ref: ZkCircuitRef,
        suite: ZkProofSuite,
    ) -> Result<PinnedPreparedArtifact, ZkError> {
        let index = self.index();
        select_prepared_pin(
            index.persona_credential_evidence_artifacts(),
            index.proof_suite(),
            circuit_ref,
            suite,
        )
    }
}

impl PinnedPreparedArtifact {
    pub(crate) const fn pin(&self) -> ReleasePersonaCredentialEvidenceArtifactPin {
        self.0
    }

    pub(crate) fn verify_key(&self, bytes: Vec<u8>) -> Result<VerifiedArtifactBytes, ZkError> {
        verify_pinned_key(
            ArtifactBytes::try_from_bytes(ArtifactKind::VerificationKey, bytes)?,
            self.0.verification_key_sha256(),
        )
    }
}

fn select_prepared_pin(
    pins: &[ReleasePersonaCredentialEvidenceArtifactPin],
    configured_suite: ZkProofSuite,
    circuit_ref: ZkCircuitRef,
    suite: ZkProofSuite,
) -> Result<PinnedPreparedArtifact, ZkError> {
    suite.require_production()?;
    if configured_suite != suite
        || circuit_ref.family != ZkCircuitFamily::PersonaCredentialEvidenceV1
    {
        return Err(ZkError::new(ZkErrorReason::ArtifactMismatch));
    }
    select_exact_pin(
        pins,
        circuit_ref,
        ReleasePersonaCredentialEvidenceArtifactPin::circuit_ref,
    )
    .map(PinnedPreparedArtifact)
}
