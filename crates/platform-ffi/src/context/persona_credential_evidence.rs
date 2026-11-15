// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{circuits::ZkCircuitRef, errors::ZkError, proofs::ZkProofSuite};
use reallyme_zk_backend_bb::{
    BarretenbergPersonaCredentialEvidenceArtifactResolver, BbExactCircuitArtifacts,
};

use super::{exact_source, PlatformContext};

impl BarretenbergPersonaCredentialEvidenceArtifactResolver for PlatformContext {
    fn resolve_persona_credential_evidence_artifacts(
        &self,
        circuit_ref: ZkCircuitRef,
        proof_suite: ZkProofSuite,
    ) -> Result<BbExactCircuitArtifacts, ZkError> {
        let pin = self
            .release_index
            .prepared_artifact(circuit_ref, proof_suite)?;
        exact_source::persona_credential_evidence_release_artifacts(&self.artifact_root, &pin)
    }
}
