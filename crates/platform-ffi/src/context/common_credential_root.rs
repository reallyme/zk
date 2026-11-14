// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    circuits::ZkCircuitRef,
    common_root::{ZkCommonCredentialRootPersonaMode, ZkCommonCredentialRootProofSlot},
    errors::ZkError,
    proofs::ZkProofSuite,
};
use reallyme_zk_artifacts::VerifiedArtifactBytes;
use reallyme_zk_backend_bb::{
    BarretenbergArtifactStore, BarretenbergCommonCredentialRootArtifactResolver,
    BbExactCircuitArtifacts, NativeFilesystemArtifactStore,
};

use crate::trust_root::{verify_pinned_key, CommonRootArtifactPin};

use super::{exact_source, PlatformContext};

impl BarretenbergCommonCredentialRootArtifactResolver for PlatformContext {
    fn resolve_common_credential_root_artifacts(
        &self,
        persona_mode: ZkCommonCredentialRootPersonaMode,
        slot: ZkCommonCredentialRootProofSlot,
        circuit_ref: ZkCircuitRef,
        proof_suite: ZkProofSuite,
    ) -> Result<BbExactCircuitArtifacts, ZkError> {
        match self.release_index.common_root_artifact(
            persona_mode,
            slot,
            circuit_ref,
            proof_suite,
        )? {
            CommonRootArtifactPin::Session(pinned) => {
                // Carry the selected manifest through the filesystem read and
                // use its digests for both artifacts needed by the raw lane.
                let manifest = self.load_stage_manifest(&pinned)?;
                let store = NativeFilesystemArtifactStore::try_new(&self.artifact_root)?;
                let bytecode = VerifiedArtifactBytes::try_from_bounded(
                    store.bytecode_bytes(&manifest)?,
                    manifest.digests().bytecode_sha256,
                )?;
                let key = verify_pinned_key(
                    store.verification_key_bytes(&manifest)?,
                    manifest.digests().verification_key_sha256,
                )?;
                BbExactCircuitArtifacts::try_new(
                    manifest.circuit_ref(),
                    manifest.manifest_sha256(),
                    bytecode,
                    key,
                )
            }
            CommonRootArtifactPin::Raw(pin) => {
                exact_source::common_credential_root_release_artifacts(&self.artifact_root, pin)
            }
        }
    }
}
