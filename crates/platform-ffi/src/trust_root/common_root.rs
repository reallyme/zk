// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    circuits::{ZkCircuitFamily, ZkCircuitRef},
    common_root::{ZkCommonCredentialRootPersonaMode, ZkCommonCredentialRootProofSlot},
    errors::{ZkError, ZkErrorReason},
    proofs::ZkProofSuite,
};
use reallyme_zk_artifacts::{ArtifactBytes, ArtifactKind, Digest32, VerifiedArtifactBytes};
use reallyme_zk_proto_codec::release::ReleaseCommonCredentialRootArtifactPin;

use super::{select_exact_pin, AdmittedReleaseIndex, PinnedStageManifest};

#[cfg(kani)]
#[path = "common_root/tests/proofs.rs"]
mod proofs;

/// The private session reuses a compact-stage manifest. All other slots
/// take their exact compiled program and VK digests directly from the index.
pub(crate) enum CommonRootArtifactPin {
    Session(PinnedStageManifest),
    Raw(PinnedCommonRootArtifact),
}

pub(crate) struct PinnedCommonRootArtifact(ReleaseCommonCredentialRootArtifactPin);

impl AdmittedReleaseIndex {
    pub(crate) fn common_root_artifact(
        &self,
        mode: ZkCommonCredentialRootPersonaMode,
        slot: ZkCommonCredentialRootProofSlot,
        circuit_ref: ZkCircuitRef,
        suite: ZkProofSuite,
    ) -> Result<CommonRootArtifactPin, ZkError> {
        let index = self.index();
        match slot_artifact_route(index.proof_suite(), mode, slot, circuit_ref, suite)? {
            SlotArtifactRoute::Session => self
                .stage_manifest(circuit_ref)
                .map(CommonRootArtifactPin::Session),
            SlotArtifactRoute::Raw => {
                let pin = select_exact_pin(
                    index.common_credential_root_artifacts(),
                    circuit_ref,
                    ReleaseCommonCredentialRootArtifactPin::circuit_ref,
                )?;
                Ok(CommonRootArtifactPin::Raw(PinnedCommonRootArtifact(pin)))
            }
        }
    }
}

impl PinnedCommonRootArtifact {
    pub(crate) const fn pin(&self) -> ReleaseCommonCredentialRootArtifactPin {
        self.0
    }

    pub(crate) fn verify_key(&self, bytes: Vec<u8>) -> Result<VerifiedArtifactBytes, ZkError> {
        verify_pinned_key(
            ArtifactBytes::try_from_bytes(ArtifactKind::VerificationKey, bytes)?,
            self.0.verification_key_sha256(),
        )
    }
}

pub(crate) fn verify_pinned_key(
    bytes: ArtifactBytes,
    digest: Digest32,
) -> Result<VerifiedArtifactBytes, ZkError> {
    if bytes.kind() != ArtifactKind::VerificationKey {
        return Err(ZkError::new(ZkErrorReason::ArtifactMismatch));
    }
    VerifiedArtifactBytes::try_from_bounded(bytes, digest)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SlotArtifactRoute {
    Session,
    Raw,
}

fn slot_artifact_route(
    configured_suite: ZkProofSuite,
    mode: ZkCommonCredentialRootPersonaMode,
    slot: ZkCommonCredentialRootProofSlot,
    circuit_ref: ZkCircuitRef,
    suite: ZkProofSuite,
) -> Result<SlotArtifactRoute, ZkError> {
    if suite != configured_suite {
        return Err(ZkError::new(ZkErrorReason::UnsupportedProofSuite));
    }
    if mode.source_ref(circuit_ref.credential_hash_algorithm, slot) != circuit_ref {
        return Err(ZkError::new(ZkErrorReason::ArtifactMismatch));
    }
    match circuit_ref.family {
        ZkCircuitFamily::PrivatePersonaClaimV1 => Ok(SlotArtifactRoute::Session),
        ZkCircuitFamily::CommonCredentialRootV1 => Ok(SlotArtifactRoute::Raw),
        _ => Err(ZkError::new(ZkErrorReason::UnsupportedCircuit)),
    }
}
