// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Barretenberg bundle provider adapter.

// Kani checks the same response parser as the native linked bindings
// without pulling in the native library.
#[cfg(any(feature = "native", kani))]
#[cfg_attr(not(feature = "native"), allow(dead_code, unused_imports))]
mod bbapi_abi;
mod exact_artifacts;
#[cfg(feature = "native")]
mod filesystem_store;
mod linked;
#[cfg(feature = "native")]
mod native_backend;
#[cfg(feature = "native")]
mod persona_credential_evidence_provider;
#[cfg(any(feature = "native", kani))]
mod prepared_verification;
mod proof_lengths;
mod provider;
mod public_input_codec;
#[cfg(all(feature = "native", feature = "dev-cli"))]
pub mod retained_command;
mod stage_provider;
#[cfg(test)]
mod tests;

pub use exact_artifacts::BbExactCircuitArtifacts;
#[cfg(feature = "native")]
pub use filesystem_store::NativeFilesystemArtifactStore;
pub use linked::{
    BbCommonCredentialRootRawProveRequest, BbCommonCredentialRootRawProveResponse,
    BbCommonCredentialRootRawVerifyRequest, BbExactCircuitProveRequest,
    BbExactCircuitVerifyRequest, BbPersonaCredentialEvidenceStageProveRequest, BbStageProveRequest,
    BbStageProveResponse, BbStageVerifyRequest, LinkedBarretenbergBackend,
};
#[cfg(feature = "native")]
pub use native_backend::{
    BarretenbergProverCrs, BarretenbergProverCrsIdentity, BarretenbergVerifierCrs,
    BarretenbergVerifierCrsIdentity, NativeBarretenbergBackend,
};
#[cfg(feature = "native")]
pub use persona_credential_evidence_provider::{
    BarretenbergPersonaCredentialEvidenceArtifactResolver,
    BarretenbergPersonaCredentialEvidenceProvider,
};
pub use proof_lengths::{
    validate_claim_bundle_proof_lengths, validate_production_proof_length,
    validate_status_qualified_proof_lengths,
};
pub use provider::{
    BarretenbergArtifactResolver, BarretenbergArtifactStore, BarretenbergBundleProvider,
    BarretenbergCommonCredentialRootArtifactResolver, BbStageArtifacts,
    BbStageVerificationArtifacts, ManifestBackedArtifactResolver,
};
pub use public_input_codec::{BarretenbergPublicInputCodec, BARRETENBERG_FIELD_BYTES};
pub use stage_provider::BarretenbergStageProvider;
