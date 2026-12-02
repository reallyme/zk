// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reconcile schema-owned evidence against the single API circuit registry.

use super::{
    codec, storage, ReleaseEvidenceError as Error, ReleaseEvidenceErrorReason as Reason,
    DIGEST_BYTES, FORMAT_VERSION,
};
use buffa::{Message, MessageField};
use reallyme_zk_api::circuits::{ZkCircuitFamily, ZkCircuitRef, ZkCircuitStage};
use reallyme_zk_artifacts::Digest32;
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as runtime;
use reallyme_zk_proto_codec::capability_registry::build_capability_registry;
mod command;
mod validation;
pub(super) use command::command;
use validation::validate;

// These public generated types are used only by private release executables.
pub use super::pb::constraint_qualification::KeyAdmission;
pub use super::pb::{
    ConstraintQualification, LinkedProofQualification, OutsideReleaseIndex,
    QualificationObligation, QualificationScope, SealedReleaseQualificationReport,
    VerificationVectorQualification,
};

/// Reviewed compiled-check selections, independent of backend proving.
pub const SCOPES: [&str; 9] = [
    "claim",
    "split-authorization",
    "private-claim",
    "baseline-paired",
    "status-qualified-paired",
    "bundle",
    "bundle-hash",
    "prepared",
    "common-root",
];

/// Convert a checker selection to its schema-owned enum.
pub fn scope(value: &str) -> Result<QualificationScope, Error> {
    match value {
        "claim" => Ok(QualificationScope::Claim),
        "split-authorization" => Ok(QualificationScope::SplitAuthorization),
        "private-claim" => Ok(QualificationScope::PrivateClaim),
        "baseline-paired" => Ok(QualificationScope::BaselinePaired),
        "status-qualified-paired" => Ok(QualificationScope::StatusQualifiedPaired),
        "bundle" => Ok(QualificationScope::Bundle),
        "bundle-hash" => Ok(QualificationScope::BundleHash),
        "prepared" => Ok(QualificationScope::Prepared),
        "common-root" => Ok(QualificationScope::CommonRoot),
        _ => Err(Reason::Arguments.into()),
    }
}

/// Select API circuit identities for an independently checked scope.
pub fn covers(scope: &str, circuit: ZkCircuitRef) -> bool {
    use ZkCircuitFamily as Family;
    use ZkCircuitStage as Stage;
    matches!(
        (scope, circuit.family, circuit.stage),
        ("claim", Family::CredentialSubjectClaimV1, Stage::Claim)
            | ("private-claim", Family::PrivatePersonaClaimV1, Stage::Claim)
            | (
                "split-authorization",
                Family::CredentialSubjectClaimV1,
                Stage::Session
            )
            | (
                "split-authorization",
                Family::CredentialSubjectClaimV1 | Family::PrivatePersonaClaimV1,
                Stage::CredentialEnvelope | Stage::CredentialRoot,
            )
            | (
                "baseline-paired" | "status-qualified-paired",
                Family::CredentialSubjectClaimV1 | Family::PrivatePersonaClaimV1,
                Stage::Session | Stage::CredentialEnvelope | Stage::CredentialRoot | Stage::Claim,
            )
            | (
                "status-qualified-paired",
                Family::CommonCredentialRootV1,
                Stage::IssuerCredentialStatus
            )
            | (
                "bundle" | "bundle-hash",
                Family::CredentialSubjectClaimV1 | Family::PrivatePersonaClaimV1,
                Stage::ClaimBundle4,
            )
            | ("prepared", Family::PersonaCredentialEvidenceV1, _)
            | ("common-root", Family::CommonCredentialRootV1, _)
            | ("common-root", Family::PrivatePersonaClaimV1, Stage::Session)
    )
}

fn registry() -> Result<Vec<(ZkCircuitRef, runtime::ZkCircuitRef)>, Error> {
    let registry = build_capability_registry().map_err(|_| Error::new(Reason::Identity))?;
    let record = runtime::ZkCapabilityRegistry::decode_from_slice(registry.canonical_bytes())
        .map_err(|_| Error::new(Reason::Record))?;
    ZkCircuitRef::ALL
        .iter()
        .copied()
        .zip(record.entries)
        .map(|(domain, mut entry)| {
            Ok((
                domain,
                entry.circuit_ref.take().ok_or(Error::new(Reason::Record))?,
            ))
        })
        .collect()
}

/// Reuse the audited runtime codec's mapping without another circuit registry.
pub fn circuit_ref(circuit: ZkCircuitRef) -> Result<runtime::ZkCircuitRef, Error> {
    registry()?
        .into_iter()
        .find_map(|(domain, wire)| (domain == circuit).then_some(wire))
        .ok_or(Reason::Identity.into())
}

/// Create a report fragment bound to independently verified tool identities.
#[must_use]
pub fn report(
    index: Option<Digest32>,
    nargo: Digest32,
    bb: Option<Digest32>,
) -> SealedReleaseQualificationReport {
    SealedReleaseQualificationReport {
        format_version: FORMAT_VERSION,
        release_index_sha256: index.map(|d| d.as_bytes().to_vec()).unwrap_or_default(),
        nargo_executable_sha256: nargo.as_bytes().to_vec(),
        barretenberg_executable_sha256: bb.map(|d| d.as_bytes().to_vec()).unwrap_or_default(),
        ..Default::default()
    }
}

/// Encode a complete fragment only after its generating operation succeeds.
pub fn encode_fragment(record: &SealedReleaseQualificationReport) -> Result<Vec<u8>, Error> {
    codec::binary_encode(record)
}

/// Encode a replayed vector identity using the shared runtime enums.
pub fn vector(
    lane: reallyme_zk_api::circuits::ZkCredentialHashAlgorithm,
    bundle: reallyme_zk_api::claim_bundle::ZkClaimProofBundleKind,
    digest: Digest32,
    count: u32,
) -> Result<VerificationVectorQualification, Error> {
    use reallyme_zk_api::{
        circuits::ZkCredentialHashAlgorithm as Lane, claim_bundle::ZkClaimProofBundleKind as Bundle,
    };
    let hash_algorithm = match lane {
        Lane::Sha256 => runtime::ZkCredentialHashAlgorithm::Sha256,
        Lane::Poseidon2 => runtime::ZkCredentialHashAlgorithm::Poseidon2,
        _ => return Err(Reason::Identity.into()),
    };
    let bundle_kind = match bundle {
        Bundle::CredentialSubjectClaimV1 => {
            runtime::ZkClaimProofBundleKind::CredentialSubjectClaimV1
        }
        Bundle::PrivatePersonaClaimV1 => runtime::ZkClaimProofBundleKind::PrivatePersonaClaimV1,
        _ => return Err(Reason::Identity.into()),
    };
    Ok(VerificationVectorQualification {
        hash_algorithm: hash_algorithm.into(),
        bundle_kind: bundle_kind.into(),
        vector_set_sha256: digest.as_bytes().to_vec(),
        vector_count: count,
        ..Default::default()
    })
}

const VECTORS_PER_SET: u32 = 18;

fn valid_digest(value: &[u8]) -> bool {
    value.len() == DIGEST_BYTES && value.iter().any(|v| *v != 0)
}

#[cfg(test)]
mod tests;
