// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::path::Path;

use reallyme_zk_api::{
    artifacts::ZkArtifactManifestDigest,
    circuits::{ZkCircuitRef, ZkCredentialHashAlgorithm},
    errors::{ZkError, ZkErrorReason},
    proofs::{ZkProof, ZkProofBytes, ZkProofSuite, ZkSessionBinding, MAX_PROOF_BYTES},
};
use reallyme_zk_backend_bb::{
    BarretenbergPublicInputCodec, BbStageVerificationArtifacts, BbStageVerifyRequest,
    LinkedBarretenbergBackend,
};
use reallyme_zk_proto_codec::release::{ReleaseArtifactPin, ReleaseIndex};
use zeroize::Zeroizing;

use super::{
    circuit_directory, fixture_binding, fixture_path, load_pinned_manifest, read_bounded,
    read_verified, ArtifactKind, Error, Qualification, Reason, Record, MAX_FIXTURE_BYTES,
};

pub(super) fn verify_separation(
    qualification: &Qualification<'_>,
    release_root: &Path,
    index: &ReleaseIndex,
    records: &[Record],
) -> Result<(), Error> {
    let pins = index.artifact_manifests();
    for &target in pins {
        let circuit = target.circuit_ref();
        let lane = match circuit.credential_hash_algorithm {
            ZkCredentialHashAlgorithm::Sha256 => ZkCredentialHashAlgorithm::Poseidon2,
            ZkCredentialHashAlgorithm::Poseidon2 => ZkCredentialHashAlgorithm::Sha256,
            _ => return Err(mismatched_evidence()),
        };
        let foreign_ref = target.bundle_kind().source_ref(lane, target.stage());
        let foreign_pin = pins
            .iter()
            .copied()
            .find(|pin| pin.circuit_ref() == foreign_ref)
            .ok_or_else(mismatched_evidence)?;
        let target_record = record_for(records, circuit)?;
        let foreign_record = record_for(records, foreign_ref)?;
        verify_pair(
            qualification,
            release_root,
            target,
            foreign_pin,
            target_record,
            foreign_record,
        )?;
    }
    Ok(())
}

fn verify_pair(
    qualification: &Qualification<'_>,
    release_root: &Path,
    target: ReleaseArtifactPin,
    foreign: ReleaseArtifactPin,
    target_record: &Record,
    foreign_record: &Record,
) -> Result<(), Error> {
    let circuit = target.circuit_ref();
    let foreign_ref = foreign.circuit_ref();
    let (_, manifest) = load_pinned_manifest(release_root, target)?;
    let target_dir = circuit_directory(qualification.scratch, circuit);
    let key = read_verified(
        &target_dir.join("regenerated-key/vk"),
        ArtifactKind::VerificationKey,
        target_record.key,
    )?;
    let artifacts = BbStageVerificationArtifacts::try_new(manifest, key)?;
    let foreign_dir = circuit_directory(qualification.scratch, foreign_ref);
    let foreign_key = read_verified(
        &foreign_dir.join("regenerated-key/vk"),
        ArtifactKind::VerificationKey,
        foreign_record.key,
    )?;
    require_rejection(
        circuit,
        BbStageVerificationArtifacts::try_new(artifacts.manifest().clone(), foreign_key),
        ZkErrorReason::ArtifactMismatch,
    )?;

    let source = Zeroizing::new(read_bounded(
        &fixture_path(qualification.fixtures, foreign_ref)?,
        MAX_FIXTURE_BYTES,
    )?);
    if !foreign_record.fixture.matches_sha256(&source) {
        return Err(mismatched_evidence());
    }
    let binding =
        fixture_binding(core::str::from_utf8(&source).map_err(|_| mismatched_evidence())?)?;
    let raw = Zeroizing::new(read_bounded(
        &foreign_dir.join("public-inputs"),
        BarretenbergPublicInputCodec::serialized_len(foreign_ref)?,
    )?);
    let proof = Zeroizing::new(read_bounded(&foreign_dir.join("proof"), MAX_PROOF_BYTES)?);
    let target_proof = Zeroizing::new(read_bounded(&target_dir.join("proof"), MAX_PROOF_BYTES)?);
    if !foreign_record.public_inputs.matches_sha256(&raw)
        || !foreign_record.proof.matches_sha256(&proof)
        || !target_record.proof.matches_sha256(&target_proof)
    {
        return Err(mismatched_evidence());
    }

    let backend = qualification.backend;
    let verify = |proof: &ZkProof| {
        backend.verify_stage(BbStageVerifyRequest {
            bundle_kind: target.bundle_kind(),
            stage: target.stage(),
            circuit_ref: circuit,
            proof_suite: ZkProofSuite::PRODUCTION,
            artifacts: &artifacts,
            proof,
            expected_binding: binding,
        })
    };
    for (reference, identity, reason) in [
        (
            foreign_ref,
            foreign.manifest_sha256(),
            ZkErrorReason::StageMismatch,
        ),
        (
            circuit,
            foreign.manifest_sha256(),
            ZkErrorReason::ArtifactMismatch,
        ),
        (
            circuit,
            target.manifest_sha256(),
            if proof.len() == target_proof.len() {
                ZkErrorReason::InvalidProof
            } else {
                ZkErrorReason::InvalidProofEncoding
            },
        ),
    ] {
        let candidate = proof_with_original_fields(reference, identity, &proof, &raw, binding)?;
        require_rejection(circuit, verify(&candidate), reason)?;
    }
    Ok(())
}

fn proof_with_original_fields(
    circuit: ZkCircuitRef,
    identity: ZkArtifactManifestDigest,
    proof: &[u8],
    raw: &[u8],
    binding: ZkSessionBinding,
) -> Result<ZkProof, Error> {
    let inputs = BarretenbergPublicInputCodec::decode(circuit, raw)?;
    binding.decode_and_validate(circuit, &inputs)?;
    // Round-trip the original fields before testing the verification key.
    // This ensures ABI normalization cannot be the reason for rejection.
    let encoded = Zeroizing::new(BarretenbergPublicInputCodec::encode(circuit, &inputs)?);
    if encoded.as_slice() != raw {
        return Err(mismatched_evidence());
    }
    Ok(ZkProof::try_from_exact_bounded_parts(
        circuit.circuit_id(),
        circuit,
        ZkProofSuite::PRODUCTION,
        identity,
        ZkProofBytes::try_copy_from_slice(proof)?,
        inputs,
    )?)
}

fn record_for(records: &[Record], circuit: ZkCircuitRef) -> Result<&Record, Error> {
    records
        .iter()
        .find(|record| record.circuit == circuit)
        .ok_or_else(mismatched_evidence)
}

fn require_rejection<T>(
    circuit: ZkCircuitRef,
    result: Result<T, ZkError>,
    expected: ZkErrorReason,
) -> Result<(), Error> {
    let observed = result.err().map(|error| error.reason());
    if observed != Some(expected) {
        return Err(Error::new(Reason::QualificationCompactLaneFailure {
            circuit,
            expected,
            observed,
        }));
    }
    Ok(())
}

fn mismatched_evidence() -> Error {
    Error::new(Reason::ConstraintEvidenceMismatch)
}
