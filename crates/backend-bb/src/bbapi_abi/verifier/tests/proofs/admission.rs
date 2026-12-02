// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    artifacts::{ZkArtifactManifestDigest, ZkArtifactSetIdentity},
    capabilities::{PersonaBinding, SubjectBinding, ZkCircuitCapabilities},
    circuits::{ZkCircuitRef, ZkCredentialHashAlgorithm as Lane},
    claim_bundle::{ZkClaimProofBundleKind as Profile, ZkClaimProofBundleStage as Stage},
    common_root::{
        ZkCommonCredentialRootPersonaMode as RootMode, ZkCommonCredentialRootProofSlot as Slot,
        ZkCommonCredentialRootRawPublicInputs as RawInputs,
    },
    proofs::{
        ZkDecodedPublicInputs as Decoded, ZkProof, ZkProofBytes, ZkProofSuite, ZkPublicInputs,
        ZkSessionBinding,
    },
};
use reallyme_zk_artifacts::{
    ArtifactDigests, ArtifactKind, ArtifactManifestPin, ArtifactToolchain, Digest32,
    ProductionArtifactManifest, VerifiedArtifactBytes,
};

use crate::{
    BbCommonCredentialRootRawVerifyRequest, BbExactCircuitArtifacts, BbExactCircuitVerifyRequest,
    BbStageVerificationArtifacts, BbStageVerifyRequest,
};

use super::super::{
    admit_common_root, admit_exact, admit_stage, BbapiCircuitVerifyCommand as Command, ZkError,
    ZkErrorReason as Reason,
};

const KEY_MARKER: u8 = 11;
const PUBLIC_MARKER: u8 = 12;
const PROOF_MARKER: u8 = 13;
const MANIFEST: ZkArtifactManifestDigest = ZkArtifactManifestDigest::from_bytes([21; 32]);
const OTHER_MANIFEST: ZkArtifactManifestDigest = ZkArtifactManifestDigest::from_bytes([22; 32]);
const RAW_ID: ZkArtifactSetIdentity = ZkArtifactSetIdentity::from_bytes([23; 32]);
const FOREIGN_SUITE: ZkProofSuite = ZkProofSuite::BarretenbergUltraHonkPoseidon2ZkNoIpa;

#[derive(Clone, Copy, PartialEq, Eq, kani::Arbitrary)]
enum Fault {
    None,
    RequestSuite,
    ProofSuite,
    ProofCircuit,
    ArtifactCircuit,
    ArtifactIdentity,
    ProofIdentity,
    SessionBinding,
}

#[kani::proof]
#[kani::unwind(40)]
#[kani::stub(Digest32::sha256, model_hash)]
#[kani::stub(
    reallyme_zk_api::capabilities::circuit_ref_capabilities,
    model_capabilities
)]
#[kani::stub(Decoded::try_decode, model_compact_input)]
#[kani::stub(<Decoded as core::ops::Drop>::drop, drop_decoded)]
#[kani::stub(ZkSessionBinding::decode_and_validate, model_binding)]
#[kani::stub(Command::try_new, model_compact_command)]
#[kani::stub(zeroize::optimization_barrier, zeroize_model::optimization_barrier)]
fn compact_admission_preserves_authorized_input() {
    check_compact().expect("fixtures meet the modeled admission contracts");
}

fn check_compact() -> Result<(), ZkError> {
    let fault: Fault = kani::any();
    let staged: bool = kani::any();
    let (lane, other_lane) = lanes();
    let profile = Profile::CredentialSubjectClaimV1;
    let stage = Stage::Session;
    let reference = profile.source_ref(lane, stage);
    let other = profile.source_ref(other_lane, stage);
    let proof_ref = if fault == Fault::ProofCircuit {
        other
    } else {
        reference
    };
    let artifact_ref = if fault == Fault::ArtifactCircuit {
        other
    } else {
        reference
    };
    let key = [KEY_MARKER, kani::any()];
    let input = [PUBLIC_MARKER, kani::any()];
    let proof_bytes = [PROOF_MARKER, kani::any()];
    let proof = ZkProof::try_from_exact_parts(
        proof_ref.circuit_id(),
        proof_ref,
        suite(fault == Fault::ProofSuite),
        if fault == Fault::ProofIdentity {
            OTHER_MANIFEST
        } else {
            MANIFEST
        },
        proof_bytes.to_vec(),
        ZkPublicInputs::try_copy_from_slice(&input)?,
    )?;
    let artifact_id = if fault == Fault::ArtifactIdentity {
        OTHER_MANIFEST
    } else {
        MANIFEST
    };
    let expected_binding = ZkSessionBinding {
        nonce_hash: [u8::from(fault == Fault::SessionBinding); 32],
        audience_hash: [3; 32],
        transaction_data_hash: None,
    };
    let request_suite = suite(fault == Fault::RequestSuite);
    let result = if staged {
        let key = verified_bytes(ArtifactKind::VerificationKey, &key)?;
        let manifest = ProductionArtifactManifest::try_new(
            profile,
            stage,
            artifact_ref,
            ArtifactManifestPin::try_new(ZkProofSuite::PRODUCTION, artifact_id)?,
            ArtifactToolchain::try_from_versions("1.0.0", "6.1.0")?,
            model_capabilities(artifact_ref)?,
            ArtifactDigests {
                noir_source_sha256: Digest32::from_bytes([4; 32]),
                bytecode_sha256: Digest32::from_bytes([5; 32]),
                verification_key_sha256: key.digest(),
                capability_registry_sha256: Digest32::from_bytes([6; 32]),
                vector_set_sha256: vec![Digest32::from_bytes([7; 32])],
            },
        )?;
        let artifacts = BbStageVerificationArtifacts::try_new(manifest, key)?;
        admit_stage(BbStageVerifyRequest {
            bundle_kind: profile,
            stage,
            circuit_ref: reference,
            proof_suite: request_suite,
            artifacts: &artifacts,
            proof: &proof,
            expected_binding,
        })
    } else {
        let artifacts = BbExactCircuitArtifacts::try_new(
            artifact_ref,
            artifact_id,
            verified_bytes(ArtifactKind::AcirBytecode, &[8])?,
            verified_bytes(ArtifactKind::VerificationKey, &key)?,
        )?;
        admit_exact(BbExactCircuitVerifyRequest {
            circuit_ref: reference,
            proof_suite: request_suite,
            artifact_identity: MANIFEST.into(),
            artifacts: &artifacts,
            proof: &proof,
            expected_binding,
        })
    };
    let reason = match fault {
        Fault::None => None,
        Fault::RequestSuite | Fault::ProofSuite => Some(Reason::UnsupportedProofSuite),
        Fault::ProofCircuit | Fault::ArtifactCircuit => Some(Reason::StageMismatch),
        Fault::ArtifactIdentity | Fault::ProofIdentity => Some(Reason::ArtifactMismatch),
        Fault::SessionBinding => Some(Reason::BindingMismatch),
    };
    assert_result(result, reason, key, input, proof_bytes);
    kani::cover!(fault == Fault::None && staged && lane == Lane::Sha256);
    kani::cover!(fault == Fault::None && !staged && lane == Lane::Poseidon2);
    kani::cover!(fault == Fault::SessionBinding);
    Ok(())
}

#[kani::proof]
#[kani::unwind(36)]
#[kani::stub(Digest32::sha256, model_hash)]
#[kani::stub(
    reallyme_zk_api::capabilities::circuit_ref_capabilities,
    model_capabilities
)]
#[kani::stub(
    reallyme_zk_api::common_credential_root::raw_public_inputs::validation::validate_raw_public_inputs,
    model_raw_input
)]
#[kani::stub(Command::try_new_raw_common_credential_root, model_raw_command)]
#[kani::stub(zeroize::optimization_barrier, zeroize_model::optimization_barrier)]
fn common_root_admission_preserves_raw_input() {
    check_raw().expect("fixtures meet the modeled admission contracts");
}

fn check_raw() -> Result<(), ZkError> {
    let fault: Fault = kani::any();
    kani::assume(matches!(
        fault,
        Fault::None
            | Fault::RequestSuite
            | Fault::ProofCircuit
            | Fault::ArtifactCircuit
            | Fault::ArtifactIdentity
    ));
    let (lane, other_lane) = lanes();
    let mode = RootMode::PublicPersona;
    let slot = Slot::Session;
    let reference = mode.source_ref(lane, slot);
    let other = mode.source_ref(other_lane, slot);
    let input_ref = if fault == Fault::ProofCircuit {
        other
    } else {
        reference
    };
    let artifact_ref = if fault == Fault::ArtifactCircuit {
        other
    } else {
        reference
    };
    let artifact_id = if fault == Fault::ArtifactIdentity {
        ZkArtifactSetIdentity::from_bytes([24; 32])
    } else {
        RAW_ID
    };
    let key = [KEY_MARKER, kani::any()];
    let input = [PUBLIC_MARKER, kani::any()];
    let proof_bytes = [PROOF_MARKER, kani::any()];
    let artifacts = BbExactCircuitArtifacts::try_new(
        artifact_ref,
        artifact_id,
        verified_bytes(ArtifactKind::AcirBytecode, &[8])?,
        verified_bytes(ArtifactKind::VerificationKey, &key)?,
    )?;
    let result = admit_common_root(BbCommonCredentialRootRawVerifyRequest {
        circuit_ref: reference,
        proof_suite: suite(fault == Fault::RequestSuite),
        artifact_identity: RAW_ID.into(),
        artifacts: &artifacts,
        proof_bytes: &ZkProofBytes::try_copy_from_slice(&proof_bytes)?,
        public_inputs: &RawInputs::try_copy_from_slice(input_ref, &input)?,
    });
    let reason = match fault {
        Fault::None => None,
        Fault::RequestSuite => Some(Reason::UnsupportedProofSuite),
        Fault::ArtifactIdentity => Some(Reason::ArtifactMismatch),
        _ => Some(Reason::StageMismatch),
    };
    assert_result(result, reason, key, input, proof_bytes);
    kani::cover!(fault == Fault::None && lane == Lane::Sha256);
    kani::cover!(fault == Fault::None && lane == Lane::Poseidon2);
    Ok(())
}

fn assert_result(
    result: Result<Command, ZkError>,
    reason: Option<Reason>,
    key: [u8; 2],
    inputs: [u8; 2],
    proof: [u8; 2],
) {
    assert_eq!(result.as_ref().err().map(|error| error.reason()), reason);
    if let Ok(command) = result {
        assert_eq!(
            command.as_bytes(),
            [key[0], key[1], inputs[0], inputs[1], proof[0], proof[1]]
        );
    }
}

fn lanes() -> (Lane, Lane) {
    if kani::any() {
        (Lane::Sha256, Lane::Poseidon2)
    } else {
        (Lane::Poseidon2, Lane::Sha256)
    }
}

fn suite(foreign: bool) -> ZkProofSuite {
    if foreign {
        FOREIGN_SUITE
    } else {
        ZkProofSuite::PRODUCTION
    }
}

fn verified_bytes(kind: ArtifactKind, bytes: &[u8]) -> Result<VerifiedArtifactBytes, ZkError> {
    VerifiedArtifactBytes::try_copy_from_slice(kind, bytes, Digest32::sha256(bytes))
}

// Use short arbitrary tags to check provenance at the existing encoder
// boundaries. Layout and MessagePack framing are checked separately.
fn model_command(
    key: &VerifiedArtifactBytes,
    input: &[u8],
    proof: &[u8],
) -> Result<Command, ZkError> {
    assert_eq!(key.kind(), ArtifactKind::VerificationKey);
    assert_eq!(key.as_bytes().len(), 2);
    assert_eq!(input.len(), 2);
    assert_eq!(proof.len(), 2);
    let mut bytes = key.as_bytes().to_vec();
    bytes.extend_from_slice(input);
    bytes.extend_from_slice(proof);
    Ok(Command::modeled(bytes))
}

#[allow(dead_code, reason = "Resolved by Kani stubbing")]
fn model_compact_command(key: &VerifiedArtifactBytes, proof: &ZkProof) -> Result<Command, ZkError> {
    assert_eq!(proof.proof_suite(), ZkProofSuite::PRODUCTION);
    model_command(key, proof.public_inputs().as_bytes(), proof.proof_bytes())
}

#[allow(dead_code, reason = "Resolved by Kani stubbing")]
fn model_raw_command(
    key: &VerifiedArtifactBytes,
    reference: ZkCircuitRef,
    suite: ZkProofSuite,
    proof: &ZkProofBytes,
    input: &RawInputs,
) -> Result<Command, ZkError> {
    assert_eq!(reference, input.circuit_ref());
    assert_eq!(suite, ZkProofSuite::PRODUCTION);
    model_command(key, input.as_bytes(), proof.as_bytes())
}

#[allow(dead_code, reason = "Resolved by Kani stubbing")]
fn model_binding(
    binding: ZkSessionBinding,
    circuit: ZkCircuitRef,
    inputs: &ZkPublicInputs,
) -> Result<Decoded, ZkError> {
    assert_eq!(inputs.as_bytes()[0], PUBLIC_MARKER);
    assert_eq!(
        circuit,
        Profile::CredentialSubjectClaimV1
            .source_ref(circuit.credential_hash_algorithm, Stage::Session)
    );
    if binding.nonce_hash[0] != 0 {
        return Err(ZkError::new(Reason::BindingMismatch));
    }
    Ok(kani::any())
}

#[allow(dead_code, reason = "Resolved by Kani stubbing")]
fn model_compact_input(_: ZkCircuitRef, input: &ZkPublicInputs) -> Result<Decoded, ZkError> {
    assert_eq!(input.as_bytes().len(), 2);
    Ok(kani::any())
}

#[allow(
    dead_code,
    reason = "Modeled decoded fields are unused after validation"
)]
fn drop_decoded(_: &mut Decoded) {}

#[allow(dead_code, reason = "Resolved by Kani stubbing")]
fn model_raw_input(_: ZkCircuitRef, input: &[u8]) -> Result<(), ZkError> {
    assert_eq!(input.len(), 2);
    Ok(())
}

#[allow(dead_code, reason = "Resolved by Kani stubbing")]
fn model_hash(bytes: &[u8]) -> Digest32 {
    assert!(bytes.len() <= 2);
    let mut digest = [0; 32];
    digest[..bytes.len()].copy_from_slice(bytes);
    Digest32::from_bytes(digest)
}

fn model_capabilities(_: ZkCircuitRef) -> Result<ZkCircuitCapabilities, ZkError> {
    Ok(ZkCircuitCapabilities {
        subject_binding: SubjectBinding::Forbidden,
        persona_binding: PersonaBinding::Forbidden,
        may_be_correlated: false,
        disclosure_modes: &[],
        predicate_types: &[],
        semantic_guarantees: &[],
    })
}

#[path = "../../../tests/zeroize_model.rs"]
mod zeroize_model;
