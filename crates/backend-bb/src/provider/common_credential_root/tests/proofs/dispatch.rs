// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    artifacts::{ZkArtifactIdentity, ZkArtifactManifestDigest, ZkArtifactSetIdentity},
    capabilities::{PersonaBinding, SubjectBinding, ZkCircuitCapabilities},
    circuits::{ZkCircuitRef, ZkCredentialHashAlgorithm},
    common_root::{ZkCommonCredentialRootProof, ZkCommonCredentialRootRawPublicInputs},
    issuer_status::ZkIssuerCredentialStatusProof,
    proofs::{ZkProofBytes, ZkProofSuite},
};
use reallyme_zk_artifacts::{ArtifactKind, Digest32, VerifiedArtifactBytes};

use super::{Mode, Slot, ZkError, ZkErrorReason, SLOTS};
use crate::{
    provider::common_credential_root::{dispatch_verified_slot, verify_issuer_status_with},
    BbExactCircuitArtifacts,
};

#[kani::proof]
#[kani::unwind(34)]
#[kani::stub(
    reallyme_zk_api::common_credential_root::raw_public_inputs::validation::validate_raw_public_inputs,
    model_admitted_raw_inputs
)]
#[kani::stub(
    reallyme_zk_api::capabilities::circuit_ref_capabilities,
    model_capabilities
)]
#[kani::stub(Digest32::sha256, model_artifact_hash)]
fn raw_slot_forwards_original_proof_input_and_admitted_key_owners() {
    check_dispatch().expect("the synthetic owners satisfy the harness model");
}

fn check_dispatch() -> Result<(), ZkError> {
    let lane = if kani::any() {
        ZkCredentialHashAlgorithm::Sha256
    } else {
        ZkCredentialHashAlgorithm::Poseidon2
    };
    let mode = if kani::any() {
        Mode::PrivatePersona
    } else {
        Mode::PublicPersona
    };
    let position: usize = kani::any();
    kani::assume(position < SLOTS.len());
    let slot = SLOTS[position];
    let reference = mode.source_ref(lane, slot);
    let identity: ZkArtifactIdentity = if mode == Mode::PrivatePersona && slot == Slot::Session {
        ZkArtifactManifestDigest::from_bytes([7; 32]).into()
    } else {
        ZkArtifactSetIdentity::from_bytes([7; 32]).into()
    };
    let suite = ZkProofSuite::PRODUCTION;
    let inputs: [u8; 2] = kani::any();
    let proof_bytes: [u8; 2] = kani::any();
    let public_inputs =
        ZkCommonCredentialRootRawPublicInputs::try_copy_from_slice(reference, &inputs)?;
    let proof = ZkCommonCredentialRootProof::try_from_parts(
        mode,
        slot,
        suite,
        identity,
        ZkProofBytes::try_copy_from_slice(&proof_bytes)?,
        public_inputs,
    )?;
    let right_identity: bool = kani::any();
    let resolved_identity = if right_identity {
        identity
    } else {
        ZkArtifactSetIdentity::from_bytes([8; 32]).into()
    };
    let program = [0x71];
    let key = [0x6b, slot.index()];
    let artifacts = BbExactCircuitArtifacts::try_new(
        reference,
        resolved_identity,
        VerifiedArtifactBytes::try_copy_from_slice(
            ArtifactKind::AcirBytecode,
            &program,
            Digest32::sha256(&program),
        )?,
        VerifiedArtifactBytes::try_copy_from_slice(
            ArtifactKind::VerificationKey,
            &key,
            Digest32::sha256(&key),
        )?,
    )?;
    let outcome = if kani::any() {
        Ok(())
    } else {
        Err(ZkError::new(ZkErrorReason::InvalidProof))
    };
    let mut called = false;
    let result = dispatch_verified_slot(reference, suite, &proof, &artifacts, |request| {
        called = true;
        assert_eq!(request.circuit_ref, reference);
        assert_eq!(request.proof_suite, suite);
        assert_eq!(request.artifact_identity, identity);
        assert!(core::ptr::eq(request.artifacts, &artifacts));
        assert_eq!(request.artifacts.verification_key().as_bytes(), &key);
        assert!(core::ptr::eq(request.proof_bytes, proof.proof_bytes()));
        assert!(core::ptr::eq(request.public_inputs, proof.public_inputs()));
        assert_eq!(request.public_inputs.as_bytes(), &inputs);
        assert_eq!(request.proof_bytes.as_bytes(), &proof_bytes);
        outcome
    });
    assert_eq!(called, right_identity);
    assert_eq!(
        result,
        if right_identity {
            outcome
        } else {
            Err(ZkError::new(ZkErrorReason::ArtifactMismatch))
        }
    );
    kani::cover!(result.is_ok());
    kani::cover!(right_identity && outcome.is_err());
    kani::cover!(!right_identity && outcome.is_ok());
    // Cleanup of synthetic inputs is independent of dispatch and skipped here.
    core::mem::forget(proof);
    Ok(())
}

#[kani::proof]
#[kani::unwind(36)]
#[kani::stub(
    reallyme_zk_api::common_credential_root::raw_public_inputs::validation::validate_raw_public_inputs,
    model_admitted_raw_inputs
)]
#[kani::stub(
    reallyme_zk_api::capabilities::circuit_ref_capabilities,
    model_capabilities
)]
#[kani::stub(Digest32::sha256, model_artifact_hash)]
#[kani::stub(
    crate::proof_lengths::validate_expected_proof_len,
    model_issuer_status_length_check
)]
fn issuer_status_uses_the_authorized_artifacts_and_original_payloads() {
    check_issuer_status_dispatch().expect("the synthetic owners satisfy the harness model");
}

fn check_issuer_status_dispatch() -> Result<(), ZkError> {
    let (lane, other_lane) = if kani::any() {
        (
            ZkCredentialHashAlgorithm::Sha256,
            ZkCredentialHashAlgorithm::Poseidon2,
        )
    } else {
        (
            ZkCredentialHashAlgorithm::Poseidon2,
            ZkCredentialHashAlgorithm::Sha256,
        )
    };
    let reference = Mode::PrivatePersona.source_ref(lane, Slot::IssuerCredentialStatus0);
    let (proof_bytes, inputs): ([u8; 2], [u8; 2]) = kani::any();
    let suite = ZkProofSuite::PRODUCTION;
    let identity = ZkArtifactSetIdentity::from_bytes([7; 32]);
    let proof = ZkIssuerCredentialStatusProof::try_from_parts(
        suite,
        identity,
        ZkProofBytes::try_copy_from_slice(&proof_bytes)?,
        ZkCommonCredentialRootRawPublicInputs::try_copy_from_slice(reference, &inputs)?,
    )?;
    let (supported, resolver_ok, same_circuit, backend_ok): (bool, bool, bool, bool) = kani::any();
    let identity_variant: u8 = kani::any();
    let resolved_identity: ZkArtifactIdentity = match identity_variant {
        0 => identity.into(),
        1 => ZkArtifactManifestDigest::from_bytes([7; 32]).into(),
        _ => ZkArtifactSetIdentity::from_bytes([8; 32]).into(),
    };
    let resolved_reference = if same_circuit {
        reference
    } else {
        Mode::PrivatePersona.source_ref(other_lane, Slot::IssuerCredentialStatus0)
    };
    let program = [0x71];
    let key: [u8; 2] = kani::any();
    let artifacts = BbExactCircuitArtifacts::try_new(
        resolved_reference,
        resolved_identity,
        VerifiedArtifactBytes::try_copy_from_slice(
            ArtifactKind::AcirBytecode,
            &program,
            Digest32::sha256(&program),
        )?,
        VerifiedArtifactBytes::try_copy_from_slice(
            ArtifactKind::VerificationKey,
            &key,
            Digest32::sha256(&key),
        )?,
    )?;
    let admitted_key = artifacts.verification_key().as_bytes().as_ptr();
    let mut resolved = false;
    let mut verified = false;
    let actual = verify_issuer_status_with(
        &proof,
        |actual_suite| {
            assert_eq!(actual_suite, suite);
            supported
        },
        |mode, slot, candidate, actual_suite| {
            resolved = true;
            assert_eq!(
                (mode, slot),
                (Mode::PrivatePersona, Slot::IssuerCredentialStatus0)
            );
            assert_eq!(candidate, reference);
            assert_eq!(actual_suite, suite);
            if resolver_ok {
                Ok(artifacts)
            } else {
                Err(ZkError::new(ZkErrorReason::BackendUnavailable))
            }
        },
        |request| {
            verified = true;
            assert_eq!(request.circuit_ref, reference);
            assert_eq!(request.proof_suite, suite);
            assert_eq!(request.artifact_identity, identity.into());
            assert_eq!(request.artifacts.verification_key().as_bytes(), &key);
            assert_eq!(
                request.artifacts.verification_key().as_bytes().as_ptr(),
                admitted_key
            );
            assert!(core::ptr::eq(request.proof_bytes, proof.proof_bytes()));
            assert!(core::ptr::eq(request.public_inputs, proof.public_inputs()));
            assert_eq!(request.proof_bytes.as_bytes(), &proof_bytes);
            assert_eq!(request.public_inputs.as_bytes(), &inputs);
            if backend_ok {
                Ok(())
            } else {
                Err(ZkError::new(ZkErrorReason::InvalidProof))
            }
        },
    );
    assert_eq!(resolved, supported);
    assert_eq!(
        verified,
        supported && resolver_ok && same_circuit && identity_variant == 0
    );
    let failure = if !supported {
        Some(ZkErrorReason::UnsupportedProofSuite)
    } else if !resolver_ok {
        Some(ZkErrorReason::BackendUnavailable)
    } else if !same_circuit || identity_variant != 0 {
        Some(ZkErrorReason::ArtifactMismatch)
    } else if !backend_ok {
        Some(ZkErrorReason::InvalidProof)
    } else {
        None
    };
    assert_eq!(actual.err().map(|error| error.reason()), failure);
    kani::cover!(actual.is_ok() && lane == ZkCredentialHashAlgorithm::Sha256);
    kani::cover!(actual.is_ok() && lane == ZkCredentialHashAlgorithm::Poseidon2);
    kani::cover!(resolved && same_circuit && identity_variant == 1 && !verified);
    kani::cover!(verified && actual == Err(ZkError::new(ZkErrorReason::InvalidProof)));
    // The model checks the original allocation at the verification boundary.
    // Erasing synthetic proof inputs after that call is outside this harness.
    core::mem::forget(proof);
    Ok(())
}

#[kani::proof]
#[kani::unwind(36)]
#[kani::stub(
    reallyme_zk_api::common_credential_root::raw_public_inputs::validation::validate_raw_public_inputs,
    model_admitted_raw_inputs
)]
#[kani::stub(
    reallyme_zk_api::capabilities::circuit_ref_capabilities,
    model_capabilities
)]
fn issuer_status_rejects_a_wrong_proof_length_before_artifact_lookup() {
    let lane = if kani::any() {
        ZkCredentialHashAlgorithm::Sha256
    } else {
        ZkCredentialHashAlgorithm::Poseidon2
    };
    let reference = Mode::PrivatePersona.source_ref(lane, Slot::IssuerCredentialStatus0);
    let proof = ZkIssuerCredentialStatusProof::try_from_parts(
        ZkProofSuite::PRODUCTION,
        ZkArtifactSetIdentity::from_bytes([7; 32]),
        ZkProofBytes::try_copy_from_slice(&[kani::any()]).expect("bounded synthetic proof"),
        ZkCommonCredentialRootRawPublicInputs::try_copy_from_slice(reference, &[17, 28])
            .expect("synthetic inputs satisfy the modeled ABI"),
    )
    .expect("the modeled proof satisfies the transport type");
    let result = verify_issuer_status_with(
        &proof,
        |suite| suite == ZkProofSuite::PRODUCTION,
        |_, _, _, _| unreachable!("length rejection precedes artifact lookup"),
        |_| unreachable!("length rejection precedes linked verification"),
    );
    assert_eq!(
        result,
        Err(ZkError::new(ZkErrorReason::InvalidProofEncoding))
    );
    kani::cover!(result.is_err() && lane == ZkCredentialHashAlgorithm::Sha256);
    kani::cover!(result.is_err() && lane == ZkCredentialHashAlgorithm::Poseidon2);
    core::mem::forget(proof);
}

#[allow(dead_code, reason = "Kani resolves the model from the stub attribute")]
fn model_issuer_status_length_check(reference: ZkCircuitRef, length: usize) -> Result<(), ZkError> {
    assert_eq!(
        reference,
        Mode::PrivatePersona.source_ref(
            reference.credential_hash_algorithm,
            Slot::IssuerCredentialStatus0
        )
    );
    // The registry proof covers the real length over every usize. This
    // substitutes a short admitted owner to check the downstream handoff.
    assert_eq!(length, 2);
    Ok(())
}

#[allow(dead_code, reason = "Kani resolves the model from the stub attribute")]
fn model_admitted_raw_inputs(_: ZkCircuitRef, bytes: &[u8]) -> Result<(), ZkError> {
    assert_eq!(bytes.len(), 2);
    Ok(())
}

#[allow(dead_code, reason = "Kani resolves the model from the stub attribute")]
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

#[allow(dead_code, reason = "Kani resolves the model from the stub attribute")]
fn model_artifact_hash(bytes: &[u8]) -> Digest32 {
    assert!(bytes.len() <= 2);
    let mut hash = [0; 32];
    hash[..bytes.len()].copy_from_slice(bytes);
    Digest32::from_bytes(hash)
}
