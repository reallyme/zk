// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    artifacts::{ZkArtifactIdentity, ZkArtifactManifestDigest, ZkArtifactSetIdentity},
    capabilities::{PersonaBinding, SubjectBinding, ZkCircuitCapabilities},
    circuits::{ZkCircuitRef, ZkCredentialHashAlgorithm},
    common_root::{ZkCommonCredentialRootProof, ZkCommonCredentialRootRawPublicInputs},
    proofs::{ZkProofBytes, ZkProofSuite},
};
use reallyme_zk_artifacts::{ArtifactKind, Digest32, VerifiedArtifactBytes};

use super::{Mode, Slot, ZkError, ZkErrorReason, SLOTS};
use crate::{provider::common_credential_root::dispatch_verified_slot, BbExactCircuitArtifacts};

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
