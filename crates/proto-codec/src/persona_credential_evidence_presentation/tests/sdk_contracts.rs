// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[path = "../../../tests/support/contract_fixture.rs"]
mod sdk_fixture;

#[test]
fn shared_sdk_persona_evidence_fixtures() -> Result<(), ZkError> {
    use crate::exchange::validate_operation_exchange;
    use crate::result::{
        encode_persona_credential_evidence_presentation_response,
        encode_persona_credential_evidence_presentation_signing_challenge_response,
        encode_persona_credential_evidence_stage_proof_response,
        encode_persona_credential_evidence_stage_verification_response,
    };
    use pb::zk_provider_operation_request::Operation;
    for (mode_name, mode) in [
        ("public", ZkPersonaCredentialEvidenceMode::PublicPersonaV1),
        (
            "private",
            ZkPersonaCredentialEvidenceMode::PrivatePersonaOneTimeV1,
        ),
    ] {
        for (lane_name, lane) in [
            ("sha256", ZkCredentialHashAlgorithm::Sha256),
            ("poseidon2", ZkCredentialHashAlgorithm::Poseidon2),
        ] {
            let fixture = Fixture::new_for_token_and_lane(mode, 7, lane);
            let package = fixture
                .presentation
                .selected_claim
                .as_option()
                .ok_or(ZkError::new(ZkErrorReason::EmptyInput))?;
            let proof = persona_credential_evidence_stage_proof_from_proto(package.clone())?;
            let name = format!("evidence-{lane_name}-{mode_name}");
            sdk_fixture::snapshot(&format!("{name}-proof.pb"), &package.encode_to_vec())?;
            let request = pb::ZkProviderOperationRequest {
                operation: Some(Operation::VerifyPersonaCredentialEvidenceStage(Box::new(
                    pb::ZkPersonaCredentialEvidenceStageVerifyOperation {
                        proof: MessageField::some(package.clone()),
                        __buffa_unknown_fields: Default::default(),
                    },
                ))),
                __buffa_unknown_fields: Default::default(),
            };
            let bytes = request.encode_to_vec();
            let response =
                encode_persona_credential_evidence_stage_verification_response(&bytes, &proof)?;
            validate_operation_exchange(&bytes, &response)?;
            sdk_fixture::snapshot(&format!("{name}-verify-request.pb"), &bytes)?;
            sdk_fixture::snapshot(&format!("{name}-verify-response.pb"), &response)?;
            let mut witness = pb::ZkWitness::default();
            witness.circuit_ref = package.circuit_ref.clone();
            witness.encoding = pb::ZkWitnessEncoding::NoirWitnessStackV1.into();
            witness.encoded = vec![1, 2, 3];
            let op = pb::ZkPersonaCredentialEvidenceStageProveOperation {
                mode: package.mode,
                circuit_ref: package.circuit_ref.clone(),
                proof_suite: package.proof_suite,
                witness: MessageField::some(witness),
                __buffa_unknown_fields: Default::default(),
            };
            let request = pb::ZkProviderOperationRequest {
                operation: Some(Operation::ProvePersonaCredentialEvidenceStage(Box::new(op))),
                __buffa_unknown_fields: Default::default(),
            };
            let bytes = request.encode_to_vec();
            let response = encode_persona_credential_evidence_stage_proof_response(&bytes, &proof)?;
            validate_operation_exchange(&bytes, &response)?;
            sdk_fixture::snapshot(&format!("{name}-prove-request.pb"), &bytes)?;
            sdk_fixture::snapshot(&format!("{name}-prove-response.pb"), &response)?;
            if mode_name == "public" && lane_name == "sha256" {
                let op = pb::ZkPersonaCredentialEvidencePresentationSigningOperation {
                    evidence_proof_set: MessageField::some(evidence_wire(&fixture)),
                    current_state: fixture.presentation.current_state.clone(),
                    verifier_request: fixture.presentation.verifier_request.clone(),
                    now_unix: 150,
                    __buffa_unknown_fields: Default::default(),
                };
                let request = pb::ZkProviderOperationRequest {
                    operation: Some(
                        Operation::PreparePersonaCredentialEvidencePresentationSigning(Box::new(
                            op,
                        )),
                    ),
                    __buffa_unknown_fields: Default::default(),
                };
                let bytes = request.encode_to_vec();
                let evidence = decode_persona_credential_evidence_proof_set(
                    &evidence_wire(&fixture).encode_to_vec(),
                )?;
                let current = persona_credential_evidence_stage_proof_from_proto(
                    fixture
                        .presentation
                        .current_state
                        .as_option()
                        .ok_or(ZkError::new(ZkErrorReason::EmptyInput))?
                        .clone(),
                )?;
                let digest = persona_credential_evidence_signing_digest(
                    ZkPersonaCredentialEvidenceProofSetRef {
                        issuer_envelope: evidence.issuer_envelope(),
                        claim_root: evidence.claim_root(),
                        signed_validity: evidence.signed_validity(),
                        selected_claim: evidence.selected_claim(),
                    },
                    &current,
                    &fixture.request,
                    150,
                )
                .map_err(|_| ZkError::new(ZkErrorReason::BackendFailure))?;
                let response =
                    encode_persona_credential_evidence_presentation_signing_challenge_response(
                        &bytes, digest,
                    )?;
                validate_operation_exchange(&bytes, &response)?;
                sdk_fixture::snapshot("evidence-signing-request.pb", &bytes)?;
                sdk_fixture::snapshot("evidence-signing-response.pb", &response)?;
                let op = pb::ZkPersonaCredentialEvidencePresentationAssembleOperation {
                    evidence_proof_set: MessageField::some(evidence_wire(&fixture)),
                    current_state: fixture.presentation.current_state.clone(),
                    verifier_request: fixture.presentation.verifier_request.clone(),
                    now_unix: 150,
                    holder_signature_p256_raw: fixture
                        .presentation
                        .holder_signature_p256_raw
                        .clone(),
                    __buffa_unknown_fields: Default::default(),
                };
                let request = pb::ZkProviderOperationRequest {
                    operation: Some(Operation::AssemblePersonaCredentialEvidencePresentation(
                        Box::new(op),
                    )),
                    __buffa_unknown_fields: Default::default(),
                };
                let bytes = request.encode_to_vec();
                let response = encode_persona_credential_evidence_presentation_response(
                    &bytes,
                    &fixture.presentation.encode_to_vec(),
                )?;
                validate_operation_exchange(&bytes, &response)?;
                sdk_fixture::snapshot("evidence-assembly-request.pb", &bytes)?;
                sdk_fixture::snapshot("evidence-assembly-response.pb", &response)?;
            }
        }
    }
    Ok(())
}
