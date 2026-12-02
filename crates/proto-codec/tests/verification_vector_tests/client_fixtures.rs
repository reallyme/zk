// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Wiping generated owners cannot use struct-update moves. Fixture defaults
// deliberately leave unrelated optional fields absent.
#![allow(clippy::field_reassign_with_default)]

use super::{
    binding, bundle_operation, issuer_public_key, stage_operation, success_response, DomainHash,
    Operation, Outcome, ProviderResult,
};
use buffa::{Enumeration, Message, MessageField};
use reallyme_zk_api::errors::{ZkError, ZkErrorReason};
use reallyme_zk_artifacts::Digest32;
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;
use reallyme_zk_proto_codec::exchange::validate_operation_exchange;

#[path = "../support/contract_fixture.rs"]
mod fixture;

fn pair(
    name: &str,
    request: pb::ZkProviderOperationRequest,
    mut response: pb::ZkProviderOperationResponse,
) -> Result<(), ZkError> {
    let bytes = request.encode_to_vec();
    response.request_sha256 = Digest32::sha256(&bytes).as_bytes().to_vec();
    let encoded = response.encode_to_vec();
    validate_operation_exchange(&bytes, &encoded)?;
    fixture::snapshot(&format!("{name}-request.pb"), &bytes)?;
    fixture::snapshot(&format!("{name}-response.pb"), &encoded)
}

fn claim_pair(
    expiry: u64,
    now: u64,
) -> Result<
    (
        pb::ZkProviderOperationRequest,
        pb::ZkProviderOperationResponse,
    ),
    ZkError,
> {
    claim_pair_for_session(expiry, now, 1, 13, 12)
}

fn claim_pair_for_session(
    expiry: u64,
    now: u64,
    nonce: u8,
    credential: u8,
    link: u8,
) -> Result<
    (
        pb::ZkProviderOperationRequest,
        pb::ZkProviderOperationResponse,
    ),
    ZkError,
> {
    use reallyme_zk_api::claim_bundle::{ZkClaimProofBundleKind, ZkClaimProofBundleStage};
    use reallyme_zk_api::proofs::{ZkPublicInputDescriptor, ZkPublicInputName};
    let mut request = bundle_operation(DomainHash::Sha256)?;
    let Some(Operation::VerifyClaimProofBundle(operation)) = request.operation.as_mut() else {
        return Err(ZkError::new(ZkErrorReason::BackendFailure));
    };
    let mut session = binding();
    session.nonce_hash = vec![nonce; 32];
    session.audience_hash = vec![2; 32];
    operation.expected_binding = MessageField::some(session.clone());
    operation.verification_time_unix = now;
    let mut issuer = issuer_public_key();
    issuer.x = vec![3; 32];
    issuer.y = vec![4; 32];
    operation.trusted_issuers = vec![issuer.clone()];
    let bundle = operation
        .claim_proof_bundle
        .as_option_mut()
        .ok_or(ZkError::new(ZkErrorReason::MissingStage))?;
    bundle.session_binding = MessageField::some(session);
    for (proof, stage) in bundle.stages.iter_mut().zip(ZkClaimProofBundleStage::ALL) {
        let reference =
            ZkClaimProofBundleKind::CredentialSubjectClaimV1.source_ref(DomainHash::Sha256, *stage);
        let descriptor = ZkPublicInputDescriptor::for_circuit(reference)?;
        let fields = &mut proof
            .proof
            .as_option_mut()
            .ok_or(ZkError::new(ZkErrorReason::MissingStage))?
            .public_inputs
            .as_option_mut()
            .ok_or(ZkError::new(ZkErrorReason::MissingStage))?
            .encoded;
        for (name, value) in [
            (ZkPublicInputName::Challenge, [nonce; 32]),
            (ZkPublicInputName::AudienceHash, [2; 32]),
            (ZkPublicInputName::IssuerPublicKeyX, [3; 32]),
            (ZkPublicInputName::IssuerPublicKeyY, [4; 32]),
            (ZkPublicInputName::SessionBinding, [link; 32]),
            (ZkPublicInputName::CredentialBinding, [credential; 32]),
            (ZkPublicInputName::ClaimNameHash, [11; 32]),
        ] {
            if descriptor.fields().iter().any(|field| field.name == name) {
                fields
                    .get_mut(descriptor.field_range(name)?)
                    .ok_or(ZkError::new(ZkErrorReason::InvalidProofEncoding))?
                    .copy_from_slice(&value);
            }
        }
        fields
            .get_mut(descriptor.field_range(ZkPublicInputName::ExpiryUnix)?)
            .ok_or(ZkError::new(ZkErrorReason::InvalidProofEncoding))?
            .copy_from_slice(&expiry.to_be_bytes());
        if descriptor
            .fields()
            .iter()
            .any(|field| field.name == ZkPublicInputName::Value)
        {
            let value = fields
                .get_mut(descriptor.field_range(ZkPublicInputName::Value)?)
                .ok_or(ZkError::new(ZkErrorReason::InvalidProofEncoding))?;
            value.fill(0);
            value
                .get_mut(..3)
                .ok_or(ZkError::new(ZkErrorReason::InvalidProofEncoding))?
                .copy_from_slice(&[1, 2, 3]);
            fields
                .get_mut(descriptor.field_range(ZkPublicInputName::ValueLength)?)
                .ok_or(ZkError::new(ZkErrorReason::InvalidProofEncoding))?
                .copy_from_slice(&3_u32.to_be_bytes());
        }
    }
    let mut response = success_response(true);
    let Some(Outcome::Result(result)) = response.outcome.as_mut() else {
        return Err(ZkError::new(ZkErrorReason::BackendFailure));
    };
    let Some(ProviderResult::ClaimProofBundleVerification(verified)) = result.result.as_mut()
    else {
        return Err(ZkError::new(ZkErrorReason::BackendFailure));
    };
    let statement = verified
        .statement
        .as_option_mut()
        .ok_or(ZkError::new(ZkErrorReason::MissingStage))?;
    statement.issuer = MessageField::some(issuer);
    statement.claim_name_hash = vec![11; 32];
    statement.claim_value.fill(0);
    statement
        .claim_value
        .get_mut(..3)
        .ok_or(ZkError::new(ZkErrorReason::InvalidProofEncoding))?
        .copy_from_slice(&[1, 2, 3]);
    statement.claim_value_length = 3;
    statement.credential_binding = vec![credential; 32];
    statement.session_link_commitment = vec![link; 32];
    statement.presentation_expiry_unix = expiry;
    Ok((request, response))
}

#[test]
fn shared_sdk_bundle_and_stage_fixtures() -> Result<(), ZkError> {
    let (claim, response) = claim_pair(400, 100)?;
    pair("claim", claim, response)?;
    pair(
        "stage",
        stage_operation(DomainHash::Sha256)?,
        success_response(false),
    )?;
    for (name, expiry, reason) in [
        ("claim-expired", 100, ZkErrorReason::PresentationExpired),
        (
            "claim-too-far",
            401,
            ZkErrorReason::PresentationExpiryTooFar,
        ),
    ] {
        let (request, _) = claim_pair(expiry, 100)?;
        let bytes = request.encode_to_vec();
        assert_eq!(
            reallyme_zk_proto_codec::exchange::validate_operation_request(&bytes)
                .err()
                .map(|error| error.reason()),
            Some(reason)
        );
        fixture::snapshot(&format!("{name}-request.pb"), &bytes)?;
    }
    Ok(())
}

const FIELD_BYTES: usize = 32;
const STATUS_FIELDS: usize = 292;
fn set_bytes(fields: &mut [u8], field: usize, bytes: &[u8]) -> Result<(), ZkError> {
    for (offset, value) in bytes.iter().enumerate() {
        let index = field
            .checked_add(offset)
            .and_then(|v| v.checked_mul(FIELD_BYTES))
            .and_then(|v| v.checked_add(FIELD_BYTES - 1))
            .ok_or(ZkError::new(ZkErrorReason::LengthOverflow))?;
        *fields
            .get_mut(index)
            .ok_or(ZkError::new(ZkErrorReason::InvalidProofEncoding))? = *value;
    }
    Ok(())
}
fn set_u64(fields: &mut [u8], field: usize, value: u64) -> Result<(), ZkError> {
    let end = field
        .checked_add(1)
        .and_then(|v| v.checked_mul(FIELD_BYTES))
        .ok_or(ZkError::new(ZkErrorReason::LengthOverflow))?;
    fields
        .get_mut(end - 8..end)
        .ok_or(ZkError::new(ZkErrorReason::InvalidProofEncoding))?
        .copy_from_slice(&value.to_be_bytes());
    Ok(())
}

#[test]
fn shared_sdk_status_fixture() -> Result<(), ZkError> {
    status_pair("status", 1_200, 1_000, 1, (1, 13, 12))?;
    status_pair("status-maximum", 1_300, 1_000, 1, (1, 13, 12))?;
    status_pair("status-other", 1_200, 1_000, 1, (2, 14, 15))?;
    status_pair("status-suspension", 1_200, 1_000, 2, (1, 13, 12))?;
    status_pair("status-swift", 400, 100, 1, (1, 13, 12))?;
    status_pair("status-swift-other", 400, 100, 1, (2, 14, 15))?;
    status_pair("status-swift-suspension", 400, 100, 2, (1, 13, 12))
}

fn status_pair(
    name: &str,
    expiry: u64,
    now: u64,
    purpose: u8,
    session: (u8, u8, u8),
) -> Result<(), ZkError> {
    let (nonce, credential, link) = session;
    let (mut claim_request, mut claim_response) =
        claim_pair_for_session(expiry, now, nonce, credential, link)?;
    let Some(Operation::VerifyClaimProofBundle(mut claim)) = claim_request.operation.take() else {
        return Err(ZkError::new(ZkErrorReason::BackendFailure));
    };
    let mut fields = vec![0; FIELD_BYTES * STATUS_FIELDS];
    for (start, value) in [
        (0, [nonce; 32]),
        (32, [2; 32]),
        (96, [3; 32]),
        (128, [4; 32]),
        (161, [credential; 32]),
        (193, [0x41; 32]),
        (226, [0x42; 32]),
        (258, [0x43; 32]),
    ] {
        set_bytes(&mut fields, start, &value)?;
    }
    // The absent transaction binding has the protocol's explicit marker.
    set_bytes(
        &mut fields,
        64,
        &reallyme_zk_api::proofs::ABSENT_TRANSACTION_DATA_HASH,
    )?;
    set_u64(&mut fields, 160, expiry)?;
    set_u64(&mut fields, 225, 4_096)?;
    set_bytes(&mut fields, 290, &[purpose])?;
    set_u64(&mut fields, 291, now)?;
    let mut reference = pb::ZkCircuitRef::default();
    reference.credential_hash_algorithm = pb::ZkCredentialHashAlgorithm::Sha256.into();
    reference.family = pb::ZkCircuitFamily::CommonCredentialRootV1.into();
    reference.stage = pb::ZkCircuitStage::IssuerCredentialStatus.into();
    reference.circuit_revision = 1;
    let mut inputs = pb::ZkCommonCredentialRootRawPublicInputs::default();
    inputs.persona_mode = pb::ZkCommonCredentialRootPersonaMode::PrivatePersonaV1.into();
    inputs.slot = pb::ZkCommonCredentialRootProofSlot::IssuerCredentialStatus0.into();
    inputs.circuit_ref = MessageField::some(reference.clone());
    inputs.raw_fields = fields;
    let mut status = pb::ZkCredentialStatusProofPackage::default();
    status.circuit_ref = MessageField::some(reference);
    status.proof_suite = claim.expected_proof_suite;
    status.artifact_set_identity_sha256 = MessageField::some(pb::ZkArtifactSetIdentity {
        value: vec![17; 32],
        __buffa_unknown_fields: Default::default(),
    });
    status.proof = vec![0x51];
    status.public_inputs = MessageField::some(inputs);
    let mut bundle = pb::ZkStatusQualifiedClaimProofBundle::default();
    bundle.claim_proof_bundle = claim
        .claim_proof_bundle
        .take()
        .map(MessageField::some)
        .unwrap_or_default();
    bundle.issuer_credential_status = MessageField::some(status);
    let mut feed = pb::ZkCommonCredentialRootIssuerStatusExpectation::default();
    feed.root = vec![0x41; 32];
    feed.length = 4_096;
    feed.list_id = vec![0x42; 32];
    feed.url_hash = vec![0x43; 32];
    feed.purpose = pb::ZkIssuerStatusPurpose::from_i32(i32::from(purpose))
        .ok_or(ZkError::new(ZkErrorReason::InvalidProofEncoding))?
        .into();
    let mut operation = pb::ZkStatusQualifiedClaimProofBundleVerifyOperation::default();
    operation.status_qualified_claim_proof_bundle = MessageField::some(bundle);
    operation.expected_binding = claim
        .expected_binding
        .take()
        .map(MessageField::some)
        .unwrap_or_default();
    operation.expected_proof_suite = claim.expected_proof_suite;
    operation.trusted_issuers = claim.trusted_issuers.clone();
    operation.expected_issuer = claim
        .trusted_issuers
        .first()
        .cloned()
        .map(MessageField::some)
        .unwrap_or_default();
    operation.verification_time_unix = now;
    operation.current_issuer_status = MessageField::some(feed);
    let mut request = pb::ZkProviderOperationRequest::default();
    request.operation = Some(Operation::VerifyStatusQualifiedClaimProofBundle(Box::new(
        operation,
    )));
    let Some(Outcome::Result(result)) = claim_response.outcome.as_mut() else {
        return Err(ZkError::new(ZkErrorReason::BackendFailure));
    };
    let Some(ProviderResult::ClaimProofBundleVerification(verified)) = result.result.as_mut()
    else {
        return Err(ZkError::new(ZkErrorReason::BackendFailure));
    };
    let mut statement = verified
        .statement
        .take()
        .ok_or(ZkError::new(ZkErrorReason::BackendFailure))?;
    let mut status_statement = pb::ZkStatusQualifiedClaimStatement::default();
    status_statement.issuer = statement
        .issuer
        .take()
        .map(MessageField::some)
        .unwrap_or_default();
    status_statement.claim_name_hash = std::mem::take(&mut statement.claim_name_hash);
    status_statement.claim_value = std::mem::take(&mut statement.claim_value);
    status_statement.claim_value_length = statement.claim_value_length;
    status_statement.presentation_expiry_unix = expiry;
    status_statement.credential_binding = vec![credential; 32];
    status_statement.session_link_commitment = vec![link; 32];
    let mut verified = pb::ZkStatusQualifiedClaimProofBundleVerification::default();
    verified.bundle_kind = pb::ZkClaimProofBundleKind::CredentialSubjectClaimV1.into();
    verified.verified_proof_count = 5;
    verified.proof_suite = pb::ZkProofSuite::BarretenbergUltraHonkKeccakZkNoIpa.into();
    verified.status_purpose = pb::ZkIssuerStatusPurpose::from_i32(i32::from(purpose))
        .ok_or(ZkError::new(ZkErrorReason::InvalidProofEncoding))?
        .into();
    verified.statement = MessageField::some(status_statement);
    let mut result = pb::ZkProviderOperationResult::default();
    result.result = Some(ProviderResult::StatusQualifiedClaimProofBundleVerification(
        Box::new(verified),
    ));
    let mut response = pb::ZkProviderOperationResponse::default();
    response.outcome = Some(Outcome::Result(Box::new(result)));
    pair(name, request, response)
}

#[test]
fn shared_sdk_error_fixtures() -> Result<(), ZkError> {
    use buffa::Enumeration;
    for reason in pb::ZkErrorReason::values() {
        let code = u32::try_from(reason.to_i32())
            .map_err(|_| ZkError::new(ZkErrorReason::MalformedProtobuf))?;
        if code == 0 {
            continue;
        }
        let reason = ZkErrorReason::from_reason_code(code)?;
        let error = reallyme_zk_proto_codec::error::error_to_proto(ZkError::new(reason));
        fixture::snapshot(&format!("error-{code}.pb"), &error.encode_to_vec())?;
    }
    Ok(())
}

fn fixed32(marker: u8) -> MessageField<pb::ZkInputBytes32, buffa::Inline<pb::ZkInputBytes32>> {
    MessageField::some(pb::ZkInputBytes32 {
        value: vec![marker; 32],
        __buffa_unknown_fields: Default::default(),
    })
}
fn fixed64(marker: u8) -> MessageField<pb::ZkInputBytes64, buffa::Inline<pb::ZkInputBytes64>> {
    MessageField::some(pb::ZkInputBytes64 {
        value: vec![marker; 64],
        __buffa_unknown_fields: Default::default(),
    })
}
#[test]
fn shared_sdk_witness_stage_fixtures() -> Result<(), ZkError> {
    use pb::zk_stage_witness_input::Input;
    use reallyme_zk_api::proofs::ZkSessionBinding;
    use reallyme_zk_proto_codec::operation::{
        decode_operation_request, ZkNativeStageWitnessHandle, ZkProviderOperation,
    };
    let (mut claim, _) = claim_pair(400, 100)?;
    let Some(Operation::VerifyClaimProofBundle(verify)) = claim.operation.take() else {
        return Err(ZkError::new(ZkErrorReason::BackendFailure));
    };
    let mut issuer = pb::ZkInputIssuerContext::default();
    issuer.issuer_public_key = MessageField::some(pb::ZkInputP256PublicKey {
        x: fixed32(3),
        y: fixed32(4),
        __buffa_unknown_fields: Default::default(),
    });
    issuer.challenge = fixed32(1);
    issuer.audience_hash = fixed32(2);
    issuer.expiry_unix = 400;
    issuer.transaction_data_hash = MessageField::some(pb::ZkInputBytes32 {
        value: reallyme_zk_api::proofs::ABSENT_TRANSACTION_DATA_HASH.to_vec(),
        __buffa_unknown_fields: Default::default(),
    });
    for (index, stage) in verify.claim_proof_bundle.stages.iter().enumerate() {
        let mut input = pb::ZkStageWitnessInput::default();
        let name = match pb::ZkClaimProofBundleStage::from_i32(stage.stage.to_i32())
            .ok_or(ZkError::new(ZkErrorReason::StageMismatch))?
        {
            pb::ZkClaimProofBundleStage::CredentialEnvelope => {
                let mut value = pb::ZkCredentialEnvelopeInput::default();
                value.issuer_context = MessageField::some(issuer.clone());
                value.envelope_binding = fixed32(23);
                value.proof = MessageField::some(pb::ZkInputEnvelopeSignatureProof {
                    envelope_hash: fixed32(24),
                    issuer_signature: fixed64(28),
                    __buffa_unknown_fields: Default::default(),
                });
                input.input = Some(Input::CredentialEnvelope(Box::new(value)));
                "envelope"
            }
            pb::ZkClaimProofBundleStage::CredentialRoot => {
                let mut value = pb::ZkCredentialRootInput::default();
                value.issuer_context = MessageField::some(issuer.clone());
                value.envelope_binding = fixed32(23);
                value.credential_binding = fixed32(13);
                value.proof = MessageField::some(pb::ZkInputCredentialRootProof {
                    envelope_hash: fixed32(24),
                    merkle_root: fixed32(25),
                    issuer_root_binding_signature: fixed64(28),
                    __buffa_unknown_fields: Default::default(),
                });
                input.input = Some(Input::CredentialRoot(Box::new(value)));
                "credential-root"
            }
            pb::ZkClaimProofBundleStage::Claim => {
                let mut value = pb::ZkCredentialSubjectClaimInput::default();
                value.issuer_context = MessageField::some(issuer.clone());
                value.session_binding = fixed32(12);
                let mut bytes = vec![0; 64];
                bytes[..3].copy_from_slice(&[1, 2, 3]);
                value.disclosure = MessageField::some(pb::ZkInputClaimDisclosure {
                    credential_binding: fixed32(13),
                    value_length: 3,
                    value: MessageField::some(pb::ZkInputBytes64 {
                        value: bytes,
                        __buffa_unknown_fields: Default::default(),
                    }),
                    claim_name_hash: fixed32(11),
                    __buffa_unknown_fields: Default::default(),
                });
                value.proof = MessageField::some(pb::ZkInputMerkleClaimProof {
                    envelope_hash: fixed32(24),
                    merkle_root: fixed32(25),
                    claim_salt: MessageField::some(pb::ZkInputBytes16 {
                        value: vec![26; 16],
                        __buffa_unknown_fields: Default::default(),
                    }),
                    leaf_index: 0,
                    path: MessageField::some(pb::ZkInputMerklePath {
                        path_length: 6,
                        siblings: (0..6)
                            .map(|_| pb::ZkInputBytes32 {
                                value: vec![27; 32],
                                __buffa_unknown_fields: Default::default(),
                            })
                            .collect(),
                        __buffa_unknown_fields: Default::default(),
                    }),
                    __buffa_unknown_fields: Default::default(),
                });
                value.link = MessageField::some(pb::ZkInputSubjectClaimLink {
                    issuer_subject_binding_signature: fixed64(28),
                    subject_public_key: MessageField::some(pb::ZkInputP256PublicKey {
                        x: fixed32(6),
                        y: fixed32(7),
                        __buffa_unknown_fields: Default::default(),
                    }),
                    __buffa_unknown_fields: Default::default(),
                });
                input.input = Some(Input::CredentialSubjectClaim(Box::new(value)));
                "claim"
            }
            pb::ZkClaimProofBundleStage::Session => {
                let mut session = pb::ZkInputSessionContext::default();
                session.challenge = fixed32(1);
                session.audience_hash = fixed32(2);
                session.expiry_unix = 400;
                session.session_binding = fixed32(12);
                session.transaction_data_hash = MessageField::some(pb::ZkInputBytes32 {
                    value: reallyme_zk_api::proofs::ABSENT_TRANSACTION_DATA_HASH.to_vec(),
                    __buffa_unknown_fields: Default::default(),
                });
                let mut value = pb::ZkCredentialSubjectClaimSessionInput::default();
                value.session_context = MessageField::some(session);
                value.authorization = MessageField::some(pb::ZkInputSubjectSessionAuthorization {
                    subject_public_key: MessageField::some(pb::ZkInputP256PublicKey {
                        x: fixed32(6),
                        y: fixed32(7),
                        __buffa_unknown_fields: Default::default(),
                    }),
                    subject_signature: fixed64(9),
                    __buffa_unknown_fields: Default::default(),
                });
                input.input = Some(Input::CredentialSubjectClaimSession(Box::new(value)));
                "session"
            }
            _ => return Err(ZkError::new(ZkErrorReason::UnknownCircuit)),
        };
        let mut op = pb::ZkStageWitnessOperation::default();
        op.input = MessageField::some(input);
        op.circuit_ref = stage.proof.circuit_ref.clone();
        op.proof_suite = stage.proof.proof_suite;
        let mut request = pb::ZkProviderOperationRequest::default();
        request.operation = Some(Operation::WitnessStage(Box::new(op)));
        let bytes = request.encode_to_vec();
        let operation = decode_operation_request(&bytes)?;
        let ZkProviderOperation::WitnessStage { circuit_ref, .. } = operation else {
            return Err(ZkError::new(ZkErrorReason::MissingOperation));
        };
        let inputs = reallyme_zk_api::proofs::ZkPublicInputs::try_from_bytes(
            stage.proof.public_inputs.encoded.clone(),
        )?;
        let encoded = reallyme_zk_proto_codec::result::encode_stage_witness_response(
            &bytes,
            ZkNativeStageWitnessHandle {
                native_handle_id: u64::try_from(index)
                    .map_err(|_| ZkError::new(ZkErrorReason::LengthOverflow))?
                    .checked_add(1)
                    .ok_or(ZkError::new(ZkErrorReason::LengthOverflow))?,
                circuit_ref,
            },
            &inputs,
            ZkSessionBinding {
                nonce_hash: [1; 32],
                audience_hash: [2; 32],
                transaction_data_hash: None,
            },
        )?;
        validate_operation_exchange(&bytes, &encoded)?;
        fixture::snapshot(&format!("witness-{name}-request.pb"), &bytes)?;
        fixture::snapshot(&format!("witness-{name}-response.pb"), &encoded)?;
    }
    Ok(())
}

#[test]
#[allow(unsafe_code)]
fn platform_admission_keeps_negative_vectors_decodable() -> Result<(), ZkError> {
    use reallyme_zk_proto_codec::{
        exchange::validate_operation_request, operation::decode_operation_request,
    };
    for (expiry, expected) in [
        (400, None),
        (100, Some(ZkErrorReason::PresentationExpired)),
        (401, Some(ZkErrorReason::PresentationExpiryTooFar)),
    ] {
        let (request, _) = claim_pair(expiry, 100)?;
        let bytes = request.encode_to_vec();
        // The same structural contract supports diagnostic tooling, while
        // executable platform requests must satisfy the core admission policy.
        decode_operation_request(&bytes)?;
        assert_eq!(
            validate_operation_request(&bytes)
                .err()
                .map(|error| error.reason()),
            expected
        );
        // SAFETY: this owned vector remains initialized and alive for the call.
        let status = unsafe {
            reallyme_zk_proto_codec::platform_abi::reallyme_zk_platform_validate_request(
                bytes.as_ptr(),
                bytes.len(),
            )
        };
        assert_eq!(
            status.error_reason_code,
            expected.map_or(0, ZkErrorReason::reason_code)
        );
    }
    Ok(())
}
