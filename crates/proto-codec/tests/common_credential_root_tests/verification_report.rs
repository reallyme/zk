// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{EnumValue, Message, MessageField};
use reallyme_zk_api::{
    common_root::ZkCommonCredentialRootPersonaMode as Mode,
    errors::{ZkError, ZkErrorReason},
    proofs::ZkProofSuite,
};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;
use reallyme_zk_proto_codec::{
    exchange::validate_operation_exchange,
    operation::{
        decode_operation_request, encode_sensitive_operation_request, ZkSensitiveProviderRequest,
    },
    result::{decode_operation_response, encode_common_credential_root_verification_response},
};
use zeroize::Zeroizing;

use super::{join_policy, presentation, proto_profile};

const PRODUCTION: pb::ZkProofSuite = pb::ZkProofSuite::BarretenbergUltraHonkKeccakZkNoIpa;
const PROOF_COUNT: u32 = 9;

#[test]
fn common_root_exchange_rejects_matching_diagnostic_suites() -> Result<(), ZkError> {
    let expected = Some(ZkErrorReason::UnsupportedProofSuite);
    for &mode in Mode::ALL {
        for (wire_suite, suite) in [
            (
                pb::ZkProofSuite::BarretenbergUltraHonkPoseidon2ZkNoIpa,
                ZkProofSuite::BarretenbergUltraHonkPoseidon2ZkNoIpa,
            ),
            (
                pb::ZkProofSuite::BarretenbergUltraHonkKeccakUnmaskedNoIpa,
                ZkProofSuite::BarretenbergUltraHonkKeccakUnmaskedNoIpa,
            ),
            (
                pb::ZkProofSuite::BarretenbergUltraHonkPoseidon2UnmaskedNoIpa,
                ZkProofSuite::BarretenbergUltraHonkPoseidon2UnmaskedNoIpa,
            ),
        ] {
            let request = verification_request(mode, wire_suite, join_policy())?;
            let response = claimed_response(&request, mode, wire_suite, PROOF_COUNT);
            assert_eq!(
                validate_operation_exchange(&request, &response)
                    .err()
                    .map(|error| error.reason()),
                expected,
            );
            assert_eq!(
                decode_operation_request(&request)
                    .err()
                    .map(|error| error.reason()),
                expected
            );
            assert_eq!(
                decode_operation_response(&response)
                    .err()
                    .map(|error| error.reason()),
                expected
            );
            assert_eq!(
                encode_common_credential_root_verification_response(&request, mode, suite)
                    .err()
                    .map(|error| error.reason()),
                expected,
            );
        }
    }
    Ok(())
}

#[test]
fn common_root_exchange_binds_mode_count_and_exact_request() -> Result<(), ZkError> {
    for (mode, other_mode) in [
        (Mode::PrivatePersona, Mode::PublicPersona),
        (Mode::PublicPersona, Mode::PrivatePersona),
    ] {
        let mut policy = join_policy();
        let request = verification_request(mode, PRODUCTION, policy.clone())?;
        let response = encode_common_credential_root_verification_response(
            &request,
            mode,
            ZkProofSuite::PRODUCTION,
        )?;
        assert_eq!(
            response.as_slice(),
            claimed_response(&request, mode, PRODUCTION, PROOF_COUNT)
        );
        validate_operation_exchange(&request, &response)?;

        let wrong_mode = claimed_response(&request, other_mode, PRODUCTION, PROOF_COUNT);
        policy.status_validation_max_age_seconds = u64::MAX;
        let other_request = verification_request(mode, PRODUCTION, policy)?;
        for (request, response) in [
            (request.as_slice(), wrong_mode.as_slice()),
            (other_request.as_slice(), response.as_slice()),
        ] {
            assert_eq!(
                validate_operation_exchange(request, response)
                    .err()
                    .map(|error| error.reason()),
                Some(ZkErrorReason::BackendFailure)
            );
        }

        for (count, reason) in [
            (0, ZkErrorReason::InvalidClaimProofBundle),
            (PROOF_COUNT - 1, ZkErrorReason::InvalidClaimProofBundle),
            (PROOF_COUNT + 1, ZkErrorReason::InvalidClaimProofBundle),
            (u32::MAX, ZkErrorReason::LengthOverflow),
        ] {
            let response = claimed_response(&request, mode, PRODUCTION, count);
            assert_eq!(
                validate_operation_exchange(&request, &response)
                    .err()
                    .map(|error| error.reason()),
                Some(reason)
            );
        }
    }
    Ok(())
}

fn verification_request(
    mode: Mode,
    suite: pb::ZkProofSuite,
    policy: pb::ZkCommonCredentialRootJoinPolicy,
) -> Result<Zeroizing<Vec<u8>>, ZkError> {
    use pb::__buffa::oneof::zk_provider_operation_request::Operation;

    let mut presentation = presentation(mode);
    presentation.proof_suite = EnumValue::from(suite);
    for package in &mut presentation.proofs {
        package.proof_suite = EnumValue::from(suite);
    }
    let request = pb::ZkProviderOperationRequest {
        operation: Some(Operation::VerifyCommonCredentialRoot(Box::new(
            pb::ZkCommonCredentialRootVerifyOperation {
                presentation: MessageField::some(presentation),
                join_policy: MessageField::some(policy),
                expected_proof_suite: EnumValue::from(suite),
                ..Default::default()
            },
        ))),
        ..Default::default()
    };
    encode_sensitive_operation_request(ZkSensitiveProviderRequest::new(request))
}

fn claimed_response(request: &[u8], mode: Mode, suite: pb::ZkProofSuite, count: u32) -> Vec<u8> {
    use pb::__buffa::oneof::{
        zk_provider_operation_response::Outcome, zk_provider_operation_result::Result as Payload,
    };

    pb::ZkProviderOperationResponse {
        request_sha256: crypto_sha2_256::digest(request).into_bytes().to_vec(),
        outcome: Some(Outcome::Result(Box::new(pb::ZkProviderOperationResult {
            result: Some(Payload::CommonCredentialRootVerification(Box::new(
                pb::ZkCommonCredentialRootVerification {
                    persona_mode: EnumValue::from(proto_profile(mode)),
                    verified_proof_count: count,
                    proof_suite: EnumValue::from(suite),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        }))),
        __buffa_unknown_fields: Default::default(),
    }
    .encode_to_vec()
}
