// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tests for the optional stack-error projection.

#![cfg(feature = "stack-error")]
#![allow(missing_docs)]

use buffa::EnumValue;
use reallyme_zk_api::errors::{ZkError, ZkErrorReason};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1::ZkErrorReason as ProtoZkErrorReason;
use reallyme_zk_proto_codec::stack_error::{
    zk_stack_error, zk_stack_error_from_proto_reason,
    zk_stack_error_from_proto_reason_with_correlation_id, zk_stack_error_from_reason,
    zk_stack_error_with_correlation_id, ZkCorrelationId, ZkCorrelationIdError,
    ZkCorrelationIdErrorReason, MAX_ZK_CORRELATION_ID_BYTES, ZK_STACK_ERROR_DOMAIN,
};

#[test]
fn zk_error_projects_the_shared_domain_and_numeric_reason() {
    // SSI's IdentityStackErrorDomain assigns wire code 9 to ZK.
    assert_eq!(ZK_STACK_ERROR_DOMAIN, 9);
    let error = zk_stack_error(ZkError::new(ZkErrorReason::BindingMismatch));
    assert_eq!(error.domain_code(), ZK_STACK_ERROR_DOMAIN);
    assert_eq!(
        error.reason_code(),
        ZkErrorReason::BindingMismatch.reason_code()
    );
    assert_eq!(error.correlation_id(), None);
}

#[test]
fn reason_without_correlation_projects_the_same_fields() {
    let reason = ZkErrorReason::BackendUnavailable;
    let projected = zk_stack_error_from_reason(reason);
    assert_eq!(projected.domain_code(), ZK_STACK_ERROR_DOMAIN);
    assert_eq!(projected.reason_code(), reason.reason_code());
    assert_eq!(projected.correlation_id(), None);
}

#[test]
fn projection_keeps_a_validated_correlation_token() -> Result<(), ZkCorrelationIdError> {
    let token = "corr.zk-01";
    let reason = ZkErrorReason::ArtifactMismatch;
    let error = zk_stack_error_with_correlation_id(
        ZkError::new(reason),
        ZkCorrelationId::try_from_token(token)?,
    );
    assert_eq!(error.domain_code(), ZK_STACK_ERROR_DOMAIN);
    assert_eq!(error.reason_code(), reason.reason_code());
    assert_eq!(error.correlation_id(), Some(token));
    Ok(())
}

#[test]
fn protobuf_reason_projects_the_canonical_code() -> Result<(), ZkError> {
    let reason = ProtoZkErrorReason::ZK_ERROR_REASON_INVALID_PROOF;
    let projected = zk_stack_error_from_proto_reason(EnumValue::from(reason))?;
    assert_eq!(
        projected.reason_code(),
        ZkErrorReason::InvalidProof.reason_code()
    );
    assert_eq!(projected.correlation_id(), None);

    let token = "corr_zk_02";
    let correlated = zk_stack_error_from_proto_reason_with_correlation_id(
        EnumValue::from(reason),
        ZkCorrelationId::try_from_token(token)
            .map_err(|_| ZkError::new(ZkErrorReason::InvalidProofEncoding))?,
    )?;
    assert_eq!(correlated.reason_code(), projected.reason_code());
    assert_eq!(correlated.correlation_id(), Some(token));
    Ok(())
}

#[test]
fn unknown_and_unspecified_proto_reasons_fail_closed() {
    for value in [
        EnumValue::from(-1),
        EnumValue::from(65_535),
        EnumValue::from(ProtoZkErrorReason::ZK_ERROR_REASON_UNSPECIFIED),
    ] {
        assert!(matches!(
            zk_stack_error_from_proto_reason(value),
            Err(error) if error.reason() == ZkErrorReason::MalformedProtobuf
        ));
    }
}

#[test]
fn correlation_identifier_enforces_its_length_ceiling() -> Result<(), ZkCorrelationIdError> {
    let maximum = "a".repeat(MAX_ZK_CORRELATION_ID_BYTES);
    let token = ZkCorrelationId::try_from_token(&maximum)?;
    let error =
        zk_stack_error_with_correlation_id(ZkError::new(ZkErrorReason::ArtifactMismatch), token);
    assert_eq!(error.correlation_id(), Some(maximum.as_str()));

    let oversized = "a".repeat(MAX_ZK_CORRELATION_ID_BYTES + 1);
    for value in [
        "",
        "contains space",
        "token@example.test",
        "é",
        "a\0b",
        oversized.as_str(),
    ] {
        assert!(matches!(
            ZkCorrelationId::try_from_token(value),
            Err(error) if error.reason() == ZkCorrelationIdErrorReason::InvalidToken
        ));
    }
    Ok(())
}
