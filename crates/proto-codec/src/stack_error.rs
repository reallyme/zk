// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Transport-independent projections of ZK-owned stack error codes.
//!
//! The host uses these fields to populate its own shared error envelope.

use buffa::EnumValue;
use reallyme_zk_api::errors::{ZkError, ZkErrorReason, IDENTITY_STACK_ERROR_DOMAIN_ZK_CODE};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::error_reason_from_proto;

/// The shared stack domain assigned to this repository's ZK error enum.
pub const ZK_STACK_ERROR_DOMAIN: u32 = IDENTITY_STACK_ERROR_DOMAIN_ZK_CODE;

/// Maximum ASCII correlation-token length admitted to a shared stack error.
pub const MAX_ZK_CORRELATION_ID_BYTES: usize = 64;

/// Stable reason a correlation token was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZkCorrelationIdErrorReason {
    /// The token was empty, oversized, or contained a non-token character.
    InvalidToken,
}

/// Typed, privacy-safe correlation-token admission failure.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("invalid ZK correlation identifier")]
pub struct ZkCorrelationIdError {
    reason: ZkCorrelationIdErrorReason,
}

impl ZkCorrelationIdError {
    /// Returns the stable failure reason without exposing rejected input.
    #[must_use]
    pub const fn reason(self) -> ZkCorrelationIdErrorReason {
        self.reason
    }
}

/// Bounded non-PII ASCII token for cross-stack diagnostic correlation.
///
/// The accepted alphabet deliberately excludes whitespace, path separators,
/// control characters, and free-form text. Callers must generate an opaque
/// identifier rather than placing user or credential data in this field.
pub struct ZkCorrelationId(String);

impl ZkCorrelationId {
    /// Validates and copies an opaque correlation token.
    pub fn try_from_token(value: &str) -> Result<Self, ZkCorrelationIdError> {
        if value.is_empty()
            || value.len() > MAX_ZK_CORRELATION_ID_BYTES
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        {
            return Err(ZkCorrelationIdError {
                reason: ZkCorrelationIdErrorReason::InvalidToken,
            });
        }
        Ok(Self(value.to_owned()))
    }
}

impl Drop for ZkCorrelationId {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for ZkCorrelationId {}

/// Fields a host needs to populate the shared stack-error envelope.
///
/// Keeping a typed reason and the validated token here lets the host use its
/// own generated envelope without coupling ZK to that wire runtime.
pub struct ZkStackError {
    reason: ZkErrorReason,
    correlation_id: Option<ZkCorrelationId>,
}

impl ZkStackError {
    /// The stable shared domain code for ZK.
    #[must_use]
    pub const fn domain_code(&self) -> u32 {
        ZK_STACK_ERROR_DOMAIN
    }

    /// The stable numeric error reason defined by ZK.
    #[must_use]
    pub const fn reason_code(&self) -> u32 {
        self.reason.reason_code()
    }

    /// The optional opaque token validated at the correlation boundary.
    #[must_use]
    pub fn correlation_id(&self) -> Option<&str> {
        self.correlation_id.as_ref().map(|id| id.0.as_str())
    }
}

/// Projects a typed ZK error for the host's stack envelope.
#[must_use]
pub fn zk_stack_error(error: ZkError) -> ZkStackError {
    zk_stack_error_from_reason(error.reason())
}

/// Projects a typed ZK error with a caller-supplied opaque token.
#[must_use]
pub fn zk_stack_error_with_correlation_id(
    error: ZkError,
    correlation_id: ZkCorrelationId,
) -> ZkStackError {
    zk_stack_error_from_reason_with_correlation_id(error.reason(), correlation_id)
}

/// Projects a known ZK reason for the host's stack envelope.
#[must_use]
pub fn zk_stack_error_from_reason(reason: ZkErrorReason) -> ZkStackError {
    ZkStackError {
        reason,
        correlation_id: None,
    }
}

/// Projects a known ZK reason with a caller-supplied opaque token.
#[must_use]
pub fn zk_stack_error_from_reason_with_correlation_id(
    reason: ZkErrorReason,
    correlation_id: ZkCorrelationId,
) -> ZkStackError {
    ZkStackError {
        reason,
        correlation_id: Some(correlation_id),
    }
}

/// Converts a generated ZK proto reason for the host's stack envelope.
///
/// Unknown or unspecified open-enum values fail closed during conversion, rather than being represented as supported ZK semantics.
pub fn zk_stack_error_from_proto_reason(
    reason: EnumValue<pb::ZkErrorReason>,
) -> Result<ZkStackError, ZkError> {
    let reason = error_reason_from_proto(reason)?;
    Ok(zk_stack_error_from_reason(reason))
}

/// Converts a generated ZK proto reason into the stack envelope with a
/// caller-supplied, non-PII correlation identifier.
pub fn zk_stack_error_from_proto_reason_with_correlation_id(
    reason: EnumValue<pb::ZkErrorReason>,
    correlation_id: ZkCorrelationId,
) -> Result<ZkStackError, ZkError> {
    let reason = error_reason_from_proto(reason)?;
    Ok(zk_stack_error_from_reason_with_correlation_id(
        reason,
        correlation_id,
    ))
}
