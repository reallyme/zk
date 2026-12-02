// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed, privacy-safe failure from the release record boundary.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error("release evidence failure")]
pub struct ReleaseEvidenceError {
    reason: ReleaseEvidenceErrorReason,
}

/// Schema-defined failure reason shared with orchestration adapters.
pub use super::pb::ReleaseEvidenceErrorReason;

impl ReleaseEvidenceError {
    pub(super) const fn new(reason: ReleaseEvidenceErrorReason) -> Self {
        Self { reason }
    }

    /// Typed failure reason without input-dependent diagnostic context.
    #[must_use]
    pub const fn reason(self) -> ReleaseEvidenceErrorReason {
        self.reason
    }
}

impl ReleaseEvidenceErrorReason {
    /// Stable protobuf reason name suitable for a non-PII diagnostic.
    #[must_use]
    pub fn code(self) -> &'static str {
        buffa::Enumeration::proto_name(&self)
    }

    /// Process status derived from the same schema-defined numeric reason.
    pub fn exit_code(self) -> Result<u8, ReleaseEvidenceError> {
        if self == Self::Unspecified {
            return Err(ReleaseEvidenceError::new(Self::Arguments));
        }
        u8::try_from(buffa::Enumeration::to_i32(&self))
            .map_err(|_| ReleaseEvidenceError::new(Self::Arguments))
    }
}

impl From<ReleaseEvidenceErrorReason> for ReleaseEvidenceError {
    fn from(reason: ReleaseEvidenceErrorReason) -> Self {
        Self::new(reason)
    }
}
