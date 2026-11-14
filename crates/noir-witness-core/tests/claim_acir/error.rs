// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error("compiled claim verification failed: {0:?}")]
pub(super) struct ClaimAcirError(pub(super) ClaimAcirErrorReason);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ClaimAcirErrorReason {
    ArtifactUnavailable,
    ArtifactTooLarge,
    InvalidArtifact,
    InvalidCircuit,
    InvalidAbi,
    UnsupportedField,
    MissingByteRange,
    MissingLengthRange,
    MissingNonzeroLength,
    MissingMaximumLength,
    MissingPathDepth,
    MissingIndexRange,
    MissingIndexBound,
    MissingPadding { position: u32 },
    InvalidMutation,
}
