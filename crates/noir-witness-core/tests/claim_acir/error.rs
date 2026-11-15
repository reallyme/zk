// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error("compiled Noir check failed: {0:?}")]
pub(super) struct ClaimAcirError(pub(super) ClaimAcirErrorReason);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ClaimAcirErrorReason {
    ArtifactUnavailable,
    ArtifactTooLarge,
    InvalidArtifact,
    InvalidCircuit,
    InvalidAbi,
    PublicInputDecoding,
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
    InvalidHashTrace,
    InvalidLeafWiring,
    InvalidHashWiring { level: u32 },
    MissingDirection { level: u32 },
    InvalidDigestEncoding,
    MissingRootEquality { position: u32 },
    MissingNonzeroSalt,
    InvalidClaimDigest { length: u32 },
    InvalidBindingTrace,
    MissingExpiryRange,
    InvalidExpiryEncoding,
    InvalidIssuerSubjectHash,
    InvalidIssuerSignatureWiring,
    MissingIssuerSignatureCheck,
    InvalidSessionHash,
    InvalidCredentialHash,
    MissingSessionEquality { position: u32 },
    MissingCredentialEquality { position: u32 },
    MissingPreparedBindingDigest,
    MissingPreparedBindingInputRange { witness: u32 },
    InvalidPreparedBindingHash,
    InvalidPreparedHolderSignature,
    InvalidPreparedHolderAuthorization,
    InvalidPreparedStatusSignature,
    InvalidPreparedStatusBinding,
    MissingIssuerIntervalOrder,
    MissingPreparedIntervalOrder,
    MissingPreparedStartContainment,
    MissingPreparedEndContainment,
    MissingPreparedStatusIndexBound,
    MissingPreparedStatusListBounds,
    InvalidPreparedStatusChunkRead,
    MissingPreparedStatusChunkRange,
    MissingPreparedStatusChunkMemory,
    MissingPreparedStatusChunkIndex,
    MissingPreparedStatusBitCheck { shift: u32 },
    MissingPreparedStatusChunkCount,
    MissingPreparedStatusPathDepth { chunks: u64 },
}
