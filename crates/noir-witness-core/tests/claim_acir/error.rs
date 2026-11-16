// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{circuits::ZkCircuitStage, errors::ZkErrorReason};
use reallyme_zk_noir_witness_core::WitnessErrorReason;
use reallyme_zk_proto_codec::persona_credential_evidence_presentation::ZkPersonaCredentialEvidencePresentationReason;
use thiserror::Error;

use super::merkle::HashLane;

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error("compiled Noir check failed: {0:?}")]
pub(super) struct ClaimAcirError(pub(super) ClaimAcirErrorReason);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum NonzeroInput {
    IssuerKey,
    HolderKey,
    SubjectKey,
    PersonaKey,
    AttestationAuthorityKey,
    EnvelopeHash,
    ClaimsRoot,
    TokenNonce,
    Challenge,
    AudienceHash,
    TransactionDataHash,
    WalletRoot,
    AssurancePolicy,
    AttestationId,
    ActiveStatusRoot,
    RelationshipDidHash,
    RelationshipNonce,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ClaimAcirErrorReason {
    ArtifactUnavailable,
    ArtifactTooLarge,
    InvalidArtifact,
    InvalidCircuit,
    InvalidAbi,
    InvalidReferenceFixture,
    ReferenceWitnessRejected {
        lane: HashLane,
        length: usize,
        index: usize,
        reason: WitnessErrorReason,
    },
    ReferenceWitnessInputsMismatch,
    ReferenceBundleRejected {
        lane: HashLane,
        lengths: [usize; 4],
        reason: WitnessErrorReason,
    },
    CircuitReferenceRejected {
        lane: HashLane,
        stage: ZkCircuitStage,
        index: u64,
        reason: WitnessErrorReason,
    },
    PreparedReferencePublicProjectionMismatch,
    PreparedReferenceInputsMismatch,
    PreparedPresentationRejected(ZkErrorReason),
    PreparedTransportRejected(ZkPersonaCredentialEvidencePresentationReason),
    PreparedStatusReferenceMismatch,
    StatusOpeningReferenceMismatch,
    CommonRootReferenceMismatch,
    CommonRootReferenceRejected(ZkErrorReason),
    BaselineCredentialBindingReferenceMismatch,
    BaselineReferenceRejected(ZkErrorReason),
    PublicInputDecoding,
    UnsupportedField,
    MissingByteRange,
    MissingLengthRange,
    MissingNonzeroLength,
    MissingMaximumLength,
    MissingPathDepth,
    MissingIndexRange,
    MissingIndexBound,
    MissingPadding {
        position: u32,
    },
    InvalidMutation,
    InvalidHashTrace,
    InvalidLeafWiring,
    InvalidHashWiring {
        level: u32,
    },
    MissingDirection {
        level: u32,
    },
    InvalidDigestEncoding,
    MissingRootEquality {
        position: u32,
    },
    MissingNonzeroSalt,
    InvalidClaimDigest {
        length: u32,
    },
    InvalidBindingTrace,
    MissingExpiryRange,
    InvalidExpiryEncoding,
    InvalidIssuerSubjectHash,
    InvalidIssuerSignatureWiring,
    MissingIssuerSignatureCheck,
    InvalidSessionHash,
    InvalidCredentialHash,
    MissingSessionEquality {
        position: u32,
    },
    MissingCredentialEquality {
        position: u32,
    },
    MissingPreparedBindingDigest,
    MissingPreparedBindingInputRange {
        witness: u32,
    },
    InvalidPreparedBindingHash,
    MissingNonzeroInput(NonzeroInput),
    MissingPreparedIntervalOrder,
    MissingPreparedHolderPersonaSeparation,
    InvalidPreparedHolderSignature,
    InvalidPreparedHolderAuthorization,
    InvalidPreparedIssuerSignature,
    InvalidPreparedSignatureDigest,
    InvalidPreparedSubjectLink,
    InvalidSignedStatusSignature,
    InvalidSignedStatusBinding,
    MissingIssuerIntervalOrder,
    MissingStatusWindowOrder,
    MissingStatusStartContainment,
    MissingStatusEndContainment,
    MissingSignedStatusIndexBound,
    MissingSignedStatusListBounds,
    InvalidPreparedStatusChunkRead,
    MissingPreparedStatusChunkRange,
    MissingPreparedStatusChunkMemory,
    MissingPreparedStatusChunkIndex,
    MissingPreparedStatusBitCheck {
        shift: u32,
    },
    MissingPreparedStatusChunkCount,
    MissingPreparedStatusPathDepth {
        chunks: u64,
    },
    InvalidStatusTreeTrace,
    InvalidStatusTreeLeaf,
    InvalidStatusTreeNode {
        depth: u32,
        level: u32,
    },
    InvalidStatusTreePadding {
        depth: u32,
        level: u32,
    },
    InvalidStatusTreeRoot {
        depth: u32,
    },
    MissingActiveSetDepthBound,
    MissingActiveSetIndexBound,
    InvalidCommonRootSubjectJoin,
    MissingCommonRootSubjectJoinSalt,
    InvalidCommonRootAttestationSignature,
    InvalidCommonRootAttestationDigest,
    InvalidCommonRootAttestationIdentity,
    InvalidCommonRootAttestationTime,
    InvalidCommonRootJoin,
    InvalidCommonRootAttestationJoin,
    MissingCommonRootJoinSalt,
    InvalidCommonCredentialBinding,
    InvalidPersonaSessionBinding,
    InvalidSubjectSessionBinding,
    InvalidEnvelopeBinding,
    MissingRequiredSignature,
    InvalidSignedTranscript,
    InvalidBundleCount,
    InvalidBundleHashTrace,
    InvalidBundleHashLength,
    InvalidBundleMemoryTrace,
    InvalidBundleMemory {
        count: u32,
        slot: u32,
        length: u32,
    },
    InvalidBundleHash {
        length: u32,
    },
    MissingBundleNameComparison {
        slot: u32,
        position: u32,
    },
    MissingBundleNameOrdering {
        count: u32,
        slot: u32,
        equal_prefix: u32,
    },
    MissingBundleSlotSelector {
        slot: u32,
    },
    ContradictoryBundleCase {
        count: u32,
    },
    MissingInactiveBundleZero {
        count: u32,
        slot: u32,
        witness: u32,
    },
    MissingActiveBundleNonzero {
        count: u32,
        slot: u32,
        witness: u32,
    },
    MissingPersonaSubjectSeparation,
    MissingReservedLineageNameRejection,
    MissingStatusPurposeCheck {
        value: u8,
    },
    InvalidLineageExtract,
    InvalidLineageContext,
    InvalidLineageExpand,
    InvalidLineageRootSignature,
    InvalidLineageRootBinding,
    MissingLineageSlotZero,
    MissingLineageClaimSalt,
    InvalidLineageClaimDigest,
    InvalidLineageLeaf,
    InvalidLineagePath {
        level: u32,
    },
    InvalidLineageRootEquality,
}
