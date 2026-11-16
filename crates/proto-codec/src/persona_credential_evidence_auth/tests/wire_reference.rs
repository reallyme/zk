// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generated-wire reference projection for the fixed-frame tests.

#![cfg(any(kani, test))]

use super::{
    error, pb, profile_from_proto, protocol_from_proto, response_mode_from_proto,
    ZkPersonaCredentialEvidenceAuthError, ZkPersonaCredentialEvidenceAuthReason,
    ZkPersonaCredentialEvidencePresentationAuth, ZkPersonaCredentialEvidenceVerifierRequest,
    DIGEST_BYTES,
};

impl ZkPersonaCredentialEvidenceVerifierRequest {
    pub(in super::super) fn from_wire(
        wire: &pb::ZkPersonaCredentialEvidenceVerifierRequestV1,
    ) -> Result<Self, ZkPersonaCredentialEvidenceAuthError> {
        Ok(Self {
            protocol: protocol_from_proto(&wire.protocol)?,
            response_mode: response_mode_from_proto(&wire.response_mode)?,
            nonce: exact_digest(&wire.nonce)?,
            audience_sha256: exact_digest(&wire.audience_sha256)?,
            transaction_data_sha256: exact_digest(&wire.transaction_data_sha256)?,
            requested_claims_sha256: exact_digest(&wire.requested_claims_sha256)?,
            verifier_policy_sha256: exact_digest(&wire.verifier_policy_sha256)?,
            transport_context_sha256: exact_digest(&wire.transport_context_sha256)?,
            issued_at_unix: wire.issued_at_unix,
            expires_at_unix: wire.expires_at_unix,
        })
    }
}

impl ZkPersonaCredentialEvidencePresentationAuth {
    pub(in super::super) fn from_wire(
        wire: &pb::ZkPersonaCredentialEvidencePresentationAuthV1,
    ) -> Result<Self, ZkPersonaCredentialEvidenceAuthError> {
        Ok(Self {
            mode: profile_from_proto(&wire.mode_id)?,
            evidence_proof_set_sha256: exact_digest(&wire.evidence_proof_set_sha256)?,
            current_state_sha256: exact_digest(&wire.current_state_sha256)?,
            verifier_request_sha256: exact_digest(&wire.verifier_request_sha256)?,
        })
    }
}

pub(super) fn exact_digest(
    bytes: &[u8],
) -> Result<[u8; DIGEST_BYTES], ZkPersonaCredentialEvidenceAuthError> {
    <[u8; DIGEST_BYTES]>::try_from(bytes)
        .map_err(|_| error(ZkPersonaCredentialEvidenceAuthReason::InvalidField))
}
