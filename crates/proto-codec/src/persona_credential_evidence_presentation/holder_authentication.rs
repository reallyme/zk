// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::persona_evidence::{
    ZkPersonaCredentialEvidenceHolderPublicKey, ZkPersonaCredentialEvidenceMode,
    ZkPersonaCredentialEvidenceReplayChallenge, ZkPersonaCredentialEvidenceReplayError,
    ZkPersonaCredentialEvidenceReplayReason, ZkPersonaCredentialEvidenceReplayStore,
};

use crate::persona_credential_evidence_auth::{
    AdmittedHolderAuthentication, CanonicalPreparedRequest,
    ZkPersonaCredentialEvidencePresentationAuth,
};

use super::{
    authentication_rejected, rejected, ZkPersonaCredentialEvidencePresentationError,
    ZkPersonaCredentialEvidencePresentationReason,
};

const HOLDER_SIGNATURE_BYTES: usize = 64;

#[cfg(kani)]
#[path = "holder_authentication/tests/proofs.rs"]
mod proofs;

/// Canonical bytes for the exact packages already checked by the verifier.
/// The holder key comes from the accepted claim proof in this set.
pub(super) struct VerifiedPackages<'a> {
    pub(super) mode: ZkPersonaCredentialEvidenceMode,
    pub(super) evidence: &'a [u8],
    pub(super) current_state: &'a [u8],
    pub(super) request: &'a CanonicalPreparedRequest<'a>,
    pub(super) holder_key: ZkPersonaCredentialEvidenceHolderPublicKey,
}

impl VerifiedPackages<'_> {
    pub(super) fn authenticate_and_consume(
        self,
        auth: &AdmittedHolderAuthentication<'_>,
        signature: &[u8],
        nonce_consumer: &dyn ZkPersonaCredentialEvidenceReplayStore,
        now_unix: u64,
    ) -> Result<(), ZkPersonaCredentialEvidencePresentationError> {
        let expected = ZkPersonaCredentialEvidencePresentationAuth::from_verified_transcript(
            self.mode,
            self.evidence,
            self.current_state,
            self.request,
        )
        .map_err(authentication_rejected)?;
        auth.decoded()
            .require_same_transcript(&expected)
            .map_err(authentication_rejected)?;
        let signature = <&[u8; HOLDER_SIGNATURE_BYTES]>::try_from(signature).map_err(|_| {
            rejected(ZkPersonaCredentialEvidencePresentationReason::HolderAuthenticationFailed)
        })?;
        auth.verify_holder_signature(&self.holder_key.x, &self.holder_key.y, signature)
            .map_err(authentication_rejected)?;

        // Only a live signature under the verified holder key authorizes
        // spending this verifier's authenticated nonce.
        let request = self.request.authenticated();
        let challenge = ZkPersonaCredentialEvidenceReplayChallenge::try_new(
            &request.nonce,
            &request.audience_sha256,
            request.expires_at_unix,
        )
        .map_err(replay_rejected)?;
        nonce_consumer
            .consume(&challenge, now_unix)
            .map_err(replay_rejected)
    }
}

fn replay_rejected(
    error: ZkPersonaCredentialEvidenceReplayError,
) -> ZkPersonaCredentialEvidencePresentationError {
    let reason = match error.reason() {
        ZkPersonaCredentialEvidenceReplayReason::AlreadyConsumed => {
            ZkPersonaCredentialEvidencePresentationReason::NonceReplay
        }
        ZkPersonaCredentialEvidenceReplayReason::InvalidChallenge => {
            ZkPersonaCredentialEvidencePresentationReason::RequestRejected
        }
        ZkPersonaCredentialEvidenceReplayReason::StoreUnavailable => {
            ZkPersonaCredentialEvidencePresentationReason::ReplayStoreUnavailable
        }
    };
    rejected(reason)
}
