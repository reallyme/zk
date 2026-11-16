// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Strict transcript construction for persona credential evidence presentations.
//!
//! The authenticated request is constructed by the protocol adapter from a
//! verified origin and policy. Presentation-supplied request bytes are never
//! an authority for those fields. Both direct and OpenID4VP adapters use this
//! codec so that a signature cannot acquire different meanings by transport.

use buffa::Message;
pub use reallyme_zk_api::persona_evidence::ZkPersonaCredentialEvidenceMode;
use reallyme_zk_artifacts::Digest32;
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;
#[cfg(any(feature = "native", feature = "wasm"))]
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

const DIGEST_BYTES: usize = 32;
const SIGNING_DOMAIN_BYTES: usize = 8;
const REQUEST_DOMAIN: &[u8; SIGNING_DOMAIN_BYTES] = b"RMPREQ1\0";
const AUTH_DOMAIN: &[u8; SIGNING_DOMAIN_BYTES] = b"RMPAUTH1";
pub(crate) const REQUEST_WIRE_LIMIT: usize = 256;
pub(crate) const AUTH_WIRE_LIMIT: usize = 128;
pub(crate) const RECURSION_LIMIT: u32 = 4;
const SIGNING_PREIMAGE_CAPACITY: usize = SIGNING_DOMAIN_BYTES + REQUEST_WIRE_LIMIT;

#[cfg(kani)]
#[path = "persona_credential_evidence_auth/tests/framing_proofs/mod.rs"]
mod framing_proofs;

#[cfg(kani)]
#[path = "persona_credential_evidence_auth/tests/wire_proofs/mod.rs"]
mod wire_proofs;

#[cfg(all(kani, any(feature = "native", feature = "wasm")))]
#[path = "persona_credential_evidence_auth/tests/signature_proofs.rs"]
mod signature_proofs;

/// A supported source protocol for the authenticated verifier request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ZkPersonaCredentialEvidenceRequestProtocol {
    /// Native ReallyMe request verified by the direct adapter.
    ReallyMeDirect,
    /// OpenID4VP request verified by the OpenID4VP adapter.
    OpenId4Vp,
}

/// A supported response mode, bound into the request digest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ZkPersonaCredentialEvidenceResponseMode {
    /// Direct ReallyMe response.
    Direct,
    /// OpenID4VP direct_post response.
    DirectPost,
    /// OpenID4VP direct_post.jwt response.
    DirectPostJwt,
    /// OpenID4VP fragment response.
    Fragment,
    /// OpenID4VP form_post response.
    FormPost,
    /// OpenID4VP Digital Credentials API response.
    DcApi,
    /// OpenID4VP encrypted Digital Credentials API response.
    DcApiJwt,
}

/// Stable rejection reason without request contents, proof bytes, or PII.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ZkPersonaCredentialEvidenceAuthReason {
    /// The wire encoding is malformed, noncanonical, or too large.
    #[error("invalid prepared authentication encoding")]
    InvalidEncoding,
    /// A field or mode is unsupported or has the wrong length.
    #[error("invalid prepared authentication field")]
    InvalidField,
    /// The request validity interval is empty or reversed.
    #[error("invalid prepared request interval")]
    InvalidInterval,
    /// The request is not current at the verifier's time.
    #[error("prepared request is not current")]
    NotCurrent,
    /// A verified package or request does not match the signed transcript.
    #[error("prepared authentication binding mismatch")]
    BindingMismatch,
    /// The selected holder key did not sign the canonical authentication.
    #[error("prepared holder signature invalid")]
    InvalidSignature,
}

/// Typed prepared-authentication error.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("prepared authentication rejected: {reason}")]
pub struct ZkPersonaCredentialEvidenceAuthError {
    reason: ZkPersonaCredentialEvidenceAuthReason,
}

impl ZkPersonaCredentialEvidenceAuthError {
    /// Return a deterministic, non-sensitive failure reason.
    #[must_use]
    pub const fn reason(self) -> ZkPersonaCredentialEvidenceAuthReason {
        self.reason
    }

    #[cfg(kani)]
    pub(crate) const fn modeled(reason: ZkPersonaCredentialEvidenceAuthReason) -> Self {
        Self { reason }
    }
}

fn error(reason: ZkPersonaCredentialEvidenceAuthReason) -> ZkPersonaCredentialEvidenceAuthError {
    ZkPersonaCredentialEvidenceAuthError { reason }
}

/// Validated, protocol-neutral request values from an authenticated adapter.
/// A caller must derive digests from the verified request, never from a
/// response or an unauthenticated wallet hint.
pub struct ZkPersonaCredentialEvidenceVerifierRequest {
    /// Authenticated source protocol.
    pub protocol: ZkPersonaCredentialEvidenceRequestProtocol,
    /// Authenticated delivery mode.
    pub response_mode: ZkPersonaCredentialEvidenceResponseMode,
    /// Single-use verifier challenge.
    pub nonce: [u8; DIGEST_BYTES],
    /// SHA-256 of the authenticated verifier identity and origin.
    pub audience_sha256: [u8; DIGEST_BYTES],
    /// SHA-256 of canonical transaction data, including the empty-data encoding.
    pub transaction_data_sha256: [u8; DIGEST_BYTES],
    /// SHA-256 of the exact requested claims and predicates.
    pub requested_claims_sha256: [u8; DIGEST_BYTES],
    /// SHA-256 of the verifier's effective policy.
    pub verifier_policy_sha256: [u8; DIGEST_BYTES],
    /// SHA-256 of remaining protocol context, including response destination.
    pub transport_context_sha256: [u8; DIGEST_BYTES],
    /// Start of the authenticated request interval, inclusive.
    pub issued_at_unix: u64,
    /// End of the authenticated request interval, exclusive.
    pub expires_at_unix: u64,
}

impl Drop for ZkPersonaCredentialEvidenceVerifierRequest {
    fn drop(&mut self) {
        self.nonce.zeroize();
        self.audience_sha256.zeroize();
        self.transaction_data_sha256.zeroize();
        self.requested_claims_sha256.zeroize();
        self.verifier_policy_sha256.zeroize();
        self.transport_context_sha256.zeroize();
    }
}

impl ZkPersonaCredentialEvidenceVerifierRequest {
    /// Encode the exact request that will be authenticated by the holder.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, ZkPersonaCredentialEvidenceAuthError> {
        validate_request(self)?;
        encode_wire(&self.to_wire(), REQUEST_WIRE_LIMIT)
    }

    /// Digest the canonical request with a distinct domain from the final
    /// presentation-authentication signature transcript.
    pub fn digest(&self) -> Result<Digest32, ZkPersonaCredentialEvidenceAuthError> {
        let encoded = self.encode()?;
        signing_digest(REQUEST_DOMAIN, &encoded)
    }

    #[cfg(any(feature = "native", feature = "wasm"))]
    pub(crate) fn canonical_transcript<'a>(
        &'a self,
        supplied: Option<&'a [u8]>,
    ) -> Result<CanonicalPreparedRequest<'a>, PreparedRequestMatchError> {
        let expected = self.encode()?;
        let encoded = require_exact_request(expected.as_slice(), supplied)?;
        Ok(CanonicalPreparedRequest {
            authenticated: self,
            encoded,
        })
    }

    /// Check the exclusive request expiry against the verifier's trusted time.
    pub fn validate_at(&self, now_unix: u64) -> Result<(), ZkPersonaCredentialEvidenceAuthError> {
        validate_request(self)?;
        if now_unix < self.issued_at_unix || now_unix >= self.expires_at_unix {
            return Err(error(ZkPersonaCredentialEvidenceAuthReason::NotCurrent));
        }
        Ok(())
    }
}

#[cfg(any(feature = "native", feature = "wasm"))]
#[derive(Debug, Eq, Error, PartialEq)]
pub(crate) enum PreparedRequestMatchError {
    #[error(transparent)]
    Encoding(#[from] ZkPersonaCredentialEvidenceAuthError),
    #[error("the presentation has no verifier request")]
    Missing,
    #[error("the presentation carries a different verifier request")]
    Mismatch,
}

#[cfg(any(feature = "native", feature = "wasm"))]
pub(crate) fn require_exact_request<'a>(
    expected: &[u8],
    supplied: Option<&'a [u8]>,
) -> Result<&'a [u8], PreparedRequestMatchError> {
    let supplied = supplied.ok_or(PreparedRequestMatchError::Missing)?;
    if !bool::from(supplied.ct_eq(expected)) {
        return Err(PreparedRequestMatchError::Mismatch);
    }
    Ok(supplied)
}

/// Carries the authenticated request and its canonical encoding together so
/// signature binding hashes the matching presentation bytes while replay
/// uses the authenticated request values.
#[cfg(any(feature = "native", feature = "wasm"))]
pub(crate) struct CanonicalPreparedRequest<'a> {
    authenticated: &'a ZkPersonaCredentialEvidenceVerifierRequest,
    encoded: &'a [u8],
}

#[cfg(any(feature = "native", feature = "wasm"))]
impl CanonicalPreparedRequest<'_> {
    pub(crate) fn authenticated(&self) -> &ZkPersonaCredentialEvidenceVerifierRequest {
        self.authenticated
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.encoded
    }

    fn digest(&self) -> Result<Digest32, ZkPersonaCredentialEvidenceAuthError> {
        signing_digest(REQUEST_DOMAIN, self.as_bytes())
    }
}

/// Decode only canonical bytes with no unknown fields or enum extensions.
pub fn decode_persona_credential_evidence_verifier_request(
    encoded: &[u8],
) -> Result<ZkPersonaCredentialEvidenceVerifierRequest, ZkPersonaCredentialEvidenceAuthError> {
    let request = ZkPersonaCredentialEvidenceVerifierRequest::from_canonical_frame(encoded)
        .ok_or_else(|| rejected_request_encoding(encoded))?;
    validate_request(&request)?;
    Ok(request)
}

fn rejected_request_encoding(encoded: &[u8]) -> ZkPersonaCredentialEvidenceAuthError {
    // The generated parser distinguishes noncanonical encodings from canonical
    // frames with unsupported enums or missing or wrong-width digest fields.
    match decode_canonical::<pb::ZkPersonaCredentialEvidenceVerifierRequestV1>(
        encoded,
        REQUEST_WIRE_LIMIT,
    ) {
        Ok(_) => error(ZkPersonaCredentialEvidenceAuthReason::InvalidField),
        Err(error) => error,
    }
}

fn encode_wire(
    wire: &impl Message,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, ZkPersonaCredentialEvidenceAuthError> {
    let encoded = Zeroizing::new(
        wire.try_encode_to_vec()
            .map_err(|_| error(ZkPersonaCredentialEvidenceAuthReason::InvalidEncoding))?,
    );
    if encoded.len() > limit {
        return Err(error(
            ZkPersonaCredentialEvidenceAuthReason::InvalidEncoding,
        ));
    }
    Ok(encoded)
}

fn decode_canonical<Wire: Message>(
    encoded: &[u8],
    limit: usize,
) -> Result<Wire, ZkPersonaCredentialEvidenceAuthError> {
    crate::canonical::decode_generated(encoded, limit, RECURSION_LIMIT)
        .map_err(|_| error(ZkPersonaCredentialEvidenceAuthReason::InvalidEncoding))
}

fn signing_digest(
    domain: &[u8; SIGNING_DOMAIN_BYTES],
    encoded: &[u8],
) -> Result<Digest32, ZkPersonaCredentialEvidenceAuthError> {
    // The codecs bound both payloads before hashing. A stack buffer keeps the
    // domain and payload together without a second heap copy of the request.
    let mut buffer = Zeroizing::new([0; SIGNING_PREIMAGE_CAPACITY]);
    Ok(Digest32::sha256(signing_preimage(
        domain,
        encoded,
        &mut buffer,
    )?))
}

fn signing_preimage<'a>(
    domain: &[u8; SIGNING_DOMAIN_BYTES],
    encoded: &[u8],
    buffer: &'a mut [u8; SIGNING_PREIMAGE_CAPACITY],
) -> Result<&'a [u8], ZkPersonaCredentialEvidenceAuthError> {
    let length = domain
        .len()
        .checked_add(encoded.len())
        .ok_or_else(|| error(ZkPersonaCredentialEvidenceAuthReason::InvalidEncoding))?;
    let transcript = buffer
        .get_mut(..length)
        .ok_or_else(|| error(ZkPersonaCredentialEvidenceAuthReason::InvalidEncoding))?;
    let (prefix, payload) = transcript.split_at_mut(SIGNING_DOMAIN_BYTES);
    prefix.copy_from_slice(domain);
    payload.copy_from_slice(encoded);
    Ok(transcript)
}

fn validate_request(
    request: &ZkPersonaCredentialEvidenceVerifierRequest,
) -> Result<(), ZkPersonaCredentialEvidenceAuthError> {
    if request.issued_at_unix >= request.expires_at_unix {
        return Err(error(
            ZkPersonaCredentialEvidenceAuthReason::InvalidInterval,
        ));
    }
    for digest in [
        &request.nonce,
        &request.audience_sha256,
        &request.transaction_data_sha256,
        &request.requested_claims_sha256,
        &request.verifier_policy_sha256,
        &request.transport_context_sha256,
    ] {
        validate_nonzero(digest)?;
    }
    match (request.protocol, request.response_mode) {
        (
            ZkPersonaCredentialEvidenceRequestProtocol::ReallyMeDirect,
            ZkPersonaCredentialEvidenceResponseMode::Direct,
        )
        | (
            ZkPersonaCredentialEvidenceRequestProtocol::OpenId4Vp,
            ZkPersonaCredentialEvidenceResponseMode::DirectPost,
        )
        | (
            ZkPersonaCredentialEvidenceRequestProtocol::OpenId4Vp,
            ZkPersonaCredentialEvidenceResponseMode::DirectPostJwt,
        )
        | (
            ZkPersonaCredentialEvidenceRequestProtocol::OpenId4Vp,
            ZkPersonaCredentialEvidenceResponseMode::Fragment,
        )
        | (
            ZkPersonaCredentialEvidenceRequestProtocol::OpenId4Vp,
            ZkPersonaCredentialEvidenceResponseMode::FormPost,
        )
        | (
            ZkPersonaCredentialEvidenceRequestProtocol::OpenId4Vp,
            ZkPersonaCredentialEvidenceResponseMode::DcApi,
        )
        | (
            ZkPersonaCredentialEvidenceRequestProtocol::OpenId4Vp,
            ZkPersonaCredentialEvidenceResponseMode::DcApiJwt,
        ) => Ok(()),
        _ => Err(error(ZkPersonaCredentialEvidenceAuthReason::InvalidField)),
    }
}

fn validate_nonzero(
    bytes: &[u8; DIGEST_BYTES],
) -> Result<(), ZkPersonaCredentialEvidenceAuthError> {
    if bytes.iter().all(|byte| *byte == 0) {
        return Err(error(ZkPersonaCredentialEvidenceAuthReason::InvalidField));
    }
    Ok(())
}

mod holder_authentication;
mod request_frame;
mod wire;

#[cfg(kani)]
#[allow(
    unused_imports,
    reason = "Kani resolves the diagnostic stub by this path"
)]
use holder_authentication::rejected_holder_encoding;
#[cfg(any(feature = "native", feature = "wasm"))]
pub(crate) use holder_authentication::AdmittedHolderAuthentication;
pub use holder_authentication::{
    decode_persona_credential_evidence_presentation_auth,
    ZkPersonaCredentialEvidencePresentationAuth,
};
#[cfg(all(kani, any(feature = "native", feature = "wasm")))]
#[allow(
    unused_imports,
    reason = "Kani resolves the signature stubs by these paths"
)]
use holder_authentication::{holder_signature_der, verify_holder_prehash};

#[cfg(test)]
#[path = "persona_credential_evidence_auth/tests.rs"]
mod tests;
