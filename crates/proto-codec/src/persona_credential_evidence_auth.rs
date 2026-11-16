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

/// Canonical holder authentication over validated prepared evidence, current
/// status evidence, and an independently verified request.
pub struct ZkPersonaCredentialEvidencePresentationAuth {
    /// The proof mode that authenticated the selected holder key.
    pub mode: ZkPersonaCredentialEvidenceMode,
    /// SHA-256 of the exact canonical prepared proof package verified by Bob.
    pub evidence_proof_set_sha256: [u8; DIGEST_BYTES],
    /// SHA-256 of the exact current-status evidence verified by Bob.
    pub current_state_sha256: [u8; DIGEST_BYTES],
    /// SHA-256 of the verified request transcript.
    pub verifier_request_sha256: [u8; DIGEST_BYTES],
}

impl Drop for ZkPersonaCredentialEvidencePresentationAuth {
    fn drop(&mut self) {
        self.evidence_proof_set_sha256.zeroize();
        self.current_state_sha256.zeroize();
        self.verifier_request_sha256.zeroize();
    }
}

impl ZkPersonaCredentialEvidencePresentationAuth {
    /// Bind the exact canonical prepared and current-state package bytes.
    /// Construction does not verify either proof. The verifier must validate
    /// both packages and trusted status before accepting this transcript.
    pub fn from_canonical_packages(
        mode: ZkPersonaCredentialEvidenceMode,
        evidence_proof_set: &[u8],
        current_state: &[u8],
        request: &ZkPersonaCredentialEvidenceVerifierRequest,
    ) -> Result<Self, ZkPersonaCredentialEvidenceAuthError> {
        Ok(Self::from_package_digests(
            mode,
            evidence_proof_set,
            current_state,
            request.digest()?,
        ))
    }

    #[cfg(any(feature = "native", feature = "wasm"))]
    pub(crate) fn from_verified_transcript(
        mode: ZkPersonaCredentialEvidenceMode,
        evidence_proof_set: &[u8],
        current_state: &[u8],
        request: &CanonicalPreparedRequest<'_>,
    ) -> Result<Self, ZkPersonaCredentialEvidenceAuthError> {
        Ok(Self::from_package_digests(
            mode,
            evidence_proof_set,
            current_state,
            request.digest()?,
        ))
    }

    fn from_package_digests(
        mode: ZkPersonaCredentialEvidenceMode,
        evidence_proof_set: &[u8],
        current_state: &[u8],
        request_digest: Digest32,
    ) -> Self {
        Self {
            mode,
            evidence_proof_set_sha256: *Digest32::sha256(evidence_proof_set).as_bytes(),
            current_state_sha256: *Digest32::sha256(current_state).as_bytes(),
            verifier_request_sha256: *request_digest.as_bytes(),
        }
    }

    /// Recompute all three bindings from what the verifier actually accepts.
    /// The caller must first verify each package's proof and status semantics.
    pub fn validate_verified_packages(
        &self,
        mode: ZkPersonaCredentialEvidenceMode,
        evidence_proof_set: &[u8],
        current_state: &[u8],
        request: &ZkPersonaCredentialEvidenceVerifierRequest,
    ) -> Result<(), ZkPersonaCredentialEvidenceAuthError> {
        self.require_same_transcript(&Self::from_canonical_packages(
            mode,
            evidence_proof_set,
            current_state,
            request,
        )?)
    }

    pub(crate) fn require_same_transcript(
        &self,
        expected: &Self,
    ) -> Result<(), ZkPersonaCredentialEvidenceAuthError> {
        let matches = self.mode == expected.mode
            && bool::from(
                self.evidence_proof_set_sha256
                    .ct_eq(&expected.evidence_proof_set_sha256),
            )
            && bool::from(
                self.current_state_sha256
                    .ct_eq(&expected.current_state_sha256),
            )
            && bool::from(
                self.verifier_request_sha256
                    .ct_eq(&expected.verifier_request_sha256),
            );
        if !matches {
            return Err(error(
                ZkPersonaCredentialEvidenceAuthReason::BindingMismatch,
            ));
        }
        Ok(())
    }

    /// Encode the single structure signed by either the public persona key or
    /// the private mode's reserved one-time key.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, ZkPersonaCredentialEvidenceAuthError> {
        self.validate()?;
        encode_wire(&self.to_wire(), AUTH_WIRE_LIMIT)
    }

    fn validate(&self) -> Result<(), ZkPersonaCredentialEvidenceAuthError> {
        validate_nonzero(&self.evidence_proof_set_sha256)?;
        validate_nonzero(&self.current_state_sha256)?;
        validate_nonzero(&self.verifier_request_sha256)
    }

    /// Digest to be signed and verified by the selected holder key.
    pub fn signing_digest(&self) -> Result<Digest32, ZkPersonaCredentialEvidenceAuthError> {
        let encoded = self.encode()?;
        signing_digest(AUTH_DOMAIN, &encoded)
    }

    /// Verify the live low-S P-256 signature under the key exposed by the
    /// prepared claim proof. The verifier must first check the proof and its
    /// joins; caller-supplied coordinates alone are not holder authority.
    #[cfg(any(feature = "native", feature = "wasm"))]
    pub fn verify_holder_signature(
        &self,
        holder_x: &[u8; DIGEST_BYTES],
        holder_y: &[u8; DIGEST_BYTES],
        signature_raw: &[u8; 64],
    ) -> Result<(), ZkPersonaCredentialEvidenceAuthError> {
        verify_holder_digest(holder_x, holder_y, signature_raw, || self.signing_digest())
    }
}

// Borrow the canonical bytes alongside the owner parsed from them. The
// verifier compares the typed bindings and hashes the original byte stream.
#[cfg(any(feature = "native", feature = "wasm"))]
pub(crate) struct AdmittedHolderAuthentication<'a> {
    decoded: ZkPersonaCredentialEvidencePresentationAuth,
    encoded: &'a [u8],
}

#[cfg(any(feature = "native", feature = "wasm"))]
impl<'a> AdmittedHolderAuthentication<'a> {
    pub(crate) fn decode(encoded: &'a [u8]) -> Result<Self, ZkPersonaCredentialEvidenceAuthError> {
        let decoded = decode_persona_credential_evidence_presentation_auth(encoded)?;
        Ok(Self { decoded, encoded })
    }

    pub(crate) fn decoded(&self) -> &ZkPersonaCredentialEvidencePresentationAuth {
        &self.decoded
    }

    pub(crate) fn verify_holder_signature(
        &self,
        holder_x: &[u8; DIGEST_BYTES],
        holder_y: &[u8; DIGEST_BYTES],
        signature_raw: &[u8; crypto_p256::P256_ECDSA_JOSE_SIGNATURE_LEN],
    ) -> Result<(), ZkPersonaCredentialEvidenceAuthError> {
        verify_holder_digest(holder_x, holder_y, signature_raw, || {
            signing_digest(AUTH_DOMAIN, self.encoded)
        })
    }

    #[cfg(kani)]
    pub(crate) fn modeled(decoded: ZkPersonaCredentialEvidencePresentationAuth) -> Self {
        Self {
            decoded,
            encoded: &[],
        }
    }
}

#[cfg(any(feature = "native", feature = "wasm"))]
fn verify_holder_digest(
    holder_x: &[u8; DIGEST_BYTES],
    holder_y: &[u8; DIGEST_BYTES],
    signature_raw: &[u8; crypto_p256::P256_ECDSA_JOSE_SIGNATURE_LEN],
    digest: impl FnOnce() -> Result<Digest32, ZkPersonaCredentialEvidenceAuthError>,
) -> Result<(), ZkPersonaCredentialEvidenceAuthError> {
    let mut public_key = [0_u8; 65];
    public_key[0] = 0x04;
    public_key[1..33].copy_from_slice(holder_x);
    public_key[33..65].copy_from_slice(holder_y);
    let der = holder_signature_der(signature_raw)?;
    // The crypto boundary requires an explicit prehashed value, preventing
    // this digest from being mistaken for message bytes and hashed twice.
    let p256_digest = crypto_p256::P256Sha256Digest::new(*digest()?.as_bytes());
    verify_holder_prehash(&der, &p256_digest, &public_key)
}

#[cfg(any(feature = "native", feature = "wasm"))]
fn holder_signature_der(
    signature: &[u8; crypto_p256::P256_ECDSA_JOSE_SIGNATURE_LEN],
) -> Result<Vec<u8>, ZkPersonaCredentialEvidenceAuthError> {
    crypto_p256::p256_ecdsa_jose_signature_to_der(signature)
        .map_err(|_| error(ZkPersonaCredentialEvidenceAuthReason::InvalidSignature))
}

#[cfg(any(feature = "native", feature = "wasm"))]
fn verify_holder_prehash(
    signature_der: &[u8],
    digest: &crypto_p256::P256Sha256Digest,
    public_key_sec1: &[u8],
) -> Result<(), ZkPersonaCredentialEvidenceAuthError> {
    crypto_p256::verify_p256_sha256_digest_low_s_der(signature_der, digest, public_key_sec1)
        .map_err(|_| error(ZkPersonaCredentialEvidenceAuthReason::InvalidSignature))
}

/// Decode only canonical authentication bytes with the supported mode set.
pub fn decode_persona_credential_evidence_presentation_auth(
    encoded: &[u8],
) -> Result<ZkPersonaCredentialEvidencePresentationAuth, ZkPersonaCredentialEvidenceAuthError> {
    let auth = ZkPersonaCredentialEvidencePresentationAuth::from_canonical_frame(encoded)
        .ok_or_else(|| rejected_holder_encoding(encoded))?;
    auth.validate()?;
    Ok(auth)
}

fn rejected_holder_encoding(encoded: &[u8]) -> ZkPersonaCredentialEvidenceAuthError {
    // Preserve the public distinction between bad protobuf and canonical
    // protobuf with invalid fields. The diagnostic path cannot admit bytes.
    match decode_canonical::<pb::ZkPersonaCredentialEvidencePresentationAuthV1>(
        encoded,
        AUTH_WIRE_LIMIT,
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

mod request_frame;
mod wire;

#[cfg(test)]
#[path = "persona_credential_evidence_auth/tests.rs"]
mod tests;
