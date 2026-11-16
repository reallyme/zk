// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_artifacts::Digest32;
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

#[cfg(any(feature = "native", feature = "wasm"))]
use super::CanonicalPreparedRequest;
use super::{
    decode_canonical, encode_wire, error, signing_digest, validate_nonzero,
    ZkPersonaCredentialEvidenceAuthError, ZkPersonaCredentialEvidenceAuthReason,
    ZkPersonaCredentialEvidenceMode, ZkPersonaCredentialEvidenceVerifierRequest, AUTH_DOMAIN,
    AUTH_WIRE_LIMIT, DIGEST_BYTES,
};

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

    pub(super) fn validate(&self) -> Result<(), ZkPersonaCredentialEvidenceAuthError> {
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
    pub(super) encoded: &'a [u8],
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
pub(super) fn holder_signature_der(
    signature: &[u8; crypto_p256::P256_ECDSA_JOSE_SIGNATURE_LEN],
) -> Result<Vec<u8>, ZkPersonaCredentialEvidenceAuthError> {
    crypto_p256::p256_ecdsa_jose_signature_to_der(signature)
        .map_err(|_| error(ZkPersonaCredentialEvidenceAuthReason::InvalidSignature))
}

#[cfg(any(feature = "native", feature = "wasm"))]
pub(super) fn verify_holder_prehash(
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

pub(super) fn rejected_holder_encoding(encoded: &[u8]) -> ZkPersonaCredentialEvidenceAuthError {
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
