// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Format-specific plaintext for a wallet-encrypted ZK credential record.
//!
//! The codec authenticates private openings against caller-supplied issuer
//! evidence, but encryption, key custody, and receipt verification belong to
//! the Wallet. Neither this message nor its encoded bytes may be stored bare.

use buffa::{Message, MessageField};
use reallyme_zk_api::{
    circuits::ZkCredentialHashAlgorithm,
    common_root::{
        ZkCommonCredentialRootClaimsCommitment, ZkCommonCredentialRootPrivateLineageMaterial,
        ZkCommonCredentialRootSubjectPublicKey, MAX_COMMON_CREDENTIAL_ROOT_RELATIONSHIP_DID_BYTES,
    },
    keys::ZkIssuerPublicKey,
};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;
use thiserror::Error;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{
    canonical,
    common_credential_root_private_claims::{
        decode_prepared_claims_for_lane, encode_prepared_claims,
    },
};

/// Current wallet-encrypted ZK credential record format.
pub const ZK_WALLET_STORED_CREDENTIAL_FORMAT_VERSION: u32 = 2;
/// Maximum relationship identifier admitted by the versioned encrypted record.
pub const MAX_ZK_RELATIONSHIP_DID_BYTES: usize = MAX_COMMON_CREDENTIAL_ROOT_RELATIONSHIP_DID_BYTES;
const MAX_CREDENTIAL_ENVELOPE_PROTO_BYTES: usize = 1024 * 1024;
const MAX_PREPARED_CLAIMS_PROTO_BYTES: usize = 32 * 1024;
const MAX_STORED_CREDENTIAL_BYTES: usize = MAX_CREDENTIAL_ENVELOPE_PROTO_BYTES
    + MAX_PREPARED_CLAIMS_PROTO_BYTES
    + MAX_COMMON_CREDENTIAL_ROOT_RELATIONSHIP_DID_BYTES
    + 1024;
const PROTO_RECURSION_LIMIT: u32 = 16;
const LINEAGE_FIELD_BYTES: usize = 32;

/// Stable, non-sensitive reason for rejecting wallet-private record bytes.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum ZkWalletStoredCredentialReason {
    /// The protected payload is malformed, oversized, or has an unsupported version.
    #[error("invalid protected credential payload")]
    InvalidEncoding,
    /// Private openings do not match this issuer-authenticated credential.
    #[error("private claim binding mismatch")]
    PrivateClaimMismatch,
    /// The encrypted lineage input does not reconstruct the signed claim tree.
    #[error("private lineage binding mismatch")]
    PrivateLineageMismatch,
}

/// Error returned by the wallet-private credential codec.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("protected ZK credential conversion failed: {reason}")]
pub struct ZkWalletStoredCredentialError {
    reason: ZkWalletStoredCredentialReason,
}

impl ZkWalletStoredCredentialError {
    /// Return the stable failure reason without logging protected data.
    #[must_use]
    pub const fn reason(self) -> ZkWalletStoredCredentialReason {
        self.reason
    }
}

/// Validated private openings and the original OpenID4VCI envelope protobuf.
///
/// The caller must validate the returned envelope as an issuer receipt before
/// using its claims. Its bytes remain owned and zeroize when dropped.
pub struct ZkWalletStoredCredential {
    credential_envelope_pb: Zeroizing<Vec<u8>>,
    prepared_claims: ZkCommonCredentialRootClaimsCommitment,
    private_lineage: ZkCommonCredentialRootPrivateLineageMaterial,
}

impl ZeroizeOnDrop for ZkWalletStoredCredential {}

impl ZkWalletStoredCredential {
    /// Borrow the original credential-envelope protobuf for issuer validation.
    #[must_use]
    pub fn credential_envelope_pb(&self) -> &[u8] {
        &self.credential_envelope_pb
    }

    /// Borrow openings that have already matched the authenticated root.
    #[must_use]
    pub const fn prepared_claims(&self) -> &ZkCommonCredentialRootClaimsCommitment {
        &self.prepared_claims
    }

    /// Borrow lineage inputs only while constructing a validated private witness.
    #[must_use]
    pub const fn private_lineage(&self) -> &ZkCommonCredentialRootPrivateLineageMaterial {
        &self.private_lineage
    }

    /// Transfer validated openings to the witness owner after receipt checks.
    #[must_use]
    pub fn into_prepared_claims(self) -> ZkCommonCredentialRootClaimsCommitment {
        self.prepared_claims
    }
}

/// Encode only after the received issuer credential and status are validated.
///
/// `issuer_root` and `issuance_binding` must come from that receipt. The
/// returned bytes are plaintext for the wallet's authenticated encryption.
pub fn encode_wallet_stored_credential(
    credential_envelope_pb: &[u8],
    prepared_claims: &ZkCommonCredentialRootClaimsCommitment,
    private_lineage: &ZkCommonCredentialRootPrivateLineageMaterial,
    issuer_key: ZkIssuerPublicKey,
    subject_key: ZkCommonCredentialRootSubjectPublicKey,
    issuer_root: [u8; 32],
    issuance_binding: [u8; 32],
) -> Result<Zeroizing<Vec<u8>>, ZkWalletStoredCredentialError> {
    if credential_envelope_pb.is_empty()
        || credential_envelope_pb.len() > MAX_CREDENTIAL_ENVELOPE_PROTO_BYTES
        || prepared_claims.root() != issuer_root
    {
        return Err(invalid(
            ZkWalletStoredCredentialReason::PrivateClaimMismatch,
        ));
    }
    private_lineage
        .validate_against(issuer_key, subject_key, prepared_claims)
        .map_err(|_| invalid(ZkWalletStoredCredentialReason::PrivateLineageMismatch))?;
    let encoded_claims = encode_prepared_claims(prepared_claims, issuance_binding)
        .map_err(|_| invalid(ZkWalletStoredCredentialReason::PrivateClaimMismatch))?;
    let mut message = pb::ZkWalletStoredCredential::default();
    message.format_version = ZK_WALLET_STORED_CREDENTIAL_FORMAT_VERSION;
    message.credential_pb = credential_envelope_pb.to_vec();
    message.prepared_claims_pb = encoded_claims.to_vec();
    let mut lineage_wire = pb::ZkCommonCredentialRootPrivateLineageMaterial::default();
    lineage_wire.root = private_lineage.root().to_vec();
    lineage_wire.relationship_did = private_lineage.relationship_did().to_owned();
    lineage_wire.nonce = private_lineage.nonce().to_vec();
    message.private_lineage = MessageField::some(lineage_wire);
    let bytes = Zeroizing::new(message.encode_to_vec());
    if bytes.len() > MAX_STORED_CREDENTIAL_BYTES {
        return Err(invalid(ZkWalletStoredCredentialReason::InvalidEncoding));
    }
    Ok(bytes)
}

/// Decode after authenticated decryption and issuer receipt validation.
///
/// `expected_credential_envelope_pb` is the exact canonical protobuf from
/// the validated issuer receipt. Comparing it here prevents the caller from
/// accidentally pairing another envelope with otherwise valid openings.
pub fn decode_wallet_stored_credential(
    plaintext: &[u8],
    expected_credential_envelope_pb: &[u8],
    issuer_key: ZkIssuerPublicKey,
    subject_key: ZkCommonCredentialRootSubjectPublicKey,
    issuer_root: [u8; 32],
    issuance_binding: [u8; 32],
) -> Result<ZkWalletStoredCredential, ZkWalletStoredCredentialError> {
    decode_wallet_stored_credential_for_lane(
        plaintext,
        expected_credential_envelope_pb,
        issuer_key,
        subject_key,
        ZkCredentialHashAlgorithm::Sha256,
        issuer_root,
        issuance_binding,
    )
}

/// Decode a wallet-private credential under its issuer-authenticated lane.
pub fn decode_wallet_stored_credential_for_lane(
    plaintext: &[u8],
    expected_credential_envelope_pb: &[u8],
    issuer_key: ZkIssuerPublicKey,
    subject_key: ZkCommonCredentialRootSubjectPublicKey,
    expected_credential_hash_algorithm: ZkCredentialHashAlgorithm,
    issuer_root: [u8; 32],
    issuance_binding: [u8; 32],
) -> Result<ZkWalletStoredCredential, ZkWalletStoredCredentialError> {
    if plaintext.is_empty() {
        return Err(invalid(ZkWalletStoredCredentialReason::InvalidEncoding));
    }
    // The generated record and its lineage child own erasure independently.
    // Compare the encoding in place before transferring their private fields.
    let mut message = canonical::decode_generated_bounded::<pb::ZkWalletStoredCredential>(
        plaintext,
        MAX_STORED_CREDENTIAL_BYTES,
        PROTO_RECURSION_LIMIT,
    )
    .map_err(|_| invalid(ZkWalletStoredCredentialReason::InvalidEncoding))?;
    require_issuer_envelope(
        message.format_version,
        &message.credential_pb,
        message.prepared_claims_pb.len(),
        expected_credential_envelope_pb,
    )?;
    let (prepared_claims, private_lineage) = restore_wallet_components(
        &message.prepared_claims_pb,
        message.private_lineage.as_option_mut(),
        |bytes| {
            decode_prepared_claims_for_lane(
                bytes,
                expected_credential_hash_algorithm,
                issuer_root,
                issuance_binding,
            )
            .map_err(|_| invalid(ZkWalletStoredCredentialReason::PrivateClaimMismatch))
        },
        |parts, claims| parts.validate(issuer_key, subject_key, claims),
    )?;
    Ok(ZkWalletStoredCredential {
        credential_envelope_pb: Zeroizing::new(core::mem::take(&mut message.credential_pb)),
        prepared_claims,
        private_lineage,
    })
}

fn restore_wallet_components<C, L>(
    prepared_claims_pb: &[u8],
    lineage: Option<&mut pb::ZkCommonCredentialRootPrivateLineageMaterial>,
    restore_claims: impl FnOnce(&[u8]) -> Result<C, ZkWalletStoredCredentialError>,
    validate_lineage: impl FnOnce(LineageParts, &C) -> Result<L, ZkWalletStoredCredentialError>,
) -> Result<(C, L), ZkWalletStoredCredentialError> {
    // Lineage must open the reserved leaf of the same verified claim tree.
    let claims = restore_claims(prepared_claims_pb)?;
    let lineage = validate_lineage(LineageParts::take_from(lineage)?, &claims)?;
    Ok((claims, lineage))
}

fn require_issuer_envelope(
    version: u32,
    stored: &[u8],
    prepared_len: usize,
    authenticated: &[u8],
) -> Result<(), ZkWalletStoredCredentialError> {
    require_payload_shape(version, stored.len(), prepared_len)?;
    if stored != authenticated {
        return Err(invalid(ZkWalletStoredCredentialReason::InvalidEncoding));
    }
    Ok(())
}

fn require_payload_shape(
    version: u32,
    credential_len: usize,
    prepared_len: usize,
) -> Result<(), ZkWalletStoredCredentialError> {
    if version != ZK_WALLET_STORED_CREDENTIAL_FORMAT_VERSION
        || !(1..=MAX_CREDENTIAL_ENVELOPE_PROTO_BYTES).contains(&credential_len)
        || !(1..=MAX_PREPARED_CLAIMS_PROTO_BYTES).contains(&prepared_len)
    {
        return Err(invalid(ZkWalletStoredCredentialReason::InvalidEncoding));
    }
    Ok(())
}

struct LineageParts {
    root: Zeroizing<[u8; LINEAGE_FIELD_BYTES]>,
    nonce: Zeroizing<[u8; LINEAGE_FIELD_BYTES]>,
    relationship_did: Zeroizing<String>,
}

impl LineageParts {
    fn take_from(
        lineage: Option<&mut pb::ZkCommonCredentialRootPrivateLineageMaterial>,
    ) -> Result<Self, ZkWalletStoredCredentialError> {
        let malformed = invalid(ZkWalletStoredCredentialReason::InvalidEncoding);
        let lineage = lineage.ok_or(malformed)?;
        if !(1..=MAX_ZK_RELATIONSHIP_DID_BYTES).contains(&lineage.relationship_did.len()) {
            return Err(malformed);
        }
        let root = Zeroizing::new(lineage.root.as_slice().try_into().map_err(|_| malformed)?);
        let nonce = Zeroizing::new(lineage.nonce.as_slice().try_into().map_err(|_| malformed)?);
        Ok(Self {
            root,
            nonce,
            relationship_did: Zeroizing::new(core::mem::take(&mut lineage.relationship_did)),
        })
    }

    fn validate(
        mut self,
        issuer_key: ZkIssuerPublicKey,
        subject_key: ZkCommonCredentialRootSubjectPublicKey,
        claims: &ZkCommonCredentialRootClaimsCommitment,
    ) -> Result<ZkCommonCredentialRootPrivateLineageMaterial, ZkWalletStoredCredentialError> {
        ZkCommonCredentialRootPrivateLineageMaterial::new(
            *self.root,
            core::mem::take(&mut *self.relationship_did),
            *self.nonce,
            issuer_key,
            subject_key,
            claims,
        )
        .map_err(|_| invalid(ZkWalletStoredCredentialReason::PrivateLineageMismatch))
    }
}

const fn invalid(reason: ZkWalletStoredCredentialReason) -> ZkWalletStoredCredentialError {
    ZkWalletStoredCredentialError { reason }
}

#[cfg(kani)]
#[path = "wallet_stored_credential/tests/proofs.rs"]
mod proofs;
