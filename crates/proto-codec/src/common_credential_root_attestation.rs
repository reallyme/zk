// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Canonical private root-assurance attestation record.

use buffa::{Message, MessageField};
use reallyme_zk_api::{common_root::ZkRootAssuranceAttestation, keys::ZkAttestationPublicKey};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::canonical;

const FORMAT_VERSION: u32 = 1;
const RECURSION_LIMIT: u32 = 8;
const FIELD_BYTES: usize = 32;
const SIGNATURE_BYTES: usize = 64;
/// Maximum canonical root-assurance attestation wire size.
pub const MAX_ROOT_ASSURANCE_ATTESTATION_BYTES: usize = 256;

/// Stable failure category for a private root-assurance record.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum ZkRootAssuranceCodecReason {
    /// The record is too large, malformed, or not canonical protobuf.
    #[error("invalid root assurance encoding")]
    InvalidEncoding,
}

/// Typed codec error without the commitment, signer, or signature.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("root assurance codec rejected: {reason}")]
pub struct ZkRootAssuranceCodecError {
    reason: ZkRootAssuranceCodecReason,
}

impl ZkRootAssuranceCodecError {
    /// Return the stable, non-sensitive failure reason.
    #[must_use]
    pub const fn reason(self) -> ZkRootAssuranceCodecReason {
        self.reason
    }
}

/// Encode a shape-validated record for authenticated encrypted wallet storage.
pub fn encode_root_assurance_attestation(
    attestation: &ZkRootAssuranceAttestation,
) -> Result<Zeroizing<Vec<u8>>, ZkRootAssuranceCodecError> {
    let mut wire = pb::ZkRootAssuranceAttestation::default();
    wire.format_version = FORMAT_VERSION;
    wire.root_commitment = attestation.root_commitment().to_vec();
    wire.assurance_policy_id = attestation.assurance_policy_id().to_vec();
    wire.issued_unix = attestation.issued_unix();
    wire.expires_unix = attestation.expires_unix();
    wire.epoch = attestation.epoch();
    wire.signer = MessageField::some(pb::ZkP256PublicKey {
        x: attestation.signer().x.to_vec(),
        y: attestation.signer().y.to_vec(),
        ..Default::default()
    });
    wire.signature = attestation.signature().to_vec();
    let encoded = Zeroizing::new(wire.encode_to_vec());
    if encoded.len() > MAX_ROOT_ASSURANCE_ATTESTATION_BYTES {
        return Err(invalid());
    }
    Ok(encoded)
}

/// Decode canonical bytes; the wallet must then verify root, signer, and policy.
pub fn decode_root_assurance_attestation(
    bytes: &[u8],
) -> Result<ZkRootAssuranceAttestation, ZkRootAssuranceCodecError> {
    if bytes.is_empty() {
        return Err(invalid());
    }
    // The generated owner erases private fields on drop. Compare its encoding
    // in place and keep the same owner through conversion to the wallet record.
    let wire = canonical::decode_generated_bounded::<pb::ZkRootAssuranceAttestation>(
        bytes,
        MAX_ROOT_ASSURANCE_ATTESTATION_BYTES,
        RECURSION_LIMIT,
    )
    .map_err(|_| invalid())?;
    AttestationParts::read(&wire)?.into_attestation()
}

struct AttestationParts {
    root_commitment: Zeroizing<[u8; FIELD_BYTES]>,
    assurance_policy_id: Zeroizing<[u8; FIELD_BYTES]>,
    issued_unix: u64,
    expires_unix: u64,
    epoch: u32,
    signer: ZkAttestationPublicKey,
    signature: Zeroizing<[u8; SIGNATURE_BYTES]>,
}

impl AttestationParts {
    fn read(wire: &pb::ZkRootAssuranceAttestation) -> Result<Self, ZkRootAssuranceCodecError> {
        if wire.format_version != FORMAT_VERSION {
            return Err(invalid());
        }
        let signer = wire.signer.as_option().ok_or_else(invalid)?;
        Ok(Self {
            signer: ZkAttestationPublicKey {
                x: fixed(&signer.x)?,
                y: fixed(&signer.y)?,
            },
            root_commitment: Zeroizing::new(fixed(&wire.root_commitment)?),
            assurance_policy_id: Zeroizing::new(fixed(&wire.assurance_policy_id)?),
            issued_unix: wire.issued_unix,
            expires_unix: wire.expires_unix,
            epoch: wire.epoch,
            signature: Zeroizing::new(fixed(&wire.signature)?),
        })
    }

    fn into_attestation(self) -> Result<ZkRootAssuranceAttestation, ZkRootAssuranceCodecError> {
        ZkRootAssuranceAttestation::try_from_signed_parts(
            *self.root_commitment,
            *self.assurance_policy_id,
            self.issued_unix,
            self.expires_unix,
            self.epoch,
            self.signer,
            *self.signature,
        )
        .map_err(|_| invalid())
    }
}

fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N], ZkRootAssuranceCodecError> {
    bytes.try_into().map_err(|_| invalid())
}

const fn invalid() -> ZkRootAssuranceCodecError {
    ZkRootAssuranceCodecError {
        reason: ZkRootAssuranceCodecReason::InvalidEncoding,
    }
}

#[cfg(test)]
#[path = "common_credential_root_attestation/tests.rs"]
mod tests;

#[cfg(kani)]
#[path = "common_credential_root_attestation/tests/proofs.rs"]
mod proofs;
