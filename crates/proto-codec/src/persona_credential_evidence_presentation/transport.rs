// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{DecodeOptions, EnumValue, Message};
use reallyme_zk_api::proofs::ZkProofSuite;
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    domain::{credential_hash_algorithm_from_proto, proof_suite_from_proto},
    persona_credential_evidence_auth::CanonicalPreparedRequest,
};

use super::{
    evidence_rejected, rejected, request_rejected, ZkCredentialHashAlgorithm,
    ZkPersonaCredentialEvidenceMode, ZkPersonaCredentialEvidencePresentationError as Error,
    ZkPersonaCredentialEvidencePresentationPolicy as Policy,
    ZkPersonaCredentialEvidencePresentationReason as Reason,
    ZkPersonaCredentialEvidenceVerifierRequest, MAX_PREPARED_PRESENTATION_BYTES,
};

const RECURSION_LIMIT: u32 = 10;
type Wire = pb::ZkPersonaCredentialEvidencePresentation;

#[cfg(kani)]
mod proofs;

pub(super) struct Header {
    pub(super) mode: ZkPersonaCredentialEvidenceMode,
    pub(super) credential_hash_algorithm: ZkCredentialHashAlgorithm,
    pub(super) proof_suite: ZkProofSuite,
}

pub(super) fn admit<'a>(
    bytes: &[u8],
    request: &'a ZkPersonaCredentialEvidenceVerifierRequest,
    policy: &Policy<'_>,
) -> Result<(Wire, Header, CanonicalPreparedRequest<'a>), Error> {
    let mut wire = decode_canonical(bytes, request, policy.now_unix, decode, encode)?;
    let header = admit_header(
        wire.mode,
        wire.credential_hash_algorithm,
        wire.proof_suite,
        policy.mode,
        policy.credential_hash_algorithm,
    )?;
    let supplied_request = wire
        .verifier_request
        .take()
        .map(|wire| encode(&wire))
        .transpose()?;
    let admitted = bind_exact_request(
        request,
        supplied_request.as_ref().map(|bytes| bytes.as_slice()),
    )?;
    Ok((wire, header, admitted))
}

// Use the decoded owner for both the canonicality check and subsequent field
// admission, so acceptance cannot refer to a separately decoded presentation.
fn decode_canonical<W>(
    bytes: &[u8],
    request: &ZkPersonaCredentialEvidenceVerifierRequest,
    now_unix: u64,
    decode: impl FnOnce(&[u8]) -> Result<W, Error>,
    encode: impl FnOnce(&W) -> Result<Zeroizing<Vec<u8>>, Error>,
) -> Result<W, Error> {
    request.validate_at(now_unix).map_err(request_rejected)?;
    require_bounded_size(bytes.len())?;
    let wire = decode(bytes)?;
    if encode(&wire)?.as_slice() != bytes {
        return Err(rejected(Reason::InvalidEncoding));
    }
    Ok(wire)
}

fn encode(wire: &impl Message) -> Result<Zeroizing<Vec<u8>>, Error> {
    // The canonicality copy contains private-mode token proofs.
    wire.try_encode_to_vec()
        .map(Zeroizing::new)
        .map_err(|_| rejected(Reason::InvalidEncoding))
}

fn bind_exact_request<'a>(
    request: &'a ZkPersonaCredentialEvidenceVerifierRequest,
    supplied: Option<&[u8]>,
) -> Result<CanonicalPreparedRequest<'a>, Error> {
    let transcript = request.canonical_transcript().map_err(request_rejected)?;
    require_exact_request(transcript.as_bytes(), supplied)?;
    Ok(transcript)
}

fn require_bounded_size(length: usize) -> Result<(), Error> {
    if length > MAX_PREPARED_PRESENTATION_BYTES {
        return Err(rejected(Reason::InvalidEncoding));
    }
    Ok(())
}

fn decode(bytes: &[u8]) -> Result<Wire, Error> {
    DecodeOptions::new()
        .with_recursion_limit(RECURSION_LIMIT)
        .with_unknown_field_limit(0)
        .with_element_memory_limit(MAX_PREPARED_PRESENTATION_BYTES)
        .with_max_message_size(MAX_PREPARED_PRESENTATION_BYTES)
        .decode_from_slice::<Wire>(bytes)
        .map_err(|_| rejected(Reason::InvalidEncoding))
}

fn admit_header(
    mode: EnumValue<pb::ZkPersonaCredentialEvidenceMode>,
    lane: EnumValue<pb::ZkCredentialHashAlgorithm>,
    suite: EnumValue<pb::ZkProofSuite>,
    expected_mode: ZkPersonaCredentialEvidenceMode,
    expected_lane: ZkCredentialHashAlgorithm,
) -> Result<Header, Error> {
    let mode = match mode.as_known() {
        Some(pb::ZkPersonaCredentialEvidenceMode::ZK_PERSONA_CREDENTIAL_EVIDENCE_MODE_PUBLIC_PERSONA_V1) => {
            ZkPersonaCredentialEvidenceMode::PublicPersonaV1
        }
        Some(pb::ZkPersonaCredentialEvidenceMode::ZK_PERSONA_CREDENTIAL_EVIDENCE_MODE_PRIVATE_PERSONA_ONE_TIME_V1) => {
            ZkPersonaCredentialEvidenceMode::PrivatePersonaOneTimeV1
        }
        _ => return Err(rejected(Reason::InvalidEncoding)),
    };
    if mode != expected_mode {
        return Err(rejected(Reason::PolicyMismatch));
    }
    let credential_hash_algorithm =
        credential_hash_algorithm_from_proto(lane).map_err(evidence_rejected)?;
    if credential_hash_algorithm != expected_lane {
        return Err(rejected(Reason::PolicyMismatch));
    }
    let proof_suite = proof_suite_from_proto(suite).map_err(evidence_rejected)?;
    if proof_suite != ZkProofSuite::PRODUCTION {
        return Err(rejected(Reason::PolicyMismatch));
    }
    Ok(Header {
        mode,
        credential_hash_algorithm,
        proof_suite,
    })
}

fn require_exact_request(expected: &[u8], supplied: Option<&[u8]>) -> Result<(), Error> {
    let supplied = supplied.ok_or_else(|| rejected(Reason::InvalidEncoding))?;
    if !bool::from(supplied.ct_eq(expected)) {
        return Err(rejected(Reason::PolicyMismatch));
    }
    Ok(())
}
