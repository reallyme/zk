// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    canonical,
    domain::{credential_hash_algorithm_from_proto, proof_suite_from_proto},
    persona_credential_evidence_auth::CanonicalPreparedRequest,
};
use buffa::EnumValue;
use reallyme_zk_api::proofs::ZkProofSuite;
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;
use subtle::ConstantTimeEq;

use super::{
    evidence_rejected, rejected, request_rejected,
    stages::Stages,
    transcript::{Fields, Package},
    ZkCredentialHashAlgorithm, ZkPersonaCredentialEvidenceMode,
    ZkPersonaCredentialEvidencePresentationError as Error,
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

pub(super) fn admit<'wire, 'request>(
    bytes: &'wire [u8],
    request: &'request ZkPersonaCredentialEvidenceVerifierRequest,
    policy: &Policy<'_>,
) -> Result<Admitted<'wire, 'request>, Error> {
    let mut wire = decode_canonical(
        bytes,
        request,
        policy.now_unix,
        |original| {
            canonical::parse::<Wire>(original, MAX_PREPARED_PRESENTATION_BYTES, RECURSION_LIMIT)
                .map_err(|_| rejected(Reason::InvalidEncoding))
        },
        canonical::matches_generated,
    )?;
    let header = admit_header(
        wire.mode,
        wire.credential_hash_algorithm,
        wire.proof_suite,
        policy.mode,
        policy.credential_hash_algorithm,
    )?;
    let fields = Fields::locate(bytes)?;
    let request = bind_exact_request(request, fields.request)?;
    let packages = fields.pair(Stages {
        issuer_envelope: wire.issuer_envelope.take(),
        claim_root: wire.claim_root.take(),
        signed_validity: wire.signed_validity.take(),
        selected_claim: wire.selected_claim.take(),
        current_state: wire.current_state.take(),
    })?;
    Ok(Admitted {
        packages,
        header,
        request,
        auth: fields.auth,
        holder_signature: fields.signature.unwrap_or_default(),
    })
}

pub(super) struct Admitted<'wire, 'request> {
    pub(super) packages: Stages<Option<Package<'wire>>>,
    pub(super) header: Header,
    pub(super) request: CanonicalPreparedRequest<'request>,
    pub(super) auth: Option<&'wire [u8]>,
    pub(super) holder_signature: &'wire [u8],
}

// Use the decoded owner for both the canonicality check and subsequent field
// admission, so acceptance cannot refer to a separately decoded presentation.
fn decode_canonical<W>(
    bytes: &[u8],
    request: &ZkPersonaCredentialEvidenceVerifierRequest,
    now_unix: u64,
    decode: impl FnOnce(&[u8]) -> Result<W, Error>,
    matches: impl FnOnce(&W, &[u8]) -> bool,
) -> Result<W, Error> {
    request.validate_at(now_unix).map_err(request_rejected)?;
    require_bounded_size(bytes.len())?;
    let wire = decode(bytes)?;
    if !matches(&wire, bytes) {
        return Err(rejected(Reason::InvalidEncoding));
    }
    Ok(wire)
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
