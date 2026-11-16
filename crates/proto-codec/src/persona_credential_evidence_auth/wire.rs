// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact protobuf enum and fixed-digest conversion for prepared authentication.

use buffa::EnumValue;
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;

use super::{
    error, ZkPersonaCredentialEvidenceAuthError, ZkPersonaCredentialEvidenceAuthReason,
    ZkPersonaCredentialEvidenceMode, ZkPersonaCredentialEvidencePresentationAuth,
    ZkPersonaCredentialEvidenceRequestProtocol, ZkPersonaCredentialEvidenceResponseMode,
    ZkPersonaCredentialEvidenceVerifierRequest, DIGEST_BYTES,
};

const DIGEST_FIELD_HEADER_BYTES: usize = 2;
const HOLDER_MODE_FIELD_BYTES: usize = 2;
const HOLDER_MODE_TAG: u8 = 0x08;
const HOLDER_EVIDENCE_TAG: u8 = 0x12;
const HOLDER_STATUS_TAG: u8 = 0x1a;
const HOLDER_REQUEST_TAG: u8 = 0x22;
const HOLDER_FRAME_BYTES: usize =
    HOLDER_MODE_FIELD_BYTES + 3 * (DIGEST_FIELD_HEADER_BYTES + DIGEST_BYTES);

impl ZkPersonaCredentialEvidenceVerifierRequest {
    pub(super) fn to_wire(&self) -> pb::ZkPersonaCredentialEvidenceVerifierRequestV1 {
        let mut wire = pb::ZkPersonaCredentialEvidenceVerifierRequestV1::default();
        wire.protocol = EnumValue::from(protocol_to_proto(self.protocol));
        wire.response_mode = EnumValue::from(response_mode_to_proto(self.response_mode));
        wire.nonce = self.nonce.to_vec();
        wire.audience_sha256 = self.audience_sha256.to_vec();
        wire.transaction_data_sha256 = self.transaction_data_sha256.to_vec();
        wire.requested_claims_sha256 = self.requested_claims_sha256.to_vec();
        wire.verifier_policy_sha256 = self.verifier_policy_sha256.to_vec();
        wire.transport_context_sha256 = self.transport_context_sha256.to_vec();
        wire.issued_at_unix = self.issued_at_unix;
        wire.expires_at_unix = self.expires_at_unix;
        wire
    }

    #[cfg(any(kani, test))]
    pub(super) fn from_wire(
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
    pub(super) fn to_wire(&self) -> pb::ZkPersonaCredentialEvidencePresentationAuthV1 {
        let mut wire = pb::ZkPersonaCredentialEvidencePresentationAuthV1::default();
        wire.mode_id = EnumValue::from(profile_to_proto(self.mode));
        wire.evidence_proof_set_sha256 = self.evidence_proof_set_sha256.to_vec();
        wire.current_state_sha256 = self.current_state_sha256.to_vec();
        wire.verifier_request_sha256 = self.verifier_request_sha256.to_vec();
        wire
    }

    #[cfg(any(kani, test))]
    pub(super) fn from_wire(
        wire: &pb::ZkPersonaCredentialEvidencePresentationAuthV1,
    ) -> Result<Self, ZkPersonaCredentialEvidenceAuthError> {
        Ok(Self {
            mode: profile_from_proto(&wire.mode_id)?,
            evidence_proof_set_sha256: exact_digest(&wire.evidence_proof_set_sha256)?,
            current_state_sha256: exact_digest(&wire.current_state_sha256)?,
            verifier_request_sha256: exact_digest(&wire.verifier_request_sha256)?,
        })
    }

    pub(super) fn from_canonical_frame(encoded: &[u8]) -> Option<Self> {
        // The signed v1 representation has four fields in canonical order.
        // A supported mode and every length prefix occupy exactly one byte.
        let frame = <&[u8; HOLDER_FRAME_BYTES]>::try_from(encoded).ok()?;
        let ([HOLDER_MODE_TAG, mode], remaining) =
            frame.split_first_chunk::<HOLDER_MODE_FIELD_BYTES>()?
        else {
            return None;
        };
        let mode = profile_from_proto(&EnumValue::from(i32::from(*mode))).ok()?;
        let (evidence, remaining) = digest_field(remaining, HOLDER_EVIDENCE_TAG)?;
        let (status, remaining) = digest_field(remaining, HOLDER_STATUS_TAG)?;
        let (request, []) = digest_field(remaining, HOLDER_REQUEST_TAG)? else {
            return None;
        };
        Some(Self {
            mode,
            evidence_proof_set_sha256: *evidence,
            current_state_sha256: *status,
            verifier_request_sha256: *request,
        })
    }
}

pub(super) const DIGEST_FIELD_BYTES: usize = DIGEST_FIELD_HEADER_BYTES + DIGEST_BYTES;

pub(super) fn digest_field(bytes: &[u8], expected_tag: u8) -> Option<(&[u8; DIGEST_BYTES], &[u8])> {
    let ([tag, length], remaining) = bytes.split_first_chunk::<DIGEST_FIELD_HEADER_BYTES>()?;
    if *tag != expected_tag || usize::from(*length) != DIGEST_BYTES {
        return None;
    }
    remaining.split_first_chunk::<DIGEST_BYTES>()
}

#[cfg(any(kani, test))]
fn exact_digest(bytes: &[u8]) -> Result<[u8; DIGEST_BYTES], ZkPersonaCredentialEvidenceAuthError> {
    <[u8; DIGEST_BYTES]>::try_from(bytes)
        .map_err(|_| error(ZkPersonaCredentialEvidenceAuthReason::InvalidField))
}

fn profile_to_proto(mode: ZkPersonaCredentialEvidenceMode) -> pb::ZkPersonaCredentialEvidenceMode {
    match mode {
        ZkPersonaCredentialEvidenceMode::PublicPersonaV1 => {
            pb::ZkPersonaCredentialEvidenceMode::ZK_PERSONA_CREDENTIAL_EVIDENCE_MODE_PUBLIC_PERSONA_V1
        }
        ZkPersonaCredentialEvidenceMode::PrivatePersonaOneTimeV1 => {
            pb::ZkPersonaCredentialEvidenceMode::ZK_PERSONA_CREDENTIAL_EVIDENCE_MODE_PRIVATE_PERSONA_ONE_TIME_V1
        }
    }
}

fn profile_from_proto(
    value: &EnumValue<pb::ZkPersonaCredentialEvidenceMode>,
) -> Result<ZkPersonaCredentialEvidenceMode, ZkPersonaCredentialEvidenceAuthError> {
    match value.as_known() {
        Some(pb::ZkPersonaCredentialEvidenceMode::ZK_PERSONA_CREDENTIAL_EVIDENCE_MODE_PUBLIC_PERSONA_V1) => {
            Ok(ZkPersonaCredentialEvidenceMode::PublicPersonaV1)
        }
        Some(pb::ZkPersonaCredentialEvidenceMode::ZK_PERSONA_CREDENTIAL_EVIDENCE_MODE_PRIVATE_PERSONA_ONE_TIME_V1) => {
            Ok(ZkPersonaCredentialEvidenceMode::PrivatePersonaOneTimeV1)
        }
        _ => Err(error(ZkPersonaCredentialEvidenceAuthReason::InvalidField)),
    }
}

fn protocol_to_proto(
    protocol: ZkPersonaCredentialEvidenceRequestProtocol,
) -> pb::ZkPersonaCredentialEvidenceRequestProtocol {
    match protocol {
        ZkPersonaCredentialEvidenceRequestProtocol::ReallyMeDirect => {
            pb::ZkPersonaCredentialEvidenceRequestProtocol::ZK_PERSONA_CREDENTIAL_EVIDENCE_REQUEST_PROTOCOL_REALLYME_DIRECT_V1
        }
        ZkPersonaCredentialEvidenceRequestProtocol::OpenId4Vp => {
            pb::ZkPersonaCredentialEvidenceRequestProtocol::ZK_PERSONA_CREDENTIAL_EVIDENCE_REQUEST_PROTOCOL_OPENID4VP_V1
        }
    }
}

pub(super) fn protocol_from_proto(
    value: &EnumValue<pb::ZkPersonaCredentialEvidenceRequestProtocol>,
) -> Result<ZkPersonaCredentialEvidenceRequestProtocol, ZkPersonaCredentialEvidenceAuthError> {
    match value.as_known() {
        Some(pb::ZkPersonaCredentialEvidenceRequestProtocol::ZK_PERSONA_CREDENTIAL_EVIDENCE_REQUEST_PROTOCOL_REALLYME_DIRECT_V1) => {
            Ok(ZkPersonaCredentialEvidenceRequestProtocol::ReallyMeDirect)
        }
        Some(pb::ZkPersonaCredentialEvidenceRequestProtocol::ZK_PERSONA_CREDENTIAL_EVIDENCE_REQUEST_PROTOCOL_OPENID4VP_V1) => {
            Ok(ZkPersonaCredentialEvidenceRequestProtocol::OpenId4Vp)
        }
        _ => Err(error(ZkPersonaCredentialEvidenceAuthReason::InvalidField)),
    }
}

fn response_mode_to_proto(
    mode: ZkPersonaCredentialEvidenceResponseMode,
) -> pb::ZkPersonaCredentialEvidenceResponseMode {
    match mode {
        ZkPersonaCredentialEvidenceResponseMode::Direct => {
            pb::ZkPersonaCredentialEvidenceResponseMode::ZK_PERSONA_CREDENTIAL_EVIDENCE_RESPONSE_MODE_DIRECT
        }
        ZkPersonaCredentialEvidenceResponseMode::DirectPost => {
            pb::ZkPersonaCredentialEvidenceResponseMode::ZK_PERSONA_CREDENTIAL_EVIDENCE_RESPONSE_MODE_DIRECT_POST
        }
        ZkPersonaCredentialEvidenceResponseMode::DirectPostJwt => {
            pb::ZkPersonaCredentialEvidenceResponseMode::ZK_PERSONA_CREDENTIAL_EVIDENCE_RESPONSE_MODE_DIRECT_POST_JWT
        }
        ZkPersonaCredentialEvidenceResponseMode::Fragment => {
            pb::ZkPersonaCredentialEvidenceResponseMode::ZK_PERSONA_CREDENTIAL_EVIDENCE_RESPONSE_MODE_FRAGMENT
        }
        ZkPersonaCredentialEvidenceResponseMode::FormPost => {
            pb::ZkPersonaCredentialEvidenceResponseMode::ZK_PERSONA_CREDENTIAL_EVIDENCE_RESPONSE_MODE_FORM_POST
        }
        ZkPersonaCredentialEvidenceResponseMode::DcApi => pb::ZkPersonaCredentialEvidenceResponseMode::ZK_PERSONA_CREDENTIAL_EVIDENCE_RESPONSE_MODE_DC_API,
        ZkPersonaCredentialEvidenceResponseMode::DcApiJwt => {
            pb::ZkPersonaCredentialEvidenceResponseMode::ZK_PERSONA_CREDENTIAL_EVIDENCE_RESPONSE_MODE_DC_API_JWT
        }
    }
}

pub(super) fn response_mode_from_proto(
    value: &EnumValue<pb::ZkPersonaCredentialEvidenceResponseMode>,
) -> Result<ZkPersonaCredentialEvidenceResponseMode, ZkPersonaCredentialEvidenceAuthError> {
    match value.as_known() {
        Some(pb::ZkPersonaCredentialEvidenceResponseMode::ZK_PERSONA_CREDENTIAL_EVIDENCE_RESPONSE_MODE_DIRECT) => {
            Ok(ZkPersonaCredentialEvidenceResponseMode::Direct)
        }
        Some(pb::ZkPersonaCredentialEvidenceResponseMode::ZK_PERSONA_CREDENTIAL_EVIDENCE_RESPONSE_MODE_DIRECT_POST) => {
            Ok(ZkPersonaCredentialEvidenceResponseMode::DirectPost)
        }
        Some(pb::ZkPersonaCredentialEvidenceResponseMode::ZK_PERSONA_CREDENTIAL_EVIDENCE_RESPONSE_MODE_DIRECT_POST_JWT) => {
            Ok(ZkPersonaCredentialEvidenceResponseMode::DirectPostJwt)
        }
        Some(pb::ZkPersonaCredentialEvidenceResponseMode::ZK_PERSONA_CREDENTIAL_EVIDENCE_RESPONSE_MODE_FRAGMENT) => {
            Ok(ZkPersonaCredentialEvidenceResponseMode::Fragment)
        }
        Some(pb::ZkPersonaCredentialEvidenceResponseMode::ZK_PERSONA_CREDENTIAL_EVIDENCE_RESPONSE_MODE_FORM_POST) => {
            Ok(ZkPersonaCredentialEvidenceResponseMode::FormPost)
        }
        Some(pb::ZkPersonaCredentialEvidenceResponseMode::ZK_PERSONA_CREDENTIAL_EVIDENCE_RESPONSE_MODE_DC_API) => {
            Ok(ZkPersonaCredentialEvidenceResponseMode::DcApi)
        }
        Some(pb::ZkPersonaCredentialEvidenceResponseMode::ZK_PERSONA_CREDENTIAL_EVIDENCE_RESPONSE_MODE_DC_API_JWT) => {
            Ok(ZkPersonaCredentialEvidenceResponseMode::DcApiJwt)
        }
        _ => Err(error(ZkPersonaCredentialEvidenceAuthReason::InvalidField)),
    }
}

#[cfg(kani)]
mod conversion_proofs {
    use super::{
        exact_digest, profile_from_proto, protocol_from_proto, response_mode_from_proto, EnumValue,
        ZkPersonaCredentialEvidenceAuthReason as Reason, ZkPersonaCredentialEvidenceMode as Mode,
        ZkPersonaCredentialEvidenceRequestProtocol as Protocol,
        ZkPersonaCredentialEvidenceResponseMode as Response,
    };

    #[kani::proof]
    #[kani::unwind(35)]
    fn fixed_digest_conversion_accepts_only_exact_width() {
        let bytes: [u8; 256] = kani::any();
        let length = usize::from(kani::any::<u16>());
        kani::assume(length <= bytes.len());
        let digest = exact_digest(&bytes[..length]);
        if length == 32 {
            let position = usize::from(kani::any::<u8>());
            kani::assume(position < 32);
            assert_eq!(
                digest.expect("exact-width digest converts")[position],
                bytes[position]
            );
        } else {
            assert_eq!(
                digest.expect_err("every other width fails").reason(),
                Reason::InvalidField
            );
        }
        kani::cover!(length == 32);
        kani::cover!(length == 256);
    }

    #[kani::proof]
    fn typed_enums_admit_exactly_the_defined_i32_values() {
        let raw: i32 = kani::any();
        let mode = profile_from_proto(&EnumValue::from(raw)).map_err(|err| err.reason());
        let protocol = protocol_from_proto(&EnumValue::from(raw)).map_err(|err| err.reason());
        let response = response_mode_from_proto(&EnumValue::from(raw)).map_err(|err| err.reason());
        assert_eq!(
            mode,
            match raw {
                1 => Ok(Mode::PublicPersonaV1),
                2 => Ok(Mode::PrivatePersonaOneTimeV1),
                _ => Err(Reason::InvalidField),
            }
        );
        assert_eq!(
            protocol,
            match raw {
                1 => Ok(Protocol::ReallyMeDirect),
                2 => Ok(Protocol::OpenId4Vp),
                _ => Err(Reason::InvalidField),
            }
        );
        assert_eq!(
            response,
            match raw {
                1 => Ok(Response::Direct),
                2 => Ok(Response::DirectPost),
                3 => Ok(Response::DirectPostJwt),
                4 => Ok(Response::Fragment),
                5 => Ok(Response::FormPost),
                6 => Ok(Response::DcApi),
                7 => Ok(Response::DcApiJwt),
                _ => Err(Reason::InvalidField),
            }
        );
        kani::cover!(raw == -1 && mode.is_err());
        kani::cover!(raw == i32::MAX && protocol.is_err());
        kani::cover!(raw == 7 && response.is_ok());
    }
}
