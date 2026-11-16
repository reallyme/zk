// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::encoding::{decode_varint, Tag, WireType};
use reallyme_zk_api::errors::{ZkError, ZkErrorReason};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;
use zeroize::Zeroizing;

use super::{
    rejected, stages::Stages, ZkPersonaCredentialEvidencePresentationError as Error,
    ZkPersonaCredentialEvidencePresentationReason as Reason,
};

const FIRST_STAGE_FIELD: u32 = 4;
const STATUS_FIELD: u32 = 8;
const REQUEST_FIELD: u32 = 9;
const AUTH_FIELD: u32 = 10;
const SIGNATURE_FIELD: u32 = 11;
const STAGE_COUNT: usize = 5;
const CREDENTIAL_TAGS: [[u8; 1]; 4] = [[0x0a], [0x12], [0x1a], [0x22]];

pub(super) struct Fields<'a> {
    proofs: [Option<Frame<'a>>; STAGE_COUNT],
    pub(super) request: Option<&'a [u8]>,
    pub(super) auth: Option<&'a [u8]>,
    pub(super) signature: Option<&'a [u8]>,
}

#[derive(Clone, Copy)]
struct Frame<'a> {
    length_and_payload: &'a [u8],
    payload: &'a [u8],
}

pub(super) struct Package<'a, W = pb::ZkPersonaCredentialEvidenceStageProof> {
    pub(super) wire: W,
    frame: Frame<'a>,
}

impl<'a, W> Package<'a, W> {
    pub(super) fn payload(&self) -> &'a [u8] {
        self.frame.payload
    }
}

impl<'a> Fields<'a> {
    /// Locate slices in the byte stream that already matched the generated
    /// encoding. The generated decoder remains the authority for field values.
    pub(super) fn locate(mut original: &'a [u8]) -> Result<Self, Error> {
        let mut fields = Self {
            proofs: [None; STAGE_COUNT],
            request: None,
            auth: None,
            signature: None,
        };
        let mut previous = 0;
        while !original.is_empty() {
            let tag = Tag::decode(&mut original).map_err(|_| invalid())?;
            let number = tag.field_number();
            if number <= previous {
                return Err(invalid());
            }
            previous = number;
            match (number, tag.wire_type()) {
                (1..=3, WireType::Varint) => {
                    decode_varint(&mut original).map_err(|_| invalid())?;
                }
                (FIRST_STAGE_FIELD..=STATUS_FIELD, WireType::LengthDelimited) => {
                    let slot = number.checked_sub(FIRST_STAGE_FIELD).ok_or_else(invalid)?;
                    let slot = usize::try_from(slot).map_err(|_| invalid())?;
                    *fields.proofs.get_mut(slot).ok_or_else(invalid)? =
                        Some(take_frame(&mut original)?);
                }
                (REQUEST_FIELD, WireType::LengthDelimited) => {
                    fields.request = Some(take_frame(&mut original)?.payload);
                }
                (AUTH_FIELD, WireType::LengthDelimited) => {
                    fields.auth = Some(take_frame(&mut original)?.payload);
                }
                (SIGNATURE_FIELD, WireType::LengthDelimited) => {
                    fields.signature = Some(take_frame(&mut original)?.payload);
                }
                _ => return Err(invalid()),
            }
        }
        Ok(fields)
    }

    pub(super) fn pair<W>(
        &self,
        wire: Stages<Option<W>>,
    ) -> Result<Stages<Option<Package<'a, W>>>, Error> {
        let [issuer, root, validity, claim, status] = self.proofs;
        Ok(Stages {
            issuer_envelope: pair(issuer, wire.issuer_envelope)?,
            claim_root: pair(root, wire.claim_root)?,
            signed_validity: pair(validity, wire.signed_validity)?,
            selected_claim: pair(claim, wire.selected_claim)?,
            current_state: pair(status, wire.current_state)?,
        })
    }
}

fn pair<W>(frame: Option<Frame<'_>>, wire: Option<W>) -> Result<Option<Package<'_, W>>, Error> {
    match (frame, wire) {
        (Some(frame), Some(wire)) => Ok(Some(Package { wire, frame })),
        (None, None) => Ok(None),
        _ => Err(invalid()),
    }
}

fn take_frame<'a>(input: &mut &'a [u8]) -> Result<Frame<'a>, Error> {
    let framed = *input;
    let mut payload_and_suffix = framed;
    let length = decode_varint(&mut payload_and_suffix).map_err(|_| invalid())?;
    let length = usize::try_from(length).map_err(|_| invalid())?;
    let (payload, remaining) = payload_and_suffix
        .split_at_checked(length)
        .ok_or_else(invalid)?;
    let frame_length = framed
        .len()
        .checked_sub(remaining.len())
        .ok_or_else(invalid)?;
    let length_and_payload = framed.get(..frame_length).ok_or_else(invalid)?;
    *input = remaining;
    Ok(Frame {
        length_and_payload,
        payload,
    })
}

/// Credential evidence is a distinct container with tags 1 through 4.
/// The outer tags change, while each original length prefix and envelope
/// stay byte for byte the same. The fifth envelope has its own digest.
pub(super) fn credential_bytes(
    issuer: &Package<'_>,
    root: &Package<'_>,
    validity: &Package<'_>,
    claim: &Package<'_>,
) -> Result<Zeroizing<Vec<u8>>, ZkError> {
    let segments = credential_segments([issuer.frame, root.frame, validity.frame, claim.frame]);
    let capacity = segments
        .iter()
        .try_fold(0_usize, |size, segment| size.checked_add(segment.len()))
        .ok_or(ZkError::new(ZkErrorReason::LengthOverflow))?;
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(capacity)
        .map_err(|_| ZkError::new(ZkErrorReason::ResourceExhausted))?;
    for segment in segments {
        bytes.extend_from_slice(segment);
    }
    Ok(bytes)
}

fn credential_segments(frames: [Frame<'_>; 4]) -> [&[u8]; 8] {
    let [issuer, root, validity, claim] = frames;
    [
        &CREDENTIAL_TAGS[0],
        issuer.length_and_payload,
        &CREDENTIAL_TAGS[1],
        root.length_and_payload,
        &CREDENTIAL_TAGS[2],
        validity.length_and_payload,
        &CREDENTIAL_TAGS[3],
        claim.length_and_payload,
    ]
}

fn invalid() -> Error {
    rejected(Reason::InvalidEncoding)
}

#[cfg(kani)]
#[path = "transcript/tests/proofs.rs"]
mod proofs;
