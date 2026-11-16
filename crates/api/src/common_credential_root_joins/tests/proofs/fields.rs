// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Decoded inputs for the join proofs. Each row represents a correctly typed
//! public stream. The modeled readers check the requested ABI offsets so an
//! accidental read from the wrong slot or field still fails verification.
//! Their explicit lifetime bounds match the early-bound lifetime on `Fields`.

use super::super::{
    error, Fields, ZkCommonCredentialRootClaimExpectation,
    ZkCommonCredentialRootIssuerStatusExpectation, ZkCommonCredentialRootJoinPolicy,
    ZkCommonCredentialRootPersonaMode as Mode, ZkCommonCredentialRootPublicInputs, ZkError,
    ZkErrorReason, ZkIssuerPublicKey, ZkIssuerStatusPurpose,
};

pub(super) const REQUEST_FIELDS: u8 = 3;
const SNAPSHOT_ROOT: u8 = 1 << 0;
const SNAPSHOT_LENGTH: u8 = 1 << 1;
const SNAPSHOT_LIST: u8 = 1 << 2;
const SNAPSHOT_URL: u8 = 1 << 3;
const SNAPSHOT_PURPOSE: u8 = 1 << 4;
pub(super) const SNAPSHOT_MASK: u8 =
    SNAPSHOT_ROOT | SNAPSHOT_LENGTH | SNAPSHOT_LIST | SNAPSHOT_URL | SNAPSHOT_PURPOSE;
const REQUEST_TIME: u64 = 1_000;
const EXPIRY: u64 = 1_180;
const ROW_HEADER_BYTES: usize = 6;
const EXPIRY_END: usize = ROW_HEADER_BYTES + size_of::<u64>();
const TIMED_ROW_BYTES: usize = EXPIRY_END + size_of::<u64>();
const CLAIM_VALUE: &[u8; 2] = b"ok";
const CHALLENGE: [u8; 32] = [1; 32];
const AUDIENCE: [u8; 32] = [2; 32];
const TRANSACTION: [u8; 32] = [3; 32];
const ROOT_JOIN: [u8; 32] = [4; 32];
const ATTESTATION_JOIN: [u8; 32] = [5; 32];
const STATUS_ROOT: [u8; 32] = [6; 32];
const POLICY_ID: [u8; 32] = [7; 32];
const SESSION_BINDING: [u8; 32] = [8; 32];
const SUBJECT_JOIN: [u8; 32] = [0x30; 32];
const ISSUER_ROOT: [u8; 32] = [9; 32];
const ISSUER_LIST: [u8; 32] = [10; 32];
const ISSUER_URL: [u8; 32] = [11; 32];
const ISSUER_LENGTH: u64 = 256;
const ISSUER: ZkIssuerPublicKey = ZkIssuerPublicKey {
    x: [12; 32],
    y: [13; 32],
};
const PERSONA: ZkIssuerPublicKey = ZkIssuerPublicKey {
    x: [14; 32],
    y: [15; 32],
};
const SIGNER: ZkIssuerPublicKey = ZkIssuerPublicKey {
    x: [16; 32],
    y: [17; 32],
};

#[derive(Clone, Copy)]
pub(super) enum Slot {
    Attestation,
    Status,
    FirstLineage,
    SecondLineage,
    FirstClaim,
    SecondClaim,
    Session,
    FirstIssuerStatus,
    SecondIssuerStatus,
}

impl Slot {
    pub(super) const LINEAGE: [Self; 2] = [Self::FirstLineage, Self::SecondLineage];
    pub(super) const CLAIM: [Self; 2] = [Self::FirstClaim, Self::SecondClaim];
    pub(super) const ISSUER_STATUS: [Self; 2] = [Self::FirstIssuerStatus, Self::SecondIssuerStatus];
    pub(super) const ALL: [Self; 9] = [
        Self::Attestation,
        Self::Status,
        Self::FirstLineage,
        Self::SecondLineage,
        Self::FirstClaim,
        Self::SecondClaim,
        Self::Session,
        Self::FirstIssuerStatus,
        Self::SecondIssuerStatus,
    ];

    fn kind(self) -> SlotKind {
        match self {
            Self::Attestation => SlotKind::Attestation,
            Self::Status => SlotKind::Status,
            Self::FirstLineage | Self::SecondLineage => SlotKind::Lineage,
            Self::FirstClaim | Self::SecondClaim => SlotKind::Claim,
            Self::Session => SlotKind::Session,
            Self::FirstIssuerStatus | Self::SecondIssuerStatus => SlotKind::IssuerStatus,
        }
    }
}

#[derive(Clone, Copy)]
enum SlotKind {
    Attestation,
    Status,
    Lineage,
    Claim,
    Session,
    IssuerStatus,
}

#[derive(Clone, Copy)]
pub(super) struct Row {
    slot: Slot,
    public: bool,
    distinguish_claims: bool,
    pub(super) request: u8,
    pub(super) role: u8,
    pub(super) snapshot: u8,
}

impl Row {
    fn from_fields(fields: Fields<'_>) -> Self {
        let bytes = fields.0;
        Self {
            slot: Slot::ALL[usize::from(bytes[0])],
            public: bytes[1] == 1,
            distinguish_claims: bytes[2] == 1,
            request: bytes[3],
            role: bytes[4],
            snapshot: bytes[5],
        }
    }

    fn encode(self) -> [u8; ROW_HEADER_BYTES] {
        [
            self.slot as u8,
            u8::from(self.public),
            u8::from(self.distinguish_claims),
            self.request,
            self.role,
            self.snapshot,
        ]
    }

    fn offset(self) -> usize {
        match self.slot.kind() {
            SlotKind::Claim | SlotKind::Session if self.public => 64,
            _ => 0,
        }
    }
}

pub(super) struct Model {
    rows: [Row; 9],
    mode: Mode,
    distinguish_claims: bool,
}

impl Model {
    pub(super) fn new(mode: Mode, distinguish_claims: bool) -> Self {
        Self {
            rows: Slot::ALL.map(|slot| Row {
                slot,
                public: mode == Mode::PublicPersona,
                distinguish_claims,
                request: 0,
                role: u8::from(matches!(
                    slot,
                    Slot::SecondLineage | Slot::SecondClaim | Slot::SecondIssuerStatus
                )),
                snapshot: 0,
            }),
            mode,
            distinguish_claims,
        }
    }

    pub(super) fn row(&mut self, slot: Slot) -> &mut Row {
        &mut self.rows[slot as usize]
    }

    pub(super) fn encode(&self) -> [[u8; ROW_HEADER_BYTES]; 9] {
        self.rows.map(Row::encode)
    }

    pub(super) fn encode_with_times(
        &self,
        expiries: [u64; 9],
        request_or_check_times: [u64; 9],
    ) -> [[u8; TIMED_ROW_BYTES]; 9] {
        let mut rows = [[0; TIMED_ROW_BYTES]; 9];
        for (((encoded, row), expiry), time) in rows
            .iter_mut()
            .zip(self.rows)
            .zip(expiries)
            .zip(request_or_check_times)
        {
            encoded[..ROW_HEADER_BYTES].copy_from_slice(&row.encode());
            encoded[ROW_HEADER_BYTES..EXPIRY_END].copy_from_slice(&expiry.to_le_bytes());
            encoded[EXPIRY_END..].copy_from_slice(&time.to_le_bytes());
        }
        rows
    }

    pub(super) fn policy(&self) -> ZkCommonCredentialRootJoinPolicy<'static> {
        self.policy_with_snapshots(false, [0; 2])
    }

    pub(super) fn policy_with_snapshots(
        &self,
        updated_root: bool,
        issuer_snapshots: [u8; 2],
    ) -> ZkCommonCredentialRootJoinPolicy<'static> {
        ZkCommonCredentialRootJoinPolicy {
            challenge: CHALLENGE,
            audience_hash: AUDIENCE,
            transaction_data_hash: TRANSACTION,
            request_time_unix: REQUEST_TIME,
            status_validation_time_unix: REQUEST_TIME,
            status_validation_max_age_seconds: 60,
            attestation_signer: crate::keys::ZkAttestationPublicKey::from(
                crate::keys::ZkP256PublicKey::from(SIGNER),
            ),
            assurance_policy_id: POLICY_ID,
            status_root: changed(STATUS_ROOT, updated_root),
            claims: [0, 1].map(|role| ZkCommonCredentialRootClaimExpectation {
                issuer: ISSUER,
                claim_name_hash: claim_name(self.distinguish_claims, role),
                value: CLAIM_VALUE,
            }),
            issuer_status: issuer_snapshots.map(issuer_snapshot),
            persona_mode: self.mode,
        }
    }
}

pub(super) fn inputs<const N: usize>(
    rows: &[[u8; N]; 9],
) -> ZkCommonCredentialRootPublicInputs<'_> {
    ZkCommonCredentialRootPublicInputs {
        attestation: &rows[0],
        status: &rows[1],
        lineage: [&rows[2], &rows[3]],
        selected_claim: [&rows[4], &rows[5]],
        session: &rows[6],
        issuer_credential_status: [&rows[7], &rows[8]],
    }
}

#[allow(
    dead_code,
    reason = "Kani resolves modeled readers from stub attributes"
)]
pub(super) fn new<'a>(bytes: &'a [u8], count: usize) -> Result<Fields<'a>, ZkError>
where
    'a: 'a,
{
    assert_eq!(bytes.len(), ROW_HEADER_BYTES);
    Ok(check_field_count(bytes, count))
}

#[allow(
    dead_code,
    reason = "Kani resolves modeled readers from stub attributes"
)]
pub(super) fn new_with_times<'a>(bytes: &'a [u8], count: usize) -> Result<Fields<'a>, ZkError>
where
    'a: 'a,
{
    assert_eq!(bytes.len(), TIMED_ROW_BYTES);
    Ok(check_field_count(bytes, count))
}

fn check_field_count(bytes: &[u8], count: usize) -> Fields<'_> {
    let fields = Fields(bytes);
    let row = Row::from_fields(fields);
    let expected = match row.slot.kind() {
        SlotKind::Attestation => 258,
        SlotKind::Status => 192,
        SlotKind::Lineage => 257,
        SlotKind::Claim => 354 + row.offset(),
        SlotKind::Session => 129 + row.offset(),
        SlotKind::IssuerStatus => 292,
    };
    assert_eq!(count, expected);
    fields
}

#[allow(
    dead_code,
    reason = "Kani resolves modeled readers from stub attributes"
)]
pub(super) fn bytes32<'a>(fields: Fields<'a>, index: usize) -> Result<[u8; 32], ZkError>
where
    'a: 'a,
{
    let row = Row::from_fields(fields);
    let kind = row.slot.kind();
    let request = match kind {
        SlotKind::Attestation => 98,
        SlotKind::Claim => 64 + row.offset(),
        SlotKind::Session => row.offset(),
        _ => 0,
    };
    if index == request {
        return Ok(changed(CHALLENGE, row.request == 1));
    }
    if index == request + 32 {
        return Ok(changed(AUDIENCE, row.request == 2));
    }
    if index == request + 64 {
        return Ok(changed(TRANSACTION, row.request == 3));
    }
    let credential = [0x20 + row.role; 32];
    let value = match (kind, index) {
        (SlotKind::Attestation, 64) => POLICY_ID,
        (SlotKind::Attestation, 194) | (SlotKind::Status, 128) | (SlotKind::Lineage, 96) => {
            ROOT_JOIN
        }
        (SlotKind::Attestation, 226) | (SlotKind::Status, 160) => ATTESTATION_JOIN,
        (SlotKind::Status, 96) => changed(STATUS_ROOT, row.snapshot != 0),
        (SlotKind::Lineage, 193) | (SlotKind::IssuerStatus, 161) => credential,
        (SlotKind::Lineage, 225) => SUBJECT_JOIN,
        (SlotKind::IssuerStatus, 193) => issuer_snapshot(row.snapshot).root,
        (SlotKind::IssuerStatus, 226) => issuer_snapshot(row.snapshot).list_id,
        (SlotKind::IssuerStatus, 258) => issuer_snapshot(row.snapshot).url_hash,
        (SlotKind::Session, field) if field == 97 + row.offset() => SESSION_BINDING,
        (SlotKind::Claim, field) => match field.checked_sub(row.offset()) {
            Some(161) => SESSION_BINDING,
            Some(193) => credential,
            Some(225) => SUBJECT_JOIN,
            Some(322) => claim_name(row.distinguish_claims, row.role),
            _ => return unexpected_field(),
        },
        _ => return unexpected_field(),
    };
    Ok(value)
}

#[allow(
    dead_code,
    reason = "Kani resolves modeled readers from stub attributes"
)]
pub(super) fn key<'a>(fields: Fields<'a>, index: usize) -> Result<ZkIssuerPublicKey, ZkError>
where
    'a: 'a,
{
    let row = Row::from_fields(fields);
    match (row.slot.kind(), index) {
        (SlotKind::Attestation, 0) => Ok(SIGNER),
        (SlotKind::Lineage, 128) | (SlotKind::Claim, 0) | (SlotKind::IssuerStatus, 96) => {
            Ok(ISSUER)
        }
        (SlotKind::Claim, 64) | (SlotKind::Session, 0) if row.public => Ok(PERSONA),
        _ => unexpected_field(),
    }
}

#[allow(
    dead_code,
    reason = "Kani resolves modeled readers from stub attributes"
)]
pub(super) fn u64_at<'a>(fields: Fields<'a>, index: usize) -> Result<u64, ZkError>
where
    'a: 'a,
{
    u64_field(fields, index, EXPIRY, REQUEST_TIME)
}

#[allow(
    dead_code,
    reason = "Kani resolves modeled readers from stub attributes"
)]
pub(super) fn timed_u64_at<'a>(fields: Fields<'a>, index: usize) -> Result<u64, ZkError>
where
    'a: 'a,
{
    let expiry = read_model_timestamp(&fields.0[ROW_HEADER_BYTES..EXPIRY_END])?;
    let request_or_check_time = read_model_timestamp(&fields.0[EXPIRY_END..])?;
    u64_field(fields, index, expiry, request_or_check_time)
}

fn read_model_timestamp(bytes: &[u8]) -> Result<u64, ZkError> {
    let Ok(bytes) = bytes.try_into() else {
        return unexpected_field();
    };
    Ok(u64::from_le_bytes(bytes))
}

fn u64_field(
    fields: Fields<'_>,
    index: usize,
    expiry: u64,
    request_or_check_time: u64,
) -> Result<u64, ZkError> {
    let row = Row::from_fields(fields);
    match (row.slot.kind(), index) {
        (SlotKind::Attestation, 96) | (SlotKind::IssuerStatus, 291) => Ok(request_or_check_time),
        (SlotKind::Attestation, 97) | (SlotKind::Lineage, 192) | (SlotKind::IssuerStatus, 160) => {
            Ok(expiry)
        }
        (SlotKind::IssuerStatus, 225) => Ok(issuer_snapshot(row.snapshot).length),
        (SlotKind::Claim, field) if field == 160 + row.offset() => Ok(expiry),
        (SlotKind::Session, field) if field == 96 + row.offset() => Ok(expiry),
        _ => unexpected_field(),
    }
}

#[allow(
    dead_code,
    reason = "Kani resolves modeled readers from stub attributes"
)]
pub(super) fn byte<'a>(fields: Fields<'a>, index: usize) -> Result<u8, ZkError>
where
    'a: 'a,
{
    let row = Row::from_fields(fields);
    assert!(matches!(row.slot.kind(), SlotKind::IssuerStatus));
    assert_eq!(index, 290);
    Ok(issuer_snapshot(row.snapshot).purpose.wire_value())
}

// All modeled claims have the same disclosed value. Real value decoding
// and padding are checked by the wire regressions.
#[allow(
    dead_code,
    reason = "Kani resolves modeled readers from stub attributes"
)]
pub(super) fn check_value(
    fields: Fields<'_>,
    offset: usize,
    expected: &[u8],
) -> Result<(), ZkError> {
    let row = Row::from_fields(fields);
    assert!(matches!(row.slot.kind(), SlotKind::Claim));
    assert_eq!(offset, row.offset());
    assert_eq!(expected, CLAIM_VALUE);
    Ok(())
}

fn changed(mut digest: [u8; 32], different: bool) -> [u8; 32] {
    digest[0] ^= u8::from(different);
    digest
}

fn issuer_snapshot(snapshot: u8) -> ZkCommonCredentialRootIssuerStatusExpectation {
    // Each bit changes exactly one typed field. Proof streams and trusted
    // policy choose their masks independently.
    ZkCommonCredentialRootIssuerStatusExpectation {
        root: changed(ISSUER_ROOT, snapshot & SNAPSHOT_ROOT != 0),
        length: ISSUER_LENGTH + u64::from(snapshot & SNAPSHOT_LENGTH != 0),
        list_id: changed(ISSUER_LIST, snapshot & SNAPSHOT_LIST != 0),
        url_hash: changed(ISSUER_URL, snapshot & SNAPSHOT_URL != 0),
        purpose: if snapshot & SNAPSHOT_PURPOSE == 0 {
            ZkIssuerStatusPurpose::Revocation
        } else {
            ZkIssuerStatusPurpose::Suspension
        },
    }
}

fn claim_name(distinguish: bool, role: u8) -> [u8; 32] {
    [0x40 + if distinguish { role } else { 0 }; 32]
}

fn unexpected_field<T>() -> Result<T, ZkError> {
    assert!(
        false,
        "the join checker used an unexpected field coordinate"
    );
    Err(error(ZkErrorReason::InvalidProofEncoding))
}
