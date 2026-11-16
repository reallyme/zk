// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use p256::ecdsa::SigningKey;
use reallyme_zk_api::{
    circuits::ZkCircuitStage,
    common_root::{
        ZkCommonCredentialRootIssuerStatusExpectation, ZkCommonCredentialRootRequestJoinContext,
    },
    issuer_status::ZkIssuerStatusPurpose,
};
use reallyme_zk_noir_witness_core::{
    circuits::common_credential_root_v1_issuer_credential_status::{
        generate_witness_from_artifact_json as generate,
        CommonCredentialRootV1IssuerCredentialStatusInputs as Inputs,
        CommonCredentialRootV1IssuerCredentialStatusPrivate as Private,
        CommonCredentialRootV1IssuerCredentialStatusPublic as Public,
    },
    SecretInputs,
};
use toml::{Table, Value};

use super::super::status_tree::{commit, leaf, node, StatusOpening, CHUNK_BITS, MAX_DEPTH};
use super::{
    attestation, coordinates, fixture_error, hash, program, replace, section, sign, uint, value,
    ClaimAcirError, Credential, DigestBytes, HashLane, Program, PublicWitness, Reason, Request,
    BASE_EXPIRY, BASE_REQUEST, DIGEST_BYTES, ENVELOPE, SIGNATURE_BYTES,
};

const PUBLIC_NAMES: [&str; 4] = [
    "challenge",
    "audience_hash",
    "transaction_data_hash",
    "slot",
];
const MAX_LENGTH: u64 = 1_000_000;
pub(in crate::reference_witnesses) const LIST_ID: DigestBytes = [0xd1; DIGEST_BYTES];
pub(in crate::reference_witnesses) const LIST_URL: DigestBytes = [0xd2; DIGEST_BYTES];
const REVOCATION: u8 = 1;
const SUSPENSION: u8 = 2;

#[derive(Clone, Copy)]
pub(in crate::reference_witnesses) struct Session {
    pub(in crate::reference_witnesses) valid_from: u64,
    pub(in crate::reference_witnesses) valid_until: u64,
    pub(in crate::reference_witnesses) verifier_now: u64,
    pub(in crate::reference_witnesses) expiry: u64,
}

const BASE: Session = Session {
    valid_from: 100,
    valid_until: 201,
    verifier_now: attestation::REQUEST_TIME,
    expiry: BASE_EXPIRY,
};

pub(super) const REFRESH_TIME: u64 = attestation::REQUEST_TIME + 1;

#[derive(Clone, Copy)]
pub(super) enum StatusCoverage {
    AtRequest,
    SnapshotAndTimeBoundaries,
}

#[derive(Clone, Copy)]
pub(super) struct CaptureTiming {
    pub(super) expiry: u64,
    pub(super) coverage: StatusCoverage,
}

pub(super) struct StatusWitnesses {
    pub(super) at_request: PublicWitness,
    pub(super) comparisons: Option<StatusComparisons>,
}

pub(super) struct StatusComparisons {
    pub(super) before_request: PublicWitness,
    pub(super) refreshed: PublicWitness,
    pub(super) at_expiry: PublicWitness,
    pub(super) alternate_snapshot: PublicWitness,
    pub(super) alternate_root: DigestBytes,
}

pub(in crate::reference_witnesses) fn load(lane: HashLane) -> Result<Program, ClaimAcirError> {
    program(
        lane,
        ZkCircuitStage::IssuerCredentialStatus,
        "issuer_credential_status",
        "issuer_credential_status",
        &PUBLIC_NAMES,
    )
}

pub(in crate::reference_witnesses) struct IssuedCredential<'a> {
    pub(in crate::reference_witnesses) issuer: &'a SigningKey,
    pub(in crate::reference_witnesses) envelope: &'a DigestBytes,
    pub(in crate::reference_witnesses) claims_root: &'a DigestBytes,
}

pub(in crate::reference_witnesses) struct ListOpening<'a> {
    pub(in crate::reference_witnesses) opening: &'a StatusOpening,
    pub(in crate::reference_witnesses) length: u64,
    pub(in crate::reference_witnesses) index: u64,
    pub(in crate::reference_witnesses) purpose: u8,
}

pub(in crate::reference_witnesses) fn capture_presentation_status(
    program: &Program,
    lane: HashLane,
    credential: IssuedCredential<'_>,
    request: ZkCommonCredentialRootRequestJoinContext,
    session: Session,
    list: ListOpening<'_>,
) -> Result<PublicWitness, ClaimAcirError> {
    let index = list.index;
    let statement = Statement::build(lane, &credential, request, session, list)?;
    let expected = statement.table()?;
    program.capture(
        generate(program.json()?, &statement.into_inputs()),
        &expected,
        index,
    )
}

pub(in crate::reference_witnesses) fn reject_presentation_status(
    program: &Program,
    lane: HashLane,
    credential: IssuedCredential<'_>,
    request: ZkCommonCredentialRootRequestJoinContext,
    session: Session,
    list: ListOpening<'_>,
    label: &str,
) -> Result<(), ClaimAcirError> {
    let statement = Statement::build(lane, &credential, request, session, list)?;
    program.reject(&statement.table()?, label)
}

pub(super) fn expectation(
    length: u64,
    index: u64,
    purpose: ZkIssuerStatusPurpose,
) -> Result<ZkCommonCredentialRootIssuerStatusExpectation, ClaimAcirError> {
    let (opening, bits) = StatusOpening::build(length, index, false)?;
    opening.compare_wallet(&bits, length, index)?;
    Ok(ZkCommonCredentialRootIssuerStatusExpectation {
        root: opening.root,
        length,
        list_id: LIST_ID,
        url_hash: LIST_URL,
        purpose,
    })
}

pub(super) fn capture(
    lane: HashLane,
    credential: &Credential<'_>,
    length: u64,
    index: u64,
    purpose: ZkIssuerStatusPurpose,
    request: Request,
    timing: CaptureTiming,
) -> Result<StatusWitnesses, ClaimAcirError> {
    let program = load(lane)?;
    let source = Source {
        lane,
        credential,
        program: &program,
        request,
    };
    let (opening, list) = StatusOpening::build(length, index, false)?;
    let capture_at = |verifier_now, opening| {
        let session = Session {
            verifier_now,
            expiry: timing.expiry,
            // The issuer interval must still authorize the comparison
            // against a proof checked before the request.
            valid_from: BASE.valid_from.min(verifier_now),
            ..BASE
        };
        let statement = source.statement(session, length, index, purpose.wire_value(), opening)?;
        let expected = statement.table()?;
        program.capture(
            generate(program.json()?, &statement.into_inputs()),
            &expected,
            index,
        )
    };
    let at_request = capture_at(attestation::REQUEST_TIME, &opening)?;
    let comparisons = match timing.coverage {
        StatusCoverage::AtRequest => None,
        StatusCoverage::SnapshotAndTimeBoundaries => {
            let before_request = attestation::REQUEST_TIME
                .checked_sub(1)
                .ok_or_else(fixture_error)?;
            let alternate = alternate_opening(list, length, index)?;
            Some(StatusComparisons {
                before_request: capture_at(before_request, &opening)?,
                refreshed: capture_at(REFRESH_TIME, &opening)?,
                at_expiry: capture_at(timing.expiry, &opening)?,
                alternate_snapshot: capture_at(attestation::REQUEST_TIME, &alternate)?,
                alternate_root: alternate.root,
            })
        }
    };
    Ok(StatusWitnesses {
        at_request,
        comparisons,
    })
}

fn alternate_opening(
    mut list: Vec<u8>,
    length: u64,
    index: u64,
) -> Result<StatusOpening, ClaimAcirError> {
    const UPDATED_BIT_MASK: u8 = 1;

    // The selected index remains active. The paired roles exercise an
    // update in the opening's own chunk and an update in a sibling chunk.
    if index == 0 {
        return Err(fixture_error());
    }
    *list.first_mut().ok_or_else(fixture_error)? &= !UPDATED_BIT_MASK;
    let opening = StatusOpening::from_bytes(&list, length, index)?;
    opening.compare_wallet(&list, length, index)?;
    Ok(opening)
}

pub(super) fn check(lane: HashLane, credential: &Credential<'_>) -> Result<(), ClaimAcirError> {
    let program = load(lane)?;
    let fixed = Source {
        lane,
        credential,
        program: &program,
        request: BASE_REQUEST,
    };
    fixed.accept(
        Session {
            valid_from: 0,
            valid_until: 1,
            verifier_now: 0,
            expiry: 0,
        },
        1,
        0,
        0,
        REVOCATION,
    )?;
    for depth in 0..MAX_DEPTH {
        let depth = u32::try_from(depth).map_err(|_| fixture_error())?;
        let before = CHUNK_BITS.checked_shl(depth).ok_or_else(fixture_error)?;
        let after = before.checked_add(1).ok_or_else(fixture_error)?;
        let last = before.checked_sub(1).ok_or_else(fixture_error)?;
        let next_depth = depth.checked_add(1).ok_or_else(fixture_error)?;
        fixed.accept(BASE, before, last, depth, REVOCATION)?;
        fixed.accept(BASE, after, before, next_depth, SUSPENSION)?;
    }
    for bit in 0..7 {
        fixed.accept(BASE, CHUNK_BITS, bit, 0, SUSPENSION)?;
    }
    let last = MAX_LENGTH - 1;
    fixed.accept(
        Session {
            valid_from: u64::MAX - 1,
            valid_until: u64::MAX,
            verifier_now: u64::MAX - 1,
            expiry: u64::MAX - 1,
        },
        MAX_LENGTH,
        last,
        u32::try_from(MAX_DEPTH).map_err(|_| fixture_error())?,
        SUSPENSION,
    )?;
    fixed.check_rejections()
}

struct Source<'a> {
    lane: HashLane,
    credential: &'a Credential<'a>,
    program: &'a Program,
    request: Request,
}

impl Source<'_> {
    fn accept(
        &self,
        session: Session,
        length: u64,
        index: u64,
        depth: u32,
        purpose: u8,
    ) -> Result<(), ClaimAcirError> {
        let (opening, list) = StatusOpening::build(length, index, false)?;
        if opening.depth != depth {
            return Err(ClaimAcirError(Reason::CommonRootReferenceMismatch));
        }
        opening.compare_wallet(&list, length, index)?;
        let statement = self.statement(session, length, index, purpose, &opening)?;
        self.credential.compare_binding(
            self.lane,
            session.expiry,
            self.request,
            statement.slot.credential_binding,
        )?;
        let table = statement.table()?;
        self.program.check(
            generate(self.program.json()?, &statement.into_inputs()),
            &table,
            index,
        )
    }

    fn check_rejections(&self) -> Result<(), ClaimAcirError> {
        let (single, _) = StatusOpening::build(1, 0, false)?;
        for (label, session) in [
            (
                "before signed start",
                Session {
                    verifier_now: BASE.valid_from - 1,
                    ..BASE
                },
            ),
            (
                "verifier time exceeds presentation expiry",
                Session {
                    verifier_now: BASE.expiry + 1,
                    ..BASE
                },
            ),
            (
                "presentation expiry equals signed end",
                Session {
                    expiry: BASE.valid_until,
                    ..BASE
                },
            ),
            (
                "empty signed interval",
                Session {
                    valid_until: BASE.valid_from,
                    ..BASE
                },
            ),
        ] {
            // The altered session still carries its own correct credential
            // binding and a signature over the exact configured issuer data.
            let statement = self.statement(session, 1, 0, REVOCATION, &single)?;
            self.program.reject(&statement.table()?, label)?;
        }
        let other_purpose = self.statement(BASE, 1, 0, 3, &single)?;
        self.program
            .reject(&other_purpose.table()?, "signed unsupported purpose")?;
        let original = self.statement(BASE, 1, 0, REVOCATION, &single)?.table()?;
        for (group, field, replacement) in [
            ("slot", "status_list_id", value([0xd3_u8; DIGEST_BYTES])?),
            ("slot", "status_url_hash", value([0xd4_u8; DIGEST_BYTES])?),
            ("slot", "status_purpose", value(SUSPENSION)?),
            ("slot", "credential_binding", value(DigestBytes::default())?),
            (
                "witness",
                "issuer_validity_status_signature",
                value([0_u8; SIGNATURE_BYTES].as_slice())?,
            ),
        ] {
            let mut changed = original.clone();
            replace(section(&mut changed, group)?, field, replacement)?;
            self.program.reject(&changed, field)?;
        }
        let two_chunks = CHUNK_BITS.checked_add(1).ok_or_else(fixture_error)?;
        let overlength = MAX_LENGTH.checked_add(1).ok_or_else(fixture_error)?;
        for (label, length, index, inactive) in [
            ("empty status list", 0, 0, false),
            ("first overlength list", overlength, 0, false),
            ("signed index at list length", two_chunks, two_chunks, false),
            ("selected status bit set", two_chunks, CHUNK_BITS, true),
        ] {
            let (opening, _) = StatusOpening::build(length, index, inactive)?;
            let statement = self.statement(BASE, length, index, REVOCATION, &opening)?;
            self.program.reject(&statement.table()?, label)?;
        }
        let mut overlong = single.clone();
        overlong.depth = 1;
        overlong.root = commit(1, &node(&leaf(&overlong.chunk)?, &overlong.siblings[0])?)?;
        let statement = self.statement(BASE, 1, 0, REVOCATION, &overlong)?;
        self.program
            .reject(&statement.table()?, "coherent noncanonical path depth")?;
        let mut dirty = single;
        dirty.siblings[MAX_DEPTH - 1][DIGEST_BYTES - 1] = 1;
        let statement = self.statement(BASE, 1, 0, REVOCATION, &dirty)?;
        self.program
            .reject(&statement.table()?, "nonzero unused sibling")?;
        let (mut opening, _) = StatusOpening::build(two_chunks, CHUNK_BITS, false)?;
        let genuine_leaf = leaf(&opening.chunk)?;
        let sibling = &opening.siblings[0];
        let top = node(sibling, &genuine_leaf)?;
        let active_leaf = hash(HashLane::Sha256, &[b"RMSTL2", &opening.chunk])?;
        let active_node = hash(HashLane::Sha256, &[b"RMSTN1", sibling, &genuine_leaf])?;
        let other_length = two_chunks.checked_add(1).ok_or_else(fixture_error)?;
        for (label, root) in [
            (
                "root for the opposite child order",
                commit(two_chunks, &node(&genuine_leaf, sibling)?)?,
            ),
            (
                "active leaf domain at the issuer chunk",
                commit(two_chunks, &node(sibling, &active_leaf)?)?,
            ),
            (
                "active node domain at the issuer parent",
                commit(two_chunks, &active_node)?,
            ),
            ("unwrapped issuer tree digest", top),
            (
                "issuer root for another bit length",
                commit(other_length, &top)?,
            ),
        ] {
            opening.root = root;
            let statement = self.statement(BASE, two_chunks, CHUNK_BITS, REVOCATION, &opening)?;
            self.program.reject(&statement.table()?, label)?;
        }
        Ok(())
    }

    fn statement(
        &self,
        session: Session,
        length: u64,
        index: u64,
        purpose: u8,
        opening: &StatusOpening,
    ) -> Result<Statement, ClaimAcirError> {
        Statement::build(
            self.lane,
            &IssuedCredential {
                issuer: self.credential.issuer,
                envelope: &ENVELOPE,
                claims_root: &self.credential.claims_root,
            },
            self.request.context(),
            session,
            ListOpening {
                opening,
                length,
                index,
                purpose,
            },
        )
    }
}

struct Statement {
    slot: Public,
    witness: Private,
}

impl Statement {
    fn build(
        lane: HashLane,
        credential: &IssuedCredential<'_>,
        request: ZkCommonCredentialRootRequestJoinContext,
        session: Session,
        list: ListOpening<'_>,
    ) -> Result<Self, ClaimAcirError> {
        let ListOpening {
            opening,
            length,
            index,
            purpose,
        } = list;
        let [issuer_x, issuer_y] = coordinates(credential.issuer)?;
        let signature_digest = hash(
            HashLane::Sha256,
            &[
                b"BINDVLD1",
                credential.envelope,
                credential.claims_root,
                &session.valid_from.to_be_bytes(),
                &session.valid_until.to_be_bytes(),
                &LIST_URL,
                &LIST_ID,
                &index.to_be_bytes(),
                &[purpose],
            ],
        )?;
        Ok(Statement {
            slot: Public {
                challenge: request.challenge,
                audience_hash: request.audience_hash,
                transaction_data_hash: request.transaction_data_hash,
                issuer_x,
                issuer_y,
                presentation_expiry: session.expiry,
                credential_binding: hash(
                    lane,
                    &[
                        b"CREDB1",
                        &issuer_x,
                        &issuer_y,
                        credential.envelope,
                        credential.claims_root,
                        &request.challenge,
                        &request.audience_hash,
                        &request.transaction_data_hash,
                        &session.expiry.to_be_bytes(),
                    ],
                )?,
                status_root: opening.root,
                status_length: length,
                status_list_id: LIST_ID,
                status_url_hash: LIST_URL,
                status_purpose: purpose,
                verifier_now: session.verifier_now,
            },
            witness: Private {
                envelope_hash: *credential.envelope,
                claims_root: *credential.claims_root,
                issuer_validity_status_signature: sign(credential.issuer, &signature_digest)?,
                valid_from: session.valid_from,
                valid_until: session.valid_until,
                status_index: index,
                status_chunk: opening.chunk,
                path_length: opening.depth,
                path: opening.siblings,
            },
        })
    }
    fn into_inputs(self) -> Inputs {
        Inputs {
            public_inputs: self.slot,
            private_inputs: SecretInputs::new(self.witness),
        }
    }

    fn table(&self) -> Result<Table, ClaimAcirError> {
        let slot = [
            ("issuer_x", value(self.slot.issuer_x)?),
            ("issuer_y", value(self.slot.issuer_y)?),
            ("presentation_expiry", uint(self.slot.presentation_expiry)),
            ("credential_binding", value(self.slot.credential_binding)?),
            ("status_root", value(self.slot.status_root)?),
            ("status_length", uint(self.slot.status_length)),
            ("status_list_id", value(self.slot.status_list_id)?),
            ("status_url_hash", value(self.slot.status_url_hash)?),
            ("status_purpose", value(self.slot.status_purpose)?),
            ("verifier_now", uint(self.slot.verifier_now)),
        ]
        .into_iter()
        .map(|(name, field)| (name.into(), field))
        .collect();
        let witness = [
            ("envelope_hash", value(self.witness.envelope_hash)?),
            ("claims_root", value(self.witness.claims_root)?),
            (
                "issuer_validity_status_signature",
                value(self.witness.issuer_validity_status_signature.as_slice())?,
            ),
            ("valid_from", uint(self.witness.valid_from)),
            ("valid_until", uint(self.witness.valid_until)),
            ("status_index", uint(self.witness.status_index)),
            ("status_chunk", value(self.witness.status_chunk)?),
            ("path_len", value(self.witness.path_length)?),
            ("path", value(self.witness.path)?),
        ]
        .into_iter()
        .map(|(name, field)| (name.into(), field))
        .collect();
        let mut table = Table::from_iter([
            ("challenge".into(), value(self.slot.challenge)?),
            ("audience_hash".into(), value(self.slot.audience_hash)?),
            (
                "transaction_data_hash".into(),
                value(self.slot.transaction_data_hash)?,
            ),
        ]);
        table.insert("slot".into(), Value::Table(slot));
        table.insert("witness".into(), Value::Table(witness));
        Ok(table)
    }
}
