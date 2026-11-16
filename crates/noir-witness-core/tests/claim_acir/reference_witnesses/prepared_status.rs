// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use p256::ecdsa::SigningKey;
use reallyme_zk_api::{
    issuer_status::{ZkIssuerStatusFeed, ZkIssuerStatusPurpose},
    persona_evidence::ZkPersonaCredentialEvidenceSourceStage as Stage,
};
use reallyme_zk_noir_witness_core::circuits::{
    persona_credential_evidence_v1_current_state::generate_witness_from_artifact_json as generate_current,
    persona_credential_evidence_v1_signed_validity::generate_witness_from_artifact_json as generate_validity,
};
use toml::Value;

use super::{
    fixture_error, hash,
    prepared::{Binding, Program, PublicWitness},
    status_tree::{commit, leaf, node, StatusOpening, CHUNK_BITS, MAX_DEPTH},
    value, ClaimAcirError, DigestBytes, HashLane, Reason, DIGEST_BYTES,
};

use fixture::{current, reference_input, signed_validity, IssuerFixture, TOKEN_NONCE};

#[path = "prepared_status/fixture.rs"]
mod fixture;

const MAX_STATUS_LENGTH: u64 = 1_000_000;
const REVOCATION: u8 = 1;
const SUSPENSION: u8 = 2;
const INTERVAL_FROM: u64 = 100;
const INTERVAL_UNTIL: u64 = 200;

#[derive(Clone, Copy)]
struct Interval {
    from: u64,
    until: u64,
}

const WINDOW: Interval = Interval {
    from: INTERVAL_FROM,
    until: INTERVAL_UNTIL,
};

#[derive(Clone, Copy)]
struct Case {
    index: u64,
    purpose: u8,
    token_nonce: DigestBytes,
    validity: Interval,
    prepared: Interval,
}

impl Case {
    const fn new(index: u64, purpose: u8) -> Self {
        Self {
            index,
            purpose,
            token_nonce: TOKEN_NONCE,
            validity: WINDOW,
            prepared: WINDOW,
        }
    }
}

pub(super) struct StatusWitnesses {
    pub(super) validity: PublicWitness,
    pub(super) current: PublicWitness,
    pub(super) other_snapshot: PublicWitness,
    pub(super) feed: ZkIssuerStatusFeed,
}

pub(super) fn capture_for_credential(
    lane: HashLane,
    issuer: &SigningKey,
    binding: &Binding<'_>,
) -> Result<StatusWitnesses, ClaimAcirError> {
    const STATUS_LENGTH: u64 = CHUNK_BITS + 7;
    const STATUS_INDEX: u64 = STATUS_LENGTH - 1;
    let purpose = ZkIssuerStatusPurpose::Suspension;
    let issuer_validity = Interval {
        from: 80,
        until: 250,
    };
    let validity = Program::load(lane, Stage::SignedValidity, "signed_validity", &["slot"])?;
    let status = Program::load(lane, Stage::CurrentState, "current_state", &["slot"])?;
    let signed = signed_validity(
        lane,
        issuer,
        binding,
        issuer_validity,
        STATUS_INDEX,
        purpose.wire_value(),
    )?;
    let build_status = |length| -> Result<_, ClaimAcirError> {
        let (opening, list) = StatusOpening::build(length, STATUS_INDEX, false)?;
        opening.compare_wallet(&list, length, STATUS_INDEX)?;
        let public = status.capture(
            generate_current(status.json()?, &current(&signed, length, &opening)),
            &reference_input(&signed, Some((length, &opening)))?,
            STATUS_INDEX,
        )?;
        Ok((public, opening.root))
    };
    let (current, root) = build_status(STATUS_LENGTH)?;
    // Both trees clear the signed index. Changing the valid list length
    // gives a second satisfiable snapshot under the same signed pointer.
    let (other_snapshot, _) = build_status(STATUS_LENGTH + 1)?;
    let feed = signed.feed(root, STATUS_LENGTH, purpose);
    let expected = reference_input(&signed, None)?;
    let validity = validity.capture(
        generate_validity(validity.json()?, &signed.into_inputs()),
        &expected,
        STATUS_INDEX,
    )?;
    Ok(StatusWitnesses {
        validity,
        current,
        other_snapshot,
        feed,
    })
}

#[test]
#[ignore = "requires pinned Noir artifacts; run scripts/check-claim-acir.sh with prepared"]
fn prepared_evidence_acir_accepts_status_reference_witnesses() -> Result<(), ClaimAcirError> {
    let issuer = IssuerFixture::new()?;
    for lane in [HashLane::Sha256, HashLane::Poseidon2] {
        let validity = Program::load(lane, Stage::SignedValidity, "signed_validity", &["slot"])?;
        let status = Program::load(lane, Stage::CurrentState, "current_state", &["slot"])?;
        let programs = Programs {
            validity,
            status,
            lane,
        };
        check_boundaries(&programs, &issuer)?;
        check_signed_rejections(&programs, &issuer)?;
        check_opening_rejections(&programs, &issuer)?;
    }
    Ok(())
}

fn check_boundaries(programs: &Programs, issuer: &IssuerFixture) -> Result<(), ClaimAcirError> {
    let full = Interval {
        from: 0,
        until: u64::MAX,
    };
    let adjacent = Interval {
        from: u64::MAX - 1,
        until: u64::MAX,
    };
    let base = Case::new(0, REVOCATION);
    for window in [full, adjacent] {
        programs.accept(
            issuer,
            1,
            0,
            Case {
                validity: window,
                prepared: window,
                ..base
            },
        )?;
    }

    for level in 0..MAX_DEPTH {
        let depth = u32::try_from(level).map_err(|_| fixture_error())?;
        let next_depth = depth.checked_add(1).ok_or_else(fixture_error)?;
        let before = CHUNK_BITS.checked_shl(depth).ok_or_else(fixture_error)?;
        let after = before.checked_add(1).ok_or_else(fixture_error)?;
        let last_before = before.checked_sub(1).ok_or_else(fixture_error)?;
        programs.accept(issuer, before, depth, Case::new(last_before, REVOCATION))?;
        programs.accept(issuer, after, next_depth, Case::new(before, SUSPENSION))?;
    }
    // The transition cases cover the first and last bit positions. Clear
    // every other position in isolation while the other valid bits stay set.
    for index in 0..7 {
        programs.accept(issuer, CHUNK_BITS, 0, Case::new(index, SUSPENSION))?;
    }
    let last = MAX_STATUS_LENGTH - 1;
    let max_depth = u32::try_from(MAX_DEPTH).map_err(|_| fixture_error())?;
    programs.accept(
        issuer,
        MAX_STATUS_LENGTH,
        max_depth,
        Case::new(last, SUSPENSION),
    )
}

fn check_signed_rejections(
    programs: &Programs,
    issuer: &IssuerFixture,
) -> Result<(), ClaimAcirError> {
    let base = Case::new(0, REVOCATION);
    let (opening, _) = StatusOpening::build(1, 0, false)?;
    for (label, changed) in [
        (
            "before signed start",
            Case {
                prepared: Interval {
                    from: INTERVAL_FROM - 1,
                    ..WINDOW
                },
                ..base
            },
        ),
        (
            "after signed end",
            Case {
                prepared: Interval {
                    until: INTERVAL_UNTIL + 1,
                    ..WINDOW
                },
                ..base
            },
        ),
        (
            "equal prepared endpoints",
            Case {
                prepared: Interval {
                    until: INTERVAL_FROM,
                    ..WINDOW
                },
                ..base
            },
        ),
        (
            "inverted prepared interval",
            Case {
                prepared: Interval {
                    from: INTERVAL_UNTIL,
                    until: INTERVAL_FROM,
                },
                ..base
            },
        ),
        (
            "equal issuer endpoints",
            Case {
                validity: Interval {
                    from: INTERVAL_UNTIL,
                    ..WINDOW
                },
                ..base
            },
        ),
        ("unsupported status purpose", Case { purpose: 3, ..base }),
        (
            "zero token nonce with matching credential binding",
            Case {
                token_nonce: DigestBytes::default(),
                ..base
            },
        ),
    ] {
        // Recompute both transcripts for the altered data so a bad signature
        // or a mismatched credential binding cannot satisfy these tests.
        let signed = issuer.validity(programs.lane, changed)?;
        programs
            .validity
            .reject(&reference_input(&signed, None)?, label)?;
        programs
            .status
            .reject(&reference_input(&signed, Some((1, &opening)))?, label)?;
    }
    let signed = issuer.validity(programs.lane, base)?;
    for (section, field, replacement) in [
        ("slot", "status_list_id", value([0x91_u8; DIGEST_BYTES])?),
        ("slot", "status_url_hash", value([0x92_u8; DIGEST_BYTES])?),
        ("slot", "status_purpose", value(SUSPENSION)?),
        (
            "slot",
            "credential_binding",
            value([0x93_u8; DIGEST_BYTES])?,
        ),
        (
            "witness",
            "issuer_validity_status_signature",
            value([0_u8; 64].as_slice())?,
        ),
    ] {
        for (program, snapshot) in [
            (&programs.validity, None),
            (&programs.status, Some((1, &opening))),
        ] {
            let mut input = reference_input(&signed, snapshot)?;
            let original = input
                .get_mut(section)
                .and_then(Value::as_table_mut)
                .and_then(|fields| fields.get_mut(field))
                .ok_or_else(fixture_error)?;
            *original = replacement.clone();
            program.reject(&input, field)?;
        }
    }
    let first_global_excess =
        issuer.validity(programs.lane, Case::new(MAX_STATUS_LENGTH, REVOCATION))?;
    programs.validity.reject(
        &reference_input(&first_global_excess, None)?,
        "first out-of-range signed index",
    )?;
    Ok(())
}

fn check_opening_rejections(
    programs: &Programs,
    issuer: &IssuerFixture,
) -> Result<(), ClaimAcirError> {
    let first_overlength = MAX_STATUS_LENGTH.checked_add(1).ok_or_else(fixture_error)?;
    let first_two_chunks = CHUNK_BITS.checked_add(1).ok_or_else(fixture_error)?;
    for (label, length, index, inactive) in [
        ("empty list", 0, 0, false),
        ("first overlength list", first_overlength, 0, false),
        (
            "valid signed index at list length",
            first_two_chunks,
            first_two_chunks,
            false,
        ),
        (
            "selected status bit is set",
            first_two_chunks,
            CHUNK_BITS,
            true,
        ),
    ] {
        let signed = issuer.validity(programs.lane, Case::new(index, SUSPENSION))?;
        let (opening, _) = StatusOpening::build(length, index, inactive)?;
        programs
            .status
            .reject(&reference_input(&signed, Some((length, &opening)))?, label)?;
    }

    let signed_first = issuer.validity(programs.lane, Case::new(0, REVOCATION))?;
    let (single, _) = StatusOpening::build(1, 0, false)?;
    let mut overlong = single.clone();
    overlong.depth = 1;
    overlong.root = commit(1, &node(&leaf(&single.chunk)?, &overlong.siblings[0])?)?;
    programs.status.reject(
        &reference_input(&signed_first, Some((1, &overlong)))?,
        "noncanonical longer path",
    )?;

    let mut dirty_padding = single;
    dirty_padding.siblings[MAX_DEPTH - 1][DIGEST_BYTES - 1] = 1;
    programs.status.reject(
        &reference_input(&signed_first, Some((1, &dirty_padding)))?,
        "nonzero inactive sibling",
    )?;

    let (mut shortened, _) = StatusOpening::build(first_two_chunks, 0, false)?;
    shortened.siblings = [DigestBytes::default(); MAX_DEPTH];
    shortened.depth = 0;
    shortened.root = commit(first_two_chunks, &leaf(&shortened.chunk)?)?;
    programs.status.reject(
        &reference_input(&signed_first, Some((first_two_chunks, &shortened)))?,
        "noncanonical shorter path",
    )?;

    let signed_right = issuer.validity(programs.lane, Case::new(CHUNK_BITS, REVOCATION))?;
    let (mut swapped, _) = StatusOpening::build(first_two_chunks, CHUNK_BITS, false)?;
    swapped.root = commit(
        first_two_chunks,
        &node(&leaf(&swapped.chunk)?, &swapped.siblings[0])?,
    )?;
    programs.status.reject(
        &reference_input(&signed_right, Some((first_two_chunks, &swapped)))?,
        "wrong child order",
    )?;
    Ok(())
}

struct Programs {
    validity: Program,
    status: Program,
    lane: HashLane,
}

impl Programs {
    fn accept(
        &self,
        issuer: &IssuerFixture,
        length: u64,
        depth: u32,
        case: Case,
    ) -> Result<(), ClaimAcirError> {
        let signed = issuer.validity(self.lane, case)?;
        let (opening, list) = StatusOpening::build(length, case.index, false)?;
        if opening.depth != depth {
            return Err(ClaimAcirError(Reason::PreparedStatusReferenceMismatch));
        }
        opening.compare_wallet(&list, length, case.index)?;
        let expected_validity = reference_input(&signed, None)?;
        let expected_status = reference_input(&signed, Some((length, &opening)))?;
        let current = current(&signed, length, &opening);
        self.validity.check(
            generate_validity(self.validity.json()?, &signed.into_inputs()),
            &expected_validity,
            case.index,
        )?;
        self.status.check(
            generate_current(self.status.json()?, &current),
            &expected_status,
            case.index,
        )
    }
}
