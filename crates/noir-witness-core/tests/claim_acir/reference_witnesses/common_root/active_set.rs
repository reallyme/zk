// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    circuits::ZkCircuitStage,
    common_root::{ZkCommonCredentialRootActiveSet, ZkVerifiedRootStatusSnapshot},
};
use reallyme_zk_noir_witness_core::{
    circuits::common_credential_root_v1_root_status::{
        generate_witness_from_artifact_json as generate,
        CommonCredentialRootV1RootStatusInputs as Inputs,
        CommonCredentialRootV1RootStatusPrivateInputs as Private,
        CommonCredentialRootV1RootStatusPublicInputs as Public,
    },
    ActiveStatusRoot, AttestationId, AttestationJoinHash, AudienceHash, ChallengeNonceHash,
    CommonCredentialRootStatusIndex, CommonCredentialRootStatusPath,
    CommonCredentialRootStatusPathLength, JoinSalt, MerkleSiblingHash, RootCommitment,
    RootJoinHash, SecretInputs, TransactionDataHash,
};
use toml::Table;

use super::{
    fixture_error, hash, program, replace, value, ClaimAcirError, DigestBytes, HashLane, Program,
    PublicWitness, Reason, Request, AUDIENCE, BASE_REQUEST, DIGEST_BYTES, ROOT,
    SINGLE_BIT_JOIN_SALT_REQUEST, TRANSACTION, ZERO_JOIN_SALT_REQUEST,
};

const MAX_DEPTH: usize = 20;
const CAPACITY: u32 = 1 << MAX_DEPTH;
const EARLIER_ATTESTATION: DigestBytes = [0x01; DIGEST_BYTES];
const LATER_ATTESTATION: DigestBytes = [u8::MAX; DIGEST_BYTES];
const PUBLIC_NAMES: [&str; 6] = [
    "challenge",
    "audience_hash",
    "transaction_data_hash",
    "active_status_root",
    "root_join",
    "attestation_join",
];

fn load(lane: HashLane) -> Result<Program, ClaimAcirError> {
    program(
        lane,
        ZkCircuitStage::RootStatus,
        "root_status",
        "status",
        &PUBLIC_NAMES,
    )
}

pub(super) fn capture(
    lane: HashLane,
    attestation: DigestBytes,
    request: Request,
    include_alternate: bool,
) -> Result<(ActiveSetWitness, Option<ActiveSetWitness>), ClaimAcirError> {
    let program = load(lane)?;
    let original = capture_opening(&program, request, Opening::build(attestation, 1, 1)?)?;
    let alternate = if include_alternate {
        // Only the unrelated attestation leaves the active set. The same
        // selected attestation is now a singleton with a depth-zero opening.
        Some(capture_opening(
            &program,
            request,
            Opening::build(attestation, 0, 0)?,
        )?)
    } else {
        None
    };
    Ok((original, alternate))
}

fn capture_opening(
    program: &Program,
    request: Request,
    opening: Opening,
) -> Result<ActiveSetWitness, ClaimAcirError> {
    let witness = program.capture(
        generate(program.json()?, &opening.inputs(request)?),
        &opening.table(request)?,
        u64::from(opening.index),
    )?;
    Ok(ActiveSetWitness { witness, opening })
}

pub(super) struct ActiveSetWitness {
    pub(super) witness: PublicWitness,
    opening: Opening,
}

impl ActiveSetWitness {
    pub(super) fn root(&self) -> DigestBytes {
        self.opening.status_root
    }

    pub(super) fn compare_wallet(
        &self,
        snapshot: ZkVerifiedRootStatusSnapshot,
        now: u64,
    ) -> Result<(), ClaimAcirError> {
        let ids = [EARLIER_ATTESTATION, self.opening.attestation];
        let mismatch = ClaimAcirError(Reason::CommonRootReferenceMismatch);
        let published = match (self.opening.depth, self.opening.index) {
            (0, 0) => &ids[1..],
            (1, 1) => ids.as_slice(),
            _ => return Err(mismatch),
        };
        let set = ZkCommonCredentialRootActiveSet::try_from_sorted_ids(published)
            .map_err(|_| mismatch)?;
        let actual = set
            .open_against(snapshot, now, &self.opening.attestation)
            .map_err(|_| mismatch)?;
        let depth = usize::try_from(self.opening.depth).map_err(|_| mismatch)?;
        let expected_path = self.opening.siblings.get(..depth).ok_or(mismatch)?;
        if set.root() != self.root()
            || actual.index() != self.opening.index
            || actual.siblings() != expected_path
        {
            return Err(mismatch);
        }
        Ok(())
    }
}

pub(super) fn check(lane: HashLane, attestation: DigestBytes) -> Result<(), ClaimAcirError> {
    let program = load(lane)?;
    for (depth, index) in [
        (0, 0),
        (1, 0),
        (1, 1),
        (MAX_DEPTH - 1, CAPACITY / 2 - 1),
        (MAX_DEPTH, 0),
        (MAX_DEPTH, 0b1010_1010_1010_1010_1010),
        (MAX_DEPTH, CAPACITY - 1),
    ] {
        let opening = Opening::build(attestation, depth, index)?;
        let sorted_ids: &[DigestBytes] = match (depth, index) {
            (0, 0) => &[attestation],
            (1, 0) => &[attestation, LATER_ATTESTATION],
            (1, 1) => &[EARLIER_ATTESTATION, attestation],
            _ => &[],
        };
        if !sorted_ids.is_empty() {
            let mismatch = ClaimAcirError(Reason::CommonRootReferenceMismatch);
            let published = ZkCommonCredentialRootActiveSet::try_from_sorted_ids(sorted_ids)
                .map_err(|_| mismatch)?;
            if published.root() != opening.status_root {
                return Err(mismatch);
            }
        }
        accept(&program, &opening, BASE_REQUEST)?;
    }

    let singleton = Opening::build(attestation, 0, 0)?;
    accept(&program, &singleton, SINGLE_BIT_JOIN_SALT_REQUEST)?;
    program.reject(
        &singleton.table(ZERO_JOIN_SALT_REQUEST)?,
        "zero salt with correctly derived root and attestation joins",
    )?;
    let single = singleton.table(BASE_REQUEST)?;
    let max = Opening::build(attestation, MAX_DEPTH, CAPACITY - 1)?.table(BASE_REQUEST)?;
    let right = Opening::build(attestation, 1, 1)?;
    let mut dirty = [DigestBytes::default(); MAX_DEPTH];
    dirty[MAX_DEPTH - 1][DIGEST_BYTES - 1] = 1;
    for (original, label, field, changed) in [
        (
            &single,
            "unused index bit at depth zero",
            "status_index",
            value(1_u32)?,
        ),
        (
            &max,
            "first index above capacity",
            "status_index",
            value(CAPACITY)?,
        ),
        (
            &max,
            "first depth above capacity",
            "status_path_len",
            value(MAX_DEPTH + 1)?,
        ),
        (
            &single,
            "nonzero unused sibling",
            "status_path",
            value(dirty)?,
        ),
        (
            &max,
            "wrong attestation identifier",
            "attestation_id",
            value([0xc2_u8; DIGEST_BYTES])?,
        ),
        (
            &max,
            "wrong root join",
            "root_join",
            value(DigestBytes::default())?,
        ),
        (
            &max,
            "wrong attestation join",
            "attestation_join",
            value(DigestBytes::default())?,
        ),
    ] {
        let mut invalid = original.clone();
        replace(&mut invalid, field, changed)?;
        program.reject(&invalid, label)?;
    }
    let mut changed = right.table(BASE_REQUEST)?;
    let genuine_leaf = attestation_leaf(&attestation)?;
    let sibling = &right.siblings[0];
    let issuer_leaf = hash(HashLane::Sha256, &[b"RMCSL1", &attestation])?;
    for (label, root) in [
        (
            "root for the opposite child order",
            branch(&genuine_leaf, sibling)?,
        ),
        (
            "issuer chunk domain at the active leaf",
            branch(sibling, &issuer_leaf)?,
        ),
        (
            "issuer node domain at the active parent",
            hash(HashLane::Sha256, &[b"RMCSN1", sibling, &genuine_leaf])?,
        ),
    ] {
        replace(&mut changed, "active_status_root", value(root)?)?;
        program.reject(&changed, label)?;
    }
    Ok(())
}

fn accept(program: &Program, opening: &Opening, request: Request) -> Result<(), ClaimAcirError> {
    program.check(
        generate(program.json()?, &opening.inputs(request)?),
        &opening.table(request)?,
        u64::from(opening.index),
    )
}

struct Opening {
    attestation: DigestBytes,
    index: u32,
    depth: u32,
    status_root: DigestBytes,
    siblings: [DigestBytes; MAX_DEPTH],
}

impl Opening {
    fn inputs(&self, request: Request) -> Result<Inputs, ClaimAcirError> {
        let length =
            CommonCredentialRootStatusPathLength::new(self.depth).map_err(|_| fixture_error())?;
        Ok(Inputs {
            public_inputs: Public {
                challenge_nonce_hash: ChallengeNonceHash::new(request.challenge),
                audience_hash: AudienceHash::new(AUDIENCE),
                transaction_data_hash: TransactionDataHash::new(TRANSACTION),
                active_status_root: ActiveStatusRoot::new(self.status_root),
                root_join_hash: RootJoinHash::new(request.join(b"RMRJOIN1", &[&ROOT])?),
                attestation_join_hash: AttestationJoinHash::new(
                    request.join(b"RMATJOIN1", &[&self.attestation])?,
                ),
            },
            private_inputs: SecretInputs::new(Private {
                root: RootCommitment::new(ROOT),
                attestation_id: AttestationId::new(self.attestation),
                join_salt: JoinSalt::new(*request.join_salt),
                status_index: CommonCredentialRootStatusIndex::new(self.index),
                status_path: CommonCredentialRootStatusPath::new(
                    self.siblings.map(MerkleSiblingHash::new),
                    length,
                ),
            }),
        })
    }

    fn build(attestation: DigestBytes, depth: usize, index: u32) -> Result<Self, ClaimAcirError> {
        let mut siblings = [DigestBytes::default(); MAX_DEPTH];
        let active = siblings.get_mut(..depth).ok_or_else(fixture_error)?;
        let mut status_root = attestation_leaf(&attestation)?;
        let mut position = index;
        for (level, sibling) in active.iter_mut().enumerate() {
            let parent = position / 2;
            let first_child = parent.checked_mul(2).ok_or_else(fixture_error)?;
            let offset = position
                .checked_sub(first_child)
                .ok_or_else(fixture_error)?;
            let child = usize::try_from(offset).map_err(|_| fixture_error())?;
            let level = u32::try_from(level).map_err(|_| fixture_error())?;
            // A synthetic commitment for each adjacent subtree suffices to
            // construct a concrete opening even at the full 20-level depth.
            *sibling = if depth == 1 {
                attestation_leaf(if position == 0 {
                    &LATER_ATTESTATION
                } else {
                    &EARLIER_ATTESTATION
                })?
            } else {
                let context = [level.to_be_bytes(), position.to_be_bytes()].concat();
                hash(
                    HashLane::Sha256,
                    &[b"active-set reference sibling", &context],
                )?
            };
            let mut children = [*sibling; 2];
            *children.get_mut(child).ok_or_else(fixture_error)? = status_root;
            status_root = branch(&children[0], &children[1])?;
            position = parent;
        }
        if position != 0 {
            return Err(fixture_error());
        }
        Ok(Self {
            attestation,
            index,
            depth: u32::try_from(depth).map_err(|_| fixture_error())?,
            status_root,
            siblings,
        })
    }

    fn table(&self, request: Request) -> Result<Table, ClaimAcirError> {
        let mut input = request.table()?;
        for (field, datum) in [
            ("active_status_root", value(self.status_root)?),
            ("root_join", value(request.join(b"RMRJOIN1", &[&ROOT])?)?),
            (
                "attestation_join",
                value(request.join(b"RMATJOIN1", &[&self.attestation])?)?,
            ),
            ("root", value(ROOT)?),
            ("attestation_id", value(self.attestation)?),
            ("join_salt", value(*request.join_salt)?),
            ("status_index", value(self.index)?),
            ("status_path_len", value(self.depth)?),
            ("status_path", value(self.siblings)?),
        ] {
            input.insert(field.into(), datum);
        }
        Ok(input)
    }
}

fn attestation_leaf(id: &DigestBytes) -> Result<DigestBytes, ClaimAcirError> {
    hash(HashLane::Sha256, &[b"RMSTL2", id])
}

fn branch(left: &DigestBytes, right: &DigestBytes) -> Result<DigestBytes, ClaimAcirError> {
    hash(HashLane::Sha256, &[b"RMSTN1", left, right])
}
