// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use acir::{circuit::Opcode, native_types::Witness, AcirField, FieldElement};

use super::{
    error::{ClaimAcirError, ClaimAcirErrorReason},
    layout::{ClaimMembershipInputs, BYTE_BITS, CLAIM_TREE_DEPTH, DIGEST_BYTES, DIGEST_LEN},
};

#[path = "merkle/affine.rs"]
mod affine;
#[path = "merkle/bindings.rs"]
pub(super) mod bindings;
#[path = "merkle/bundle_slots.rs"]
pub(super) mod bundle_slots;
#[path = "merkle/canonical.rs"]
mod canonical;
#[path = "merkle/common_credential_binding.rs"]
pub(super) mod common_credential_binding;
#[path = "merkle/common_root_attestation.rs"]
pub(super) mod common_root_attestation;
#[path = "merkle/common_root_claim_rules.rs"]
pub(super) mod common_root_claim_rules;
#[path = "merkle/common_root_joins.rs"]
pub(super) mod common_root_joins;
#[path = "merkle/common_root_lineage.rs"]
pub(super) mod common_root_lineage;
#[path = "merkle/common_root_subject_join.rs"]
pub(super) mod common_root_subject_join;
#[path = "merkle/equations.rs"]
mod equations;
#[path = "merkle/fixed_transcript.rs"]
mod fixed_transcript;
#[path = "merkle/inner.rs"]
pub(super) mod inner;
#[path = "merkle/input_guards.rs"]
pub(super) mod input_guards;
#[path = "merkle/mutations.rs"]
mod mutations;
#[path = "merkle/poseidon.rs"]
mod poseidon;
#[path = "merkle/prepared_authorization.rs"]
pub(super) mod prepared_authorization;
#[path = "merkle/prepared_binding.rs"]
pub(super) mod prepared_binding;
#[path = "merkle/prepared_inputs.rs"]
pub(super) mod prepared_inputs;
#[path = "merkle/prepared_signatures.rs"]
pub(super) mod prepared_signatures;
#[path = "merkle/request_session.rs"]
pub(super) mod request_session;
#[path = "merkle/sha.rs"]
mod sha;
#[path = "merkle/signed_status.rs"]
pub(super) mod signed_status;
#[path = "merkle/signed_transcript.rs"]
mod signed_transcript;
#[path = "merkle/split_authorization.rs"]
pub(super) mod split_authorization;

use affine::{Affine, Values};
use equations::Equations;

const LEAF_TAG: &[u8; 5] = b"LEAF1";
const NODE_TAG: &[u8; 5] = b"NODE1";
const LINEAGE_NAME: &[u8] = b"reallyme.lineage.v1";
const LEVEL_COUNT: usize = 6;
const HASH_COUNT: usize = LEVEL_COUNT + 1;

type Digest = [Witness; DIGEST_LEN];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HashLane {
    Poseidon2,
    Sha256,
}

impl HashLane {
    pub(super) const fn directory(self) -> &'static str {
        match self {
            Self::Poseidon2 => "poseidon2",
            Self::Sha256 => "sha256",
        }
    }
}

pub(super) fn prove(
    lane: HashLane,
    opcodes: &[Opcode<FieldElement>],
    inputs: &ClaimMembershipInputs,
) -> Result<InnerStage, ClaimAcirError> {
    super::constraints::prove_shape(opcodes, inputs)?;
    let equations = Equations::new(opcodes);
    let (claim, root) = prove_hash_chain(lane, opcodes, &equations, inputs)?;
    for (position, (actual, expected)) in (0..DIGEST_BYTES).zip(
        root.digest
            .into_iter()
            .zip(digest_range(inputs.root_start)?),
    ) {
        if !equations.equal(actual, expected) {
            return Err(ClaimAcirError(ClaimAcirErrorReason::MissingRootEquality {
                position,
            }));
        }
    }
    Ok(claim)
}

fn prove_hash_chain(
    lane: HashLane,
    opcodes: &[Opcode<FieldElement>],
    equations: &Equations<'_>,
    inputs: &ClaimMembershipInputs,
) -> Result<(InnerStage, Stage), ClaimAcirError> {
    // The largest bounded quotient and remainder equation fits below
    // 2^128. This also covers word packing and canonical byte comparisons.
    if FieldElement::modulus().bits() <= equations::DIVISION_BOUND_BITS {
        return Err(ClaimAcirError(ClaimAcirErrorReason::UnsupportedField));
    }
    let (claim, stages) = match lane {
        HashLane::Poseidon2 => poseidon::trace(opcodes, equations)?,
        HashLane::Sha256 => sha::trace(opcodes, equations)?,
    };
    let [leaf, nodes @ ..] = &stages;
    if !verify_leaf(lane, opcodes, equations, leaf, &claim.digest, inputs) {
        return Err(ClaimAcirError(ClaimAcirErrorReason::InvalidLeafWiring));
    }
    let mut current = leaf.digest;
    let mut previous_end = leaf.end;
    for (position, stage) in (0..CLAIM_TREE_DEPTH).zip(nodes) {
        let offset = position
            .checked_mul(DIGEST_BYTES)
            .and_then(|offset| inputs.path_start.checked_add(offset))
            .ok_or(ClaimAcirError(ClaimAcirErrorReason::InvalidAbi))?;
        let sibling = digest_range(offset)?;
        if !sibling
            .iter()
            .all(|witness| equations.fits(*witness, BYTE_BITS))
        {
            return Err(ClaimAcirError(ClaimAcirErrorReason::MissingByteRange));
        }
        let flags = equations.direction_flags(inputs.index, position);
        if flags.is_empty() {
            return Err(ClaimAcirError(ClaimAcirErrorReason::MissingDirection {
                level: position,
            }));
        }
        let before = opcodes
            .get(previous_end..stage.end)
            .ok_or(ClaimAcirError(ClaimAcirErrorReason::InvalidHashTrace))?;
        // Exactly two cases exhaust the proved Boolean bit. Use distinct
        // symbolic bytes for both children and never evaluate a hash of them.
        let correct = flags.iter().any(|flag| {
            [true, false].into_iter().all(|current_on_left| {
                let mut values = equations.constants.clone();
                let symbols: Values = current
                    .iter()
                    .chain(&sibling)
                    .map(|witness| (*witness, Affine::witness(*witness)))
                    .collect();
                if symbols.len() != 2 * DIGEST_LEN || symbols.contains_key(flag) {
                    return false;
                }
                values.extend(symbols.clone());
                values.insert(*flag, Affine::constant(FieldElement::from(current_on_left)));
                let (left, right) = if current_on_left {
                    (&current, &sibling)
                } else {
                    (&sibling, &current)
                };
                let preimage = tagged_preimage(NODE_TAG, left, right);
                match lane {
                    HashLane::Poseidon2 => poseidon::verify_hash(before, stage, values, &preimage),
                    HashLane::Sha256 => {
                        sha::verify_hash(before, stage, values, &symbols, &preimage)
                    }
                }
            })
        });
        if !correct {
            return Err(ClaimAcirError(ClaimAcirErrorReason::InvalidHashWiring {
                level: position,
            }));
        }
        current = stage.digest;
        previous_end = stage.end;
    }
    let root = stages
        .into_iter()
        .last()
        .ok_or(ClaimAcirError(ClaimAcirErrorReason::InvalidHashTrace))?;
    Ok((claim, root))
}

pub(super) fn check_mutations(
    lane: HashLane,
    opcodes: &[Opcode<FieldElement>],
    inputs: &ClaimMembershipInputs,
) -> Result<(), ClaimAcirError> {
    mutations::check(lane, opcodes, inputs)
}

struct Stage {
    end: usize,
    digest: Digest,
    hashes: Vec<usize>,
}

pub(super) struct InnerStage {
    first_hash: usize,
    leaf_start: usize,
    digest: Digest,
    field_output: Option<Witness>,
}

fn digest_range(start: u32) -> Result<Digest, ClaimAcirError> {
    let end = start
        .checked_add(DIGEST_BYTES)
        .ok_or(ClaimAcirError(ClaimAcirErrorReason::InvalidAbi))?;
    let witnesses: Vec<_> = (start..end).map(Witness).collect();
    witnesses
        .try_into()
        .map_err(|_| ClaimAcirError(ClaimAcirErrorReason::InvalidAbi))
}

fn tagged_preimage(tag: &[u8; 5], left: &Digest, right: &Digest) -> Vec<Affine> {
    tag.iter()
        .map(|byte| Affine::constant(FieldElement::from(u32::from(*byte))))
        .chain(left.iter().chain(right).copied().map(Affine::witness))
        .collect()
}

fn verify_leaf(
    lane: HashLane,
    opcodes: &[Opcode<FieldElement>],
    equations: &Equations<'_>,
    leaf: &Stage,
    inner: &Digest,
    inputs: &ClaimMembershipInputs,
) -> bool {
    let Ok(name) = digest_range(inputs.name_start) else {
        return false;
    };
    if !name
        .iter()
        .all(|witness| equations.fits(*witness, BYTE_BITS))
    {
        return false;
    }
    let Some(before) = opcodes.get(..leaf.end) else {
        return false;
    };
    let symbols: Values = name
        .iter()
        .chain(inner)
        .map(|witness| (*witness, Affine::witness(*witness)))
        .collect();
    let mut values = equations.constants.clone();
    if symbols.len() != 2 * DIGEST_LEN || !inner.iter().all(|byte| equations.fits(*byte, BYTE_BITS))
    {
        return false;
    }
    values.extend(symbols.clone());
    let preimage = tagged_preimage(LEAF_TAG, &name, inner);
    match lane {
        HashLane::Poseidon2 => poseidon::verify_hash(before, leaf, values, &preimage),
        HashLane::Sha256 => sha::verify_hash(before, leaf, values, &symbols, &preimage),
    }
}
