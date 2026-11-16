// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::fs;

use acir::{native_types::WitnessStack, AcirField, FieldElement};
use bn254_blackbox_solver::poseidon2_permutation;
use noirc_abi::{input_parser::InputValue, Abi};
use reallyme_zk_noir_witness_core::{
    generate_witness_from_artifact_json_and_toml, CompiledProgramArtifactJson,
    SerializedWitnessStack, WitnessErrorReason,
};
use sha2::{Digest, Sha256};
use toml::{Table, Value};

use super::{
    circuit_directory, merkle::HashLane, parse_artifact, read_artifact, ClaimAcirError,
    ClaimAcirErrorReason as Reason, CLAIM_V1, COMPILED_CLAIM,
};

const PRIVATE_CLAIM: &str = "families/private_persona_claim_v1/claim";
const COMPILED_PRIVATE: &str = "target/credential_private_persona_claim_v1_claim.json";
const MAX_VALUE: usize = 64;
const DEPTH: usize = 6;
const LEAVES: usize = 1 << DEPTH;
const SALT: ClaimSaltBytes = [0x69; 16];
const ZERO_CLAIM_SALT: ClaimSaltBytes = [0; 16];
const SINGLE_BIT_CLAIM_SALT: ClaimSaltBytes = {
    let mut bytes = ZERO_CLAIM_SALT;
    bytes[bytes.len() - 1] = 1;
    bytes
};
const DIGEST_BYTES: usize = 32;
const CLAIM_OVERHEAD: usize = 4 + 4 + SALT.len();
const SHA256_MAX_SINGLE_BLOCK_INPUT: usize = 55;
const SHA256_TRANSITION: usize = SHA256_MAX_SINGLE_BLOCK_INPUT - CLAIM_OVERHEAD;
const POSEIDON_RATE: usize = 3;
const POSEIDON_STATE: usize = 4;
const POSEIDON_LENGTH_SHIFT: u32 = 64;
const PUBLIC_INPUTS: [&str; 11] = [
    "pk_issuer_x",
    "pk_issuer_y",
    "challenge",
    "audience_hash",
    "transaction_data_hash",
    "expiry_unix",
    "session_binding",
    "credential_binding",
    "val_len",
    "val_pub",
    "name_hash",
];

type DigestBytes = [u8; DIGEST_BYTES];
type ClaimPath = [DigestBytes; DEPTH];
type ClaimSaltBytes = [u8; 16];

#[test]
#[ignore = "requires pinned Noir artifacts; run scripts/check-claim-acir.sh with claim"]
fn credential_subject_claim_v1_acir_accepts_reference_witnesses() -> Result<(), ClaimAcirError> {
    check(CLAIM_V1, COMPILED_CLAIM)
}

#[test]
#[ignore = "requires pinned Noir artifacts; run scripts/check-claim-acir.sh with private-claim"]
fn private_persona_acir_accepts_reference_witnesses() -> Result<(), ClaimAcirError> {
    check(PRIVATE_CLAIM, COMPILED_PRIVATE)
}

fn check(circuit: &str, filename: &str) -> Result<(), ClaimAcirError> {
    for lane in [HashLane::Sha256, HashLane::Poseidon2] {
        let directory = circuit_directory(lane, circuit)?;
        let bytes = read_artifact(&directory.join(filename))?;
        let artifact = parse_artifact(&bytes)?;
        let json = CompiledProgramArtifactJson::try_from_bytes(&bytes)
            .map_err(|_| ClaimAcirError(Reason::InvalidArtifact))?;
        let mut public_abi = artifact.abi;
        if public_abi.return_type.is_some() {
            return Err(ClaimAcirError(Reason::InvalidAbi));
        }
        public_abi
            .parameters
            .retain(|parameter| parameter.is_public());
        // Reuse synthetic signatures over the envelope and holder keys. The
        // claim, its root, and the public credential binding are built afresh.
        let seed = read_seed(&directory)?;

        for (length, index, salt) in [
            (1, 0, SINGLE_BIT_CLAIM_SALT),
            (1, LEAVES - 1, SALT),
            (SHA256_TRANSITION, 21, SALT),
            (SHA256_TRANSITION + 1, 42, SALT),
            (MAX_VALUE, 0, SALT),
            (MAX_VALUE, LEAVES - 1, SALT),
        ] {
            let case = reference_input(lane, &seed, length, index, &salt)?;
            let source = toml::to_string(&case).map_err(|_| fixture_error())?;
            let serialized =
                generate_witness_from_artifact_json_and_toml(json, &source).map_err(|error| {
                    ClaimAcirError(Reason::ReferenceWitnessRejected {
                        lane,
                        length,
                        index,
                        reason: error.reason,
                    })
                })?;
            check_witness_inputs(&public_abi, &serialized, &case, &PUBLIC_INPUTS)?;
        }

        // The resulting path and credential binding match the zero-salt leaf.
        let zero_salt = reference_input(lane, &seed, 1, 0, &ZERO_CLAIM_SALT)?;
        require_claim_rejection(json, &zero_salt, lane, "zero salt with matching root")?;

        let first = reference_input(lane, &seed, 1, 0, &SALT)?;
        let last = reference_input(lane, &seed, MAX_VALUE, LEAVES - 1, &SALT)?;
        let mut wrong_prefix = [0_u8; MAX_VALUE];
        wrong_prefix[0] = 2;
        let mut dirty_tail = [0_u8; MAX_VALUE];
        dirty_tail[0] = 1;
        dirty_tail[MAX_VALUE - 1] = 0xff;
        for (original, field, replacement) in [
            (&first, "val_len", value(0)?),
            (&last, "val_len", value(MAX_VALUE + 1)?),
            (&first, "val_pub", value(wrong_prefix.as_slice())?),
            (&first, "val_pub", value(dirty_tail.as_slice())?),
            (&first, "salt", value([0xa6_u8; SALT.len()])?),
            (&first, "index", value(1)?),
            (&last, "index", value(LEAVES)?),
            (&first, "path_len", value(DEPTH - 1)?),
            (&first, "credential_binding", value([0_u8; DIGEST_BYTES])?),
        ] {
            let mut altered = original.clone();
            altered.insert(field.into(), replacement);
            require_claim_rejection(json, &altered, lane, field)?;
        }
    }
    Ok(())
}

fn require_claim_rejection(
    json: CompiledProgramArtifactJson<'_>,
    input: &Table,
    lane: HashLane,
    case: &str,
) -> Result<(), ClaimAcirError> {
    let source = toml::to_string(input).map_err(|_| fixture_error())?;
    let outcome = generate_witness_from_artifact_json_and_toml(json, &source)
        .map(|_| ())
        .map_err(|error| error.reason);
    assert_eq!(
        outcome,
        Err(WitnessErrorReason::CircuitExecutionFailed),
        "{lane:?} {case}"
    );
    Ok(())
}

fn read_seed(directory: &std::path::Path) -> Result<Table, ClaimAcirError> {
    let source = fs::read_to_string(directory.join("Prover.toml")).map_err(|_| fixture_error())?;
    toml::from_str(&source).map_err(|_| fixture_error())
}

fn check_witness_inputs(
    abi: &Abi,
    serialized: &SerializedWitnessStack,
    expected: &Table,
    names: &[&str],
) -> Result<(), ClaimAcirError> {
    let mismatch = ClaimAcirError(Reason::ReferenceWitnessInputsMismatch);
    let stack =
        WitnessStack::<FieldElement>::deserialize(serialized.as_bytes()).map_err(|_| mismatch)?;
    let main = stack
        .peek()
        .filter(|item| item.index == 0)
        .ok_or(mismatch)?;
    let (actual, returned) = abi.decode(&main.witness).map_err(|_| mismatch)?;
    if returned.is_some() || actual.len() != names.len() {
        return Err(mismatch);
    }
    for name in names {
        let expected = reference_value(expected.get(*name).ok_or_else(fixture_error)?)?;
        if actual.get(*name) != Some(&expected) {
            return Err(mismatch);
        }
    }
    Ok(())
}

fn reference_value(value: &Value) -> Result<InputValue, ClaimAcirError> {
    if let Some(fields) = value.as_table() {
        return fields
            .iter()
            .map(|(name, field)| Ok((name.clone(), reference_value(field)?)))
            .collect::<Result<_, _>>()
            .map(InputValue::Struct);
    }
    if let Some(values) = value.as_array() {
        return values
            .iter()
            .map(reference_value)
            .collect::<Result<_, _>>()
            .map(InputValue::Vec);
    }
    let scalar = value
        .as_integer()
        .and_then(|value| u64::try_from(value).ok())
        // Noir TOML fixtures represent unsigned integers above i64::MAX as
        // decimal strings. Decode them independently of Noir's parser.
        .or_else(|| value.as_str()?.parse::<u64>().ok())
        .ok_or_else(fixture_error)?;
    Ok(InputValue::Field(FieldElement::from(u128::from(scalar))))
}

fn reference_input(
    lane: HashLane,
    seed: &Table,
    length: usize,
    index: usize,
    salt: &ClaimSaltBytes,
) -> Result<Table, ClaimAcirError> {
    let mut padded = [0_u8; MAX_VALUE];
    let prefix = padded.get_mut(..length).ok_or_else(fixture_error)?;
    // Nonzero bytes throughout make a prefix/tail or salt boundary shift visible.
    for (byte, sample) in prefix.iter_mut().zip(1..=u8::MAX) {
        *byte = sample;
    }
    let name = bytes(seed, "name_hash")?;
    let leaf = claim_leaf(lane, &name, prefix, salt)?;
    let tree = ReferenceTree::build(lane, [(index, leaf)])?;
    let root = tree.root()?;
    let path = tree.path(index)?;
    let binding = credential_binding(lane, seed, &root)?;

    let mut witness = seed.clone();
    for (key, field) in [
        ("val_len", value(length)?),
        ("val_pub", value(padded.as_slice())?),
        ("salt", value(salt.as_slice())?),
        ("index", value(index)?),
        ("path_len", value(DEPTH)?),
        ("path", value(path)?),
        ("merkle_root", value(root)?),
        ("credential_binding", value(binding)?),
    ] {
        if witness.insert(key.into(), field).is_none() {
            return Err(fixture_error());
        }
    }
    Ok(witness)
}

fn claim_leaf(
    lane: HashLane,
    name: &DigestBytes,
    prefix: &[u8],
    salt: &ClaimSaltBytes,
) -> Result<DigestBytes, ClaimAcirError> {
    let length = u32::try_from(prefix.len())
        .map_err(|_| fixture_error())?
        .to_be_bytes();
    let inner = hash(lane, &[b"CLM1", &length, prefix, salt])?;
    hash(lane, &[b"LEAF1", name, &inner])
}

fn credential_binding(
    lane: HashLane,
    seed: &Table,
    root: &DigestBytes,
) -> Result<DigestBytes, ClaimAcirError> {
    hash(
        lane,
        &[
            b"CREDB1",
            &bytes::<DIGEST_BYTES>(seed, "pk_issuer_x")?,
            &bytes::<DIGEST_BYTES>(seed, "pk_issuer_y")?,
            &bytes::<DIGEST_BYTES>(seed, "envelope_hash")?,
            root,
            &bytes::<DIGEST_BYTES>(seed, "challenge")?,
            &bytes::<DIGEST_BYTES>(seed, "audience_hash")?,
            &bytes::<DIGEST_BYTES>(seed, "transaction_data_hash")?,
            &expiry(seed)?.to_be_bytes(),
        ],
    )
}

fn expiry(seed: &Table) -> Result<u64, ClaimAcirError> {
    seed.get("expiry_unix")
        .and_then(Value::as_integer)
        .and_then(|expiry| u64::try_from(expiry).ok())
        .ok_or_else(fixture_error)
}

struct ReferenceTree {
    levels: Vec<Vec<DigestBytes>>,
}

impl ReferenceTree {
    fn build(
        lane: HashLane,
        selected: impl IntoIterator<Item = (usize, DigestBytes)>,
    ) -> Result<Self, ClaimAcirError> {
        let mut leaves: Vec<_> = (1..=u8::MAX)
            .take(LEAVES)
            .map(|byte| [byte; DIGEST_BYTES])
            .collect();
        for (index, leaf) in selected {
            *leaves.get_mut(index).ok_or_else(fixture_error)? = leaf;
        }
        let mut levels = vec![leaves];
        // Build parents from adjacent pairs in tree order, independently of
        // the verifier's reconstruction from individual direction bits.
        for _ in 0..DEPTH {
            let level = levels.last().ok_or_else(fixture_error)?;
            let (pairs, remainder) = level.as_chunks::<2>();
            if !remainder.is_empty() {
                return Err(fixture_error());
            }
            let parents = pairs
                .iter()
                .map(|[left, right]| hash(lane, &[b"NODE1", left, right]))
                .collect::<Result<_, _>>()?;
            levels.push(parents);
        }
        Ok(Self { levels })
    }

    fn root(&self) -> Result<DigestBytes, ClaimAcirError> {
        let Some([root]) = self.levels.last().map(Vec::as_slice) else {
            return Err(fixture_error());
        };
        Ok(*root)
    }

    fn path(&self, mut index: usize) -> Result<ClaimPath, ClaimAcirError> {
        let mut path = [[0; DIGEST_BYTES]; DEPTH];
        for (sibling, level) in path.iter_mut().zip(&self.levels) {
            *sibling = *level.get(index ^ 1).ok_or_else(fixture_error)?;
            index /= 2;
        }
        Ok(path)
    }
}

fn hash(lane: HashLane, fields: &[&[u8]]) -> Result<DigestBytes, ClaimAcirError> {
    let preimage = fields.concat();
    match lane {
        HashLane::Sha256 => Ok(Sha256::digest(preimage).into()),
        HashLane::Poseidon2 => {
            let length = u64::try_from(preimage.len()).map_err(|_| fixture_error())?;
            let iv = FieldElement::from(u128::from(length) << POSEIDON_LENGTH_SHIFT);
            let mut state = [FieldElement::zero(); POSEIDON_STATE];
            state[POSEIDON_RATE] = iv;
            for block in preimage.chunks(POSEIDON_RATE) {
                for (target, byte) in state.iter_mut().zip(block) {
                    *target += FieldElement::from(*byte);
                }
                state = poseidon2_permutation(&state)
                    .map_err(|_| fixture_error())?
                    .try_into()
                    .map_err(|_| fixture_error())?;
            }
            state[0]
                .to_be_bytes()
                .try_into()
                .map_err(|_| fixture_error())
        }
    }
}

fn bytes<const N: usize>(table: &Table, key: &str) -> Result<[u8; N], ClaimAcirError> {
    let field = table.get(key).ok_or_else(fixture_error)?;
    let bytes: Vec<u8> = field.clone().try_into().map_err(|_| fixture_error())?;
    bytes.try_into().map_err(|_| fixture_error())
}

fn value<T: serde::Serialize>(input: T) -> Result<Value, ClaimAcirError> {
    Value::try_from(input).map_err(|_| fixture_error())
}

fn fixture_error() -> ClaimAcirError {
    ClaimAcirError(Reason::InvalidReferenceFixture)
}
#[path = "reference_witnesses/baseline.rs"]
mod baseline;
#[path = "reference_witnesses/bundle.rs"]
mod bundle;
#[path = "reference_witnesses/common_root.rs"]
mod common_root;
#[path = "reference_witnesses/prepared.rs"]
mod prepared;
#[path = "reference_witnesses/prepared_claim.rs"]
mod prepared_claim;
#[path = "reference_witnesses/prepared_status.rs"]
mod prepared_status;
#[path = "reference_witnesses/status_tree.rs"]
mod status_tree;
