// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Checks claim constraints and prepared public-input layouts against pinned Noir artifacts.

use std::{
    env,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

use noirc_artifacts::program::ProgramArtifact;
use reallyme_zk_noir_witness_core::MAX_COMPILED_PROGRAM_ARTIFACT_JSON_BYTES;

#[path = "claim_acir/bundle.rs"]
mod bundle;
#[path = "claim_acir/common_root_abi.rs"]
mod common_root_abi;
#[path = "claim_acir/constraints.rs"]
mod constraints;
#[path = "claim_acir/error.rs"]
mod error;
#[path = "claim_acir/layout.rs"]
mod layout;
#[path = "claim_acir/merkle.rs"]
mod merkle;
#[path = "claim_acir/mutations.rs"]
mod mutations;
#[path = "claim_acir/prepared_abi.rs"]
mod prepared_abi;
#[path = "claim_acir/private_claim.rs"]
mod private_claim;
#[path = "claim_acir/reference_witnesses.rs"]
mod reference_witnesses;
#[path = "claim_acir/split_authorization.rs"]
mod split_authorization;

use error::{ClaimAcirError, ClaimAcirErrorReason};
use layout::{ClaimInputs, ClaimMembershipInputs};
use merkle::input_guards::InputGuards;

const CIRCUITS_ROOT_ENV: &str = "REALLYME_ZK_CLAIM_ACIR_CIRCUITS_ROOT";
const PINNED_NOIR_VERSION: &str = "1.0.0+275d3ab1a5c916c6ea73e8d6b943f685f574500c";
const COMPILED_CLAIM: &str = "target/credential_credential_subject_claim_v1_claim.json";
const CLAIM_V1: &str = "families/credential_subject_claim_v1/claim";

#[test]
#[ignore = "requires both fresh, pinned Noir claim artifacts; run scripts/check-claim-acir.sh"]
fn credential_subject_claim_v1_acir_enforces_bindings() -> Result<(), ClaimAcirError> {
    for lane in [merkle::HashLane::Poseidon2, merkle::HashLane::Sha256] {
        let artifact = load_lane(lane)?;
        let circuit = claim_circuit(&artifact)?;
        let inputs = ClaimInputs::from_abi(&artifact.abi, circuit)?;
        let binding = &inputs.binding;
        let guards = InputGuards::new(&circuit.opcodes);
        guards.check_request([binding.challenge, binding.audience, binding.transaction])?;
        guards.check_claim_credential(
            [binding.issuer_x, binding.issuer_y],
            [binding.subject_x, binding.subject_y],
            binding.envelope,
            inputs.membership.root_start,
        )?;
        assert_eq!(
            merkle::bindings::prove(lane, &circuit.opcodes, &inputs),
            Ok(()),
            "{lane:?}"
        );
        merkle::bindings::mutations::check(lane, &circuit.opcodes, &inputs)?;
    }
    Ok(())
}

#[test]
#[ignore = "requires both fresh, pinned Noir claim artifacts; run scripts/check-claim-acir.sh"]
fn credential_subject_claim_v1_acir_enforces_digest_and_merkle_path() -> Result<(), ClaimAcirError>
{
    for lane in [merkle::HashLane::Poseidon2, merkle::HashLane::Sha256] {
        let artifact = load_lane(lane)?;
        let circuit = claim_circuit(&artifact)?;
        let inputs = ClaimInputs::from_abi(&artifact.abi, circuit)?;
        assert_eq!(
            check_membership(lane, &circuit.opcodes, &inputs.membership),
            Ok(()),
            "{lane:?}"
        );
    }
    Ok(())
}

fn check_membership(
    lane: merkle::HashLane,
    opcodes: &[acir::circuit::Opcode<acir::FieldElement>],
    inputs: &ClaimMembershipInputs,
) -> Result<(), ClaimAcirError> {
    let inner = merkle::prove(lane, opcodes, inputs)?;
    merkle::inner::prove(lane, opcodes, inputs, &inner)?;
    merkle::inner::mutations::check(lane, opcodes, inputs, &inner)?;
    mutations::check(opcodes, inputs)?;
    merkle::check_mutations(lane, opcodes, inputs)
}

fn load_lane(lane: merkle::HashLane) -> Result<ProgramArtifact, ClaimAcirError> {
    load_artifact(&circuit_directory(lane, CLAIM_V1)?.join(COMPILED_CLAIM))
}

fn circuit_directory(lane: merkle::HashLane, relative: &str) -> Result<PathBuf, ClaimAcirError> {
    let root = env::var_os(CIRCUITS_ROOT_ENV)
        .map(PathBuf::from)
        .ok_or(ClaimAcirError(ClaimAcirErrorReason::ArtifactUnavailable))?;
    Ok(root.join(lane.directory()).join(relative))
}

fn claim_circuit(
    artifact: &ProgramArtifact,
) -> Result<&acir::circuit::Circuit<acir::FieldElement>, ClaimAcirError> {
    let [circuit] = artifact.bytecode.functions.as_slice() else {
        return Err(ClaimAcirError(ClaimAcirErrorReason::InvalidCircuit));
    };
    if circuit.function_name != "main" {
        return Err(ClaimAcirError(ClaimAcirErrorReason::InvalidCircuit));
    }
    Ok(circuit)
}

fn load_artifact(path: &Path) -> Result<ProgramArtifact, ClaimAcirError> {
    parse_artifact(&read_artifact(path)?)
}

fn read_artifact(path: &Path) -> Result<Vec<u8>, ClaimAcirError> {
    let artifact =
        File::open(path).map_err(|_| ClaimAcirError(ClaimAcirErrorReason::ArtifactUnavailable))?;
    let limit = MAX_COMPILED_PROGRAM_ARTIFACT_JSON_BYTES
        .checked_add(1)
        .and_then(|limit| u64::try_from(limit).ok())
        .ok_or(ClaimAcirError(ClaimAcirErrorReason::ArtifactTooLarge))?;
    let mut bytes = Vec::new();
    artifact
        .take(limit)
        .read_to_end(&mut bytes)
        .map_err(|_| ClaimAcirError(ClaimAcirErrorReason::ArtifactUnavailable))?;
    if bytes.len() > MAX_COMPILED_PROGRAM_ARTIFACT_JSON_BYTES {
        return Err(ClaimAcirError(ClaimAcirErrorReason::ArtifactTooLarge));
    }

    Ok(bytes)
}

fn parse_artifact(bytes: &[u8]) -> Result<ProgramArtifact, ClaimAcirError> {
    // The runner compiles from local source with the pinned executable.
    let artifact: ProgramArtifact = serde_json::from_slice(bytes)
        .map_err(|_| ClaimAcirError(ClaimAcirErrorReason::InvalidArtifact))?;
    if artifact.noir_version != PINNED_NOIR_VERSION {
        return Err(ClaimAcirError(ClaimAcirErrorReason::InvalidArtifact));
    }
    Ok(artifact)
}
