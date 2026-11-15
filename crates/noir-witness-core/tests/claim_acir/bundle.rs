// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{env, path::PathBuf};

use acir::{circuit::Circuit, native_types::Witness, FieldElement as F};
use noirc_abi::Abi;
use reallyme_zk_api::circuits::{
    ZkCircuitFamily as Family, ZkCircuitRef, ZkCircuitStage as Stage,
    ZkCredentialHashAlgorithm as Lane,
};

use crate::error::NonzeroInput;

use super::{
    claim_circuit,
    layout::{
        private, public, read_offsets, ClaimMembershipInputs, Parameter, Shape, BUNDLE_SLOTS,
        CLAIM_TREE_DEPTH, CLAIM_VALUE_BYTES, DIGEST_BYTES, EXPIRY_BITS, INTEGER_BITS, SALT_BYTES,
        SIGNATURE_BYTES,
    },
    load_artifact,
    merkle::{
        bundle_slots::{self, digest, SLOT_COUNT},
        common_credential_binding,
        common_root_claim_rules::check_subject_separation,
        input_guards::InputGuards,
        prepared_authorization::Signer,
        prepared_signatures::{self, Edge},
        request_session::{self, Authority},
        split_authorization::check_subject_binding,
        HashLane,
    },
    ClaimAcirError, ClaimAcirErrorReason as Reason, CIRCUITS_ROOT_ENV,
};

const COMMON_ABI: [Parameter; 15] = [
    public("pk_issuer_x", Shape::Bytes(DIGEST_BYTES)),
    public("pk_issuer_y", Shape::Bytes(DIGEST_BYTES)),
    public("challenge", Shape::Bytes(DIGEST_BYTES)),
    public("audience_hash", Shape::Bytes(DIGEST_BYTES)),
    public("transaction_data_hash", Shape::Bytes(DIGEST_BYTES)),
    public("expiry_unix", Shape::Unsigned(EXPIRY_BITS)),
    public("session_binding", Shape::Bytes(DIGEST_BYTES)),
    public("credential_binding", Shape::Bytes(DIGEST_BYTES)),
    public("bundle_count", Shape::Unsigned(INTEGER_BITS)),
    public("bundle_hash", Shape::Bytes(DIGEST_BYTES)),
    private("envelope_hash", Shape::Bytes(DIGEST_BYTES)),
    private("merkle_root", Shape::Bytes(DIGEST_BYTES)),
    private("issuer_subject_bind_sig", Shape::Bytes(SIGNATURE_BYTES)),
    private("pk_subject_x", Shape::Bytes(DIGEST_BYTES)),
    private("pk_subject_y", Shape::Bytes(DIGEST_BYTES)),
];
const PERSONA_ABI: [Parameter; 3] = [
    private("pk_persona_x", Shape::Bytes(DIGEST_BYTES)),
    private("pk_persona_y", Shape::Bytes(DIGEST_BYTES)),
    private("subject_link_sig", Shape::Bytes(SIGNATURE_BYTES)),
];
const SLOTS_ABI: [Parameter; 7] = [
    private(
        "val_lens",
        Shape::Array(BUNDLE_SLOTS, &Shape::Unsigned(INTEGER_BITS)),
    ),
    private(
        "val_pubs",
        Shape::Array(BUNDLE_SLOTS, &Shape::Bytes(CLAIM_VALUE_BYTES)),
    ),
    private(
        "name_hashes",
        Shape::Array(BUNDLE_SLOTS, &Shape::Bytes(DIGEST_BYTES)),
    ),
    private(
        "salts",
        Shape::Array(BUNDLE_SLOTS, &Shape::Bytes(SALT_BYTES)),
    ),
    private(
        "indices",
        Shape::Array(BUNDLE_SLOTS, &Shape::Unsigned(INTEGER_BITS)),
    ),
    private(
        "path_lens",
        Shape::Array(BUNDLE_SLOTS, &Shape::Unsigned(INTEGER_BITS)),
    ),
    private("paths", Shape::Array(BUNDLE_SLOTS, &Shape::Path)),
];

#[test]
#[ignore = "requires pinned Noir artifacts; run scripts/check-claim-acir.sh with bundle"]
fn four_claim_bundle_acir_sha256() -> Result<(), ClaimAcirError> {
    check_bundle(Lane::Sha256, HashLane::Sha256)
}

#[test]
#[ignore = "requires pinned Noir artifacts; run scripts/check-claim-acir.sh with bundle"]
fn four_claim_bundle_acir_poseidon2() -> Result<(), ClaimAcirError> {
    check_bundle(Lane::Poseidon2, HashLane::Poseidon2)
}

#[test]
#[ignore = "requires pinned Noir artifacts; run scripts/check-claim-acir.sh with bundle-hash"]
fn four_claim_bundle_hash_sha256() -> Result<(), ClaimAcirError> {
    check_bundle_hash(Lane::Sha256, HashLane::Sha256)
}

#[test]
#[ignore = "requires pinned Noir artifacts; run scripts/check-claim-acir.sh with bundle-hash"]
fn four_claim_bundle_hash_poseidon2() -> Result<(), ClaimAcirError> {
    check_bundle_hash(Lane::Poseidon2, HashLane::Poseidon2)
}

fn check_bundle_hash(lane: Lane, hash: HashLane) -> Result<(), ClaimAcirError> {
    for_each_bundle(lane, |source, abi, circuit| {
        let (common, _, starts) = offsets(abi, circuit, source.family)?;
        let [_, _, challenge, audience, transaction, expiry, _, _, count, published, _, root, ..] =
            common;
        let slots = read_slots(root, starts)?;
        assert_eq!(
            digest::check(
                hash,
                &circuit.opcodes,
                digest::BundleInputs {
                    request: [challenge, audience, transaction],
                    expiry: Witness(expiry),
                    count: Witness(count),
                    published,
                    slots: &slots,
                }
            ),
            Ok(()),
            "{source:?} bundle transcript"
        );
        Ok(())
    })
}

fn for_each_bundle(
    lane: Lane,
    check: impl Fn(ZkCircuitRef, &Abi, &Circuit<F>) -> Result<(), ClaimAcirError>,
) -> Result<(), ClaimAcirError> {
    let root = env::var_os(CIRCUITS_ROOT_ENV)
        .map(PathBuf::from)
        .ok_or(ClaimAcirError(Reason::ArtifactUnavailable))?;
    for family in [
        Family::CredentialSubjectClaimV1,
        Family::PrivatePersonaClaimV1,
    ] {
        let source = ZkCircuitRef::new(lane, family, Stage::ClaimBundle4);
        assert!(ZkCircuitRef::ALL.contains(&source));
        let package = format!("credential_{}_claim_bundle_4.json", family.source_dir());
        let artifact = load_artifact(
            &root
                .join(lane.source_dir())
                .join("families")
                .join(family.source_dir())
                .join("claim_bundle_4/target")
                .join(package),
        )?;
        let circuit = claim_circuit(&artifact)?;
        check(source, &artifact.abi, circuit)?;
    }
    Ok(())
}

fn check_bundle(lane: Lane, hash: HashLane) -> Result<(), ClaimAcirError> {
    for_each_bundle(lane, |source, abi, circuit| {
        let (common, link, slots) = offsets(abi, circuit, source.family)?;
        let [issuer_x, issuer_y, challenge, audience, transaction, expiry, session, credential, count, _bundle_hash, envelope, root, issuer_signature, subject_x, subject_y] =
            common;
        let issuer = [issuer_x, issuer_y];
        let request = [challenge, audience, transaction];
        let subject = [subject_x, subject_y];
        let expiry = Witness(expiry);
        let opcodes = &circuit.opcodes;
        let guards = InputGuards::new(opcodes);
        guards.check_request(request)?;
        guards.check_claim_credential(issuer, subject, envelope, root)?;
        let slots = read_slots(root, slots)?;
        assert_eq!(
            bundle_slots::check(hash, opcodes, Witness(count), &slots),
            Ok(()),
            "{source:?} slot constraints and membership",
        );
        check_subject_binding(
            hash,
            opcodes,
            Signer {
                x: issuer_x,
                y: issuer_y,
                signature: issuer_signature,
            },
            envelope,
            subject,
        )?;
        let (authority, coordinates) = if let Some([x, y, signature]) = link {
            let persona = [x, y];
            guards.check_key(NonzeroInput::PersonaKey, persona)?;
            check_subject_separation(opcodes, subject_x, x)?;
            prepared_signatures::check_mutations(
                hash,
                opcodes,
                Edge::SubjectLink {
                    subject: Signer {
                        x: subject_x,
                        y: subject_y,
                        signature,
                    },
                    target: persona,
                },
            )?;
            (Authority::PrivatePersona, persona)
        } else {
            (Authority::Subject, subject)
        };
        request_session::check_binding(
            hash,
            opcodes,
            request_session::Inputs {
                authority,
                coordinates,
                request,
                expiry,
                binding: session,
            },
        )?;
        common_credential_binding::check(
            hash,
            opcodes,
            common_credential_binding::Inputs {
                issuer,
                envelope,
                root,
                request,
                expiry,
                public_binding: credential,
            },
        )?;
        Ok(())
    })
}

type Offsets = (
    [u32; COMMON_ABI.len()],
    Option<[u32; PERSONA_ABI.len()]>,
    [u32; SLOTS_ABI.len()],
);

fn offsets(abi: &Abi, circuit: &Circuit<F>, family: Family) -> Result<Offsets, ClaimAcirError> {
    match family {
        Family::CredentialSubjectClaimV1 => {
            let [common @ .., lengths, values, names, salts, indices, depths, paths] =
                read::<{ COMMON_ABI.len() + SLOTS_ABI.len() }>(abi, circuit, [])?;
            Ok((
                common,
                None,
                [lengths, values, names, salts, indices, depths, paths],
            ))
        }
        Family::PrivatePersonaClaimV1 => {
            let [common @ .., persona_x, persona_y, signature, lengths, values, names, salts, indices, depths, paths] =
                read::<{ COMMON_ABI.len() + PERSONA_ABI.len() + SLOTS_ABI.len() }>(
                    abi,
                    circuit,
                    PERSONA_ABI,
                )?;
            Ok((
                common,
                Some([persona_x, persona_y, signature]),
                [lengths, values, names, salts, indices, depths, paths],
            ))
        }
        _ => Err(invalid_layout()),
    }
}

fn read<const N: usize>(
    abi: &Abi,
    circuit: &Circuit<F>,
    role: impl IntoIterator<Item = Parameter>,
) -> Result<[u32; N], ClaimAcirError> {
    let spec = COMMON_ABI
        .into_iter()
        .chain(role)
        .chain(SLOTS_ABI)
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| invalid_layout())?;
    read_offsets(abi, circuit, &spec)
}

fn read_slots(
    root: u32,
    starts: [u32; SLOTS_ABI.len()],
) -> Result<[ClaimMembershipInputs; SLOT_COUNT], ClaimAcirError> {
    (0..BUNDLE_SLOTS)
        .map(|slot| slot_inputs(root, starts, slot))
        .collect::<Result<Vec<_>, _>>()?
        .try_into()
        .map_err(|_| invalid_layout())
}

fn slot_inputs(
    root: u32,
    starts: [u32; SLOTS_ABI.len()],
    slot: u32,
) -> Result<ClaimMembershipInputs, ClaimAcirError> {
    let [lengths, values, names, salts, indices, depths, paths] = starts;
    let path_width = CLAIM_TREE_DEPTH
        .checked_mul(DIGEST_BYTES)
        .ok_or(invalid_layout())?;
    let at = |start: u32, width: u32| {
        width
            .checked_mul(slot)
            .and_then(|offset| start.checked_add(offset))
            .ok_or(invalid_layout())
    };
    Ok(ClaimMembershipInputs {
        value_length: Witness(at(lengths, 1)?),
        value_start: at(values, CLAIM_VALUE_BYTES)?,
        name_start: at(names, DIGEST_BYTES)?,
        salt_start: at(salts, SALT_BYTES)?,
        index: Witness(at(indices, 1)?),
        path_length: Witness(at(depths, 1)?),
        path_start: at(paths, path_width)?,
        root_start: root,
    })
}

fn invalid_layout() -> ClaimAcirError {
    ClaimAcirError(Reason::InvalidAbi)
}
