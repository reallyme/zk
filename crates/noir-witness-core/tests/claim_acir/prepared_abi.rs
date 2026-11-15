// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{env, path::PathBuf};

use acir::{circuit::Circuit, native_types::Witness, FieldElement as F};
use noirc_abi::{AbiType, Sign};
use reallyme_zk_api::{
    circuits::ZkCredentialHashAlgorithm as Lane,
    errors::ZkErrorReason,
    issuer_status::ZkIssuerStatusPurpose,
    persona_evidence::{
        ZkPersonaCredentialEvidenceRawPublicInputs as PublicInputs,
        ZkPersonaCredentialEvidenceSourceStage as Stage,
    },
    proofs::ZkProofSuite,
};

use super::{
    check_membership, claim_circuit,
    layout::{
        ClaimMembershipInputs, CLAIM_TREE_DEPTH, CLAIM_VALUE_BYTES, DIGEST_BYTES, SALT_BYTES,
    },
    load_artifact,
    merkle::{
        inner::{status_bit, status_depth, status_tree},
        prepared_authorization, prepared_binding,
        prepared_signatures::{self, Edge},
        prepared_status, HashLane,
    },
    ClaimAcirError, ClaimAcirErrorReason, CIRCUITS_ROOT_ENV,
};

const FIELD_WIDTH: usize = 32;
const PREPARED_FROM: u64 = 0x0102_0304_0506_0708;
const PREPARED_UNTIL: u64 = 0x0102_0304_0506_0709;
const STATUS_LENGTH: u64 = 0x000c_4739;
const SIGNATURE_BYTES: usize = 64;
const PUBLIC_HOLDER: [u32; 2] = [64, 96];
const CLAIM_VALUE_LENGTH: Witness = Witness(194);

#[test]
#[ignore = "requires pinned Noir artifacts; run scripts/check-claim-acir.sh with prepared"]
fn prepared_evidence_acir_matches_public_inputs_and_credential_binding(
) -> Result<(), ClaimAcirError> {
    let root = env::var_os(CIRCUITS_ROOT_ENV)
        .map(PathBuf::from)
        .ok_or(ClaimAcirError(ClaimAcirErrorReason::ArtifactUnavailable))?;
    for (lane, hash_lane) in [
        (Lane::Sha256, HashLane::Sha256),
        (Lane::Poseidon2, HashLane::Poseidon2),
    ] {
        for (stage, stage_dir) in [
            (Stage::IssuerEnvelope, "issuer_envelope"),
            (Stage::ClaimRoot, "claim_root"),
            (Stage::SignedValidity, "signed_validity"),
            (Stage::PublicClaim, "public_claim"),
            (Stage::PrivateClaim, "private_claim"),
            (Stage::CurrentState, "current_state"),
        ] {
            let family = "persona_credential_evidence_v1";
            let file_name = format!("credential_{family}_{stage_dir}_{}.json", lane.source_dir());
            let artifact = load_artifact(
                &root
                    .join(lane.source_dir())
                    .join("families")
                    .join(family)
                    .join(stage_dir)
                    .join("target")
                    .join(file_name),
            )?;
            let layout = layout(stage);
            let arguments = public_arguments(&artifact.abi)?;
            assert_eq!(arguments.len(), layout.len(), "{lane:?} {stage:?}");
            for (argument, (name, value)) in arguments.iter().zip(&layout) {
                assert_eq!(argument.0, *name, "{lane:?} {stage:?}");
                assert!(value.matches(argument.1), "{lane:?} {stage:?} {name}");
            }

            let (mut raw, widths) = encode(&layout);
            let circuit = claim_circuit(&artifact)?;
            let count = u32::try_from(widths.len())
                .map_err(|_| ClaimAcirError(ClaimAcirErrorReason::InvalidAbi))?;
            assert!(circuit.return_values.0.is_empty());
            assert!(circuit
                .public_parameters
                .0
                .iter()
                .copied()
                .eq((0..count).map(Witness)));
            let (hidden, private_end) = private_binding_starts(&artifact.abi, stage, count)?;
            assert!(circuit
                .private_parameters
                .iter()
                .copied()
                .take_while(|witness| witness.0 < private_end)
                .eq((count..private_end).map(Witness)));
            assert_eq!(
                prepared_binding::prove(hash_lane, &circuit.opcodes, hidden),
                Ok(()),
                "{lane:?} {stage:?}"
            );
            prepared_binding::check_equality_mutation(hash_lane, &circuit.opcodes, hidden)?;
            let signature_end = check_prepared_signatures(
                hash_lane,
                stage,
                &artifact.abi,
                circuit,
                hidden,
                private_end,
            )?;
            if matches!(stage, Stage::PublicClaim | Stage::PrivateClaim) {
                let membership =
                    prepared_membership_inputs(&artifact.abi, circuit, hidden[1], signature_end)?;
                assert_eq!(
                    check_membership(hash_lane, circuit, &membership),
                    Ok(()),
                    "{lane:?} {stage:?} claim membership"
                );
            }
            if matches!(stage, Stage::SignedValidity | Stage::CurrentState) {
                let (status, status_end) =
                    signed_status_inputs(&artifact.abi, stage, hidden, private_end)?;
                assert!(circuit
                    .private_parameters
                    .iter()
                    .copied()
                    .filter(|witness| (private_end..status_end).contains(&witness.0))
                    .eq((private_end..status_end).map(Witness)));
                assert_eq!(
                    prepared_status::prove(&circuit.opcodes, status),
                    Ok(()),
                    "{lane:?} {stage:?} signed status binding"
                );
                prepared_status::check_mutations(&circuit.opcodes, status)?;
                if let prepared_status::StatusScope::CurrentState { length } = status.scope {
                    let (chunk_end, path_start, path_end) = status_path(&artifact.abi, status_end)?;
                    assert!(circuit
                        .private_parameters
                        .iter()
                        .copied()
                        .filter(|witness| (status_end..path_end).contains(&witness.0))
                        .eq((status_end..path_end).map(Witness)));
                    assert_eq!(
                        status_bit::prove(&circuit.opcodes, status.status_index, status_end),
                        Ok(()),
                        "{lane:?} {stage:?} active status bit"
                    );
                    status_bit::check_mutation(&circuit.opcodes, status.status_index, status_end)?;
                    let path_length = Witness(chunk_end);
                    let depth_binding = status_depth::prove(&circuit.opcodes, length, path_length);
                    assert!(
                        depth_binding.is_ok(),
                        "{lane:?} {stage:?} status path depth {depth_binding:?}"
                    );
                    status_depth::check_mutation(
                        &circuit.opcodes,
                        length,
                        path_length,
                        depth_binding?,
                    )?;
                    let root_start = length
                        .0
                        .checked_sub(DIGEST_BYTES)
                        .ok_or(ClaimAcirError(ClaimAcirErrorReason::InvalidAbi))?;
                    let tree = status_tree::Inputs {
                        root_start,
                        list_length: length,
                        status_index: status.status_index,
                        chunk_start: status_end,
                        path_length,
                        path_start,
                    };
                    assert_eq!(
                        status_tree::prove(&circuit.opcodes, tree),
                        Ok(()),
                        "{lane:?} {stage:?} status Merkle path"
                    );
                    status_tree::check_mutations(&circuit.opcodes, tree)?;
                }
            }
            let source = stage.source_ref(lane);
            let parsed = PublicInputs::try_copy_from_slice(source, &raw)
                .map_err(|_| ClaimAcirError(ClaimAcirErrorReason::PublicInputDecoding))?;
            assert_eq!(parsed.as_bytes(), raw);
            assert_eq!(parsed.stage(), stage);
            assert_eq!(parsed.circuit_ref(), source);
            assert_decoded(stage, lane, &parsed)?;

            // At each field, the first padding byte above the allowed numeric
            // payload must be rejected even when every other field is valid.
            for (field, width) in widths.into_iter().enumerate() {
                let padding = field * FIELD_WIDTH + FIELD_WIDTH - width - 1;
                raw[padding] = 1;
                assert_eq!(
                    PublicInputs::try_copy_from_slice(source, &raw)
                        .err()
                        .map(|error| error.reason()),
                    Some(ZkErrorReason::InvalidProofEncoding),
                    "{lane:?} {stage:?} field {field}"
                );
                raw[padding] = 0;
            }
        }
    }
    Ok(())
}

fn public_arguments(abi: &noirc_abi::Abi) -> Result<Vec<(&str, &AbiType)>, ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidAbi);
    if abi.return_type.is_some() {
        return Err(invalid);
    }
    let arguments: Vec<_> = abi
        .parameters
        .iter()
        .filter(|parameter| parameter.is_public())
        .map(|parameter| (parameter.name.as_str(), &parameter.typ))
        .collect();
    if let [("slot", AbiType::Struct { fields, .. })] = arguments.as_slice() {
        return Ok(fields
            .iter()
            .map(|(name, typ)| (name.as_str(), typ))
            .collect());
    }
    Ok(arguments)
}

fn private_binding_starts(
    abi: &noirc_abi::Abi,
    stage: Stage,
    start: u32,
) -> Result<([u32; 4], u32), ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidAbi);
    let arguments: Vec<_> = abi
        .parameters
        .iter()
        .filter(|parameter| !parameter.is_public())
        .map(|parameter| (parameter.name.as_str(), &parameter.typ))
        .collect();
    let (fields, spec): (Vec<_>, &[(&str, usize)]) = match stage {
        Stage::SignedValidity | Stage::CurrentState => {
            let [("witness", AbiType::Struct { fields, .. })] = arguments.as_slice() else {
                return Err(invalid);
            };
            (
                fields
                    .iter()
                    .map(|(name, typ)| (name.as_str(), typ))
                    .collect(),
                &[
                    ("envelope_hash", 32),
                    ("claims_root", 32),
                    ("subject_x", 32),
                    ("subject_y", 32),
                ],
            )
        }
        Stage::PublicClaim | Stage::PrivateClaim => (
            arguments,
            &[
                ("envelope_hash", 32),
                ("merkle_root", 32),
                ("issuer_subject_bind_sig", 64),
                ("pk_subject_x", 32),
                ("pk_subject_y", 32),
            ],
        ),
        Stage::IssuerEnvelope | Stage::ClaimRoot => (
            arguments,
            &[
                ("envelope_hash", 32),
                ("claims_root", 32),
                ("pk_subject_x", 32),
                ("pk_subject_y", 32),
            ],
        ),
    };
    let prefix = fields.get(..spec.len()).ok_or(invalid)?;
    let mut cursor = start;
    let mut starts = Vec::new();
    for ((name, actual), (expected, size)) in prefix.iter().zip(spec) {
        if name != expected || !FieldValue::Bytes(*size, 0).matches(actual) {
            return Err(invalid);
        }
        if *size == 32 {
            starts.push(cursor);
        }
        cursor = cursor
            .checked_add(u32::try_from(*size).map_err(|_| invalid)?)
            .ok_or(invalid)?;
    }
    Ok((starts.try_into().map_err(|_| invalid)?, cursor))
}

fn check_prepared_signatures(
    lane: HashLane,
    stage: Stage,
    abi: &noirc_abi::Abi,
    circuit: &Circuit<F>,
    [envelope, root, subject_x, subject_y]: [u32; 4],
    private_end: u32,
) -> Result<u32, ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidAbi);
    let subject = [subject_x, subject_y];
    let mut edges = Vec::new();
    let mut token_signer = None;
    let end = match stage {
        Stage::IssuerEnvelope => {
            let ([envelope_signature, subject_signature], end) = private_fields(
                abi,
                4,
                private_end,
                [
                    ("issuer_envelope_sig", SIGNATURE_BYTES),
                    ("issuer_subject_bind_sig", SIGNATURE_BYTES),
                ],
            )?;
            edges.push(Edge::Envelope {
                envelope,
                signature: envelope_signature,
            });
            edges.push(Edge::Subject {
                envelope,
                subject,
                signature: subject_signature,
            });
            end
        }
        Stage::ClaimRoot => {
            let ([signature], end) = private_fields(
                abi,
                4,
                private_end,
                [("issuer_root_bind_sig", SIGNATURE_BYTES)],
            )?;
            edges.push(Edge::ClaimRoot {
                envelope,
                root,
                signature,
            });
            end
        }
        Stage::PublicClaim | Stage::PrivateClaim => {
            // The common witness prefix places the issuer/subject signature
            // immediately after the Merkle root in both claim circuits.
            let signature = root.checked_add(DIGEST_BYTES).ok_or(invalid)?;
            edges.push(Edge::Subject {
                envelope,
                subject,
                signature,
            });
            let (target, subject_link, end) = if stage == Stage::PublicClaim {
                let ([link], end) =
                    private_fields(abi, 5, private_end, [("subject_link_sig", SIGNATURE_BYTES)])?;
                (PUBLIC_HOLDER, link, end)
            } else {
                let ([x, y, link, signature], end) = private_fields(
                    abi,
                    5,
                    private_end,
                    [
                        ("pk_persona_x", FIELD_WIDTH),
                        ("pk_persona_y", FIELD_WIDTH),
                        ("subject_link_sig", SIGNATURE_BYTES),
                        ("persona_token_auth_sig", SIGNATURE_BYTES),
                    ],
                )?;
                token_signer = Some(prepared_authorization::Signer { x, y, signature });
                ([x, y], link, end)
            };
            edges.push(Edge::SubjectLink {
                subject: prepared_authorization::Signer {
                    x: subject_x,
                    y: subject_y,
                    signature: subject_link,
                },
                target,
            });
            end
        }
        Stage::SignedValidity | Stage::CurrentState => return Ok(private_end),
    };
    if !circuit
        .private_parameters
        .iter()
        .copied()
        .filter(|witness| (private_end..end).contains(&witness.0))
        .eq((private_end..end).map(Witness))
    {
        return Err(invalid);
    }
    for edge in edges {
        assert_eq!(
            prepared_signatures::prove(lane, &circuit.opcodes, edge),
            Ok(()),
            "{lane:?} {stage:?} {edge:?}"
        );
        prepared_signatures::check_mutations(lane, &circuit.opcodes, edge)?;
    }
    if let Some(signer) = token_signer {
        assert_eq!(
            prepared_authorization::prove(&circuit.opcodes, signer),
            Ok(()),
            "{lane:?} {stage:?} holder authorization"
        );
        prepared_authorization::check_mutations(&circuit.opcodes, signer)?;
    }
    Ok(end)
}

fn prepared_membership_inputs(
    abi: &noirc_abi::Abi,
    circuit: &Circuit<F>,
    root_start: u32,
    salt_start: u32,
) -> Result<ClaimMembershipInputs, ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidAbi);
    let mut private = abi
        .parameters
        .iter()
        .filter(|param| !param.is_public())
        .rev();
    let path = private.next().ok_or(invalid)?;
    let depth = private.next().ok_or(invalid)?;
    let index = private.next().ok_or(invalid)?;
    let salt = private.next().ok_or(invalid)?;
    if path.name != "path"
        || !matches!(&path.typ, AbiType::Array { length, typ }
            if *length == CLAIM_TREE_DEPTH && FieldValue::Bytes(32, 0).matches(typ))
        || depth.name != "path_len"
        || !FieldValue::U32(0).matches(&depth.typ)
        || index.name != "index"
        || !FieldValue::U32(0).matches(&index.typ)
        || salt.name != "salt"
        || !matches!(&salt.typ, AbiType::Array { length, typ }
            if *length == SALT_BYTES && FieldValue::Byte(0).matches(typ))
    {
        return Err(invalid);
    }
    let index = salt_start.checked_add(SALT_BYTES).ok_or(invalid)?;
    let path_length = index.checked_add(1).ok_or(invalid)?;
    let path_start = path_length.checked_add(1).ok_or(invalid)?;
    let end = DIGEST_BYTES
        .checked_mul(CLAIM_TREE_DEPTH)
        .and_then(|len| path_start.checked_add(len))
        .ok_or(invalid)?;
    if !circuit
        .private_parameters
        .iter()
        .copied()
        .filter(|witness| witness.0 >= salt_start)
        .eq((salt_start..end).map(Witness))
    {
        return Err(invalid);
    }

    // The checked public ABI places the length after the credential binding,
    // followed by the 64 value bytes and the name digest.
    let value_start = CLAIM_VALUE_LENGTH.0.checked_add(1).ok_or(invalid)?;
    let name_start = value_start.checked_add(CLAIM_VALUE_BYTES).ok_or(invalid)?;
    Ok(ClaimMembershipInputs {
        value_length: CLAIM_VALUE_LENGTH,
        value_start,
        index: Witness(index),
        path_length: Witness(path_length),
        name_start,
        root_start,
        salt_start,
        path_start,
    })
}

fn private_fields<const N: usize>(
    abi: &noirc_abi::Abi,
    skip: usize,
    private_end: u32,
    spec: [(&str, usize); N],
) -> Result<([u32; N], u32), ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidAbi);
    let mut tail = abi
        .parameters
        .iter()
        .filter(|parameter| !parameter.is_public())
        .skip(skip);
    let mut starts = [0; N];
    let mut cursor = private_end;
    for ((name, size), start) in spec.into_iter().zip(&mut starts) {
        let argument = tail.next().ok_or(invalid)?;
        if argument.name != name || !FieldValue::Bytes(size, 0).matches(&argument.typ) {
            return Err(invalid);
        }
        *start = cursor;
        cursor = cursor
            .checked_add(u32::try_from(size).map_err(|_| invalid)?)
            .ok_or(invalid)?;
    }
    Ok((starts, cursor))
}

fn signed_status_inputs(
    abi: &noirc_abi::Abi,
    stage: Stage,
    [envelope, root, ..]: [u32; 4],
    signature: u32,
) -> Result<(prepared_status::SignedStatusInputs, u32), ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidAbi);
    let (list_id, url_hash, purpose, scope) = match stage {
        Stage::SignedValidity => (
            194,
            226,
            Witness(258),
            prepared_status::StatusScope::SignedValidity,
        ),
        Stage::CurrentState => (
            227,
            259,
            Witness(291),
            prepared_status::StatusScope::CurrentState {
                length: Witness(226),
            },
        ),
        _ => return Err(invalid),
    };
    let witness = abi
        .parameters
        .iter()
        .find(|parameter| !parameter.is_public())
        .ok_or(invalid)?;
    let AbiType::Struct { fields, .. } = &witness.typ else {
        return Err(invalid);
    };
    let [(signature_name, signature_type), interval @ ..] = fields.get(4..8).ok_or(invalid)? else {
        return Err(invalid);
    };
    if signature_name != "issuer_validity_status_signature"
        || !FieldValue::Bytes(64, 0).matches(signature_type)
    {
        return Err(invalid);
    }
    for ((name, typ), expected) in
        interval
            .iter()
            .zip(["valid_from", "valid_until", "status_index"])
    {
        if name != expected || !FieldValue::U64(0).matches(typ) {
            return Err(invalid);
        }
    }
    let valid_from = signature.checked_add(64).ok_or(invalid)?;
    let valid_until = valid_from.checked_add(1).ok_or(invalid)?;
    let status_index = valid_until.checked_add(1).ok_or(invalid)?;
    let end = status_index.checked_add(1).ok_or(invalid)?;
    Ok((
        prepared_status::SignedStatusInputs {
            envelope,
            root,
            signature,
            valid_from: Witness(valid_from),
            valid_until: Witness(valid_until),
            status_index: Witness(status_index),
            list_id,
            url_hash,
            purpose,
            scope,
        },
        end,
    ))
}

fn status_path(abi: &noirc_abi::Abi, start: u32) -> Result<(u32, u32, u32), ClaimAcirError> {
    let invalid = ClaimAcirError(ClaimAcirErrorReason::InvalidAbi);
    let witness = abi
        .parameters
        .iter()
        .find(|parameter| !parameter.is_public())
        .ok_or(invalid)?;
    let AbiType::Struct { fields, .. } = &witness.typ else {
        return Err(invalid);
    };
    let (name, typ) = fields.get(8).ok_or(invalid)?;
    if name != "status_chunk" || !FieldValue::Bytes(32, 0).matches(typ) {
        return Err(invalid);
    }
    let (name, typ) = fields.get(9).ok_or(invalid)?;
    if name != "path_len" || !FieldValue::U32(0).matches(typ) {
        return Err(invalid);
    }
    let (name, typ) = fields.get(10).ok_or(invalid)?;
    if name != "path"
        || !matches!(typ, AbiType::Array { length, typ }
            if *length == status_tree::PATH_DEPTH && FieldValue::Bytes(32, 0).matches(typ))
    {
        return Err(invalid);
    }
    let chunk_end = start.checked_add(DIGEST_BYTES).ok_or(invalid)?;
    let path_start = chunk_end.checked_add(1).ok_or(invalid)?;
    let path_end = status_tree::PATH_DEPTH
        .checked_mul(DIGEST_BYTES)
        .and_then(|size| path_start.checked_add(size))
        .ok_or(invalid)?;
    Ok((chunk_end, path_start, path_end))
}

#[derive(Clone, Copy)]
enum FieldValue {
    Bytes(usize, u8),
    Byte(u8),
    U32(u32),
    U64(u64),
}

impl FieldValue {
    fn matches(self, actual: &AbiType) -> bool {
        fn unsigned(actual: &AbiType, bits: u32) -> bool {
            matches!(actual, AbiType::Integer { sign: Sign::Unsigned, width } if *width == bits)
        }
        match self {
            Self::Bytes(size, _) => {
                matches!(actual, AbiType::Array { length, typ } if usize::try_from(*length) == Ok(size) && unsigned(typ, 8))
            }
            Self::Byte(_) => unsigned(actual, 8),
            Self::U32(_) => unsigned(actual, 32),
            Self::U64(_) => unsigned(actual, 64),
        }
    }
}

fn layout(stage: Stage) -> Vec<(&'static str, FieldValue)> {
    use FieldValue::{Byte, Bytes, U32, U64};
    let structured = matches!(stage, Stage::SignedValidity | Stage::CurrentState);
    let mut layout = vec![
        (
            if structured {
                "issuer_x"
            } else {
                "pk_issuer_x"
            },
            Bytes(32, 1),
        ),
        (
            if structured {
                "issuer_y"
            } else {
                "pk_issuer_y"
            },
            Bytes(32, 2),
        ),
        ("holder_x", Bytes(32, 3)),
        ("holder_y", Bytes(32, 4)),
        ("token_nonce", Bytes(32, 5)),
        ("prepared_from", U64(PREPARED_FROM)),
        ("prepared_until", U64(PREPARED_UNTIL)),
        ("credential_binding", Bytes(32, 6)),
    ];
    if matches!(stage, Stage::PublicClaim | Stage::PrivateClaim) {
        layout.extend([
            ("val_len", U32(64)),
            ("val_pub", Bytes(64, 7)),
            ("name_hash", Bytes(32, 8)),
        ]);
    }
    if stage == Stage::CurrentState {
        layout.extend([
            ("status_root", Bytes(32, 9)),
            ("status_length", U64(STATUS_LENGTH)),
        ]);
    }
    if structured {
        layout.extend([
            ("status_list_id", Bytes(32, 10)),
            ("status_url_hash", Bytes(32, 11)),
            ("status_purpose", Byte(2)),
        ]);
    }
    layout
}

fn value_bytes<const N: usize>(tag: u8) -> [u8; N] {
    let mut result = [tag; N];
    for (position, byte) in (0_u8..).zip(&mut result) {
        *byte = tag.wrapping_add(position);
    }
    result
}

fn encode(layout: &[(&str, FieldValue)]) -> (Vec<u8>, Vec<usize>) {
    let mut raw = Vec::new();
    let mut widths = Vec::new();
    let mut write = |payload: &[u8]| {
        let mut field = [0; FIELD_WIDTH];
        field[FIELD_WIDTH - payload.len()..].copy_from_slice(payload);
        raw.extend_from_slice(&field);
        widths.push(payload.len());
    };
    for (_, value) in layout {
        match *value {
            FieldValue::Bytes(size, tag) => {
                for byte in value_bytes::<64>(tag).into_iter().take(size) {
                    write(&[byte]);
                }
            }
            FieldValue::Byte(value) => write(&[value]),
            FieldValue::U32(value) => write(&value.to_be_bytes()),
            FieldValue::U64(value) => write(&value.to_be_bytes()),
        }
    }
    (raw, widths)
}

fn assert_decoded(stage: Stage, lane: Lane, inputs: &PublicInputs) -> Result<(), ClaimAcirError> {
    let error = |_| ClaimAcirError(ClaimAcirErrorReason::PublicInputDecoding);
    let suite = ZkProofSuite::PRODUCTION;
    let join = inputs.join(suite).map_err(error)?;
    assert_eq!(join.credential_hash_algorithm, lane);
    assert_eq!(join.proof_suite, suite);
    assert_eq!(join.issuer_key.x, value_bytes(1));
    assert_eq!(join.issuer_key.y, value_bytes(2));
    assert_eq!(join.holder_key.x, value_bytes(3));
    assert_eq!(join.holder_key.y, value_bytes(4));
    assert_eq!(join.token_nonce, value_bytes(5));
    assert_eq!(join.credential_binding, value_bytes(6));
    assert_eq!(join.proof_window.valid_from_unix(), PREPARED_FROM);
    assert_eq!(join.proof_window.valid_until_unix(), PREPARED_UNTIL);
    if matches!(stage, Stage::PublicClaim | Stage::PrivateClaim) {
        inputs
            .validate_claim(&value_bytes(8), &value_bytes::<64>(7))
            .map_err(error)?;
    }
    if matches!(stage, Stage::SignedValidity | Stage::CurrentState) {
        let pointer = inputs.status_list_pointer().map_err(error)?;
        assert_eq!(pointer.list_id, value_bytes(10));
        assert_eq!(pointer.url_hash, value_bytes(11));
        assert_eq!(pointer.purpose, ZkIssuerStatusPurpose::Suspension);
        if stage == Stage::CurrentState {
            let feed = inputs.status_feed().map_err(error)?;
            assert_eq!(feed.root, value_bytes(9));
            assert_eq!(feed.length, STATUS_LENGTH);
            assert_eq!(feed.list_id, pointer.list_id);
            assert_eq!(feed.url_hash, pointer.url_hash);
            assert_eq!(feed.purpose, pointer.purpose);
        }
    }
    Ok(())
}
