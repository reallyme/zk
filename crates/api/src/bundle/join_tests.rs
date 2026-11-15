// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    artifacts::ZkArtifactManifestDigest,
    proofs::{ZkPublicInputDescriptor, ZkPublicInputName as Input, ZkPublicInputs},
};

use super::{
    ZkClaimProofBundle, ZkClaimProofBundleKind as Kind, ZkClaimProofBundleStage as Stage,
    ZkClaimProofBundleStageProof, ZkCredentialHashAlgorithm as Lane, ZkError, ZkErrorReason,
    ZkProof, ZkProofSuite, ZkSessionBinding,
};

const SESSION: u8 = 1;
const ENVELOPE: u8 = 2;
const ROOT: u8 = 4;
const CLAIM: u8 = 8;
const ALL: u8 = SESSION | ENVELOPE | ROOT | CLAIM;
const STAGES: [(Stage, u8); 4] = [
    (Stage::Session, SESSION),
    (Stage::CredentialEnvelope, ENVELOPE),
    (Stage::CredentialRoot, ROOT),
    (Stage::Claim, CLAIM),
];

// Pin the stages that share each field independently of the compact descriptor.
const JOINS: [(Input, u8); 6] = [
    (Input::ExpiryUnix, ALL),
    (Input::SessionBinding, SESSION | CLAIM),
    (Input::EnvelopeBinding, ENVELOPE | ROOT),
    (Input::CredentialBinding, ROOT | CLAIM),
    (Input::IssuerPublicKeyX, ENVELOPE | ROOT | CLAIM),
    (Input::IssuerPublicKeyY, ENVELOPE | ROOT | CLAIM),
];

const BINDING: ZkSessionBinding = ZkSessionBinding {
    nonce_hash: [1; 32],
    audience_hash: [2; 32],
    transaction_data_hash: Some([3; 32]),
};

#[test]
fn baseline_bundle_joins_reject_split_fields_in_every_profile_and_lane() -> Result<(), ZkError> {
    for kind in [Kind::CredentialSubjectClaimV1, Kind::PrivatePersonaClaimV1] {
        for lane in [Lane::Sha256, Lane::Poseidon2] {
            for (field, exposed_by) in JOINS {
                for replaced in 0..=ALL {
                    assert_join(kind, lane, field, exposed_by, replaced)?;
                }
            }
        }
    }
    Ok(())
}

fn assert_join(
    kind: Kind,
    lane: Lane,
    field: Input,
    exposed_by: u8,
    replaced: u8,
) -> Result<(), ZkError> {
    let mut proofs = Vec::with_capacity(STAGES.len());
    for (stage, bit) in STAGES {
        let changed = (replaced & bit != 0).then_some(field);
        proofs.push(encoded_stage_proof(kind, lane, stage, changed)?);
    }

    let result = ZkClaimProofBundle::try_from_stage_proofs(kind, BINDING, proofs);
    let changed = replaced & exposed_by;
    let split = changed != 0 && changed != exposed_by;
    assert_eq!(
        result.map(|_| ()).map_err(|error| error.reason()),
        if split {
            Err(ZkErrorReason::BindingMismatch)
        } else {
            Ok(())
        },
        "{kind:?} {lane:?} {field:?} with changed-stage mask {replaced:04b}"
    );
    Ok(())
}

fn encoded_stage_proof(
    kind: Kind,
    lane: Lane,
    stage: Stage,
    changed: Option<Input>,
) -> Result<ZkClaimProofBundleStageProof, ZkError> {
    let circuit = kind.source_ref(lane, stage);
    let descriptor = ZkPublicInputDescriptor::for_circuit(circuit)?;
    let mut encoded = vec![0; descriptor.encoded_len()?];
    for (name, value) in [
        (Input::Challenge, BINDING.nonce_hash.as_slice()),
        (Input::AudienceHash, BINDING.audience_hash.as_slice()),
        (
            Input::TransactionDataHash,
            BINDING.transaction_data_public_input().as_slice(),
        ),
        (Input::ExpiryUnix, 10_u64.to_be_bytes().as_slice()),
    ] {
        encoded[descriptor.field_range(name)?].copy_from_slice(value);
    }
    if stage == Stage::Claim {
        encoded[descriptor.field_range(Input::ValueLength)?].copy_from_slice(&1_u32.to_be_bytes());
    }
    if let Some(field) = changed {
        match descriptor.field_range(field) {
            Ok(range) => {
                let byte = encoded
                    .get_mut(range.start)
                    .ok_or(ZkError::new(ZkErrorReason::InvalidProofEncoding))?;
                *byte ^= 1;
            }
            Err(error) if error.reason() == ZkErrorReason::InvalidPublicInputName => {}
            Err(error) => return Err(error),
        }
    }

    let proof = ZkProof::try_from_exact_parts(
        kind.circuit_id(),
        circuit,
        ZkProofSuite::PRODUCTION,
        ZkArtifactManifestDigest::from_bytes([4; 32]),
        vec![5],
        ZkPublicInputs::try_from_bytes(encoded)?,
    )?;
    ZkClaimProofBundleStageProof::try_from_parts(kind, stage, proof)
}
