// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{env, path::PathBuf};

use acir::native_types::Witness;
use reallyme_zk_api::circuits::{
    ZkCircuitFamily as Family, ZkCircuitRef, ZkCircuitStage as Stage,
    ZkCredentialHashAlgorithm as Lane,
};

use super::ClaimAcirErrorReason as Reason;
use super::{
    claim_circuit,
    layout::{
        private, public, read_offsets, Parameter, Shape, DIGEST_BYTES, EXPIRY_BITS, SIGNATURE_BYTES,
    },
    load_artifact,
    merkle::{
        prepared_authorization::Signer,
        request_session::{self, Authority},
        split_authorization::{check_issuer, IssuerInputs, Root},
        HashLane,
    },
    ClaimAcirError, CIRCUITS_ROOT_ENV,
};

const REQUEST: [Parameter; 4] = [
    public("challenge", Shape::Bytes(DIGEST_BYTES)),
    public("audience_hash", Shape::Bytes(DIGEST_BYTES)),
    public("transaction_data_hash", Shape::Bytes(DIGEST_BYTES)),
    public("expiry_unix", Shape::Unsigned(EXPIRY_BITS)),
];
const ISSUER_X: Parameter = public("pk_issuer_x", Shape::Bytes(DIGEST_BYTES));
const ISSUER_Y: Parameter = public("pk_issuer_y", Shape::Bytes(DIGEST_BYTES));
const ENVELOPE_BINDING: Parameter = public("envelope_binding", Shape::Bytes(DIGEST_BYTES));
const ENVELOPE: Parameter = private("envelope_hash", Shape::Bytes(DIGEST_BYTES));

const SUBJECT_SESSION_ABI: [Parameter; 8] = [
    REQUEST[0],
    REQUEST[1],
    REQUEST[2],
    REQUEST[3],
    public("session_binding", Shape::Bytes(DIGEST_BYTES)),
    private("pk_subject_x", Shape::Bytes(DIGEST_BYTES)),
    private("pk_subject_y", Shape::Bytes(DIGEST_BYTES)),
    private("subject_sig", Shape::Bytes(SIGNATURE_BYTES)),
];
const ENVELOPE_ABI: [Parameter; 9] = [
    ISSUER_X,
    ISSUER_Y,
    REQUEST[0],
    REQUEST[1],
    REQUEST[2],
    REQUEST[3],
    ENVELOPE_BINDING,
    ENVELOPE,
    private("issuer_sig", Shape::Bytes(SIGNATURE_BYTES)),
];
const ROOT_ABI: [Parameter; 11] = [
    ISSUER_X,
    ISSUER_Y,
    REQUEST[0],
    REQUEST[1],
    REQUEST[2],
    REQUEST[3],
    ENVELOPE_BINDING,
    public("credential_binding", Shape::Bytes(DIGEST_BYTES)),
    ENVELOPE,
    private("merkle_root", Shape::Bytes(DIGEST_BYTES)),
    private("issuer_root_bind_sig", Shape::Bytes(SIGNATURE_BYTES)),
];

#[test]
#[ignore = "requires pinned Noir artifacts; run scripts/check-claim-acir.sh with split-authorization"]
fn split_credentials_acir_requires_stage_authorization() -> Result<(), ClaimAcirError> {
    let root = env::var_os(CIRCUITS_ROOT_ENV)
        .map(PathBuf::from)
        .ok_or(ClaimAcirError(Reason::ArtifactUnavailable))?;
    for (lane, hash) in [
        (Lane::Sha256, HashLane::Sha256),
        (Lane::Poseidon2, HashLane::Poseidon2),
    ] {
        for (family, stage) in [
            (Family::CredentialSubjectClaimV1, Stage::Session),
            (Family::CredentialSubjectClaimV1, Stage::CredentialEnvelope),
            (Family::CredentialSubjectClaimV1, Stage::CredentialRoot),
            (Family::PrivatePersonaClaimV1, Stage::CredentialEnvelope),
            (Family::PrivatePersonaClaimV1, Stage::CredentialRoot),
        ] {
            let source = ZkCircuitRef::new(lane, family, stage);
            assert!(ZkCircuitRef::ALL.contains(&source));
            let family = family.source_dir();
            let stage_dir = stage.source_dir();
            let artifact = load_artifact(
                &root
                    .join(lane.source_dir())
                    .join("families")
                    .join(family)
                    .join(stage_dir)
                    .join("target")
                    .join(format!("credential_{family}_{stage_dir}.json")),
            )?;
            let circuit = claim_circuit(&artifact)?;
            let opcodes = &circuit.opcodes;
            let abi = &artifact.abi;
            let authorized = match stage {
                Stage::Session => {
                    let [challenge, audience, transaction, expiry, binding, x, y, signature] =
                        read_offsets(abi, circuit, &SUBJECT_SESSION_ABI)?;
                    request_session::check(
                        hash,
                        opcodes,
                        request_session::Inputs {
                            authority: Authority::Subject,
                            coordinates: [x, y],
                            request: [challenge, audience, transaction],
                            expiry: Witness(expiry),
                            binding,
                        },
                        signature,
                    )
                }
                Stage::CredentialEnvelope => {
                    let [x, y, challenge, audience, transaction, expiry, envelope_binding, envelope, signature] =
                        read_offsets(abi, circuit, &ENVELOPE_ABI)?;
                    check_issuer(
                        hash,
                        opcodes,
                        IssuerInputs {
                            signer: Signer { x, y, signature },
                            envelope,
                            request: [challenge, audience, transaction],
                            expiry: Witness(expiry),
                            envelope_binding,
                        },
                        None,
                    )
                }
                Stage::CredentialRoot => {
                    let [x, y, challenge, audience, transaction, expiry, envelope_binding, credential_binding, envelope, witness_start, signature] =
                        read_offsets(abi, circuit, &ROOT_ABI)?;
                    check_issuer(
                        hash,
                        opcodes,
                        IssuerInputs {
                            signer: Signer { x, y, signature },
                            envelope,
                            request: [challenge, audience, transaction],
                            expiry: Witness(expiry),
                            envelope_binding,
                        },
                        Some(Root {
                            witness_start,
                            credential_binding,
                        }),
                    )
                }
                _ => return Err(ClaimAcirError(Reason::InvalidAbi)),
            };
            assert_eq!(
                authorized,
                Ok(()),
                "{source:?} authorization and public bindings"
            );
        }
    }
    Ok(())
}
