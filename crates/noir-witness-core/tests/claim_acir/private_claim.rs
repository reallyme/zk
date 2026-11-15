// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{env, path::PathBuf};

use acir::native_types::Witness;
use reallyme_zk_api::circuits::{
    ZkCircuitFamily as Family, ZkCircuitRef, ZkCircuitStage as Stage,
    ZkCredentialHashAlgorithm as Lane,
};

use crate::error::NonzeroInput;

use super::{
    check_membership, claim_circuit,
    layout::{
        private, public, read_offsets, ClaimMembershipInputs, Parameter, Shape, CLAIM_VALUE_BYTES,
        DIGEST_BYTES, EXPIRY_BITS, INTEGER_BITS, SALT_BYTES, SIGNATURE_BYTES,
    },
    load_artifact,
    merkle::{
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

const PRIVATE_CLAIM_ABI: [Parameter; 23] = [
    public("pk_issuer_x", Shape::Bytes(DIGEST_BYTES)),
    public("pk_issuer_y", Shape::Bytes(DIGEST_BYTES)),
    public("challenge", Shape::Bytes(DIGEST_BYTES)),
    public("audience_hash", Shape::Bytes(DIGEST_BYTES)),
    public("transaction_data_hash", Shape::Bytes(DIGEST_BYTES)),
    public("expiry_unix", Shape::Unsigned(EXPIRY_BITS)),
    public("session_binding", Shape::Bytes(DIGEST_BYTES)),
    public("credential_binding", Shape::Bytes(DIGEST_BYTES)),
    public("val_len", Shape::Unsigned(INTEGER_BITS)),
    public("val_pub", Shape::Bytes(CLAIM_VALUE_BYTES)),
    public("name_hash", Shape::Bytes(DIGEST_BYTES)),
    private("envelope_hash", Shape::Bytes(DIGEST_BYTES)),
    private("merkle_root", Shape::Bytes(DIGEST_BYTES)),
    private("issuer_subject_bind_sig", Shape::Bytes(SIGNATURE_BYTES)),
    private("pk_subject_x", Shape::Bytes(DIGEST_BYTES)),
    private("pk_subject_y", Shape::Bytes(DIGEST_BYTES)),
    private("pk_persona_x", Shape::Bytes(DIGEST_BYTES)),
    private("pk_persona_y", Shape::Bytes(DIGEST_BYTES)),
    private("subject_link_sig", Shape::Bytes(SIGNATURE_BYTES)),
    private("salt", Shape::Bytes(SALT_BYTES)),
    private("index", Shape::Unsigned(INTEGER_BITS)),
    private("path_len", Shape::Unsigned(INTEGER_BITS)),
    private("path", Shape::Path),
];

#[test]
#[ignore = "requires pinned Noir artifacts; run scripts/check-claim-acir.sh with private-claim"]
fn private_persona_acir_enforces_single_claim_authorization() -> Result<(), ClaimAcirError> {
    let root = env::var_os(CIRCUITS_ROOT_ENV)
        .map(PathBuf::from)
        .ok_or(ClaimAcirError(Reason::ArtifactUnavailable))?;
    for (lane, hash) in [
        (Lane::Sha256, HashLane::Sha256),
        (Lane::Poseidon2, HashLane::Poseidon2),
    ] {
        let source = ZkCircuitRef::new(lane, Family::PrivatePersonaClaimV1, Stage::Claim);
        assert!(ZkCircuitRef::ALL.contains(&source));
        let artifact = load_artifact(&root.join(lane.source_dir())
            .join("families/private_persona_claim_v1/claim/target/credential_private_persona_claim_v1_claim.json"))?;
        let circuit = claim_circuit(&artifact)?;
        let [issuer_x, issuer_y, challenge, audience, transaction, expiry, session, credential, length, value, name, envelope, root, issuer_signature, subject_x, subject_y, persona_x, persona_y, link_signature, salt, index, path_length, path] =
            read_offsets(&artifact.abi, circuit, &PRIVATE_CLAIM_ABI)?;
        let opcodes = &circuit.opcodes;
        let issuer = [issuer_x, issuer_y];
        let request = [challenge, audience, transaction];
        let expiry = Witness(expiry);
        let persona = [persona_x, persona_y];
        let guards = InputGuards::new(opcodes);
        guards.check_request(request)?;
        guards.check_claim_credential(issuer, [subject_x, subject_y], envelope, root)?;
        guards.check_key(NonzeroInput::PersonaKey, persona)?;
        assert_eq!(
            check_subject_binding(
                hash,
                opcodes,
                Signer {
                    x: issuer_x,
                    y: issuer_y,
                    signature: issuer_signature
                },
                envelope,
                [subject_x, subject_y],
            ),
            Ok(()),
            "{source:?} issuer subject binding",
        );
        assert_eq!(
            prepared_signatures::check_mutations(
                hash,
                opcodes,
                Edge::SubjectLink {
                    subject: Signer {
                        x: subject_x,
                        y: subject_y,
                        signature: link_signature
                    },
                    target: persona,
                },
            ),
            Ok(()),
            "{source:?} subject persona authorization",
        );
        check_subject_separation(opcodes, subject_x, persona_x)?;
        request_session::check_binding(
            hash,
            opcodes,
            request_session::Inputs {
                authority: Authority::PrivatePersona,
                coordinates: persona,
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
        assert_eq!(
            check_membership(
                hash,
                opcodes,
                &ClaimMembershipInputs {
                    value_length: Witness(length),
                    value_start: value,
                    index: Witness(index),
                    path_length: Witness(path_length),
                    name_start: name,
                    root_start: root,
                    salt_start: salt,
                    path_start: path,
                }
            ),
            Ok(()),
            "{source:?} disclosed value and Merkle membership",
        );
    }
    Ok(())
}
