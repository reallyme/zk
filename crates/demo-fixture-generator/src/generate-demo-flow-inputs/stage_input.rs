// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{Inline, MessageField};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;

use super::fields::ProverFields;
use super::{
    FixtureError, PROFILE_CREDENTIAL_SUBJECT_CLAIM, PROFILE_PRIVATE_PERSONA, STAGE_CLAIM,
    STAGE_CREDENTIAL_ENVELOPE, STAGE_CREDENTIAL_ROOT, STAGE_SESSION,
};

type InputField<T> = MessageField<T, Inline<T>>;
const SALT_BYTES: usize = 16;
const FIELD_BYTES: usize = 32;
const SIGNATURE_BYTES: usize = 64;

/// Maps Noir's tool-owned fixture fields directly into the generated witness
/// message. Buffa owns the field numbers and the oneof encoding.
pub(super) fn stage_witness_input(
    profile: &str,
    stage: &str,
    fields: &ProverFields,
) -> Result<pb::ZkStageWitnessInput, FixtureError> {
    let input = match (profile, stage) {
        (PROFILE_CREDENTIAL_SUBJECT_CLAIM, STAGE_SESSION) => subject_session(fields)?.into(),
        (PROFILE_PRIVATE_PERSONA, STAGE_SESSION) => persona_session(fields)?.into(),
        (_, STAGE_CREDENTIAL_ENVELOPE) => credential_envelope(fields)?.into(),
        (_, STAGE_CREDENTIAL_ROOT) => credential_root(fields)?.into(),
        (PROFILE_CREDENTIAL_SUBJECT_CLAIM, STAGE_CLAIM) => credential_subject_claim(fields)?.into(),
        (PROFILE_PRIVATE_PERSONA, STAGE_CLAIM) => private_persona_claim(fields)?.into(),
        _ => return Err(FixtureError::MissingField),
    };
    Ok(pb::ZkStageWitnessInput {
        input: Some(input),
        __buffa_unknown_fields: Default::default(),
    })
}

fn subject_session(
    fields: &ProverFields,
) -> Result<pb::ZkCredentialSubjectClaimSessionInput, FixtureError> {
    Ok(pb::ZkCredentialSubjectClaimSessionInput {
        session_context: session_context(fields)?,
        authorization: MessageField::some(pb::ZkInputSubjectSessionAuthorization {
            subject_public_key: p256_public_key(fields, "pk_subject_x", "pk_subject_y")?,
            subject_signature: bytes64(fields, "subject_sig")?,
            __buffa_unknown_fields: Default::default(),
        }),
        __buffa_unknown_fields: Default::default(),
    })
}

fn persona_session(
    fields: &ProverFields,
) -> Result<pb::ZkPrivatePersonaSessionInput, FixtureError> {
    Ok(pb::ZkPrivatePersonaSessionInput {
        session_context: session_context(fields)?,
        authorization: MessageField::some(pb::ZkInputPersonaSessionAuthorization {
            persona_public_key: p256_public_key(fields, "pk_persona_x", "pk_persona_y")?,
            persona_signature: bytes64(fields, "persona_sig")?,
            __buffa_unknown_fields: Default::default(),
        }),
        __buffa_unknown_fields: Default::default(),
    })
}

fn credential_envelope(
    fields: &ProverFields,
) -> Result<pb::ZkCredentialEnvelopeInput, FixtureError> {
    Ok(pb::ZkCredentialEnvelopeInput {
        issuer_context: issuer_context(fields)?,
        envelope_binding: bytes32(fields, "envelope_binding")?,
        proof: MessageField::some(pb::ZkInputEnvelopeSignatureProof {
            envelope_hash: bytes32(fields, "envelope_hash")?,
            issuer_signature: bytes64(fields, "issuer_sig")?,
            __buffa_unknown_fields: Default::default(),
        }),
        __buffa_unknown_fields: Default::default(),
    })
}

fn credential_root(fields: &ProverFields) -> Result<pb::ZkCredentialRootInput, FixtureError> {
    Ok(pb::ZkCredentialRootInput {
        issuer_context: issuer_context(fields)?,
        envelope_binding: bytes32(fields, "envelope_binding")?,
        credential_binding: bytes32(fields, "credential_binding")?,
        proof: MessageField::some(pb::ZkInputCredentialRootProof {
            envelope_hash: bytes32(fields, "envelope_hash")?,
            merkle_root: bytes32(fields, "merkle_root")?,
            issuer_root_binding_signature: bytes64(fields, "issuer_root_bind_sig")?,
            __buffa_unknown_fields: Default::default(),
        }),
        __buffa_unknown_fields: Default::default(),
    })
}

fn credential_subject_claim(
    fields: &ProverFields,
) -> Result<pb::ZkCredentialSubjectClaimInput, FixtureError> {
    Ok(pb::ZkCredentialSubjectClaimInput {
        issuer_context: issuer_context(fields)?,
        session_binding: bytes32(fields, "session_binding")?,
        disclosure: disclosure(fields)?,
        proof: merkle_claim_proof(fields)?,
        link: MessageField::some(pb::ZkInputSubjectClaimLink {
            issuer_subject_binding_signature: bytes64(fields, "issuer_subject_bind_sig")?,
            subject_public_key: p256_public_key(fields, "pk_subject_x", "pk_subject_y")?,
            __buffa_unknown_fields: Default::default(),
        }),
        __buffa_unknown_fields: Default::default(),
    })
}

fn private_persona_claim(
    fields: &ProverFields,
) -> Result<pb::ZkPrivatePersonaClaimInput, FixtureError> {
    Ok(pb::ZkPrivatePersonaClaimInput {
        issuer_context: issuer_context(fields)?,
        session_binding: bytes32(fields, "session_binding")?,
        disclosure: disclosure(fields)?,
        proof: merkle_claim_proof(fields)?,
        link: MessageField::some(pb::ZkInputPersonaClaimLink {
            issuer_subject_binding_signature: bytes64(fields, "issuer_subject_bind_sig")?,
            subject_public_key: p256_public_key(fields, "pk_subject_x", "pk_subject_y")?,
            persona_public_key: p256_public_key(fields, "pk_persona_x", "pk_persona_y")?,
            subject_link_signature: bytes64(fields, "subject_link_sig")?,
            __buffa_unknown_fields: Default::default(),
        }),
        __buffa_unknown_fields: Default::default(),
    })
}

fn session_context(
    fields: &ProverFields,
) -> Result<InputField<pb::ZkInputSessionContext>, FixtureError> {
    Ok(MessageField::some(pb::ZkInputSessionContext {
        challenge: bytes32(fields, "challenge")?,
        audience_hash: bytes32(fields, "audience_hash")?,
        transaction_data_hash: bytes32(fields, "transaction_data_hash")?,
        expiry_unix: fields.uint64("expiry_unix")?,
        session_binding: bytes32(fields, "session_binding")?,
        __buffa_unknown_fields: Default::default(),
    }))
}

fn issuer_context(
    fields: &ProverFields,
) -> Result<InputField<pb::ZkInputIssuerContext>, FixtureError> {
    Ok(MessageField::some(pb::ZkInputIssuerContext {
        issuer_public_key: p256_public_key(fields, "pk_issuer_x", "pk_issuer_y")?,
        challenge: bytes32(fields, "challenge")?,
        audience_hash: bytes32(fields, "audience_hash")?,
        transaction_data_hash: bytes32(fields, "transaction_data_hash")?,
        expiry_unix: fields.uint64("expiry_unix")?,
        __buffa_unknown_fields: Default::default(),
    }))
}

fn disclosure(
    fields: &ProverFields,
) -> Result<InputField<pb::ZkInputClaimDisclosure>, FixtureError> {
    Ok(MessageField::some(pb::ZkInputClaimDisclosure {
        credential_binding: bytes32(fields, "credential_binding")?,
        value_length: fields.uint32("val_len")?,
        value: bytes64(fields, "val_pub")?,
        claim_name_hash: bytes32(fields, "name_hash")?,
        __buffa_unknown_fields: Default::default(),
    }))
}

fn merkle_claim_proof(
    fields: &ProverFields,
) -> Result<InputField<pb::ZkInputMerkleClaimProof>, FixtureError> {
    Ok(MessageField::some(pb::ZkInputMerkleClaimProof {
        envelope_hash: bytes32(fields, "envelope_hash")?,
        merkle_root: bytes32(fields, "merkle_root")?,
        claim_salt: MessageField::some(pb::ZkInputBytes16 {
            value: fields.bytes("salt", SALT_BYTES)?,
            __buffa_unknown_fields: Default::default(),
        }),
        leaf_index: fields.uint32("index")?,
        path: MessageField::some(pb::ZkInputMerklePath {
            path_length: fields.uint32("path_len")?,
            siblings: fields
                .merkle_path("path")?
                .into_iter()
                .map(|mut value| pb::ZkInputBytes32 {
                    value: std::mem::take(&mut *value),
                    __buffa_unknown_fields: Default::default(),
                })
                .collect(),
            __buffa_unknown_fields: Default::default(),
        }),
        __buffa_unknown_fields: Default::default(),
    }))
}

fn p256_public_key(
    fields: &ProverFields,
    x: &'static str,
    y: &'static str,
) -> Result<InputField<pb::ZkInputP256PublicKey>, FixtureError> {
    Ok(MessageField::some(pb::ZkInputP256PublicKey {
        x: bytes32(fields, x)?,
        y: bytes32(fields, y)?,
        __buffa_unknown_fields: Default::default(),
    }))
}

fn bytes32(
    fields: &ProverFields,
    key: &'static str,
) -> Result<InputField<pb::ZkInputBytes32>, FixtureError> {
    Ok(MessageField::some(pb::ZkInputBytes32 {
        value: fields.bytes(key, FIELD_BYTES)?,
        __buffa_unknown_fields: Default::default(),
    }))
}

fn bytes64(
    fields: &ProverFields,
    key: &'static str,
) -> Result<InputField<pb::ZkInputBytes64>, FixtureError> {
    Ok(MessageField::some(pb::ZkInputBytes64 {
        value: fields.bytes(key, SIGNATURE_BYTES)?,
        __buffa_unknown_fields: Default::default(),
    }))
}
