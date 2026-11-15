// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use reallyme_zk_noir_witness_core::{
    circuits::{
        persona_credential_evidence_v1_current_state::{
            PersonaCredentialEvidenceV1CurrentStateInputs as CurrentInputs,
            PersonaCredentialEvidenceV1CurrentStatePrivateInputs as CurrentPrivate,
            PersonaCredentialEvidenceV1CurrentStatePublicInputs as CurrentPublic,
        },
        persona_credential_evidence_v1_signed_validity::{
            PersonaCredentialEvidenceV1SignedValidityInputs as ValidityInputs,
            PersonaCredentialEvidenceV1SignedValidityPrivateInputs as ValidityPrivate,
            PersonaCredentialEvidenceV1SignedValidityPublicInputs as ValidityPublic,
        },
    },
    SecretInputs,
};
use toml::{Table, Value};

use super::{
    fixture_error, hash, tree::StatusOpening, value, Case, ClaimAcirError, DigestBytes, HashLane,
    DIGEST_BYTES,
};

const ENVELOPE: DigestBytes = [0x81; DIGEST_BYTES];
const CLAIM_ROOT: DigestBytes = [0x82; DIGEST_BYTES];
const TOKEN_NONCE: DigestBytes = [0x83; DIGEST_BYTES];
const LIST_ID: DigestBytes = [0x84; DIGEST_BYTES];
const LIST_URL: DigestBytes = [0x85; DIGEST_BYTES];

type Coordinates = [DigestBytes; 2];

pub(super) struct SignedStatement {
    slot: ValidityPublic,
    witness: ValidityPrivate,
}

impl SignedStatement {
    pub(super) fn into_inputs(self) -> ValidityInputs {
        ValidityInputs {
            public_inputs: self.slot,
            private_inputs: SecretInputs::new(self.witness),
        }
    }
}

pub(super) struct IssuerFixture {
    issuer: SigningKey,
    issuer_key: Coordinates,
    holder_key: Coordinates,
    subject_key: Coordinates,
}

impl IssuerFixture {
    pub(super) fn new() -> Result<Self, ClaimAcirError> {
        // Small deterministic scalars are reserved for these synthetic tests.
        let issuer = key(11)?;
        Ok(Self {
            issuer_key: coordinates(&issuer)?,
            holder_key: coordinates(&key(19)?)?,
            subject_key: coordinates(&key(13)?)?,
            issuer,
        })
    }

    pub(super) fn validity(
        &self,
        lane: HashLane,
        case: Case,
    ) -> Result<SignedStatement, ClaimAcirError> {
        let [issuer_x, issuer_y] = self.issuer_key;
        let [holder_x, holder_y] = self.holder_key;
        let [subject_x, subject_y] = self.subject_key;
        let credential_binding = hash(
            lane,
            &[
                b"PRECB2",
                &issuer_x,
                &issuer_y,
                &ENVELOPE,
                &CLAIM_ROOT,
                &subject_x,
                &subject_y,
                &holder_x,
                &holder_y,
                &TOKEN_NONCE,
                &case.prepared.from.to_be_bytes(),
                &case.prepared.until.to_be_bytes(),
            ],
        )?;
        let signed_digest = hash(
            HashLane::Sha256,
            &[
                b"BINDVLD1",
                &ENVELOPE,
                &CLAIM_ROOT,
                &case.validity.from.to_be_bytes(),
                &case.validity.until.to_be_bytes(),
                &LIST_URL,
                &LIST_ID,
                &case.index.to_be_bytes(),
                &[case.purpose],
            ],
        )?;
        let signature: Signature = self
            .issuer
            .sign_prehash(&signed_digest)
            .map_err(|_| fixture_error())?;
        let issuer_validity_status_signature = signature.normalize_s().to_bytes().into();
        Ok(SignedStatement {
            slot: ValidityPublic {
                issuer_x,
                issuer_y,
                holder_x,
                holder_y,
                token_nonce: TOKEN_NONCE,
                prepared_from: case.prepared.from,
                prepared_until: case.prepared.until,
                credential_binding,
                status_list_id: LIST_ID,
                status_url_hash: LIST_URL,
                status_purpose: case.purpose,
            },
            witness: ValidityPrivate {
                envelope_hash: ENVELOPE,
                claims_root: CLAIM_ROOT,
                subject_x,
                subject_y,
                issuer_validity_status_signature,
                valid_from: case.validity.from,
                valid_until: case.validity.until,
                status_index: case.index,
            },
        })
    }
}

pub(super) fn current(
    signed: &SignedStatement,
    length: u64,
    opening: &StatusOpening,
) -> CurrentInputs {
    let slot = &signed.slot;
    let witness = &signed.witness;
    CurrentInputs {
        public_inputs: CurrentPublic {
            issuer_x: slot.issuer_x,
            issuer_y: slot.issuer_y,
            holder_x: slot.holder_x,
            holder_y: slot.holder_y,
            token_nonce: slot.token_nonce,
            prepared_from: slot.prepared_from,
            prepared_until: slot.prepared_until,
            credential_binding: slot.credential_binding,
            status_root: opening.root,
            status_length: length,
            status_list_id: slot.status_list_id,
            status_url_hash: slot.status_url_hash,
            status_purpose: slot.status_purpose,
        },
        private_inputs: SecretInputs::new(CurrentPrivate {
            envelope_hash: witness.envelope_hash,
            claims_root: witness.claims_root,
            subject_x: witness.subject_x,
            subject_y: witness.subject_y,
            issuer_validity_status_signature: witness.issuer_validity_status_signature,
            valid_from: witness.valid_from,
            valid_until: witness.valid_until,
            status_index: witness.status_index,
            status_chunk: opening.chunk,
            path_length: opening.depth,
            path: opening.siblings,
        }),
    }
}

pub(super) fn reference_input(
    signed: &SignedStatement,
    status: Option<(u64, &StatusOpening)>,
) -> Result<Table, ClaimAcirError> {
    // This independent wire description is compared to the decoded result
    // from the typed builder, including private fields and ABI visibility.
    let public = &signed.slot;
    let private = &signed.witness;
    let mut slot = Table::new();
    for (name, digest) in [
        ("issuer_x", public.issuer_x),
        ("issuer_y", public.issuer_y),
        ("holder_x", public.holder_x),
        ("holder_y", public.holder_y),
        ("token_nonce", public.token_nonce),
        ("credential_binding", public.credential_binding),
        ("status_list_id", public.status_list_id),
        ("status_url_hash", public.status_url_hash),
    ] {
        slot.insert(name.into(), value(digest)?);
    }
    slot.insert("prepared_from".into(), uint(public.prepared_from));
    slot.insert("prepared_until".into(), uint(public.prepared_until));
    slot.insert("status_purpose".into(), value(public.status_purpose)?);

    let mut witness = Table::new();
    for (name, digest) in [
        ("envelope_hash", private.envelope_hash),
        ("claims_root", private.claims_root),
        ("subject_x", private.subject_x),
        ("subject_y", private.subject_y),
    ] {
        witness.insert(name.into(), value(digest)?);
    }
    witness.insert(
        "issuer_validity_status_signature".into(),
        value(private.issuer_validity_status_signature.as_slice())?,
    );
    witness.insert("valid_from".into(), uint(private.valid_from));
    witness.insert("valid_until".into(), uint(private.valid_until));
    witness.insert("status_index".into(), uint(private.status_index));
    if let Some((length, opening)) = status {
        slot.insert("status_length".into(), uint(length));
        slot.insert("status_root".into(), value(opening.root)?);
        witness.insert("status_chunk".into(), value(opening.chunk)?);
        witness.insert("path_len".into(), value(opening.depth)?);
        witness.insert("path".into(), value(opening.siblings)?);
    }
    Ok([
        ("slot".into(), Value::Table(slot)),
        ("witness".into(), Value::Table(witness)),
    ]
    .into_iter()
    .collect())
}

fn uint(number: u64) -> Value {
    i64::try_from(number).map_or_else(|_| Value::String(number.to_string()), Value::Integer)
}

fn key(test_scalar: u8) -> Result<SigningKey, ClaimAcirError> {
    let mut scalar = DigestBytes::default();
    *scalar.last_mut().ok_or_else(fixture_error)? = test_scalar;
    SigningKey::from_slice(&scalar).map_err(|_| fixture_error())
}

fn coordinates(key: &SigningKey) -> Result<Coordinates, ClaimAcirError> {
    let point = key.verifying_key().to_sec1_point(false);
    let x = point.x().ok_or_else(fixture_error)?;
    let y = point.y().ok_or_else(fixture_error)?;
    Ok([(*x).into(), (*y).into()])
}
