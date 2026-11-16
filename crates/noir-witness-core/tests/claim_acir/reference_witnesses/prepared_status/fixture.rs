// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use p256::ecdsa::SigningKey;
use reallyme_zk_api::issuer_status::{ZkIssuerStatusFeed, ZkIssuerStatusPurpose};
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

use super::super::{
    prepared::{coordinates, key, sign, uint, Binding, Coordinates},
    status_tree::StatusOpening,
};
use super::{hash, value, Case, ClaimAcirError, DigestBytes, HashLane, Interval, DIGEST_BYTES};

const ENVELOPE: DigestBytes = [0x81; DIGEST_BYTES];
const CLAIM_ROOT: DigestBytes = [0x82; DIGEST_BYTES];
pub(super) const TOKEN_NONCE: DigestBytes = [0x83; DIGEST_BYTES];
const LIST_ID: DigestBytes = [0x84; DIGEST_BYTES];
const LIST_URL: DigestBytes = [0x85; DIGEST_BYTES];

pub(super) struct SignedStatement {
    slot: ValidityPublic,
    witness: ValidityPrivate,
}

impl SignedStatement {
    pub(super) fn feed(
        &self,
        root: DigestBytes,
        length: u64,
        purpose: ZkIssuerStatusPurpose,
    ) -> ZkIssuerStatusFeed {
        ZkIssuerStatusFeed {
            root,
            length,
            list_id: self.slot.status_list_id,
            url_hash: self.slot.status_url_hash,
            purpose,
        }
    }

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
        let binding = Binding {
            issuer: &self.issuer_key,
            envelope: &ENVELOPE,
            root: &CLAIM_ROOT,
            subject: &self.subject_key,
            holder: &self.holder_key,
            nonce: &case.token_nonce,
            window: [case.prepared.from, case.prepared.until],
        };
        signed_validity(
            lane,
            &self.issuer,
            &binding,
            case.validity,
            case.index,
            case.purpose,
        )
    }
}

pub(super) fn signed_validity(
    lane: HashLane,
    issuer: &SigningKey,
    binding: &Binding<'_>,
    issuer_validity: Interval,
    index: u64,
    purpose: u8,
) -> Result<SignedStatement, ClaimAcirError> {
    let [issuer_x, issuer_y] = *binding.issuer;
    let [holder_x, holder_y] = *binding.holder;
    let [subject_x, subject_y] = *binding.subject;
    let signed_digest = hash(
        HashLane::Sha256,
        &[
            b"BINDVLD1",
            binding.envelope,
            binding.root,
            &issuer_validity.from.to_be_bytes(),
            &issuer_validity.until.to_be_bytes(),
            &LIST_URL,
            &LIST_ID,
            &index.to_be_bytes(),
            &[purpose],
        ],
    )?;
    Ok(SignedStatement {
        slot: ValidityPublic {
            issuer_x,
            issuer_y,
            holder_x,
            holder_y,
            token_nonce: *binding.nonce,
            prepared_from: binding.window[0],
            prepared_until: binding.window[1],
            credential_binding: binding.digest(lane)?,
            status_list_id: LIST_ID,
            status_url_hash: LIST_URL,
            status_purpose: purpose,
        },
        witness: ValidityPrivate {
            envelope_hash: *binding.envelope,
            claims_root: *binding.root,
            subject_x,
            subject_y,
            issuer_validity_status_signature: sign(issuer, &signed_digest)?,
            valid_from: issuer_validity.from,
            valid_until: issuer_validity.until,
            status_index: index,
        },
    })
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
