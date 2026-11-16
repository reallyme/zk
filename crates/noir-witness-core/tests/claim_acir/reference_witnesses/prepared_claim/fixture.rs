// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use p256::ecdsa::SigningKey;
use reallyme_zk_api::{
    circuits::ZkCredentialHashAlgorithm,
    keys::ZkIssuerPublicKey,
    persona_evidence::{
        derive_persona_credential_evidence_binding,
        persona_credential_evidence_private_token_authorization_digest,
        ZkPersonaCredentialEvidenceBindingInputs, ZkPersonaCredentialEvidenceHolderPublicKey,
        ZkPersonaCredentialEvidenceSubjectPublicKey, ZkPersonaCredentialEvidenceValidityWindow,
    },
};
use reallyme_zk_noir_witness_core::{
    circuits::persona_credential_evidence_v1_claim::{
        PersonaCredentialEvidenceClaimMode as ClaimMode,
        PersonaCredentialEvidencePrivatePersonaAuthorization,
        PersonaCredentialEvidenceV1ClaimInputs as ClaimInputs,
        PersonaCredentialEvidenceV1ClaimPrivateInputs as ClaimPrivate,
        PersonaCredentialEvidenceV1ClaimPublicInputs as ClaimPublic,
    },
    SecretInputs,
};
use toml::Table;

use super::super::{
    claim_leaf, fixture_error, hash,
    prepared::{compressed, coordinates, key, sign, uint, Binding, Window},
    value, ClaimAcirError, ClaimPath, ClaimSaltBytes, DigestBytes, HashLane, Reason, ReferenceTree,
    DEPTH, DIGEST_BYTES, MAX_VALUE, SALT,
};

const ENVELOPE: DigestBytes = [0x64; DIGEST_BYTES];
pub(super) const CLAIM_NAME: DigestBytes = [0x65; DIGEST_BYTES];

pub(super) const NONCE: DigestBytes = {
    let mut bytes = [0; DIGEST_BYTES];
    bytes[DIGEST_BYTES - 1] = 1;
    bytes
};
pub(super) const WINDOW: Window = [100, 200];

pub(super) struct IssuerSubject {
    issuer: SigningKey,
    pub(super) subject: SigningKey,
}

impl IssuerSubject {
    pub(super) fn new() -> Result<Self, ClaimAcirError> {
        Ok(Self {
            issuer: key(11)?,
            subject: key(13)?,
        })
    }

    pub(super) fn issuer(&self) -> &SigningKey {
        &self.issuer
    }
}

#[derive(Clone, Copy)]
pub(super) enum Authorization<'a> {
    Public {
        persona: &'a SigningKey,
    },
    Private {
        persona: &'a SigningKey,
        holder: &'a SigningKey,
    },
}

impl<'a> Authorization<'a> {
    fn keys(self) -> (&'a SigningKey, &'a SigningKey) {
        match self {
            Self::Public { persona } => (persona, persona),
            Self::Private { persona, holder } => (persona, holder),
        }
    }
}

#[derive(Clone)]
pub(super) struct Opening {
    length: u32,
    index: u32,
    path_length: u32,
    padded: [u8; MAX_VALUE],
    salt: ClaimSaltBytes,
    leaf: DigestBytes,
    root: DigestBytes,
    path: ClaimPath,
}

impl Opening {
    pub(super) fn new(lane: HashLane, length: usize, index: usize) -> Result<Self, ClaimAcirError> {
        Self::with_salt(lane, length, index, SALT)
    }

    pub(super) fn with_salt(
        lane: HashLane,
        length: usize,
        index: usize,
        salt: ClaimSaltBytes,
    ) -> Result<Self, ClaimAcirError> {
        let mut padded = [0; MAX_VALUE];
        let prefix = padded.get_mut(..length).ok_or_else(fixture_error)?;
        for (byte, datum) in prefix.iter_mut().zip(1..=u8::MAX) {
            *byte = datum;
        }
        let leaf = claim_leaf(lane, &CLAIM_NAME, prefix, &salt)?;
        let tree = ReferenceTree::build(lane, [(index, leaf)])?;
        Ok(Self {
            length: u32::try_from(length).map_err(|_| fixture_error())?,
            index: u32::try_from(index).map_err(|_| fixture_error())?,
            path_length: u32::try_from(DEPTH).map_err(|_| fixture_error())?,
            padded,
            salt,
            leaf,
            root: tree.root()?,
            path: tree.path(index)?,
        })
    }

    pub(super) fn without_path(&self) -> Self {
        // This is a coherent opening of a depth-zero tree. The reference
        // binding will commit to the leaf itself as the new root.
        Self {
            index: 0,
            path_length: 0,
            root: self.leaf,
            path: ClaimPath::default(),
            ..self.clone()
        }
    }
}

pub(super) struct ClaimStatement {
    public: ClaimPublic,
    private: ClaimPrivate,
    token_digest: Option<DigestBytes>,
}

impl ClaimStatement {
    pub(super) fn new(
        lane: HashLane,
        keys: &IssuerSubject,
        authorization: Authorization<'_>,
        opening: &Opening,
        nonce: DigestBytes,
        window: Window,
    ) -> Result<Self, ClaimAcirError> {
        let (persona_key, holder_key) = authorization.keys();
        let issuer = coordinates(&keys.issuer)?;
        let subject = coordinates(&keys.subject)?;
        let holder = coordinates(holder_key)?;
        let binding = Binding {
            issuer: &issuer,
            envelope: &ENVELOPE,
            root: &opening.root,
            subject: &subject,
            holder: &holder,
            nonce: &nonce,
            window,
        }
        .digest(lane)?;
        let issuer_subject = hash(
            HashLane::Sha256,
            &[b"BINDSUB1", &ENVELOPE, &subject[0], &subject[1]],
        )?;
        let subject_link = hash(lane, &[b"LINK1", &compressed(persona_key)?])?;
        let [prepared_from, prepared_until] = window;
        let (private_persona, token_digest) = match authorization {
            Authorization::Public { .. } => (None, None),
            Authorization::Private { .. } => {
                let [persona_x, persona_y] = coordinates(persona_key)?;
                let digest = hash(
                    HashLane::Sha256,
                    &[
                        b"PKAUTH1",
                        &compressed(holder_key)?,
                        &nonce,
                        &prepared_from.to_be_bytes(),
                        &prepared_until.to_be_bytes(),
                    ],
                )?;
                (
                    Some(PersonaCredentialEvidencePrivatePersonaAuthorization {
                        persona_x,
                        persona_y,
                        persona_token_authorization_signature: sign(persona_key, &digest)?,
                    }),
                    Some(digest),
                )
            }
        };
        let [issuer_x, issuer_y] = issuer;
        let [subject_x, subject_y] = subject;
        let [holder_x, holder_y] = holder;
        Ok(Self {
            public: ClaimPublic {
                issuer_x,
                issuer_y,
                holder_x,
                holder_y,
                token_nonce: nonce,
                prepared_from,
                prepared_until,
                credential_binding: binding,
                value_length: opening.length,
                value: opening.padded,
                claim_name_hash: CLAIM_NAME,
            },
            private: ClaimPrivate {
                envelope_hash: ENVELOPE,
                claims_root: opening.root,
                issuer_subject_binding_signature: sign(&keys.issuer, &issuer_subject)?,
                subject_x,
                subject_y,
                subject_persona_link_signature: sign(&keys.subject, &subject_link)?,
                private_persona,
                claim_salt: opening.salt,
                claim_index: opening.index,
                path_length: opening.path_length,
                path: opening.path,
            },
            token_digest,
        })
    }

    pub(super) fn compare_wallet(&self, lane: HashLane) -> Result<(), ClaimAcirError> {
        let public = &self.public;
        let private = &self.private;
        let mismatch = ClaimAcirError(Reason::PreparedReferenceInputsMismatch);
        let proof_window = ZkPersonaCredentialEvidenceValidityWindow::try_new(
            public.prepared_from,
            public.prepared_until,
        )
        .map_err(|_| mismatch)?;
        let holder_key = ZkPersonaCredentialEvidenceHolderPublicKey {
            x: public.holder_x,
            y: public.holder_y,
        };
        let hash_algorithm = match lane {
            HashLane::Sha256 => ZkCredentialHashAlgorithm::Sha256,
            HashLane::Poseidon2 => ZkCredentialHashAlgorithm::Poseidon2,
        };
        let wallet_binding = derive_persona_credential_evidence_binding(
            hash_algorithm,
            ZkPersonaCredentialEvidenceBindingInputs {
                issuer_key: ZkIssuerPublicKey {
                    x: public.issuer_x,
                    y: public.issuer_y,
                },
                envelope_hash: private.envelope_hash,
                claims_root: private.claims_root,
                subject_key: ZkPersonaCredentialEvidenceSubjectPublicKey {
                    x: private.subject_x,
                    y: private.subject_y,
                },
                holder_key,
                token_nonce: public.token_nonce,
                proof_window,
            },
        )
        .map_err(|_| mismatch)?;
        if wallet_binding != public.credential_binding {
            return Err(mismatch);
        }
        if let Some(expected) = self.token_digest {
            let wallet_token_digest =
                persona_credential_evidence_private_token_authorization_digest(
                    holder_key,
                    public.token_nonce,
                    proof_window,
                );
            if wallet_token_digest != expected {
                return Err(mismatch);
            }
        }
        Ok(())
    }

    pub(super) fn index(&self) -> u64 {
        u64::from(self.private.claim_index)
    }

    pub(super) fn parts(&self) -> (&ClaimPublic, &ClaimPrivate) {
        (&self.public, &self.private)
    }

    pub(super) fn into_inputs(self) -> ClaimInputs {
        let mode = if self.private.private_persona.is_some() {
            ClaimMode::PrivateOneTime
        } else {
            ClaimMode::Public
        };
        ClaimInputs {
            mode,
            public_inputs: self.public,
            private_inputs: SecretInputs::new(self.private),
        }
    }

    pub(super) fn table(&self) -> Result<Table, ClaimAcirError> {
        let public = &self.public;
        let private = &self.private;
        let mut input = Table::new();
        for (name, digest) in [
            ("pk_issuer_x", public.issuer_x),
            ("pk_issuer_y", public.issuer_y),
            ("holder_x", public.holder_x),
            ("holder_y", public.holder_y),
            ("token_nonce", public.token_nonce),
            ("credential_binding", public.credential_binding),
            ("name_hash", public.claim_name_hash),
            ("envelope_hash", private.envelope_hash),
            ("merkle_root", private.claims_root),
            ("pk_subject_x", private.subject_x),
            ("pk_subject_y", private.subject_y),
        ] {
            input.insert(name.into(), value(digest)?);
        }
        for (name, field) in [
            ("prepared_from", uint(public.prepared_from)),
            ("prepared_until", uint(public.prepared_until)),
            ("val_len", value(public.value_length)?),
            ("val_pub", value(public.value.as_slice())?),
            (
                "issuer_subject_bind_sig",
                value(private.issuer_subject_binding_signature.as_slice())?,
            ),
            (
                "subject_link_sig",
                value(private.subject_persona_link_signature.as_slice())?,
            ),
            ("salt", value(private.claim_salt)?),
            ("index", value(private.claim_index)?),
            ("path_len", value(private.path_length)?),
            ("path", value(private.path)?),
        ] {
            input.insert(name.into(), field);
        }
        if let Some(persona) = &private.private_persona {
            input.insert("pk_persona_x".into(), value(persona.persona_x)?);
            input.insert("pk_persona_y".into(), value(persona.persona_y)?);
            input.insert(
                "persona_token_auth_sig".into(),
                value(persona.persona_token_authorization_signature.as_slice())?,
            );
        }
        Ok(input)
    }
}
