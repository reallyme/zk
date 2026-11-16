// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use p256::ecdsa::SigningKey;
use reallyme_zk_api::{
    common_root::{
        derive_common_credential_root_credential_binding,
        ZkCommonCredentialRootCredentialBindingInputs, ZkCommonCredentialRootRequestJoinContext,
    },
    keys::ZkIssuerPublicKey,
    proofs::ZkSessionBinding,
};
use reallyme_zk_noir_witness_core::{
    circuits::{
        credential_envelope_v1 as envelope, credential_root_v1 as root,
        credential_subject_claim_v1_claim as subject_claim,
        credential_subject_claim_v1_session as subject_session,
        private_persona_claim_v1_claim as persona_claim,
        private_persona_claim_v1_session as persona_session,
    },
    AudienceHash, ChallengeNonceHash, ClaimDisclosure, ClaimNameHash, ClaimSalt, ClaimValue,
    ClaimValueLength, CredentialBindingHash, CredentialRootProof, EnvelopeBindingHash,
    EnvelopeHash, EnvelopeSignatureProof, IssuerBoundContext, IssuerRootBindingSignature,
    IssuerSignature, IssuerSubjectBindingSignature, MerkleClaimProof, MerkleLeafIndex, MerklePath,
    MerklePathLength, MerkleRoot, MerkleSiblingHash, P256Coordinate, P256PublicKey,
    PersonaClaimLink, PersonaSessionAuthorization, PersonaSignature, SecretInputs,
    SerializedWitnessStack, SessionBindingHash, SessionContext, SubjectClaimLink,
    SubjectLinkSignature, SubjectSessionAuthorization, SubjectSignature, TransactionDataHash,
    UnixTimestamp, WitnessError, SIGNATURE_BYTES,
};
use toml::Table;
use zeroize::ZeroizeOnDrop;

use super::super::{
    claim_leaf,
    prepared::{algorithm, compressed, coordinates, sign, uint, Coordinates},
    value, ClaimPath, ReferenceTree, DEPTH, MAX_VALUE, SALT,
};
use super::{
    fixture_error, hash, ClaimAcirError, DigestBytes, HashLane, Kind, Program, Reason, Stage,
};

pub(super) const ENVELOPE: DigestBytes = [0xcd; 32];
const ABSENT_TRANSACTION_DOMAIN: &[u8] = b"ReallyMe ZK absent transaction data v1";

type Solved = Result<SerializedWitnessStack, WitnessError>;

pub(super) struct Claim<'a> {
    pub(super) name: &'a [u8],
    pub(super) prefix: &'a [u8],
    pub(super) index: usize,
}

pub(super) struct Keys {
    pub(super) issuer: SigningKey,
    pub(super) subject: SigningKey,
    pub(super) persona: SigningKey,
}

#[derive(ZeroizeOnDrop)]
pub(super) struct Reference {
    pub(super) expiry: u64,
    // Public synthetic challenge, audience and transaction hashes.
    #[zeroize(skip)]
    pub(super) request: ZkSessionBinding,
    pub(super) transaction_hash: DigestBytes,
    issuer: Coordinates,
    subject: Coordinates,
    persona: Coordinates,
    pub(super) session_binding: DigestBytes,
    envelope_binding: DigestBytes,
    pub(super) credential_binding: DigestBytes,
    session_sig: [u8; SIGNATURE_BYTES],
    envelope_sig: [u8; SIGNATURE_BYTES],
    root_sig: [u8; SIGNATURE_BYTES],
    subject_sig: [u8; SIGNATURE_BYTES],
    persona_link_sig: [u8; SIGNATURE_BYTES],
    pub(super) root: DigestBytes,
    path: ClaimPath,
    claim_name: DigestBytes,
    padded: [u8; MAX_VALUE],
    len: u32,
    pub(super) index: u32,
}

impl Reference {
    pub(super) fn new(
        lane: HashLane,
        kind: Kind,
        keys: &Keys,
        claim: &Claim<'_>,
        expiry: u64,
        request: ZkSessionBinding,
    ) -> Result<Self, ClaimAcirError> {
        let issuer = coordinates(&keys.issuer)?;
        let subject = coordinates(&keys.subject)?;
        let persona = coordinates(&keys.persona)?;
        let (session_key, [x, y], sign_domain, binding_domain): (_, _, &[u8], &[u8]) = match kind {
            Kind::CredentialSubjectClaimV1 => (&keys.subject, subject, b"SESS1", b"SESSB1"),
            Kind::PrivatePersonaClaimV1 => (&keys.persona, persona, b"PERS2", b"PSESB2"),
            _ => return Err(fixture_error()),
        };
        let expires = expiry.to_be_bytes();
        let nonce = &request.nonce_hash;
        let audience = &request.audience_hash;
        let transaction = match request.transaction_data_hash {
            Some(digest) => digest,
            None => hash(HashLane::Sha256, &[ABSENT_TRANSACTION_DOMAIN])?,
        };
        let claim_name = hash(HashLane::Sha256, &[claim.name])?;
        let leaf = claim_leaf(lane, &claim_name, claim.prefix, &SALT)?;
        let tree = ReferenceTree::build(lane, [(claim.index, leaf)])?;
        let root = tree.root()?;
        let [issuer_x, issuer_y] = issuer;
        let credential_binding = hash(
            lane,
            &[
                b"CREDB1",
                &issuer_x,
                &issuer_y,
                &ENVELOPE,
                &root,
                nonce,
                audience,
                &transaction,
                &expires,
            ],
        )?;
        let mismatch = ClaimAcirError(Reason::BaselineCredentialBindingReferenceMismatch);
        let common_root_binding = derive_common_credential_root_credential_binding(
            algorithm(lane),
            ZkCommonCredentialRootCredentialBindingInputs {
                issuer_key: ZkIssuerPublicKey {
                    x: issuer_x,
                    y: issuer_y,
                },
                envelope_hash: ENVELOPE,
                claims_root: root,
                request: ZkCommonCredentialRootRequestJoinContext {
                    challenge: *nonce,
                    audience_hash: *audience,
                    transaction_data_hash: transaction,
                },
                expiry_unix: expiry,
            },
        )
        .map_err(|_| mismatch)?;
        if common_root_binding != credential_binding {
            return Err(mismatch);
        }
        let mut padded = [0; MAX_VALUE];
        padded
            .get_mut(..claim.prefix.len())
            .ok_or_else(fixture_error)?
            .copy_from_slice(claim.prefix);
        Ok(Self {
            expiry,
            request,
            transaction_hash: transaction,
            issuer,
            subject,
            persona,
            root,
            padded,
            claim_name,
            path: tree.path(claim.index)?,
            len: u32::try_from(claim.prefix.len()).map_err(|_| fixture_error())?,
            index: u32::try_from(claim.index).map_err(|_| fixture_error())?,
            session_binding: hash(
                lane,
                &[
                    binding_domain,
                    &x,
                    &y,
                    nonce,
                    audience,
                    &transaction,
                    &expires,
                ],
            )?,
            envelope_binding: hash(
                lane,
                &[
                    b"ENVB1",
                    &issuer[0],
                    &issuer[1],
                    &ENVELOPE,
                    nonce,
                    audience,
                    &transaction,
                    &expires,
                ],
            )?,
            credential_binding,
            session_sig: sign(
                session_key,
                &hash(
                    lane,
                    &[sign_domain, nonce, audience, &transaction, &expires],
                )?,
            )?,
            envelope_sig: sign(&keys.issuer, &ENVELOPE)?,
            root_sig: sign(&keys.issuer, &hash(lane, &[b"BINDMRK1", &ENVELOPE, &root])?)?,
            subject_sig: sign(
                &keys.issuer,
                &hash(lane, &[b"BINDSUB1", &ENVELOPE, &subject[0], &subject[1]])?,
            )?,
            persona_link_sig: sign(
                &keys.subject,
                &hash(lane, &[b"LINK1", &compressed(&keys.persona)?])?,
            )?,
        })
    }

    pub(super) fn expected(&self, kind: Kind, stage: Stage) -> Result<Table, ClaimAcirError> {
        let mut fields = Table::from_iter([
            ("challenge".into(), value(self.request.nonce_hash)?),
            ("audience_hash".into(), value(self.request.audience_hash)?),
            (
                "transaction_data_hash".into(),
                value(self.transaction_hash)?,
            ),
            ("expiry_unix".into(), uint(self.expiry)),
        ]);
        if stage == Stage::Session {
            let ([x, y], x_name, y_name, sig) = match kind {
                Kind::CredentialSubjectClaimV1 => {
                    (self.subject, "pk_subject_x", "pk_subject_y", "subject_sig")
                }
                Kind::PrivatePersonaClaimV1 => {
                    (self.persona, "pk_persona_x", "pk_persona_y", "persona_sig")
                }
                _ => return Err(fixture_error()),
            };
            fields.extend([
                ("session_binding".into(), value(self.session_binding)?),
                (x_name.into(), value(x)?),
                (y_name.into(), value(y)?),
                (sig.into(), value(self.session_sig.as_slice())?),
            ]);
            return Ok(fields);
        }
        fields.extend([
            ("pk_issuer_x".into(), value(self.issuer[0])?),
            ("pk_issuer_y".into(), value(self.issuer[1])?),
            ("envelope_hash".into(), value(ENVELOPE)?),
        ]);
        match stage {
            Stage::CredentialEnvelope => fields.extend([
                ("envelope_binding".into(), value(self.envelope_binding)?),
                ("issuer_sig".into(), value(self.envelope_sig.as_slice())?),
            ]),
            Stage::CredentialRoot => fields.extend([
                ("envelope_binding".into(), value(self.envelope_binding)?),
                ("credential_binding".into(), value(self.credential_binding)?),
                ("merkle_root".into(), value(self.root)?),
                (
                    "issuer_root_bind_sig".into(),
                    value(self.root_sig.as_slice())?,
                ),
            ]),
            Stage::Claim => {
                fields.extend([
                    ("session_binding".into(), value(self.session_binding)?),
                    ("credential_binding".into(), value(self.credential_binding)?),
                    ("val_len".into(), value(self.len)?),
                    ("val_pub".into(), value(self.padded.as_slice())?),
                    ("name_hash".into(), value(self.claim_name)?),
                    ("merkle_root".into(), value(self.root)?),
                    (
                        "issuer_subject_bind_sig".into(),
                        value(self.subject_sig.as_slice())?,
                    ),
                    ("pk_subject_x".into(), value(self.subject[0])?),
                    ("pk_subject_y".into(), value(self.subject[1])?),
                    ("salt".into(), value(SALT)?),
                    ("index".into(), value(self.index)?),
                    ("path_len".into(), value(DEPTH)?),
                    ("path".into(), value(self.path)?),
                ]);
                if kind == Kind::PrivatePersonaClaimV1 {
                    fields.extend([
                        ("pk_persona_x".into(), value(self.persona[0])?),
                        ("pk_persona_y".into(), value(self.persona[1])?),
                        (
                            "subject_link_sig".into(),
                            value(self.persona_link_sig.as_slice())?,
                        ),
                    ]);
                }
            }
            _ => return Err(fixture_error()),
        }
        Ok(fields)
    }

    fn issuer_context(&self) -> IssuerBoundContext {
        IssuerBoundContext {
            issuer_public_key: public_key(self.issuer),
            challenge_nonce_hash: ChallengeNonceHash::new(self.request.nonce_hash),
            audience_hash: AudienceHash::new(self.request.audience_hash),
            transaction_data_hash: TransactionDataHash::new(self.transaction_hash),
            expiry_unix: UnixTimestamp::new(self.expiry),
        }
    }

    pub(super) fn solve(
        &self,
        program: &Program,
        kind: Kind,
        stage: Stage,
    ) -> Result<Solved, ClaimAcirError> {
        let json = program.json()?;
        Ok(match stage {
            Stage::Session => self.solve_session(program, kind)?,
            Stage::CredentialEnvelope => envelope::generate_witness_from_artifact_json(
                json,
                &envelope::CredentialEnvelopeV1Inputs {
                    public_inputs: envelope::CredentialEnvelopeV1PublicInputs {
                        issuer_context: self.issuer_context(),
                        envelope_binding_hash: EnvelopeBindingHash::new(self.envelope_binding),
                    },
                    private_inputs: SecretInputs::new(
                        envelope::CredentialEnvelopeV1PrivateInputs {
                            proof: EnvelopeSignatureProof {
                                envelope_hash: EnvelopeHash::new(ENVELOPE),
                                issuer_signature: IssuerSignature::new(self.envelope_sig),
                            },
                        },
                    ),
                },
            ),
            Stage::CredentialRoot => root::generate_witness_from_artifact_json(
                json,
                &root::CredentialRootV1Inputs {
                    public_inputs: root::CredentialRootV1PublicInputs {
                        issuer_context: self.issuer_context(),
                        envelope_binding_hash: EnvelopeBindingHash::new(self.envelope_binding),
                        credential_binding_hash: CredentialBindingHash::new(
                            self.credential_binding,
                        ),
                    },
                    private_inputs: SecretInputs::new(root::CredentialRootV1PrivateInputs {
                        proof: CredentialRootProof {
                            envelope_hash: EnvelopeHash::new(ENVELOPE),
                            merkle_root: MerkleRoot::new(self.root),
                            issuer_root_binding_signature: IssuerRootBindingSignature::new(
                                self.root_sig,
                            ),
                        },
                    }),
                },
            ),
            Stage::Claim => self.solve_claim(program, kind)?,
            _ => return Err(fixture_error()),
        })
    }

    fn solve_session(&self, program: &Program, kind: Kind) -> Result<Solved, ClaimAcirError> {
        let json = program.json()?;
        let session_context = SessionContext {
            challenge_nonce_hash: ChallengeNonceHash::new(self.request.nonce_hash),
            audience_hash: AudienceHash::new(self.request.audience_hash),
            transaction_data_hash: TransactionDataHash::new(self.transaction_hash),
            expiry_unix: UnixTimestamp::new(self.expiry),
            session_binding_hash: SessionBindingHash::new(self.session_binding),
        };
        Ok(match kind {
            Kind::CredentialSubjectClaimV1 => subject_session::generate_witness_from_artifact_json(
                json,
                &subject_session::CredentialSubjectClaimV1SessionInputs {
                    public_inputs: subject_session::CredentialSubjectClaimV1SessionPublicInputs {
                        session_context,
                    },
                    private_inputs: SecretInputs::new(
                        subject_session::CredentialSubjectClaimV1SessionPrivateInputs {
                            authorization: SubjectSessionAuthorization {
                                subject_public_key: public_key(self.subject),
                                subject_signature: SubjectSignature::new(self.session_sig),
                            },
                        },
                    ),
                },
            ),
            Kind::PrivatePersonaClaimV1 => persona_session::generate_witness_from_artifact_json(
                json,
                &persona_session::PrivatePersonaClaimV1SessionInputs {
                    public_inputs: persona_session::PrivatePersonaClaimV1SessionPublicInputs {
                        session_context,
                    },
                    private_inputs: SecretInputs::new(
                        persona_session::PrivatePersonaClaimV1SessionPrivateInputs {
                            authorization: PersonaSessionAuthorization {
                                persona_public_key: public_key(self.persona),
                                persona_signature: PersonaSignature::new(self.session_sig),
                            },
                        },
                    ),
                },
            ),
            _ => return Err(fixture_error()),
        })
    }

    fn solve_claim(&self, program: &Program, kind: Kind) -> Result<Solved, ClaimAcirError> {
        let json = program.json()?;
        let issuer_context = self.issuer_context();
        let session_binding_hash = SessionBindingHash::new(self.session_binding);
        let disclosure = ClaimDisclosure {
            credential_binding_hash: CredentialBindingHash::new(self.credential_binding),
            claim_value: ClaimValue::new(
                self.padded,
                ClaimValueLength::new(self.len).map_err(|_| fixture_error())?,
            ),
            claim_name_hash: ClaimNameHash::new(self.claim_name),
        };
        let depth = u32::try_from(DEPTH).map_err(|_| fixture_error())?;
        let proof = MerkleClaimProof {
            envelope_hash: EnvelopeHash::new(ENVELOPE),
            merkle_root: MerkleRoot::new(self.root),
            claim_salt: ClaimSalt::new(SALT),
            merkle_leaf_index: MerkleLeafIndex::new(self.index),
            merkle_path: MerklePath::new(
                self.path.map(MerkleSiblingHash::new),
                MerklePathLength::new(depth).map_err(|_| fixture_error())?,
            ),
        };
        let issuer_subject_binding_signature = IssuerSubjectBindingSignature::new(self.subject_sig);
        let subject_public_key = public_key(self.subject);
        Ok(match kind {
            Kind::CredentialSubjectClaimV1 => subject_claim::generate_witness_from_artifact_json(
                json,
                &subject_claim::CredentialSubjectClaimV1ClaimInputs {
                    public_inputs: subject_claim::CredentialSubjectClaimV1ClaimPublicInputs {
                        issuer_context,
                        session_binding_hash,
                        disclosure,
                    },
                    private_inputs: SecretInputs::new(
                        subject_claim::CredentialSubjectClaimV1ClaimPrivateInputs {
                            proof,
                            link: SubjectClaimLink {
                                issuer_subject_binding_signature,
                                subject_public_key,
                            },
                        },
                    ),
                },
            ),
            Kind::PrivatePersonaClaimV1 => persona_claim::generate_witness_from_artifact_json(
                json,
                &persona_claim::PrivatePersonaClaimV1ClaimInputs {
                    public_inputs: persona_claim::PrivatePersonaClaimV1ClaimPublicInputs {
                        issuer_context,
                        session_binding_hash,
                        disclosure,
                    },
                    private_inputs: SecretInputs::new(
                        persona_claim::PrivatePersonaClaimV1ClaimPrivateInputs {
                            proof,
                            link: PersonaClaimLink {
                                issuer_subject_binding_signature,
                                subject_public_key,
                                persona_public_key: public_key(self.persona),
                                subject_link_signature: SubjectLinkSignature::new(
                                    self.persona_link_sig,
                                ),
                            },
                        },
                    ),
                },
            ),
            _ => return Err(fixture_error()),
        })
    }
}

fn public_key([x, y]: Coordinates) -> P256PublicKey {
    P256PublicKey {
        x: P256Coordinate::new(x),
        y: P256Coordinate::new(y),
    }
}
