// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    circuits::ZkCircuitStage,
    common_root::{
        common_credential_root_poseidon2_persona_session_binding,
        common_credential_root_sha256_persona_session_binding,
        ZkCommonCredentialRootPersonaMode as Mode, ZkCommonCredentialRootSubjectPublicKey,
    },
};
use reallyme_zk_noir_witness_core::{
    circuits::{
        common_credential_root_v1_private_persona_claim as private,
        common_credential_root_v1_public_persona_claim as public,
    },
    AudienceHash, ChallengeNonceHash, ClaimDisclosure, ClaimNameHash, ClaimSalt, ClaimValue,
    ClaimValueLength, CredentialBindingHash, EnvelopeHash, IssuerBoundContext,
    IssuerSubjectBindingSignature, JoinSalt, MerkleClaimProof, MerkleLeafIndex, MerklePath,
    MerklePathLength, MerkleRoot, MerkleSiblingHash, PersonaClaimLink, PublicPersonaClaimLink,
    SecretInputs, SerializedWitnessStack, SessionBindingHash, SubjectJoinHash,
    SubjectLinkSignature, TransactionDataHash, UnixTimestamp, WitnessError,
};
use toml::Table;

use super::super::{
    claim_leaf,
    prepared::{compressed, opposite_key},
    ClaimPath, ClaimSaltBytes, ReferenceTree, DEPTH, LEAVES, MAX_VALUE, SALT, SHA256_TRANSITION,
    SINGLE_BIT_CLAIM_SALT, ZERO_CLAIM_SALT,
};
use super::{
    coordinates, fixture_error, hash, key, public_key, replace, sign, uint, value, ClaimAcirError,
    Coordinates, Credential, DigestBytes, HashLane, Program, PublicWitness, Reason, Request,
    SigningKey, AUDIENCE, BASE_EXPIRY, BASE_REQUEST, ENVELOPE, FAMILY, SIGNATURE_BYTES,
    SINGLE_BIT_JOIN_SALT_REQUEST, TRANSACTION, ZERO_JOIN_SALT_REQUEST,
};

const CLAIM_NAME: &[u8] = b"reference.claim";
const RESERVED_NAME: &[u8] = b"reallyme.lineage.v1";
const LAST: usize = LEAVES - 1;
const PRIVATE_NAMES: [&str; 12] = [
    "pk_issuer_x",
    "pk_issuer_y",
    "challenge",
    "audience_hash",
    "transaction_data_hash",
    "expiry_unix",
    "session_binding",
    "credential_binding",
    "subject_join",
    "val_len",
    "val_pub",
    "name_hash",
];

pub(super) struct Selected {
    name: DigestBytes,
    padded: [u8; MAX_VALUE],
    salt: ClaimSaltBytes,
    length: u32,
    index: usize,
    leaf: DigestBytes,
}

impl Selected {
    pub(super) fn joined(lane: HashLane) -> Result<Self, ClaimAcirError> {
        Self::new(lane, CLAIM_NAME, MAX_VALUE, LAST)
    }

    pub(super) fn leaf(&self) -> (usize, DigestBytes) {
        (self.index, self.leaf)
    }

    fn new(
        lane: HashLane,
        name: &[u8],
        length: usize,
        index: usize,
    ) -> Result<Self, ClaimAcirError> {
        let mut padded = [0_u8; MAX_VALUE];
        let prefix = padded.get_mut(..length).ok_or_else(fixture_error)?;
        for (byte, datum) in prefix.iter_mut().zip(1..=u8::MAX) {
            *byte = datum;
        }
        Self::from_value(lane, name, prefix, index)
    }

    pub(super) fn from_value(
        lane: HashLane,
        name: &[u8],
        bytes: &[u8],
        index: usize,
    ) -> Result<Self, ClaimAcirError> {
        Self::with_salt(lane, name, bytes, index, SALT)
    }

    fn with_salt(
        lane: HashLane,
        name: &[u8],
        bytes: &[u8],
        index: usize,
        salt: ClaimSaltBytes,
    ) -> Result<Self, ClaimAcirError> {
        let name = hash(HashLane::Sha256, &[name])?;
        let mut padded = [0_u8; MAX_VALUE];
        padded
            .get_mut(..bytes.len())
            .ok_or_else(fixture_error)?
            .copy_from_slice(bytes);
        let leaf = claim_leaf(lane, &name, bytes, &salt)?;
        let length = u32::try_from(bytes.len()).map_err(|_| fixture_error())?;
        Ok(Self {
            name,
            padded,
            salt,
            length,
            index,
            leaf,
        })
    }
}

pub(super) fn capture(
    case: &Case<'_>,
    credential: &Credential<'_>,
    selected: &Selected,
    path: ClaimPath,
) -> Result<PublicWitness, ClaimAcirError> {
    let program = load(case.lane, case.mode)?;
    let statement = Statement::new(case, credential, path)?;
    let (expected, generated) = statement.solve(&program, case, selected)?;
    let index = u64::try_from(selected.index).map_err(|_| fixture_error())?;
    program.capture(generated, &expected, index)
}

pub(super) fn check(
    lane: HashLane,
    credential: &Credential<'_>,
    subject: &SigningKey,
    selected: &Selected,
    path: ClaimPath,
) -> Result<(), ClaimAcirError> {
    let even = key(17)?;
    let odd = key(21)?;
    assert_eq!(compressed(&even)?.first(), Some(&0x02));
    assert_eq!(compressed(&odd)?.first(), Some(&0x03));
    let mut joined = None;
    for mode in [Mode::PublicPersona, Mode::PrivatePersona] {
        let program = load(lane, mode)?;
        let base = Case {
            request: BASE_REQUEST,
            lane,
            mode,
            expiry: BASE_EXPIRY,
            subject,
            persona: &even,
        };
        let reference = Statement::new(&base, credential, path)?;
        let original = reference.accept(&program, &base, selected)?;
        let single_bit = Case {
            request: SINGLE_BIT_JOIN_SALT_REQUEST,
            ..base
        };
        Statement::new(&single_bit, credential, path)?.accept(&program, &single_bit, selected)?;
        let zero = Case {
            request: ZERO_JOIN_SALT_REQUEST,
            ..base
        };
        // Rebuild the subject join so the salt guard must reject a valid join digest.
        program.reject(
            &Statement::new(&zero, credential, path)?.table(selected)?,
            "zero salt with correctly derived subject join",
        )?;
        super::session::check(
            lane,
            mode,
            &even,
            BASE_EXPIRY,
            reference.session,
            BASE_REQUEST,
        )?;
        for (length, index, persona) in [
            (SHA256_TRANSITION, 21, &even),
            (SHA256_TRANSITION + 1, 42, &odd),
            (MAX_VALUE, 1, &even),
        ] {
            let selected = Selected::new(lane, CLAIM_NAME, length, index)?;
            let tree = ReferenceTree::build(lane, [selected.leaf()])?;
            let credential = Credential::new(credential.issuer, tree.root()?)?;
            let case = Case {
                expiry: u64::MAX,
                persona,
                ..base
            };
            Statement::new(&case, &credential, tree.path(index)?)?
                .accept(&program, &case, &selected)?;
        }
        let sparse_case = Case {
            expiry: u64::MAX,
            persona: &odd,
            ..base
        };
        let opening = |salt| {
            let selected = Selected::with_salt(lane, CLAIM_NAME, &[1], 1, salt)?;
            let tree = ReferenceTree::build(lane, [selected.leaf()])?;
            let opened = Credential::new(credential.issuer, tree.root()?)?;
            let statement = Statement::new(&sparse_case, &opened, tree.path(selected.index)?)?;
            Ok::<_, ClaimAcirError>((selected, statement))
        };
        let (sparse, sparse_statement) = opening(SINGLE_BIT_CLAIM_SALT)?;
        sparse_statement.accept(&program, &sparse_case, &sparse)?;
        let (zero, zero_statement) = opening(ZERO_CLAIM_SALT)?;
        program.reject(
            &zero_statement.table(&zero)?,
            "zero claim salt with matching root and binding",
        )?;
        let root_and_subject = || {
            [
                original.get("credential_binding"),
                original.get("subject_join"),
            ]
        };
        match mode {
            Mode::PublicPersona => {
                joined = Some((
                    root_and_subject().map(|field| field.cloned()),
                    original.get("session_binding").cloned(),
                ));
            }
            Mode::PrivatePersona => {
                let (public_values, public_session) = joined.as_ref().ok_or_else(fixture_error)?;
                if public_values.each_ref().map(Option::as_ref) != root_and_subject() {
                    return Err(ClaimAcirError(Reason::CommonRootReferenceMismatch));
                }
                let mut foreign_mode = original.clone();
                replace(
                    &mut foreign_mode,
                    "session_binding",
                    public_session.clone().ok_or_else(fixture_error)?,
                )?;
                program.reject(&foreign_mode, "other mode's session commitment")?;
                let changed = Case {
                    persona: &odd,
                    ..base
                };
                let alternate = Statement::new(&changed, credential, path)?
                    .accept(&program, &changed, selected)?;
                if alternate.get("session_binding") == original.get("session_binding")
                    || !PRIVATE_NAMES
                        .iter()
                        .filter(|name| **name != "session_binding")
                        .all(|name| alternate.get(*name) == original.get(*name))
                {
                    return Err(ClaimAcirError(Reason::CommonRootReferenceMismatch));
                }
            }
        }
        check_rejections(&program, &base, credential, selected, &original)?;
    }
    Ok(())
}

fn load(lane: HashLane, mode: Mode) -> Result<Program, ClaimAcirError> {
    let (stage, directory) = match mode {
        Mode::PublicPersona => (ZkCircuitStage::PublicPersonaClaim, "public_persona_claim"),
        Mode::PrivatePersona => (ZkCircuitStage::PrivatePersonaClaim, "private_persona_claim"),
    };
    let mut public_names = PRIVATE_NAMES.to_vec();
    if mode == Mode::PublicPersona {
        public_names.splice(2..2, ["pk_persona_x", "pk_persona_y"]);
    }
    Program::load_compiled(
        lane,
        stage,
        &format!("families/{FAMILY}/{directory}"),
        &format!("target/{FAMILY}_{}_{directory}.json", lane.directory()),
        &public_names,
    )
}

fn check_rejections(
    program: &Program,
    case: &Case<'_>,
    credential: &Credential<'_>,
    full: &Selected,
    original: &Table,
) -> Result<(), ClaimAcirError> {
    let small = Selected::new(case.lane, CLAIM_NAME, 1, 1)?;
    let tree = ReferenceTree::build(case.lane, [small.leaf()])?;
    let small_credential = Credential::new(credential.issuer, tree.root()?)?;
    let first = Statement::new(case, &small_credential, tree.path(small.index)?)?.table(&small)?;
    let mut dirty_tail = small.padded;
    dirty_tail[MAX_VALUE - 1] = 1;
    let mut changed_prefix = small.padded;
    changed_prefix[0] = 2;
    for (base, label, field, replacement) in [
        (&first, "empty claim", "val_len", value(0_u32)?),
        (
            original,
            "oversized claim",
            "val_len",
            value(MAX_VALUE + 1)?,
        ),
        (
            &first,
            "dirty padding",
            "val_pub",
            value(dirty_tail.as_slice())?,
        ),
        (
            &first,
            "different claim value",
            "val_pub",
            value(changed_prefix.as_slice())?,
        ),
        (original, "index at capacity", "index", value(LEAVES)?),
        (original, "reversed direction", "index", value(LAST - 1)?),
        (
            original,
            "substituted salt",
            "salt",
            value([0xf1_u8; SALT.len()])?,
        ),
        (
            original,
            "wrong session commitment",
            "session_binding",
            value(DigestBytes::default())?,
        ),
        (
            original,
            "wrong credential commitment",
            "credential_binding",
            value(DigestBytes::default())?,
        ),
        (
            original,
            "wrong subject join",
            "subject_join",
            value(DigestBytes::default())?,
        ),
        (
            original,
            "issuer signature",
            "issuer_subject_bind_sig",
            value([0_u8; SIGNATURE_BYTES].as_slice())?,
        ),
        (
            original,
            "subject signature",
            "subject_link_sig",
            value([0_u8; SIGNATURE_BYTES].as_slice())?,
        ),
    ] {
        let mut changed = base.clone();
        replace(&mut changed, field, replacement)?;
        program.reject(&changed, label)?;
    }

    // Bind the malformed openings and persona to their own valid
    // commitments, so the specific claim or identity rule must reject them.
    let shallow = Credential::new(credential.issuer, small.leaf)?;
    let mut shallow_input = Statement::new(case, &shallow, ClaimPath::default())?.table(&small)?;
    replace(&mut shallow_input, "index", value(0_u32)?)?;
    replace(&mut shallow_input, "path_len", value(0_u32)?)?;
    program.reject(&shallow_input, "root of a depth-zero tree")?;

    let reserved = Selected::new(case.lane, RESERVED_NAME, MAX_VALUE, 0)?;
    let tree = ReferenceTree::build(case.lane, [reserved.leaf()])?;
    let reserved_credential = Credential::new(credential.issuer, tree.root()?)?;
    let reserved_input =
        Statement::new(case, &reserved_credential, tree.path(0)?)?.table(&reserved)?;
    program.reject(
        &reserved_input,
        "valid membership for the reserved lineage name",
    )?;

    let opposite = opposite_key(case.subject)?;
    let equal = Case {
        persona: &opposite,
        ..*case
    };
    let tree = ReferenceTree::build(case.lane, [full.leaf()])?;
    let equal_credential = Credential::new(credential.issuer, tree.root()?)?;
    let equal_input =
        Statement::new(&equal, &equal_credential, tree.path(full.index)?)?.table(full)?;
    program.reject(
        &equal_input,
        "valid link to a persona with the subject x coordinate",
    )
}

#[derive(Clone, Copy)]
pub(super) struct Case<'a> {
    pub(super) lane: HashLane,
    pub(super) mode: Mode,
    pub(super) expiry: u64,
    pub(super) subject: &'a SigningKey,
    pub(super) persona: &'a SigningKey,
    pub(super) request: Request,
}

struct Statement {
    request: Request,
    mode: Mode,
    expiry: u64,
    issuer: Coordinates,
    subject: Coordinates,
    persona: Coordinates,
    root: DigestBytes,
    path: ClaimPath,
    depth: u32,
    session: DigestBytes,
    binding: DigestBytes,
    subject_join: DigestBytes,
    issuer_signature: [u8; SIGNATURE_BYTES],
    subject_signature: [u8; SIGNATURE_BYTES],
}

impl Statement {
    fn new(
        case: &Case<'_>,
        credential: &Credential<'_>,
        path: ClaimPath,
    ) -> Result<Self, ClaimAcirError> {
        let subject = coordinates(case.subject)?;
        let persona = coordinates(case.persona)?;
        let issuer_digest = hash(
            HashLane::Sha256,
            &[b"BINDSUB1", &ENVELOPE, &subject[0], &subject[1]],
        )?;
        let link_digest = hash(case.lane, &[b"LINK1", &compressed(case.persona)?])?;
        let session =
            super::session::binding(case.lane, case.mode, &persona, case.expiry, case.request)?;
        Ok(Self {
            request: case.request,
            mode: case.mode,
            expiry: case.expiry,
            issuer: credential.coordinates,
            subject,
            persona,
            root: credential.claims_root,
            path,
            depth: u32::try_from(DEPTH).map_err(|_| fixture_error())?,
            session,
            binding: credential.binding(case.lane, case.expiry, case.request)?,
            subject_join: case
                .request
                .join(b"RMSJOIN1", &[&subject[0], &subject[1]])?,
            issuer_signature: sign(credential.issuer, &issuer_digest)?,
            subject_signature: sign(case.subject, &link_digest)?,
        })
    }

    fn accept(
        &self,
        program: &Program,
        case: &Case<'_>,
        selected: &Selected,
    ) -> Result<Table, ClaimAcirError> {
        let (expected, generated) = self.solve(program, case, selected)?;
        let index = u64::try_from(selected.index).map_err(|_| fixture_error())?;
        program.check(generated, &expected, index)?;
        Ok(expected)
    }

    fn solve(
        &self,
        program: &Program,
        case: &Case<'_>,
        selected: &Selected,
    ) -> Result<(Table, Result<SerializedWitnessStack, WitnessError>), ClaimAcirError> {
        let mode = self.mode;
        let persona = ZkCommonCredentialRootSubjectPublicKey {
            x: self.persona[0],
            y: self.persona[1],
        };
        let wallet = match case.lane {
            HashLane::Sha256 => common_credential_root_sha256_persona_session_binding(
                mode,
                persona,
                self.request.context(),
                self.expiry,
            ),
            HashLane::Poseidon2 => common_credential_root_poseidon2_persona_session_binding(
                mode,
                persona,
                self.request.context(),
                self.expiry,
            )
            .map_err(|_| ClaimAcirError(Reason::CommonRootReferenceMismatch))?,
        };
        if wallet != self.session {
            return Err(ClaimAcirError(Reason::CommonRootReferenceMismatch));
        }
        let expected = self.table(selected)?;
        let issuer_context = IssuerBoundContext {
            issuer_public_key: public_key(self.issuer),
            challenge_nonce_hash: ChallengeNonceHash::new(self.request.challenge),
            audience_hash: AudienceHash::new(AUDIENCE),
            transaction_data_hash: TransactionDataHash::new(TRANSACTION),
            expiry_unix: UnixTimestamp::new(self.expiry),
        };
        let disclosure = ClaimDisclosure {
            credential_binding_hash: CredentialBindingHash::new(self.binding),
            claim_value: ClaimValue::new(
                selected.padded,
                ClaimValueLength::new(selected.length).map_err(|_| fixture_error())?,
            ),
            claim_name_hash: ClaimNameHash::new(selected.name),
        };
        let index = u32::try_from(selected.index).map_err(|_| fixture_error())?;
        let proof = MerkleClaimProof {
            envelope_hash: EnvelopeHash::new(ENVELOPE),
            merkle_root: MerkleRoot::new(self.root),
            claim_salt: ClaimSalt::new(selected.salt),
            merkle_leaf_index: MerkleLeafIndex::new(index),
            merkle_path: MerklePath::new(
                self.path.map(MerkleSiblingHash::new),
                MerklePathLength::new(self.depth).map_err(|_| fixture_error())?,
            ),
        };
        let session = SessionBindingHash::new(self.session);
        let subject_join = SubjectJoinHash::new(self.subject_join);
        let issuer_signature = IssuerSubjectBindingSignature::new(self.issuer_signature);
        let subject_signature = SubjectLinkSignature::new(self.subject_signature);
        let generated = match mode {
            Mode::PublicPersona => public::generate_witness_from_artifact_json(
                program.json()?,
                &public::CommonCredentialRootV1PublicPersonaClaimInputs {
                    public_inputs: public::CommonCredentialRootV1PublicPersonaClaimPublicInputs {
                        issuer_context,
                        disclosure,
                        persona_public_key: public_key(self.persona),
                        session_binding_hash: session,
                        credential_subject_join_hash: subject_join,
                    },
                    private_inputs: SecretInputs::new(
                        public::CommonCredentialRootV1PublicPersonaClaimPrivateInputs {
                            proof,
                            join_salt: JoinSalt::new(*self.request.join_salt),
                            link: PublicPersonaClaimLink {
                                issuer_subject_binding_signature: issuer_signature,
                                subject_public_key: public_key(self.subject),
                                subject_link_signature: subject_signature,
                            },
                        },
                    ),
                },
            ),
            Mode::PrivatePersona => private::generate_witness_from_artifact_json(
                program.json()?,
                &private::CommonCredentialRootV1PrivatePersonaClaimInputs {
                    public_inputs: private::CommonCredentialRootV1PrivatePersonaClaimPublicInputs {
                        issuer_context,
                        disclosure,
                        session_binding_hash: session,
                        credential_subject_join_hash: subject_join,
                    },
                    private_inputs: SecretInputs::new(
                        private::CommonCredentialRootV1PrivatePersonaClaimPrivateInputs {
                            proof,
                            join_salt: JoinSalt::new(*self.request.join_salt),
                            link: PersonaClaimLink {
                                issuer_subject_binding_signature: issuer_signature,
                                subject_public_key: public_key(self.subject),
                                persona_public_key: public_key(self.persona),
                                subject_link_signature: subject_signature,
                            },
                        },
                    ),
                },
            ),
        };
        Ok((expected, generated))
    }

    fn table(&self, selected: &Selected) -> Result<Table, ClaimAcirError> {
        let mut table = self.request.table()?;
        for (name, field) in [
            ("pk_issuer_x", value(self.issuer[0])?),
            ("pk_issuer_y", value(self.issuer[1])?),
            ("pk_persona_x", value(self.persona[0])?),
            ("pk_persona_y", value(self.persona[1])?),
            ("expiry_unix", uint(self.expiry)),
            ("session_binding", value(self.session)?),
            ("credential_binding", value(self.binding)?),
            ("subject_join", value(self.subject_join)?),
            ("val_len", value(selected.length)?),
            ("val_pub", value(selected.padded.as_slice())?),
            ("name_hash", value(selected.name)?),
            ("envelope_hash", value(ENVELOPE)?),
            ("merkle_root", value(self.root)?),
            (
                "issuer_subject_bind_sig",
                value(self.issuer_signature.as_slice())?,
            ),
            (
                "subject_link_sig",
                value(self.subject_signature.as_slice())?,
            ),
            ("pk_subject_x", value(self.subject[0])?),
            ("pk_subject_y", value(self.subject[1])?),
            ("join_salt", value(*self.request.join_salt)?),
            ("salt", value(selected.salt)?),
            ("index", value(selected.index)?),
            ("path_len", value(self.depth)?),
            ("path", value(self.path)?),
        ] {
            table.insert(name.into(), field);
        }
        Ok(table)
    }
}
