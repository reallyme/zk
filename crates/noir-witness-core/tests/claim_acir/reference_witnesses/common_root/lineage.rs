// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    circuits::ZkCircuitStage,
    common_root::{
        derive_common_credential_root_v1_lineage, ZkCommonCredentialRootSubjectPublicKey,
    },
    keys::ZkIssuerPublicKey,
};
use reallyme_zk_noir_witness_core::{
    circuits::common_credential_root_v1_lineage::{
        generate_witness_from_artifact_json as generate,
        CommonCredentialRootV1LineageInputs as Inputs,
        CommonCredentialRootV1LineagePrivateInputs as Private,
        CommonCredentialRootV1LineagePublicInputs as Public,
    },
    AudienceHash, ChallengeNonceHash, ClaimSalt, CommonCredentialRootLineageCredentialWitness,
    CommonCredentialRootLineagePublicSlot, CredentialBindingHash, EnvelopeHash,
    IssuerRootBindingSignature, JoinSalt, MerkleLeafIndex, MerklePath, MerklePathLength,
    MerkleRoot, MerkleSiblingHash, RelationshipDidHash, RelationshipNonce, RootCommitment,
    RootJoinHash, SecretInputs, SubjectJoinHash, TransactionDataHash, UnixTimestamp,
};
use toml::{Table, Value};

use super::super::{
    claim_leaf, ClaimPath, ClaimSaltBytes, ReferenceTree, DEPTH, SALT, SINGLE_BIT_CLAIM_SALT,
    ZERO_CLAIM_SALT,
};
use super::{
    coordinates, fixture_error, hash, program, public_key, replace, section, sign, uint, value,
    ClaimAcirError, Coordinates, Credential, DigestBytes, HashLane, Program, PublicWitness, Reason,
    Request, SigningKey, AUDIENCE, BASE_EXPIRY, BASE_REQUEST, DIGEST_BYTES, ENVELOPE, ROOT,
    SIGNATURE_BYTES, SINGLE_BIT_JOIN_SALT_REQUEST, TRANSACTION, ZERO_JOIN_SALT_REQUEST,
};

const PUBLIC_FIELDS: [&str; 5] = [
    "challenge",
    "audience_hash",
    "transaction_data_hash",
    "root_join",
    "slot",
];
const NAME: &[u8] = b"reallyme.lineage.v1";
const DID: &str = "did:me:reference-university";
const NONCE: DigestBytes = [0xb1; DIGEST_BYTES];
const LINEAGE_INDEX: usize = 0;
const HMAC_BLOCK: usize = 64;

#[derive(Clone, Copy)]
struct ReservedLeaf<'a> {
    did: &'a str,
    nonce: DigestBytes,
    name: &'a [u8],
    index: usize,
    salt: ClaimSaltBytes,
}

const RESERVED: ReservedLeaf<'static> = ReservedLeaf {
    did: DID,
    nonce: NONCE,
    name: NAME,
    index: LINEAGE_INDEX,
    salt: SALT,
};

fn load(lane: HashLane) -> Result<Program, ClaimAcirError> {
    program(
        lane,
        ZkCircuitStage::Lineage,
        "lineage",
        "lineage",
        &PUBLIC_FIELDS,
    )
}

pub(super) fn capture<'a>(
    lane: HashLane,
    issuer: &'a SigningKey,
    subject: Coordinates,
    selected: (usize, DigestBytes),
    request: Request,
    expiry: u64,
) -> Result<(Credential<'a>, ClaimPath, PublicWitness), ClaimAcirError> {
    let program = load(lane)?;
    let (lineage, tree) = Lineage::build(lane, issuer, subject, RESERVED, Some(selected))?;
    lineage.credential.compare_binding(
        lane,
        expiry,
        request,
        lineage.credential.binding(lane, expiry, request)?,
    )?;
    let observed = program.capture(
        generate(program.json()?, &lineage.inputs(lane, expiry, request)?),
        &lineage.table(lane, expiry, request)?,
        u64::from(lineage.index),
    )?;
    Ok((lineage.credential, tree.path(selected.0)?, observed))
}

pub(super) fn check<'a>(
    lane: HashLane,
    issuer: &'a SigningKey,
    subject: &Coordinates,
    selected: (usize, DigestBytes),
) -> Result<(Credential<'a>, ClaimPath), ClaimAcirError> {
    let program = load(lane)?;
    let (base, tree) = Lineage::build(
        lane,
        issuer,
        *subject,
        ReservedLeaf {
            salt: SINGLE_BIT_CLAIM_SALT,
            ..RESERVED
        },
        Some(selected),
    )?;
    accept(
        &program,
        lane,
        &base,
        BASE_EXPIRY,
        SINGLE_BIT_JOIN_SALT_REQUEST,
    )?;
    program.reject(
        &base.table(lane, BASE_EXPIRY, ZERO_JOIN_SALT_REQUEST)?,
        "zero salt with correctly derived root and subject joins",
    )?;
    let (zero_claim_salt, _) = Lineage::build(
        lane,
        issuer,
        *subject,
        ReservedLeaf {
            salt: ZERO_CLAIM_SALT,
            ..RESERVED
        },
        Some(selected),
    )?;
    program.reject(
        &zero_claim_salt.table(lane, BASE_EXPIRY, SINGLE_BIT_JOIN_SALT_REQUEST)?,
        "zero lineage claim salt with matching signed root",
    )?;
    let (second, _) = Lineage::build(
        lane,
        issuer,
        *subject,
        ReservedLeaf {
            did: "did:me:reference-employer",
            nonce: [0xb2; DIGEST_BYTES],
            ..RESERVED
        },
        None,
    )?;
    accept(&program, lane, &second, u64::MAX - 1, BASE_REQUEST)?;

    // These two credentials have genuine issuer signatures over their
    // alternate roots. Only a correctly fixed slot and name admit lineage.
    let (wrong_slot, _) = Lineage::build(
        lane,
        issuer,
        *subject,
        ReservedLeaf {
            index: 1,
            ..RESERVED
        },
        None,
    )?;
    program.reject(
        &wrong_slot.table(lane, BASE_EXPIRY, BASE_REQUEST)?,
        "signed lineage in another slot",
    )?;
    let (wrong_name, _) = Lineage::build(
        lane,
        issuer,
        *subject,
        ReservedLeaf {
            name: b"other.claim",
            ..RESERVED
        },
        None,
    )?;
    program.reject(
        &wrong_name.table(lane, BASE_EXPIRY, BASE_REQUEST)?,
        "signed lineage under another name",
    )?;

    let original = base.table(lane, BASE_EXPIRY, BASE_REQUEST)?;
    for (field, changed) in [
        ("root", value([0xb3_u8; DIGEST_BYTES])?),
        ("root_join", value(DigestBytes::default())?),
    ] {
        let mut invalid = original.clone();
        replace(&mut invalid, field, changed)?;
        program.reject(&invalid, field)?;
    }
    for (group, field, changed) in [
        (
            "witness",
            "issuer_root_bind_sig",
            value([0_u8; SIGNATURE_BYTES].as_slice())?,
        ),
        (
            "witness",
            "relationship_did_hash",
            value([0xb4_u8; DIGEST_BYTES])?,
        ),
        (
            "witness",
            "relationship_nonce",
            value([0xb5_u8; DIGEST_BYTES])?,
        ),
        ("witness", "path_len", value(0_u32)?),
        ("slot", "subject_join", value(DigestBytes::default())?),
        ("slot", "credential_binding", value(DigestBytes::default())?),
    ] {
        let mut invalid = original.clone();
        replace(section(&mut invalid, group)?, field, changed)?;
        program.reject(&invalid, field)?;
    }
    Ok((base.credential, tree.path(selected.0)?))
}

fn accept(
    program: &Program,
    lane: HashLane,
    lineage: &Lineage<'_>,
    expiry: u64,
    request: Request,
) -> Result<(), ClaimAcirError> {
    lineage.credential.compare_binding(
        lane,
        expiry,
        request,
        lineage.credential.binding(lane, expiry, request)?,
    )?;
    program.check(
        generate(program.json()?, &lineage.inputs(lane, expiry, request)?),
        &lineage.table(lane, expiry, request)?,
        u64::from(lineage.index),
    )
}

struct Lineage<'a> {
    credential: Credential<'a>,
    subject: Coordinates,
    did_hash: DigestBytes,
    nonce: DigestBytes,
    index: u32,
    path: ClaimPath,
    depth: u32,
    salt: ClaimSaltBytes,
    root_signature: [u8; SIGNATURE_BYTES],
}

impl<'a> Lineage<'a> {
    fn build(
        lane: HashLane,
        issuer: &'a SigningKey,
        subject: Coordinates,
        reserved: ReservedLeaf<'_>,
        selected: Option<(usize, DigestBytes)>,
    ) -> Result<(Self, ReferenceTree), ClaimAcirError> {
        let ReservedLeaf {
            did,
            nonce,
            name,
            index,
            salt,
        } = reserved;
        let [x, y] = coordinates(issuer)?;
        let [subject_x, subject_y] = subject;
        let did_hash = hash(HashLane::Sha256, &[did.as_bytes()])?;
        let context = hash(
            HashLane::Sha256,
            &[b"RMCTX1", &x, &y, &did_hash, &subject_x, &subject_y, &nonce],
        )?;
        let extract_salt = hash(
            HashLane::Sha256,
            &[b"ReallyMe/common-credential-root/v1/HKDF-Extract"],
        )?;
        let prk = hmac(&extract_salt, &[&ROOT])?;
        let tag = hmac(&prk, &[&context, &[1]])?;
        let mismatch = ClaimAcirError(Reason::CommonRootReferenceMismatch);
        let wallet = derive_common_credential_root_v1_lineage(
            &ROOT,
            ZkIssuerPublicKey { x, y },
            did,
            ZkCommonCredentialRootSubjectPublicKey {
                x: subject_x,
                y: subject_y,
            },
            &nonce,
        )
        .map_err(|_| mismatch)?;
        if wallet.context_hash() != context || wallet.tag() != &tag {
            return Err(mismatch);
        }
        let name_hash = hash(HashLane::Sha256, &[name])?;
        let leaf = claim_leaf(lane, &name_hash, &[context, tag].concat(), &salt)?;
        let tree = ReferenceTree::build(lane, [(index, leaf)].into_iter().chain(selected))?;
        let root = tree.root()?;
        let signature_digest = hash(HashLane::Sha256, &[b"BINDMRK1", &ENVELOPE, &root])?;
        let witness = Self {
            credential: Credential::new(issuer, root)?,
            subject,
            did_hash,
            nonce,
            index: u32::try_from(index).map_err(|_| fixture_error())?,
            depth: u32::try_from(DEPTH).map_err(|_| fixture_error())?,
            salt,
            path: tree.path(index)?,
            root_signature: sign(issuer, &signature_digest)?,
        };
        Ok((witness, tree))
    }

    fn inputs(
        &self,
        lane: HashLane,
        expiry: u64,
        request: Request,
    ) -> Result<Inputs, ClaimAcirError> {
        let path_length = MerklePathLength::new(self.depth).map_err(|_| fixture_error())?;
        Ok(Inputs {
            public_inputs: Public {
                challenge_nonce_hash: ChallengeNonceHash::new(request.challenge),
                audience_hash: AudienceHash::new(AUDIENCE),
                transaction_data_hash: TransactionDataHash::new(TRANSACTION),
                root_join_hash: RootJoinHash::new(request.join(b"RMRJOIN1", &[&ROOT])?),
                slot: CommonCredentialRootLineagePublicSlot {
                    issuer_public_key: public_key(self.credential.coordinates),
                    expiry_unix: UnixTimestamp::new(expiry),
                    credential_binding_hash: CredentialBindingHash::new(
                        self.credential.binding(lane, expiry, request)?,
                    ),
                    subject_join_hash: SubjectJoinHash::new(
                        request.join(b"RMSJOIN1", &[&self.subject[0], &self.subject[1]])?,
                    ),
                },
            },
            private_inputs: SecretInputs::new(Private {
                root: RootCommitment::new(ROOT),
                join_salt: JoinSalt::new(*request.join_salt),
                witness: CommonCredentialRootLineageCredentialWitness {
                    envelope_hash: EnvelopeHash::new(ENVELOPE),
                    merkle_root: MerkleRoot::new(self.credential.claims_root),
                    issuer_root_binding_signature: IssuerRootBindingSignature::new(
                        self.root_signature,
                    ),
                    subject_public_key: public_key(self.subject),
                    relationship_did_hash: RelationshipDidHash::new(self.did_hash),
                    relationship_nonce: RelationshipNonce::new(self.nonce),
                    claim_salt: ClaimSalt::new(self.salt),
                    merkle_leaf_index: MerkleLeafIndex::new(self.index),
                    merkle_path: MerklePath::new(
                        self.path.map(MerkleSiblingHash::new),
                        path_length,
                    ),
                },
            }),
        })
    }

    fn table(
        &self,
        lane: HashLane,
        expiry: u64,
        request: Request,
    ) -> Result<Table, ClaimAcirError> {
        let slot = [
            ("issuer_x", value(self.credential.coordinates[0])?),
            ("issuer_y", value(self.credential.coordinates[1])?),
            ("expiry_unix", uint(expiry)),
            (
                "credential_binding",
                value(self.credential.binding(lane, expiry, request)?)?,
            ),
            (
                "subject_join",
                value(request.join(b"RMSJOIN1", &[&self.subject[0], &self.subject[1]])?)?,
            ),
        ]
        .into_iter()
        .map(|(name, field)| (name.into(), field))
        .collect();
        let witness = [
            ("envelope_hash", value(ENVELOPE)?),
            ("merkle_root", value(self.credential.claims_root)?),
            (
                "issuer_root_bind_sig",
                value(self.root_signature.as_slice())?,
            ),
            ("subject_x", value(self.subject[0])?),
            ("subject_y", value(self.subject[1])?),
            ("relationship_did_hash", value(self.did_hash)?),
            ("relationship_nonce", value(self.nonce)?),
            ("claim_salt", value(self.salt)?),
            ("leaf_index", value(self.index)?),
            ("path_len", value(self.depth)?),
            ("path", value(self.path)?),
        ]
        .into_iter()
        .map(|(name, field)| (name.into(), field))
        .collect();
        let mut table = request.table()?;
        table.insert(
            "root_join".into(),
            value(request.join(b"RMRJOIN1", &[&ROOT])?)?,
        );
        table.insert("root".into(), value(ROOT)?);
        table.insert("join_salt".into(), value(*request.join_salt)?);
        table.insert("slot".into(), Value::Table(slot));
        table.insert("witness".into(), Value::Table(witness));
        Ok(table)
    }
}

fn hmac(key: &DigestBytes, message: &[&[u8]]) -> Result<DigestBytes, ClaimAcirError> {
    // Both HKDF steps use exactly one digest-width key. Expand uses a
    // single counter byte because the output fits in one SHA-256 digest.
    let mut inner = [0x36; HMAC_BLOCK];
    let mut outer = [0x5c; HMAC_BLOCK];
    for ((inner, outer), byte) in inner.iter_mut().zip(&mut outer).zip(key) {
        *inner ^= byte;
        *outer ^= byte;
    }
    let mut chunks = vec![inner.as_slice()];
    chunks.extend_from_slice(message);
    let digest = hash(HashLane::Sha256, &chunks)?;
    hash(HashLane::Sha256, &[&outer, &digest])
}
