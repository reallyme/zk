// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_noir_witness_core::{
    circuits::{
        credential_subject_claim_v1_claim_bundle_4 as subject,
        private_persona_claim_v1_claim_bundle_4 as persona,
    },
    generate_witness_from_artifact_json_and_toml, AudienceHash, ChallengeNonceHash,
    ClaimBundleCount, ClaimBundleEntry, ClaimBundleHash, ClaimBundleProof, ClaimNameHash,
    ClaimSalt, ClaimValue, ClaimValueLength, CompiledProgramArtifactJson, CredentialBindingHash,
    EnvelopeHash, IssuerBoundContext, IssuerSubjectBindingSignature, MerkleLeafIndex, MerklePath,
    MerklePathLength, MerkleRoot, MerkleSiblingHash, P256Coordinate, P256PublicKey,
    PersonaClaimLink, SecretInputs, SerializedWitnessStack, SessionBindingHash, SubjectClaimLink,
    SubjectLinkSignature, TransactionDataHash, UnixTimestamp, WitnessError, WitnessErrorReason,
};
use toml::{Table, Value};

use super::{
    bytes, check_witness_inputs, circuit_directory, claim_leaf, credential_binding, expiry,
    fixture_error, hash, parse_artifact, read_artifact, read_seed, value, ClaimAcirError,
    ClaimPath, ClaimSaltBytes, DigestBytes, HashLane, Reason, ReferenceTree, DEPTH, DIGEST_BYTES,
    LEAVES, MAX_VALUE, SALT, SHA256_TRANSITION, SINGLE_BIT_CLAIM_SALT, ZERO_CLAIM_SALT,
};

const SLOTS: usize = 4;
const LEAF_POSITIONS: [usize; SLOTS] = [LEAVES - 1, 0, 42, 21];
const CASES: [&[usize]; 5] = [
    &[1],
    &[MAX_VALUE, 1],
    &[1, SHA256_TRANSITION, SHA256_TRANSITION + 1],
    &[1, SHA256_TRANSITION, SHA256_TRANSITION + 1, MAX_VALUE],
    &[MAX_VALUE; SLOTS],
];

#[derive(Clone, Copy, Debug)]
enum Family {
    Subject,
    Persona,
}

impl Family {
    const fn paths(self) -> (&'static str, &'static str) {
        match self {
            Self::Subject => (
                "families/credential_subject_claim_v1/claim_bundle_4",
                "target/credential_credential_subject_claim_v1_claim_bundle_4.json",
            ),
            Self::Persona => (
                "families/private_persona_claim_v1/claim_bundle_4",
                "target/credential_private_persona_claim_v1_claim_bundle_4.json",
            ),
        }
    }
}

#[test]
#[ignore = "requires pinned Noir artifacts; run scripts/check-claim-acir.sh with bundle"]
fn four_claim_bundle_acir_accepts_reference_witnesses() -> Result<(), ClaimAcirError> {
    for lane in [HashLane::Sha256, HashLane::Poseidon2] {
        for family in [Family::Subject, Family::Persona] {
            check(lane, family)?;
        }
    }
    Ok(())
}

fn check(lane: HashLane, family: Family) -> Result<(), ClaimAcirError> {
    let (relative, filename) = family.paths();
    let directory = circuit_directory(lane, relative)?;
    let artifact_bytes = read_artifact(&directory.join(filename))?;
    let artifact = parse_artifact(&artifact_bytes)?;
    let json = CompiledProgramArtifactJson::try_from_bytes(&artifact_bytes)
        .map_err(|_| ClaimAcirError(Reason::InvalidArtifact))?;
    let seed = read_seed(&directory)?;

    for lengths in CASES {
        let bundle = Bundle::build(lane, lengths, SINGLE_BIT_CLAIM_SALT)?;
        let input = bundle.input(lane, &seed, lengths.len())?;
        let witness = bundle
            .typed_witness(family, json, &input)?
            .map_err(|error| {
                ClaimAcirError(Reason::ReferenceBundleRejected {
                    lane,
                    lengths: bundle.slots.each_ref().map(|entry| entry.length),
                    reason: error.reason,
                })
            })?;
        // The production builder must preserve the independently encoded
        // public inputs, membership paths and inactive zero slots exactly.
        let names: Vec<_> = input.keys().map(String::as_str).collect();
        check_witness_inputs(&artifact.abi, &witness, &input, &names)?;
    }
    check_rejections(lane, family, json, &seed)
}

fn check_rejections(
    lane: HashLane,
    family: Family,
    json: CompiledProgramArtifactJson<'_>,
    seed: &Table,
) -> Result<(), ClaimAcirError> {
    // Use the generic executor for malformed cases so typed admission cannot
    // hide a missing constraint. The count and order cases carry the digest of
    // the malformed transcript, so a hash mismatch alone cannot reject them.
    let empty = Bundle::build(lane, &[], SINGLE_BIT_CLAIM_SALT)?.input(lane, seed, 0)?;
    require_circuit_rejection(lane, family, json, &empty, "empty bundle")?;
    let full = Bundle::build(lane, &[MAX_VALUE; SLOTS], SINGLE_BIT_CLAIM_SALT)?;
    let too_many = full.input(lane, seed, SLOTS + 1)?;
    require_circuit_rejection(lane, family, json, &too_many, "count above capacity")?;

    let mut reordered = Bundle::build(lane, &[1, MAX_VALUE], SINGLE_BIT_CLAIM_SALT)?;
    reordered.slots.swap(0, 1);
    let input = reordered.input(lane, seed, 2)?;
    require_circuit_rejection(lane, family, json, &input, "reversed names")?;
    // Each duplicated entry retains its full valid membership witness.
    reordered.slots[1] = reordered.slots[0].clone();
    let input = reordered.input(lane, seed, 2)?;
    require_circuit_rejection(lane, family, json, &input, "duplicate name")?;

    let single = Bundle::build(lane, &[1], SINGLE_BIT_CLAIM_SALT)?.input(lane, seed, 1)?;
    let mut dirty_value = [0_u8; MAX_VALUE];
    dirty_value[MAX_VALUE - 1] = 1;
    let mut dirty_path = ClaimPath::default();
    dirty_path[DEPTH - 1][DIGEST_BYTES - 1] = 1;
    for (name, replacement) in [
        ("val_lens", value(1_u32)?),
        ("val_pubs", value(dirty_value.as_slice())?),
        ("name_hashes", value([1_u8; DIGEST_BYTES])?),
        ("salts", value(SALT)?),
        ("indices", value(1_u32)?),
        ("path_lens", value(1_u32)?),
        ("paths", value(dirty_path)?),
    ] {
        let mut input = single.clone();
        alter_slot(&mut input, name, SLOTS - 1, replacement)?;
        require_circuit_rejection(lane, family, json, &input, name)?;
    }

    let original = full.input(lane, seed, SLOTS)?;
    for (label, name, replacement) in [
        ("empty active value", "val_lens", value(0_u32)?),
        ("oversized active value", "val_lens", value(MAX_VALUE + 1)?),
        ("alternate active salt", "salts", value(SALT)?),
        ("alternate active path", "paths", value(full.slots[0].path)?),
        ("active index above limit", "indices", value(LEAVES)?),
        ("short active path", "path_lens", value(DEPTH - 1)?),
    ] {
        let mut input = original.clone();
        alter_slot(&mut input, name, SLOTS - 1, replacement)?;
        require_circuit_rejection(lane, family, json, &input, label)?;
    }

    // Move the final active slot through every position while keeping the
    // opening and public digest coherent for the zero-salt leaf.
    for lengths in CASES.into_iter().take(SLOTS) {
        let input =
            Bundle::build(lane, lengths, ZERO_CLAIM_SALT)?.input(lane, seed, lengths.len())?;
        require_circuit_rejection(
            lane,
            family,
            json,
            &input,
            "zero active salt with matching root",
        )?;
    }

    let mut wrong_digest = original;
    wrong_digest.insert("bundle_hash".into(), value(DigestBytes::default())?);
    require_circuit_rejection(lane, family, json, &wrong_digest, "wrong bundle digest")?;
    Ok(())
}

fn alter_slot(
    input: &mut Table,
    field: &str,
    slot: usize,
    replacement: Value,
) -> Result<(), ClaimAcirError> {
    let entry = input
        .get_mut(field)
        .and_then(Value::as_array_mut)
        .and_then(|slots| slots.get_mut(slot))
        .ok_or_else(fixture_error)?;
    *entry = replacement;
    Ok(())
}

fn require_circuit_rejection(
    lane: HashLane,
    family: Family,
    json: CompiledProgramArtifactJson<'_>,
    input: &Table,
    label: &str,
) -> Result<(), ClaimAcirError> {
    let source = toml::to_string(input).map_err(|_| fixture_error())?;
    let outcome = generate_witness_from_artifact_json_and_toml(json, &source)
        .map(|_| ())
        .map_err(|error| error.reason);
    assert_eq!(
        outcome,
        Err(WitnessErrorReason::CircuitExecutionFailed),
        "{lane:?} {family:?} {label}"
    );
    Ok(())
}

#[derive(Clone)]
struct Entry {
    length: usize,
    padded: [u8; MAX_VALUE],
    name: DigestBytes,
    salt: ClaimSaltBytes,
    index: usize,
    path: ClaimPath,
}

struct Bundle {
    root: DigestBytes,
    slots: [Entry; SLOTS],
    active: usize,
}

impl Bundle {
    fn build(
        lane: HashLane,
        lengths: &[usize],
        last_salt: ClaimSaltBytes,
    ) -> Result<Self, ClaimAcirError> {
        let mut slots = std::array::from_fn(|_| Entry {
            length: 0,
            padded: [0; MAX_VALUE],
            name: [0; DIGEST_BYTES],
            salt: [0; SALT.len()],
            index: 0,
            path: ClaimPath::default(),
        });
        let active = slots.get_mut(..lengths.len()).ok_or_else(fixture_error)?;
        let mut leaves = Vec::with_capacity(lengths.len());
        for (slot, (entry, &length)) in active.iter_mut().zip(lengths).enumerate() {
            let tag = u8::try_from(slot + 1).map_err(|_| fixture_error())?;
            entry.length = length;
            // The hashes share 31 bytes, so the final byte determines order.
            entry.name = [0x6b; DIGEST_BYTES];
            entry.name[DIGEST_BYTES - 1] = tag;
            entry.salt = if usize::from(tag) == lengths.len() {
                last_salt
            } else {
                [tag; SALT.len()]
            };
            entry.index = LEAF_POSITIONS[slot];
            let prefix = entry.padded.get_mut(..length).ok_or_else(fixture_error)?;
            for (byte, sample) in prefix.iter_mut().zip(tag..=u8::MAX) {
                *byte = sample;
            }
            leaves.push((
                entry.index,
                claim_leaf(lane, &entry.name, prefix, &entry.salt)?,
            ));
        }
        let tree = ReferenceTree::build(lane, leaves)?;
        for entry in active {
            entry.path = tree.path(entry.index)?;
        }
        Ok(Self {
            root: tree.root()?,
            slots,
            active: lengths.len(),
        })
    }

    fn input(&self, lane: HashLane, seed: &Table, count: usize) -> Result<Table, ClaimAcirError> {
        let mut input = seed.clone();
        let slots = self.slots.each_ref();
        for (field, encoded) in [
            ("bundle_count", value(count)?),
            ("bundle_hash", value(self.digest(lane, seed, count)?)?),
            ("merkle_root", value(self.root)?),
            (
                "credential_binding",
                value(credential_binding(lane, seed, &self.root)?)?,
            ),
            ("val_lens", value(slots.map(|entry| entry.length))?),
            (
                "val_pubs",
                value(slots.map(|entry| entry.padded.as_slice()))?,
            ),
            ("name_hashes", value(slots.map(|entry| entry.name))?),
            ("salts", value(slots.map(|entry| entry.salt))?),
            ("indices", value(slots.map(|entry| entry.index))?),
            (
                "path_lens",
                value(slots.map(|entry| if entry.length > 0 { DEPTH } else { 0 }))?,
            ),
            ("paths", value(slots.map(|entry| entry.path))?),
        ] {
            if input.insert(field.into(), encoded).is_none() {
                return Err(fixture_error());
            }
        }
        Ok(input)
    }

    fn digest(
        &self,
        lane: HashLane,
        seed: &Table,
        count: usize,
    ) -> Result<DigestBytes, ClaimAcirError> {
        let mut entries = Vec::new();
        for entry in self.slots.iter().take(self.active) {
            entries.extend_from_slice(&entry.name);
            entries.extend_from_slice(&word(entry.length)?.to_be_bytes());
            entries.extend_from_slice(entry.padded.get(..entry.length).ok_or_else(fixture_error)?);
        }
        hash(
            lane,
            &[
                b"BUNDLE1",
                &bytes::<DIGEST_BYTES>(seed, "challenge")?,
                &bytes::<DIGEST_BYTES>(seed, "audience_hash")?,
                &bytes::<DIGEST_BYTES>(seed, "transaction_data_hash")?,
                &expiry(seed)?.to_be_bytes(),
                &word(count)?.to_be_bytes(),
                &entries,
            ],
        )
    }

    fn typed_witness(
        &self,
        family: Family,
        json: CompiledProgramArtifactJson<'_>,
        fields: &Table,
    ) -> Result<Result<SerializedWitnessStack, WitnessError>, ClaimAcirError> {
        let context = IssuerBoundContext {
            issuer_public_key: key(fields, "pk_issuer_x", "pk_issuer_y")?,
            challenge_nonce_hash: ChallengeNonceHash::new(bytes(fields, "challenge")?),
            audience_hash: AudienceHash::new(bytes(fields, "audience_hash")?),
            transaction_data_hash: TransactionDataHash::new(bytes(
                fields,
                "transaction_data_hash",
            )?),
            expiry_unix: UnixTimestamp::new(expiry(fields)?),
        };
        let count =
            ClaimBundleCount::<SLOTS>::new(word(self.active)?).map_err(|_| fixture_error())?;
        let binding = CredentialBindingHash::new(bytes(fields, "credential_binding")?);
        let session = SessionBindingHash::new(bytes(fields, "session_binding")?);
        let digest = ClaimBundleHash::new(bytes(fields, "bundle_hash")?);
        let mut entries = Vec::with_capacity(SLOTS);
        for entry in &self.slots {
            let value = ClaimValueLength::new(word(entry.length)?).map_err(|_| fixture_error())?;
            let merkle_path = if entry.length == 0 {
                None
            } else {
                let depth = MerklePathLength::new(word(DEPTH)?).map_err(|_| fixture_error())?;
                Some(MerklePath::new(
                    entry.path.map(MerkleSiblingHash::new),
                    depth,
                ))
            };
            entries.push(ClaimBundleEntry {
                claim_value: ClaimValue::new(entry.padded, value),
                claim_name_hash: ClaimNameHash::new(entry.name),
                claim_salt: ClaimSalt::new(entry.salt),
                merkle_leaf_index: MerkleLeafIndex::new(word(entry.index)?),
                merkle_path,
            });
        }
        let proof = ClaimBundleProof {
            envelope_hash: EnvelopeHash::new(bytes(fields, "envelope_hash")?),
            merkle_root: MerkleRoot::new(self.root),
            entries: entries.try_into().map_err(|_| fixture_error())?,
        };
        let signature =
            IssuerSubjectBindingSignature::new(bytes(fields, "issuer_subject_bind_sig")?);
        let subject_key = key(fields, "pk_subject_x", "pk_subject_y")?;
        match family {
            Family::Subject => Ok(subject::generate_witness_from_artifact_json(
                json,
                &subject::CredentialSubjectClaimV1ClaimBundle4Inputs {
                    public_inputs: subject::CredentialSubjectClaimV1ClaimBundle4PublicInputs {
                        issuer_context: context,
                        session_binding_hash: session,
                        credential_binding_hash: binding,
                        bundle_count: count,
                        bundle_hash: digest,
                    },
                    private_inputs: SecretInputs::new(
                        subject::CredentialSubjectClaimV1ClaimBundle4PrivateInputs {
                            proof,
                            link: SubjectClaimLink {
                                issuer_subject_binding_signature: signature,
                                subject_public_key: subject_key,
                            },
                        },
                    ),
                },
            )),
            Family::Persona => Ok(persona::generate_witness_from_artifact_json(
                json,
                &persona::PrivatePersonaClaimV1ClaimBundle4Inputs {
                    public_inputs: persona::PrivatePersonaClaimV1ClaimBundle4PublicInputs {
                        issuer_context: context,
                        session_binding_hash: session,
                        credential_binding_hash: binding,
                        bundle_count: count,
                        bundle_hash: digest,
                    },
                    private_inputs: SecretInputs::new(
                        persona::PrivatePersonaClaimV1ClaimBundle4PrivateInputs {
                            proof,
                            link: PersonaClaimLink {
                                issuer_subject_binding_signature: signature,
                                subject_public_key: subject_key,
                                persona_public_key: key(fields, "pk_persona_x", "pk_persona_y")?,
                                subject_link_signature: SubjectLinkSignature::new(bytes(
                                    fields,
                                    "subject_link_sig",
                                )?),
                            },
                        },
                    ),
                },
            )),
        }
    }
}

fn key(fields: &Table, x: &str, y: &str) -> Result<P256PublicKey, ClaimAcirError> {
    Ok(P256PublicKey {
        x: P256Coordinate::new(bytes(fields, x)?),
        y: P256Coordinate::new(bytes(fields, y)?),
    })
}

fn word(number: usize) -> Result<u32, ClaimAcirError> {
    u32::try_from(number).map_err(|_| fixture_error())
}
