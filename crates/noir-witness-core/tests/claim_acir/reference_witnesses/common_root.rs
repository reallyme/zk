// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use p256::ecdsa::SigningKey;
use reallyme_zk_api::{
    circuits::ZkCircuitStage,
    common_root::{
        derive_common_credential_root_credential_binding,
        ZkCommonCredentialRootCredentialBindingInputs, ZkCommonCredentialRootRequestJoinContext,
    },
    keys::ZkIssuerPublicKey,
};
use reallyme_zk_noir_witness_core::{P256Coordinate, P256PublicKey};
use toml::{Table, Value};

use super::{
    fixture_error, hash,
    prepared::{
        algorithm, coordinates, key, sign, uint, Coordinates, Program, PublicWitness,
        SIGNATURE_BYTES,
    },
    value, ClaimAcirError, DigestBytes, HashLane, Reason, DIGEST_BYTES,
};

#[path = "common_root/active_set.rs"]
mod active_set;
#[path = "common_root/attestation.rs"]
mod attestation;
#[path = "common_root/claim.rs"]
mod claim;
#[path = "common_root/issuer_status.rs"]
pub(super) mod issuer_status;
#[path = "common_root/lineage.rs"]
mod lineage;
#[path = "common_root/paired.rs"]
mod paired;
#[path = "common_root/session.rs"]
mod session;

const FAMILY: &str = "common_credential_root_v1";
const ROOT: DigestBytes = [0xa1; DIGEST_BYTES];
const AUDIENCE: DigestBytes = [0xa4; DIGEST_BYTES];
const TRANSACTION: DigestBytes = [0xa5; DIGEST_BYTES];
const ENVELOPE: DigestBytes = [0xa6; DIGEST_BYTES];
const BASE_EXPIRY: u64 = 200;

#[test]
#[ignore = "requires pinned Noir artifacts; run scripts/check-claim-acir.sh with common-root"]
fn common_root_acir_accepts_reference_witnesses() -> Result<(), ClaimAcirError> {
    let issuer = key(11)?;
    let subject = key(13)?;
    let subject_coordinates = coordinates(&subject)?;
    let authority = key(31)?;
    for lane in [HashLane::Sha256, HashLane::Poseidon2] {
        let selected = claim::Selected::joined(lane)?;
        let (credential, selected_path) =
            lineage::check(lane, &issuer, &subject_coordinates, selected.leaf())?;
        claim::check(lane, &credential, &subject, &selected, selected_path)?;
        let attestation_id = attestation::check(lane, &authority)?;
        active_set::check(lane, attestation_id)?;
        issuer_status::check(lane, &credential)?;
    }
    Ok(())
}

fn program(
    lane: HashLane,
    stage: ZkCircuitStage,
    directory: &str,
    stem: &str,
    public_names: &[&str],
) -> Result<Program, ClaimAcirError> {
    Program::load_compiled(
        lane,
        stage,
        &format!("families/{FAMILY}/{directory}"),
        &format!(
            "target/credential_{FAMILY}_{stem}_{}.json",
            lane.directory()
        ),
        public_names,
    )
}

struct Credential<'a> {
    issuer: &'a SigningKey,
    coordinates: Coordinates,
    claims_root: DigestBytes,
}

impl<'a> Credential<'a> {
    fn new(issuer: &'a SigningKey, claims_root: DigestBytes) -> Result<Self, ClaimAcirError> {
        Ok(Self {
            issuer,
            coordinates: coordinates(issuer)?,
            claims_root,
        })
    }

    fn binding(
        &self,
        lane: HashLane,
        expiry: u64,
        request: Request,
    ) -> Result<DigestBytes, ClaimAcirError> {
        hash(
            lane,
            &[
                b"CREDB1",
                &self.coordinates[0],
                &self.coordinates[1],
                &ENVELOPE,
                &self.claims_root,
                &request.challenge,
                &AUDIENCE,
                &TRANSACTION,
                &expiry.to_be_bytes(),
            ],
        )
    }

    fn compare_binding(
        &self,
        lane: HashLane,
        expiry: u64,
        request: Request,
        reference: DigestBytes,
    ) -> Result<(), ClaimAcirError> {
        let mismatch = ClaimAcirError(Reason::CommonRootReferenceMismatch);
        let [x, y] = self.coordinates;
        let wallet = derive_common_credential_root_credential_binding(
            algorithm(lane),
            ZkCommonCredentialRootCredentialBindingInputs {
                issuer_key: ZkIssuerPublicKey { x, y },
                envelope_hash: ENVELOPE,
                claims_root: self.claims_root,
                request: request.context(),
                expiry_unix: expiry,
            },
        )
        .map_err(|_| mismatch)?;
        if wallet != reference {
            return Err(mismatch);
        }
        Ok(())
    }
}

// The borrowed salt points to fixed synthetic bytes used only by this suite.
#[derive(Clone, Copy)]
struct Request {
    challenge: DigestBytes,
    join_salt: &'static DigestBytes,
}

const BASE_REQUEST: Request = Request {
    challenge: [0xa3; DIGEST_BYTES],
    join_salt: &[0xa2; DIGEST_BYTES],
};

const ZERO_JOIN_SALT_REQUEST: Request = Request {
    join_salt: &[0; DIGEST_BYTES],
    ..BASE_REQUEST
};

const SINGLE_BIT_JOIN_SALT_REQUEST: Request = Request {
    join_salt: &{
        let mut bytes = [0; DIGEST_BYTES];
        bytes[DIGEST_BYTES - 1] = 1;
        bytes
    },
    ..BASE_REQUEST
};

fn public_key([x, y]: Coordinates) -> P256PublicKey {
    P256PublicKey {
        x: P256Coordinate::new(x),
        y: P256Coordinate::new(y),
    }
}

impl Request {
    fn context(self) -> ZkCommonCredentialRootRequestJoinContext {
        ZkCommonCredentialRootRequestJoinContext {
            challenge: self.challenge,
            audience_hash: AUDIENCE,
            transaction_data_hash: TRANSACTION,
        }
    }

    fn join(self, domain: &[u8], identity: &[&DigestBytes]) -> Result<DigestBytes, ClaimAcirError> {
        let mut fields = Vec::<&[u8]>::with_capacity(7);
        fields.push(domain);
        fields.extend(identity.iter().map(|bytes| bytes.as_slice()));
        fields.extend([
            self.join_salt.as_slice(),
            self.challenge.as_slice(),
            AUDIENCE.as_slice(),
            TRANSACTION.as_slice(),
        ]);
        hash(HashLane::Sha256, &fields)
    }

    fn table(self) -> Result<Table, ClaimAcirError> {
        [
            ("challenge", self.challenge),
            ("audience_hash", AUDIENCE),
            ("transaction_data_hash", TRANSACTION),
        ]
        .into_iter()
        .map(|(name, field)| Ok((name.into(), value(field)?)))
        .collect()
    }
}

fn replace(input: &mut Table, field: &str, replacement: Value) -> Result<(), ClaimAcirError> {
    *input.get_mut(field).ok_or_else(fixture_error)? = replacement;
    Ok(())
}

fn section<'a>(input: &'a mut Table, key: &str) -> Result<&'a mut Table, ClaimAcirError> {
    input
        .get_mut(key)
        .and_then(Value::as_table_mut)
        .ok_or_else(fixture_error)
}
