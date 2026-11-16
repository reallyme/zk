// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    circuits::ZkCircuitStage,
    common_root::{
        common_credential_root_attestation_signing_digest, common_credential_root_root_commitment,
        derive_common_credential_root_attestation_id,
        derive_common_credential_root_attestation_id_from_commitment,
        ZkCommonCredentialRootAttestationCommitmentMaterial,
        ZkCommonCredentialRootAttestationMaterial,
    },
    keys::ZkAttestationPublicKey,
};
use reallyme_zk_noir_witness_core::{
    circuits::common_credential_root_v1_root_attestation::{
        generate_witness_from_artifact_json as generate,
        CommonCredentialRootV1RootAttestationInputs as Inputs,
        CommonCredentialRootV1RootAttestationPrivateInputs as Private,
        CommonCredentialRootV1RootAttestationPublicInputs as Public,
    },
    AssurancePolicyId, AttestationEpoch, AttestationJoinHash, AudienceHash, ChallengeNonceHash,
    IssuerSignature, JoinSalt, RootCommitment, RootJoinHash, SecretInputs, TransactionDataHash,
    UnixTimestamp,
};
use toml::Table;

use super::{
    coordinates, hash, program, public_key, replace, sign, uint, value, ClaimAcirError,
    Coordinates, DigestBytes, HashLane, Program, PublicWitness, Reason, Request, SigningKey,
    AUDIENCE, BASE_EXPIRY, BASE_REQUEST, DIGEST_BYTES, ROOT, SIGNATURE_BYTES,
    SINGLE_BIT_JOIN_SALT_REQUEST, TRANSACTION, ZERO_JOIN_SALT_REQUEST,
};

const NAMES: [&str; 10] = [
    "reallyme_x",
    "reallyme_y",
    "assurance_policy_id",
    "request_unix",
    "presentation_expiry_unix",
    "challenge",
    "audience_hash",
    "transaction_data_hash",
    "root_join",
    "attestation_join",
];
pub(super) const POLICY: DigestBytes = [0xe1; DIGEST_BYTES];
pub(super) const REQUEST_TIME: u64 = 100;

#[derive(Clone, Copy)]
struct Times {
    issued: u64,
    request: u64,
    presentation_expiry: u64,
    expires: u64,
}

const BASE: Times = Times {
    issued: 100,
    request: REQUEST_TIME,
    presentation_expiry: BASE_EXPIRY,
    expires: BASE_EXPIRY + 1,
};

fn load(lane: HashLane) -> Result<Program, ClaimAcirError> {
    program(
        lane,
        ZkCircuitStage::RootAttestation,
        "root_attestation",
        "attestation",
        &NAMES,
    )
}

pub(super) fn capture(
    lane: HashLane,
    authority: &SigningKey,
    request: Request,
    presentation_expiry: u64,
) -> Result<(PublicWitness, DigestBytes), ClaimAcirError> {
    let program = load(lane)?;
    let times = Times {
        presentation_expiry,
        ..BASE
    };
    let attestation = Attestation::new(authority, times, POLICY, 1)?;
    attestation.compare_derivations()?;
    let observed = program.capture(
        generate(program.json()?, &attestation.inputs(request)?),
        &attestation.table(request)?,
        BASE.request,
    )?;
    Ok((observed, attestation.id))
}

pub(super) fn check(lane: HashLane, authority: &SigningKey) -> Result<DigestBytes, ClaimAcirError> {
    let program = load(lane)?;
    let base = Attestation::new(authority, BASE, POLICY, 1)?;
    accept(&program, &base, SINGLE_BIT_JOIN_SALT_REQUEST)?;
    program.reject(
        &base.table(ZERO_JOIN_SALT_REQUEST)?,
        "zero salt with correctly derived root and attestation joins",
    )?;
    for (times, epoch) in [
        (
            Times {
                issued: 1,
                request: 1,
                presentation_expiry: 2,
                expires: 3,
            },
            0,
        ),
        (
            Times {
                issued: u64::MAX - 2,
                request: u64::MAX - 2,
                presentation_expiry: u64::MAX - 1,
                expires: u64::MAX,
            },
            u32::MAX,
        ),
    ] {
        accept(
            &program,
            &Attestation::new(authority, times, POLICY, epoch)?,
            BASE_REQUEST,
        )?;
    }
    for (label, times) in [
        (
            "request before issuance",
            Times {
                request: BASE.issued - 1,
                ..BASE
            },
        ),
        (
            "request equals presentation expiry",
            Times {
                request: BASE.presentation_expiry,
                ..BASE
            },
        ),
        (
            "presentation expires at attestation expiry",
            Times {
                presentation_expiry: BASE.expires,
                ..BASE
            },
        ),
        (
            "request at attestation expiry",
            Times {
                request: BASE.expires,
                ..BASE
            },
        ),
    ] {
        let input = Attestation::new(authority, times, POLICY, 1)?.table(BASE_REQUEST)?;
        program.reject(&input, label)?;
    }
    let zero_policy = Attestation::new(authority, BASE, DigestBytes::default(), 1)?;
    program.reject(
        &zero_policy.table(BASE_REQUEST)?,
        "signed zero assurance policy",
    )?;
    let original = base.table(BASE_REQUEST)?;
    for (field, changed) in [
        ("root_join", value(DigestBytes::default())?),
        ("attestation_join", value(DigestBytes::default())?),
        ("attestation_epoch", value(2_u32)?),
        ("assurance_policy_id", value([0xe2_u8; DIGEST_BYTES])?),
        (
            "attestation_signature",
            value([0_u8; SIGNATURE_BYTES].as_slice())?,
        ),
        ("root", value([0xe3_u8; DIGEST_BYTES])?),
    ] {
        let mut altered = original.clone();
        replace(&mut altered, field, changed)?;
        program.reject(&altered, field)?;
    }
    Ok(base.id)
}

fn accept(
    program: &Program,
    attestation: &Attestation,
    request: Request,
) -> Result<(), ClaimAcirError> {
    attestation.compare_derivations()?;
    program.check(
        generate(program.json()?, &attestation.inputs(request)?),
        &attestation.table(request)?,
        attestation.times.request,
    )
}

struct Attestation {
    authority: Coordinates,
    times: Times,
    policy: DigestBytes,
    epoch: u32,
    commitment: DigestBytes,
    digest: DigestBytes,
    signature: [u8; SIGNATURE_BYTES],
    id: DigestBytes,
}

impl Attestation {
    fn new(
        authority: &SigningKey,
        times: Times,
        policy: DigestBytes,
        epoch: u32,
    ) -> Result<Self, ClaimAcirError> {
        let [x, y] = coordinates(authority)?;
        let commitment = hash(HashLane::Sha256, &[b"RMROOT1", &ROOT])?;
        let digest = hash(
            HashLane::Sha256,
            &[
                b"RMRA1",
                &commitment,
                &policy,
                &times.issued.to_be_bytes(),
                &times.expires.to_be_bytes(),
                &epoch.to_be_bytes(),
            ],
        )?;
        let signature = sign(authority, &digest)?;
        let id = hash(HashLane::Sha256, &[b"RMRAID1", &x, &y, &digest, &signature])?;
        Ok(Self {
            authority: [x, y],
            times,
            policy,
            epoch,
            commitment,
            digest,
            signature,
            id,
        })
    }

    fn compare_derivations(&self) -> Result<(), ClaimAcirError> {
        let mismatch = ClaimAcirError(Reason::CommonRootReferenceMismatch);
        let wallet_commitment =
            common_credential_root_root_commitment(&ROOT).map_err(|_| mismatch)?;
        let wallet_digest = common_credential_root_attestation_signing_digest(
            &wallet_commitment,
            self.policy,
            self.times.issued,
            self.times.expires,
            self.epoch,
        )
        .map_err(|_| mismatch)?;
        let [x, y] = self.authority;
        let wallet_id = derive_common_credential_root_attestation_id(
            ZkCommonCredentialRootAttestationMaterial {
                reallyme_public_key: ZkAttestationPublicKey { x, y },
                assurance_policy_id: self.policy,
                request_time_unix: self.times.request,
                root: &ROOT,
                attestation_issued_unix: self.times.issued,
                attestation_expires_unix: self.times.expires,
                attestation_epoch: self.epoch,
                attestation_signature: &self.signature,
            },
        )
        .map_err(|_| mismatch)?;
        let published = derive_common_credential_root_attestation_id_from_commitment(
            ZkCommonCredentialRootAttestationCommitmentMaterial {
                reallyme_public_key: ZkAttestationPublicKey { x, y },
                assurance_policy_id: self.policy,
                root_commitment: &wallet_commitment,
                attestation_issued_unix: self.times.issued,
                attestation_expires_unix: self.times.expires,
                attestation_epoch: self.epoch,
                attestation_signature: &self.signature,
            },
        )
        .map_err(|_| mismatch)?;
        if *wallet_commitment != self.commitment
            || wallet_digest != self.digest
            || wallet_id != self.id
            || published != self.id
        {
            return Err(mismatch);
        }
        Ok(())
    }

    fn inputs(&self, request: Request) -> Result<Inputs, ClaimAcirError> {
        Ok(Inputs {
            public_inputs: Public {
                reallyme_public_key: public_key(self.authority),
                assurance_policy_id: AssurancePolicyId::new(self.policy),
                request_unix: UnixTimestamp::new(self.times.request),
                presentation_expiry_unix: UnixTimestamp::new(self.times.presentation_expiry),
                challenge_nonce_hash: ChallengeNonceHash::new(request.challenge),
                audience_hash: AudienceHash::new(AUDIENCE),
                transaction_data_hash: TransactionDataHash::new(TRANSACTION),
                root_join_hash: RootJoinHash::new(request.join(b"RMRJOIN1", &[&ROOT])?),
                attestation_join_hash: AttestationJoinHash::new(
                    request.join(b"RMATJOIN1", &[&self.id])?,
                ),
            },
            private_inputs: SecretInputs::new(Private {
                root: RootCommitment::new(ROOT),
                attestation_issued_unix: UnixTimestamp::new(self.times.issued),
                attestation_expires_unix: UnixTimestamp::new(self.times.expires),
                attestation_epoch: AttestationEpoch::new(self.epoch),
                attestation_signature: IssuerSignature::new(self.signature),
                join_salt: JoinSalt::new(*request.join_salt),
            }),
        })
    }

    fn table(&self, request: Request) -> Result<Table, ClaimAcirError> {
        let mut table = request.table()?;
        for (name, field) in [
            ("reallyme_x", value(self.authority[0])?),
            ("reallyme_y", value(self.authority[1])?),
            ("assurance_policy_id", value(self.policy)?),
            ("request_unix", uint(self.times.request)),
            (
                "presentation_expiry_unix",
                uint(self.times.presentation_expiry),
            ),
            ("root_join", value(request.join(b"RMRJOIN1", &[&ROOT])?)?),
            (
                "attestation_join",
                value(request.join(b"RMATJOIN1", &[&self.id])?)?,
            ),
            ("root", value(ROOT)?),
            ("attestation_issued_unix", uint(self.times.issued)),
            ("attestation_expires_unix", uint(self.times.expires)),
            ("attestation_epoch", value(self.epoch)?),
            ("attestation_signature", value(self.signature.as_slice())?),
            ("join_salt", value(*request.join_salt)?),
        ] {
            table.insert(name.into(), field);
        }
        Ok(table)
    }
}
