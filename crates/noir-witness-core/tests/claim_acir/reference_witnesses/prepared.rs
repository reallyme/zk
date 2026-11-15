// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use noirc_artifacts::program::ProgramArtifact;
use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use reallyme_zk_api::{
    circuits::{ZkCircuitStage, ZkCredentialHashAlgorithm},
    persona_evidence::ZkPersonaCredentialEvidenceSourceStage as Stage,
};
use reallyme_zk_noir_witness_core::{
    generate_witness_from_artifact_json_and_toml, CompiledProgramArtifactJson,
    SerializedWitnessStack, WitnessError, WitnessErrorReason,
};
use toml::{Table, Value};

use super::{
    check_witness_inputs, circuit_directory, fixture_error, hash, parse_artifact, read_artifact,
    ClaimAcirError, DigestBytes, HashLane, Reason,
};

const FAMILY: &str = "persona_credential_evidence_v1";
pub(super) const SIGNATURE_BYTES: usize = 64;
pub(super) const COMPRESSED_KEY_BYTES: usize = 33;

pub(super) type Coordinates = [DigestBytes; 2];
pub(super) type Window = [u64; 2];

pub(super) struct Program {
    artifact: ProgramArtifact,
    bytes: Vec<u8>,
    stage: ZkCircuitStage,
    lane: HashLane,
}

impl Program {
    pub(super) fn load(
        lane: HashLane,
        stage: Stage,
        directory: &str,
        public_names: &[&str],
    ) -> Result<Self, ClaimAcirError> {
        let relative = format!("families/{FAMILY}/{directory}");
        let compiled = format!(
            "target/credential_{FAMILY}_{directory}_{}.json",
            lane.directory()
        );
        Self::load_compiled(
            lane,
            stage.source_ref(algorithm(lane)).stage,
            &relative,
            &compiled,
            public_names,
        )
    }

    pub(super) fn load_compiled(
        lane: HashLane,
        stage: ZkCircuitStage,
        directory: &str,
        compiled: &str,
        public_names: &[&str],
    ) -> Result<Self, ClaimAcirError> {
        let bytes = read_artifact(&circuit_directory(lane, directory)?.join(compiled))?;
        let artifact = parse_artifact(&bytes)?;
        let public = artifact
            .abi
            .parameters
            .iter()
            .filter(|parameter| parameter.is_public())
            .map(|parameter| parameter.name.as_str());
        if !public.eq(public_names.iter().copied()) || artifact.abi.return_type.is_some() {
            return Err(ClaimAcirError(Reason::InvalidAbi));
        }
        Ok(Self {
            artifact,
            bytes,
            stage,
            lane,
        })
    }

    pub(super) fn json(&self) -> Result<CompiledProgramArtifactJson<'_>, ClaimAcirError> {
        CompiledProgramArtifactJson::try_from_bytes(&self.bytes)
            .map_err(|_| ClaimAcirError(Reason::InvalidArtifact))
    }

    pub(super) fn check(
        &self,
        generated: Result<SerializedWitnessStack, WitnessError>,
        expected: &Table,
        index: u64,
    ) -> Result<(), ClaimAcirError> {
        let witness = generated.map_err(|error| {
            ClaimAcirError(Reason::CircuitReferenceRejected {
                lane: self.lane,
                stage: self.stage,
                index,
                reason: error.reason,
            })
        })?;
        let names: Vec<_> = expected.keys().map(String::as_str).collect();
        check_witness_inputs(&self.artifact.abi, &witness, expected, &names)
    }

    pub(super) fn reject(&self, input: &Table, label: &str) -> Result<(), ClaimAcirError> {
        // A typed validation error would leave the rejection property of the
        // compiled circuit untested.
        let source = toml::to_string(input).map_err(|_| fixture_error())?;
        let outcome = generate_witness_from_artifact_json_and_toml(self.json()?, &source)
            .map(|_| ())
            .map_err(|error| error.reason);
        assert_eq!(
            outcome,
            Err(WitnessErrorReason::CircuitExecutionFailed),
            "{:?} {:?} {label}",
            self.lane,
            self.stage
        );
        Ok(())
    }
}

pub(super) fn algorithm(lane: HashLane) -> ZkCredentialHashAlgorithm {
    match lane {
        HashLane::Sha256 => ZkCredentialHashAlgorithm::Sha256,
        HashLane::Poseidon2 => ZkCredentialHashAlgorithm::Poseidon2,
    }
}

pub(super) struct Binding<'a> {
    pub(super) issuer: &'a Coordinates,
    pub(super) envelope: &'a DigestBytes,
    pub(super) root: &'a DigestBytes,
    pub(super) subject: &'a Coordinates,
    pub(super) holder: &'a Coordinates,
    pub(super) nonce: &'a DigestBytes,
    pub(super) window: Window,
}

impl Binding<'_> {
    pub(super) fn digest(&self, lane: HashLane) -> Result<DigestBytes, ClaimAcirError> {
        hash(
            lane,
            &[
                b"PRECB2",
                &self.issuer[0],
                &self.issuer[1],
                self.envelope,
                self.root,
                &self.subject[0],
                &self.subject[1],
                &self.holder[0],
                &self.holder[1],
                self.nonce,
                &self.window[0].to_be_bytes(),
                &self.window[1].to_be_bytes(),
            ],
        )
    }
}

pub(super) fn uint(number: u64) -> Value {
    i64::try_from(number).map_or_else(|_| Value::String(number.to_string()), Value::Integer)
}

pub(super) fn key(test_scalar: u8) -> Result<SigningKey, ClaimAcirError> {
    // Small deterministic scalars are reserved for these synthetic tests.
    let mut scalar = DigestBytes::default();
    *scalar.last_mut().ok_or_else(fixture_error)? = test_scalar;
    SigningKey::from_slice(&scalar).map_err(|_| fixture_error())
}

pub(super) fn coordinates(key: &SigningKey) -> Result<Coordinates, ClaimAcirError> {
    let point = key.verifying_key().to_sec1_point(false);
    let x = point.x().ok_or_else(fixture_error)?;
    let y = point.y().ok_or_else(fixture_error)?;
    Ok([(*x).into(), (*y).into()])
}

pub(super) fn sign(
    key: &SigningKey,
    digest: &DigestBytes,
) -> Result<[u8; SIGNATURE_BYTES], ClaimAcirError> {
    let signature: Signature = key.sign_prehash(digest).map_err(|_| fixture_error())?;
    Ok(signature.normalize_s().to_bytes().into())
}

pub(super) fn compressed(key: &SigningKey) -> Result<[u8; COMPRESSED_KEY_BYTES], ClaimAcirError> {
    key.verifying_key()
        .to_sec1_point(true)
        .as_bytes()
        .try_into()
        .map_err(|_| fixture_error())
}
