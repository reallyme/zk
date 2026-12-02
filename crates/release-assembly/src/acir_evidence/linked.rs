// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Regenerate each reviewed key and independently cross-verify a linked proof.

use std::{
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use reallyme_zk_api::{
    artifacts::ZkArtifactSetIdentity,
    circuits::{ZkCircuitFamily, ZkCircuitRef, ZkCircuitStage},
    errors::{ZkError, ZkErrorReason},
    persona_evidence::ZkPersonaCredentialEvidenceMode,
    proofs::{ZkProofSuite, ZkSessionBinding, ZkWitness, ABSENT_TRANSACTION_DATA_HASH},
};
use reallyme_zk_artifacts::{
    ArtifactKind, ArtifactPackageLayout, CommonCredentialRootArtifactLayout, Digest32,
    PersonaCredentialEvidenceArtifactLayout, ProductionArtifactManifest, VerifiedArtifactBytes,
};
use reallyme_zk_backend_bb::{
    BarretenbergProverCrs, BarretenbergPublicInputCodec, BbCommonCredentialRootRawProveRequest,
    BbExactCircuitArtifacts, BbPersonaCredentialEvidenceStageProveRequest, BbStageArtifacts,
    BbStageProveRequest, LinkedBarretenbergBackend, NativeBarretenbergBackend,
};
use reallyme_zk_noir_witness_core::{
    generate_witness_from_artifact_json_and_toml, CompiledProgramArtifactJson,
};
use reallyme_zk_proto_codec::{
    artifact::{decode_artifact_manifest, MAX_ZK_ARTIFACT_MANIFEST_BYTES},
    release::{ReleaseArtifactPin, ReleaseIndex},
};
use reallyme_zk_release_process::{
    release_evidence::qualification, PinnedReleaseProcess, ReleaseToolDigests, ReleaseToolPaths,
    SystemReleaseProcessRunner,
};
use zeroize::Zeroizing;

use super::{
    admit_reviewed_release, circuit_directory, read_bounded, validate_directory, Error, Reason,
    ReviewedRelease,
};

const MAX_FIXTURE_BYTES: usize = 1024 * 1024;
const REQUEST_DIGEST_BYTES: usize = 32;
const FULL_PROVER_G1_PREFIX_BYTES: usize = 75_497_472;
const BN254_G2_BYTES: usize = 128;

mod compact_lanes;
mod lane_evidence;
mod prepared_lanes;
mod vectors;

/// Inputs for qualifying an exact sealed release with linked Barretenberg.
pub struct LinkedEvidenceRun<'a> {
    /// Repository checkout containing the public synthetic circuit fixtures.
    pub repository_root: &'a Path,
    /// New private output directory owned by the calling release job.
    pub scratch_root: &'a Path,
    /// Pinned toolchain root with the CLI executables and full CRS.
    pub toolchain_root: &'a Path,
    /// Nargo executable digest from the platform toolchain lock.
    pub nargo_sha256: Digest32,
    /// Barretenberg CLI executable digest from the platform toolchain lock.
    pub barretenberg_sha256: Digest32,
    /// Complete sealed candidate and independently reviewed index identity.
    pub reviewed: ReviewedRelease<'a>,
}

/// Require a reproduced verification key and a fresh cross-verified linked
/// proof for every exact program pinned by the reviewed index. The caller must
/// attest the installed static library before building this native tool.
pub fn qualify_linked_release(
    run: &LinkedEvidenceRun<'_>,
    output: &mut impl Write,
) -> Result<(), Error> {
    let release = admit_reviewed_release(&run.reviewed)?;
    let backend = NativeBarretenbergBackend::try_new()?;
    initialize_backend(&backend, &run.toolchain_root.join("crs"))?;
    let vectors = vectors::verify_pinned_vectors(&backend, &run.reviewed, release.index())?;
    let records = qualify_index(run, release.index(), &backend)?;
    let mut report = qualification::report(
        Some(run.reviewed.index_sha256),
        run.nargo_sha256,
        Some(run.barretenberg_sha256),
    );
    for record in records {
        report
            .linked_proofs
            .push(qualification::LinkedProofQualification {
                circuit_ref: buffa::MessageField::some(qualification::circuit_ref(record.circuit)?),
                artifact_identity_sha256: record.identity.as_bytes().to_vec(),
                bytecode_sha256: record.program.as_bytes().to_vec(),
                verification_key_sha256: record.key.as_bytes().to_vec(),
                public_inputs_sha256: record.public_inputs.as_bytes().to_vec(),
                proof_sha256: record.proof.as_bytes().to_vec(),
                fixture_sha256: record.fixture.as_bytes().to_vec(),
                ..Default::default()
            });
    }
    for vector in vectors {
        report.verification_vectors.push(qualification::vector(
            vector.lane,
            vector.bundle,
            vector.digest,
            vector.count,
        )?);
    }
    output.write_all(&qualification::encode_fragment(&report)?)?;
    Ok(())
}

fn qualify_index(
    run: &LinkedEvidenceRun<'_>,
    index: &ReleaseIndex,
    backend: &NativeBarretenbergBackend,
) -> Result<Vec<Record>, Error> {
    validate_directory(run.scratch_root)?;
    let fixtures = run.repository_root.join("circuits");
    validate_directory(&fixtures)?;
    let crs = run.toolchain_root.join("crs");
    let process = PinnedReleaseProcess::try_new(
        SystemReleaseProcessRunner,
        ReleaseToolPaths::try_new(
            &run.toolchain_root.join("bin/nargo"),
            &run.toolchain_root.join("bin/bb"),
            ReleaseToolDigests::new(
                *run.nargo_sha256.as_bytes(),
                *run.barretenberg_sha256.as_bytes(),
            ),
        )?,
    )?;
    let qualification = Qualification {
        process,
        backend,
        crs: &crs,
        fixtures: &fixtures,
        scratch: run.scratch_root,
    };
    let root = run.reviewed.root;
    let mut records = Vec::new();

    for pin in index.artifact_manifests() {
        let circuit = pin.circuit_ref();
        let (layout, manifest) = load_pinned_manifest(root, *pin)?;
        records.push(qualification.check(
            circuit,
            &layout.program(),
            ProgramPin::Manifest(&manifest),
        )?);
    }
    for pin in index.common_credential_root_artifacts() {
        let circuit = pin.circuit_ref();
        let layout = CommonCredentialRootArtifactLayout::try_new(root, circuit)?;
        records.push(qualification.check(
            circuit,
            &layout.program(),
            ProgramPin::Raw {
                identity: pin.artifact_identity_sha256(),
                program: pin.bytecode_sha256(),
                key: pin.verification_key_sha256(),
            },
        )?);
    }
    for pin in index.persona_credential_evidence_artifacts() {
        let circuit = pin.circuit_ref();
        let layout = PersonaCredentialEvidenceArtifactLayout::try_new(root, circuit)?;
        records.push(qualification.check(
            circuit,
            &layout.program(),
            ProgramPin::Raw {
                identity: pin.artifact_identity_sha256(),
                program: pin.bytecode_sha256(),
                key: pin.verification_key_sha256(),
            },
        )?);
    }
    compact_lanes::verify_separation(&qualification, root, index, &records)?;
    prepared_lanes::verify_separation(&qualification, root, index, &records)?;

    // A successful prefix is insufficient. Only expose complete results.
    Ok(records)
}

fn load_pinned_manifest(
    root: &Path,
    pin: ReleaseArtifactPin,
) -> Result<(ArtifactPackageLayout, ProductionArtifactManifest), Error> {
    let circuit = pin.circuit_ref();
    let layout = ArtifactPackageLayout::try_new(
        root,
        circuit.credential_hash_algorithm,
        pin.bundle_kind(),
        pin.stage(),
        pin.manifest_sha256(),
    )?;
    let manifest = decode_artifact_manifest(&read_bounded(
        &layout.manifest(),
        MAX_ZK_ARTIFACT_MANIFEST_BYTES,
    )?)?;
    if manifest.manifest_sha256() != pin.manifest_sha256()
        || manifest.circuit_ref() != circuit
        || manifest.bundle_kind() != pin.bundle_kind()
        || manifest.stage() != pin.stage()
    {
        return Err(Error::new(Reason::ConstraintEvidenceMismatch));
    }
    Ok((layout, manifest))
}

struct Qualification<'a> {
    process: PinnedReleaseProcess<SystemReleaseProcessRunner>,
    backend: &'a NativeBarretenbergBackend,
    crs: &'a Path,
    fixtures: &'a Path,
    scratch: &'a Path,
}

enum ProgramPin<'a> {
    Manifest(&'a ProductionArtifactManifest),
    Raw {
        identity: ZkArtifactSetIdentity,
        program: Digest32,
        key: Digest32,
    },
}

struct Record {
    circuit: ZkCircuitRef,
    identity: Digest32,
    program: Digest32,
    key: Digest32,
    public_inputs: Digest32,
    proof: Digest32,
    fixture: Digest32,
}

impl Qualification<'_> {
    fn check(
        &self,
        circuit: ZkCircuitRef,
        released_program: &Path,
        pin: ProgramPin<'_>,
    ) -> Result<Record, Error> {
        let (identity, program_digest, key_digest) = match pin {
            ProgramPin::Manifest(manifest) => (
                Digest32::from_bytes(*manifest.manifest_sha256().as_bytes()),
                manifest.digests().bytecode_sha256,
                manifest.digests().verification_key_sha256,
            ),
            ProgramPin::Raw {
                identity,
                program,
                key,
            } => (Digest32::from_bytes(*identity.as_bytes()), program, key),
        };
        let bytecode = read_verified(released_program, ArtifactKind::AcirBytecode, program_digest)?;
        let directory = circuit_directory(self.scratch, circuit);
        fs::create_dir_all(directory.parent().ok_or(Error::new(Reason::InvalidPath))?)?;
        fs::create_dir(&directory)?;
        // Only the already-verified bytecode reaches the pinned CLI. Copy it
        // into private scratch so the candidate cannot change the input path.
        let program = directory.join("program.json");
        fs::write(&program, bytecode.as_bytes())?;
        let key_output = directory.join("regenerated-key");
        self.process
            .run(&self.process.write_verification_key_command(
                self.crs,
                &program,
                &key_output,
            )?)?;
        let key_path = key_output.join("vk");
        let regenerated = read_bounded(&key_path, ArtifactKind::VerificationKey.max_bytes())?;
        if !key_digest.matches_sha256(&regenerated) {
            return Err(Error::new(Reason::RegeneratedVerificationKeyMismatch));
        }
        let key = VerifiedArtifactBytes::try_from_bytes(
            ArtifactKind::VerificationKey,
            regenerated,
            key_digest,
        )?;

        // Use reviewed public synthetic fixtures from the source checkout.
        // The witness stack never enters the scratch directory or report.
        let fixture_path = fixture_path(self.fixtures, circuit)?;
        let fixture = Zeroizing::new(read_bounded(&fixture_path, MAX_FIXTURE_BYTES)?);
        let source = core::str::from_utf8(&fixture).map_err(|_| invalid_fixture())?;
        let artifact = CompiledProgramArtifactJson::try_from_bytes(bytecode.as_bytes())
            .map_err(|_| invalid_fixture())?;
        let witness = generate_witness_from_artifact_json_and_toml(artifact, source)
            .map_err(|_| invalid_fixture())?;
        let witness = ZkWitness::try_from_noir_witness_stack_v1_zeroizing(
            circuit,
            witness.into_zeroizing_bytes(),
        )?;
        let (proof, public_inputs) = match pin {
            ProgramPin::Manifest(manifest) => {
                let artifacts = BbStageArtifacts::try_new(manifest.clone(), bytecode, key)?;
                let proof = self.backend.prove_stage(BbStageProveRequest {
                    bundle_kind: manifest.bundle_kind(),
                    stage: manifest.stage(),
                    circuit_ref: circuit,
                    proof_suite: ZkProofSuite::PRODUCTION,
                    artifacts: &artifacts,
                    witness: &witness,
                    session_binding: fixture_binding(source)?,
                })?;
                let fields = Zeroizing::new(BarretenbergPublicInputCodec::encode(
                    circuit,
                    proof.public_inputs(),
                )?);
                self.cross_verify(
                    &directory,
                    &key_path,
                    proof.proof_bytes().as_bytes(),
                    &fields,
                )?
            }
            ProgramPin::Raw { identity, .. } => {
                let artifacts = BbExactCircuitArtifacts::try_new(circuit, identity, bytecode, key)?;
                self.prove_raw(&directory, &key_path, &artifacts, &witness)?
            }
        };
        Ok(Record {
            circuit,
            identity,
            program: program_digest,
            key: key_digest,
            public_inputs,
            proof,
            fixture: Digest32::sha256(&fixture),
        })
    }

    fn prove_raw(
        &self,
        directory: &Path,
        key_path: &Path,
        artifacts: &BbExactCircuitArtifacts,
        witness: &ZkWitness,
    ) -> Result<(Digest32, Digest32), Error> {
        let circuit_ref = artifacts.circuit_ref();
        let artifact_identity = artifacts.artifact_identity();
        match circuit_ref.family {
            ZkCircuitFamily::CommonCredentialRootV1 => {
                let proof = self
                    .backend
                    .prove_common_credential_root_raw_exact_circuit(
                        BbCommonCredentialRootRawProveRequest {
                            circuit_ref,
                            proof_suite: ZkProofSuite::PRODUCTION,
                            artifact_identity,
                            artifacts,
                            witness,
                        },
                    )?;
                self.cross_verify(
                    directory,
                    key_path,
                    proof.proof_bytes().as_bytes(),
                    proof.public_inputs().as_bytes(),
                )
            }
            ZkCircuitFamily::PersonaCredentialEvidenceV1 => {
                let mode = if circuit_ref.stage == ZkCircuitStage::EvidencePrivateClaim {
                    ZkPersonaCredentialEvidenceMode::PrivatePersonaOneTimeV1
                } else {
                    ZkPersonaCredentialEvidenceMode::PublicPersonaV1
                };
                let proof = self
                    .backend
                    .prove_persona_credential_evidence_stage_exact_circuit(
                        BbPersonaCredentialEvidenceStageProveRequest {
                            mode,
                            circuit_ref,
                            proof_suite: ZkProofSuite::PRODUCTION,
                            artifact_identity,
                            artifacts,
                            witness,
                        },
                    )?;
                self.cross_verify(
                    directory,
                    key_path,
                    proof.proof_bytes().as_bytes(),
                    proof.public_inputs().as_bytes(),
                )
            }
            _ => Err(Error::new(Reason::ConstraintEvidenceMismatch)),
        }
    }

    fn cross_verify(
        &self,
        directory: &Path,
        key_path: &Path,
        proof: &[u8],
        public_inputs: &[u8],
    ) -> Result<(Digest32, Digest32), Error> {
        // Each linked production proving entry point verifies its own output.
        // Verify the same output via the separately pinned CLI as well.
        let proof_path = directory.join("proof");
        let public_inputs_path = directory.join("public-inputs");
        fs::write(&proof_path, proof)?;
        fs::write(&public_inputs_path, public_inputs)?;
        self.process.run(&self.process.verify_command(
            self.crs,
            &proof_path,
            &public_inputs_path,
            key_path,
        )?)?;
        Ok((Digest32::sha256(proof), Digest32::sha256(public_inputs)))
    }
}

fn initialize_backend(backend: &NativeBarretenbergBackend, crs: &Path) -> Result<(), Error> {
    validate_directory(crs)?;
    let mut g1 = Vec::new();
    g1.try_reserve_exact(FULL_PROVER_G1_PREFIX_BYTES)
        .map_err(|_| ZkError::new(ZkErrorReason::ResourceExhausted))?;
    g1.resize(FULL_PROVER_G1_PREFIX_BYTES, 0);
    File::open(crs.join("bn254_g1.dat"))?.read_exact(&mut g1)?;
    let g2 = read_bounded(&crs.join("bn254_g2.dat"), BN254_G2_BYTES)?;
    backend.initialize_prover_crs(BarretenbergProverCrs::try_from_pinned_slices(&g1, &g2)?)?;
    Ok(())
}

fn read_verified(
    path: &Path,
    kind: ArtifactKind,
    digest: Digest32,
) -> Result<VerifiedArtifactBytes, Error> {
    let bytes = read_bounded(path, kind.max_bytes())?;
    Ok(VerifiedArtifactBytes::try_from_bytes(kind, bytes, digest)?)
}

fn invalid_fixture() -> Error {
    Error::new(Reason::QualificationFixtureInvalid)
}

fn fixture_path(fixtures: &Path, circuit: ZkCircuitRef) -> Result<PathBuf, Error> {
    let directory = circuit_directory(fixtures, circuit);
    if circuit.family == ZkCircuitFamily::PersonaCredentialEvidenceV1
        && circuit.stage == ZkCircuitStage::EvidencePublicClaim
    {
        // This direct subject link authenticates the same public holder and
        // token as the private fixture, so the two circuits can be compared
        // with byte-identical statements.
        return Ok(directory.join("ProverSharedHolder.toml"));
    }
    if circuit.family == ZkCircuitFamily::CommonCredentialRootV1
        && circuit.stage == ZkCircuitStage::PublicSession
    {
        // The package template is deliberately empty. The joined-vector gate
        // uses the accepted public session fixture next to the package.
        return Ok(directory
            .parent()
            .ok_or(Error::new(Reason::InvalidPath))?
            .join("session_fixtures/public/Prover.toml"));
    }
    Ok(directory.join("Prover.toml"))
}

fn fixture_binding(source: &str) -> Result<ZkSessionBinding, Error> {
    // Parse only the three public fixture fields. The ACVM witness generator
    // owns and zeroizes the complete input map separately.
    #[derive(serde::Deserialize)]
    struct Binding {
        challenge: [u8; REQUEST_DIGEST_BYTES],
        audience_hash: [u8; REQUEST_DIGEST_BYTES],
        transaction_data_hash: Option<[u8; REQUEST_DIGEST_BYTES]>,
    }
    let binding: Binding = toml::from_str(source).map_err(|_| invalid_fixture())?;
    Ok(ZkSessionBinding {
        nonce_hash: binding.challenge,
        audience_hash: binding.audience_hash,
        transaction_data_hash: binding
            .transaction_data_hash
            .filter(|hash| *hash != ABSENT_TRANSACTION_DATA_HASH),
    })
}

#[cfg(test)]
mod tests;
