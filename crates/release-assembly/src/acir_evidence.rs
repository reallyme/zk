// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bind compiled constraint checks to the canonical program bytes in a release.

use std::{
    collections::HashSet,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use reallyme_zk_api::{
    circuits::{ZkCircuitFamily, ZkCircuitRef, ZkCircuitStage},
    proofs::ZkProofSuite,
};
use reallyme_zk_artifact_package::{noir_source_tree_sha256, SealedArtifactPackage, SealedRelease};
use reallyme_zk_artifacts::{
    common_credential_root_source_closure_from_lock, ArtifactVersion, Digest32,
};
use reallyme_zk_proto_codec::capability_registry::build_capability_registry;
use reallyme_zk_release_process::{
    normalize_modern_compiled_program_artifact, MAX_COMPILED_PROGRAM_ARTIFACT_BYTES,
    MODERN_CANDIDATE_BARRETENBERG_VERSION, MODERN_CANDIDATE_NARGO_VERSION,
};

use crate::{
    source_tree::{validate_directory, SourceTree},
    ReleaseAssemblyError as Error, ReleaseAssemblyErrorReason as Reason,
};

#[cfg(feature = "native")]
mod linked;
#[cfg(feature = "native")]
pub use linked::{qualify_linked_release, LinkedEvidenceRun};

const MAX_LOCK_BYTES: usize = 64 * 1024;
const MAX_NARGO_MANIFEST_BYTES: usize = 64 * 1024;

/// Reviewer-pinned release used to bind a fresh constraint check.
pub struct ReviewedRelease<'a> {
    /// Root of the dedicated complete sealed release candidate.
    pub root: &'a Path,
    /// Exact version of the canonical release index.
    pub version: ArtifactVersion,
    /// Independently reviewed SHA-256 of the canonical index.
    pub index_sha256: Digest32,
}

/// Normalize the compiled programs in the isolated scope before the checker
/// opens them. Write candidate evidence rows to a caller-owned staging file.
/// Publish the rows only after every selected constraint test succeeds.
///
/// The caller must check the selected source closures in the same isolated
/// tree and establish the compiler digest before compilation.
pub fn prepare_scope(
    scratch_root: &Path,
    scope: &str,
    compiler_sha256: Digest32,
    selected: &[ZkCircuitRef],
    reviewed: Option<ReviewedRelease<'_>>,
    output: &mut impl Write,
) -> Result<(), Error> {
    validate_directory(scratch_root)?;
    let circuits = scratch_root.join("circuits");
    validate_directory(&circuits)?;
    if compiler_sha256.is_zero() {
        return Err(Error::new(Reason::ConstraintEvidenceMismatch));
    }
    let selected = validate_scope(scope, selected)?;
    let lock = read_bounded(
        &circuits.join("modern-circuit-source-lock.tsv"),
        MAX_LOCK_BYTES,
    )?;
    let release = reviewed.as_ref().map(admit_reviewed_release).transpose()?;

    for circuit in selected {
        let directory = circuit_directory(&circuits, circuit);
        let sources = SourceTree::load(scratch_root, &directory)?;
        let dependencies = noir_source_tree_sha256(&sources.borrowed_files()?)?;
        let closure = common_credential_root_source_closure_from_lock(&lock, circuit)?;
        let program = directory
            .join("target")
            .join(artifact_filename(&directory.join("Nargo.toml"))?);
        validate_directory(program.parent().ok_or(Error::new(Reason::InvalidPath))?)?;
        let compiled = read_bounded(&program, MAX_COMPILED_PROGRAM_ARTIFACT_BYTES)?;
        let normalized = normalize_modern_compiled_program_artifact(&compiled)?;
        let program_sha256 = Digest32::sha256(&normalized);
        let pin = match (&reviewed, &release) {
            (Some(reviewed), Some(release)) => find_pin(reviewed.root, release, circuit)?,
            _ => None,
        };
        check_pin(
            pin,
            Digest32::sha256(&lock),
            closure,
            dependencies,
            program_sha256,
        )?;
        // The Rust constraint checker reads these exact normalized bytes.
        fs::write(&program, &normalized)?;
        write!(
            output,
            "acir-staged-v1\t{scope}\t{}\t{}\t{}\t{}\t{}",
            CircuitCoordinate(circuit),
            Hex(compiler_sha256),
            Hex(closure),
            Hex(dependencies),
            Hex(program_sha256),
        )?;
        match (&release, pin) {
            (Some(release), Some(pin)) => writeln!(
                output,
                "\t{}\t{}",
                Hex(release.index_sha256()),
                Hex(pin.key_sha256),
            )?,
            (Some(release), None) => {
                writeln!(output, "\t{}\toutside-index", Hex(release.index_sha256()))?
            }
            (None, _) => writeln!(output, "\t-\t-")?,
        }
    }
    Ok(())
}

fn circuit_directory(circuits: &Path, circuit: ZkCircuitRef) -> PathBuf {
    circuits
        .join(circuit.credential_hash_algorithm.source_dir())
        .join("families")
        .join(circuit.family.source_dir())
        .join(circuit.stage.source_dir())
}

fn admit_reviewed_release(reviewed: &ReviewedRelease<'_>) -> Result<SealedRelease, Error> {
    let release = SealedRelease::load_candidate_and_check(reviewed.root, reviewed.version)?;
    let toolchain = release.index().toolchain();
    let registry = build_capability_registry()?;
    if release.index_sha256() != reviewed.index_sha256
        || release.index().capability_registry_sha256() != registry.sha256()
        || release.index().proof_suite() != ZkProofSuite::PRODUCTION
        || toolchain.nargo_version().as_bytes() != MODERN_CANDIDATE_NARGO_VERSION.as_bytes()
        || toolchain.barretenberg_version().as_bytes()
            != MODERN_CANDIDATE_BARRETENBERG_VERSION.as_bytes()
    {
        return Err(Error::new(Reason::ConstraintEvidenceMismatch));
    }
    Ok(release)
}

#[derive(Clone, Copy)]
struct ArtifactPin {
    source: SourcePin,
    program_sha256: Digest32,
    key_sha256: Digest32,
}

#[derive(Clone, Copy)]
enum SourcePin {
    Dependencies(Digest32),
    Locked { lock: Digest32, closure: Digest32 },
}

fn find_pin(
    root: &Path,
    release: &SealedRelease,
    circuit: ZkCircuitRef,
) -> Result<Option<ArtifactPin>, Error> {
    let index = release.index();
    let pin = match circuit.family {
        ZkCircuitFamily::CommonCredentialRootV1 => index
            .common_credential_root_artifacts()
            .iter()
            .find(|pin| pin.circuit_ref() == circuit)
            .map(|pin| ArtifactPin {
                source: SourcePin::Locked {
                    lock: pin.source_lock_sha256(),
                    closure: pin.source_closure_sha256(),
                },
                program_sha256: pin.bytecode_sha256(),
                key_sha256: pin.verification_key_sha256(),
            }),
        ZkCircuitFamily::PersonaCredentialEvidenceV1 => index
            .persona_credential_evidence_artifacts()
            .iter()
            .find(|pin| pin.circuit_ref() == circuit)
            .map(|pin| ArtifactPin {
                source: SourcePin::Locked {
                    lock: pin.source_lock_sha256(),
                    closure: pin.source_closure_sha256(),
                },
                program_sha256: pin.bytecode_sha256(),
                key_sha256: pin.verification_key_sha256(),
            }),
        _ if circuit.stage == ZkCircuitStage::ClaimBundle4 => return Ok(None),
        _ => {
            let pin = index
                .artifact_manifests()
                .iter()
                .find(|pin| pin.circuit_ref() == circuit)
                .ok_or(Error::new(Reason::ConstraintEvidenceMismatch))?;
            let package = SealedArtifactPackage::load_and_check(root, *pin)?;
            let digests = package.manifest().digests();
            Some(ArtifactPin {
                source: SourcePin::Dependencies(digests.noir_source_sha256),
                program_sha256: digests.bytecode_sha256,
                key_sha256: digests.verification_key_sha256,
            })
        }
    };
    pin.map(Some)
        .ok_or(Error::new(Reason::ConstraintEvidenceMismatch))
}

fn check_pin(
    pin: Option<ArtifactPin>,
    lock_digest: Digest32,
    closure_digest: Digest32,
    dependency_digest: Digest32,
    compiled_digest: Digest32,
) -> Result<(), Error> {
    let Some(pin) = pin else { return Ok(()) };
    let source_matches = match pin.source {
        SourcePin::Dependencies(expected) => expected == dependency_digest,
        SourcePin::Locked { lock, closure } => lock == lock_digest && closure == closure_digest,
    };
    if !source_matches || pin.program_sha256 != compiled_digest {
        return Err(Error::new(Reason::ConstraintEvidenceMismatch));
    }
    Ok(())
}

fn artifact_filename(manifest: &Path) -> Result<String, Error> {
    let bytes = read_bounded(manifest, MAX_NARGO_MANIFEST_BYTES)?;
    let invalid = Error::new(Reason::ConstraintEvidenceMismatch);
    let text = core::str::from_utf8(&bytes).map_err(|_| invalid)?;
    let table: toml::Table = toml::from_str(text).map_err(|_| invalid)?;
    let name = table
        .get("package")
        .and_then(|package| package.get("name"))
        .and_then(toml::Value::as_str)
        .filter(|name| {
            !name.is_empty()
                && name.len() <= 128
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        })
        .ok_or(invalid)?;
    let mut filename = name.to_owned();
    filename.push_str(".json");
    Ok(filename)
}

fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>, Error> {
    let metadata = fs::symlink_metadata(path)?;
    let size = usize::try_from(metadata.len()).map_err(|_| Error::new(Reason::LengthOverflow))?;
    if !metadata.is_file() || size == 0 || size > max {
        return Err(Error::new(Reason::InvalidPath));
    }
    let limit = u64::try_from(
        max.checked_add(1)
            .ok_or(Error::new(Reason::LengthOverflow))?,
    )
    .map_err(|_| Error::new(Reason::LengthOverflow))?;
    let mut bytes = Vec::new();
    File::open(path)?.take(limit).read_to_end(&mut bytes)?;
    if bytes.len() != size {
        return Err(Error::new(Reason::ConstraintEvidenceMismatch));
    }
    Ok(bytes)
}

fn validate_scope(scope: &str, selected: &[ZkCircuitRef]) -> Result<Vec<ZkCircuitRef>, Error> {
    let expected: Vec<_> = ZkCircuitRef::ALL
        .iter()
        .copied()
        .filter(|circuit| covers(scope, *circuit))
        .collect();
    if expected.is_empty()
        || selected.len() != expected.len()
        || selected.iter().copied().collect::<HashSet<_>>().len() != expected.len()
        || expected
            .iter()
            .any(|reference| !selected.contains(reference))
    {
        return Err(Error::new(Reason::ConstraintEvidenceMismatch));
    }
    Ok(expected)
}

fn covers(scope: &str, circuit: ZkCircuitRef) -> bool {
    use ZkCircuitFamily as Family;
    use ZkCircuitStage as Stage;
    matches!(
        (scope, circuit.family, circuit.stage),
        ("claim", Family::CredentialSubjectClaimV1, Stage::Claim)
            | ("private-claim", Family::PrivatePersonaClaimV1, Stage::Claim)
            | (
                "split-authorization",
                Family::CredentialSubjectClaimV1,
                Stage::Session
            )
            | (
                "split-authorization",
                Family::CredentialSubjectClaimV1 | Family::PrivatePersonaClaimV1,
                Stage::CredentialEnvelope | Stage::CredentialRoot,
            )
            | (
                "baseline-paired" | "status-qualified-paired",
                Family::CredentialSubjectClaimV1 | Family::PrivatePersonaClaimV1,
                Stage::Session | Stage::CredentialEnvelope | Stage::CredentialRoot | Stage::Claim,
            )
            | (
                "status-qualified-paired",
                Family::CommonCredentialRootV1,
                Stage::IssuerCredentialStatus
            )
            | (
                "bundle" | "bundle-hash",
                Family::CredentialSubjectClaimV1 | Family::PrivatePersonaClaimV1,
                Stage::ClaimBundle4,
            )
            | ("prepared", Family::PersonaCredentialEvidenceV1, _)
            | ("common-root", Family::CommonCredentialRootV1, _)
            | ("common-root", Family::PrivatePersonaClaimV1, Stage::Session)
    )
}

struct Hex(Digest32);

impl core::fmt::Display for Hex {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for byte in self.0.as_bytes() {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

struct CircuitCoordinate(ZkCircuitRef);

impl core::fmt::Display for CircuitCoordinate {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let circuit = self.0;
        write!(
            formatter,
            "{}:{}:{}:v{}",
            circuit.credential_hash_algorithm.as_str(),
            circuit.family.as_str(),
            circuit.stage.as_str(),
            circuit.revision
        )
    }
}

#[cfg(test)]
mod tests;
