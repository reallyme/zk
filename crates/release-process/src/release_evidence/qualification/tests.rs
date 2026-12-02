// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    codec, covers, report, scope, validate, vector, ConstraintQualification, Digest32,
    KeyAdmission, LinkedProofQualification, MessageField, QualificationObligation,
    SealedReleaseQualificationReport, ZkCircuitRef, ZkCircuitStage, SCOPES,
};
use crate::release_evidence::{
    ReleaseEvidenceError as Error, ReleaseEvidenceErrorReason as Reason,
};
use reallyme_zk_api::{circuits::ZkCredentialHashAlgorithm, claim_bundle::ZkClaimProofBundleKind};

fn fixture() -> Result<SealedReleaseQualificationReport, Error> {
    let mut record = report(
        Some(Digest32::from_bytes([1; 32])),
        Digest32::from_bytes([2; 32]),
        Some(Digest32::from_bytes([3; 32])),
    );
    for selected in SCOPES {
        for circuit in ZkCircuitRef::ALL
            .iter()
            .copied()
            .filter(|c| covers(selected, *c))
        {
            let obligation = QualificationObligation {
                scope: scope(selected)?.into(),
                circuit_ref: MessageField::some(super::circuit_ref(circuit)?),
                ..Default::default()
            };
            let diagnostic = matches!(selected, "bundle" | "bundle-hash");
            let key = if circuit.stage == ZkCircuitStage::EvidencePrivateClaim {
                vec![7; 32]
            } else {
                vec![5; 32]
            };
            record.required_obligations.push(obligation.clone());
            record.constraints.push(ConstraintQualification {
                obligation: MessageField::some(obligation),
                source_closure_sha256: vec![6; 32],
                dependency_closure_sha256: vec![6; 32],
                bytecode_sha256: vec![4; 32],
                key_admission: Some(if diagnostic {
                    KeyAdmission::from(super::OutsideReleaseIndex::default())
                } else {
                    KeyAdmission::VerificationKeySha256(key.clone())
                }),
                ..Default::default()
            });
            if !diagnostic && !matches!(selected, "baseline-paired" | "status-qualified-paired") {
                record.linked_proofs.push(LinkedProofQualification {
                    circuit_ref: MessageField::some(super::circuit_ref(circuit)?),
                    artifact_identity_sha256: vec![6; 32],
                    bytecode_sha256: vec![4; 32],
                    verification_key_sha256: key,
                    public_inputs_sha256: vec![6; 32],
                    proof_sha256: vec![6; 32],
                    fixture_sha256: vec![6; 32],
                    ..Default::default()
                });
            }
        }
    }
    for lane in ZkCredentialHashAlgorithm::ALL {
        for bundle in [
            ZkClaimProofBundleKind::CredentialSubjectClaimV1,
            ZkClaimProofBundleKind::PrivatePersonaClaimV1,
        ] {
            record.verification_vectors.push(vector(
                *lane,
                bundle,
                Digest32::from_bytes([6; 32]),
                18,
            )?);
        }
    }
    Ok(record)
}

#[test]
fn complete_evidence_covers_each_registered_scope_and_runtime_circuit() -> Result<(), Error> {
    let mut record = fixture()?;
    assert_eq!(record.required_obligations.len(), 84);
    assert_eq!(record.linked_proofs.len(), 42);
    validate(&record)?;
    record.constraints.reverse();
    record.linked_proofs.reverse();
    record.required_obligations.reverse();
    validate(&record)?;
    let bytes = codec::binary_encode(&record)?;
    assert_eq!(
        codec::binary_decode::<SealedReleaseQualificationReport>(&bytes)?,
        record
    );
    Ok(())
}

#[test]
fn each_obligation_and_linked_proof_is_required_exactly_once() -> Result<(), Error> {
    let record = fixture()?;
    for i in 0..record.constraints.len() {
        let mut changed = record.clone();
        changed.constraints.remove(i);
        assert_eq!(
            validate(&changed).map_err(|e| e.reason()),
            Err(Reason::Incomplete)
        );
        let mut changed = record.clone();
        changed.constraints.push(changed.constraints[i].clone());
        assert!(validate(&changed).is_err());
        let mut changed = record.clone();
        changed.required_obligations.remove(i);
        assert!(validate(&changed).is_err());
    }
    for i in 0..record.linked_proofs.len() {
        let mut changed = record.clone();
        changed.linked_proofs.remove(i);
        assert!(validate(&changed).is_err());
        let mut changed = record.clone();
        changed.linked_proofs.push(changed.linked_proofs[i].clone());
        assert!(validate(&changed).is_err());
    }
    Ok(())
}

#[test]
fn paired_checks_must_match_every_primary_source_program_and_key() -> Result<(), Error> {
    let record = fixture()?;
    for i in 0..record.constraints.len() {
        if !matches!(
            record.constraints[i].obligation.scope.as_known(),
            Some(
                super::QualificationScope::BaselinePaired
                    | super::QualificationScope::StatusQualifiedPaired
            )
        ) {
            continue;
        }
        for field in 0..4 {
            let mut changed = record.clone();
            let row = &mut changed.constraints[i];
            match field {
                0 => row.source_closure_sha256[0] ^= 1,
                1 => row.dependency_closure_sha256[0] ^= 1,
                2 => row.bytecode_sha256[0] ^= 1,
                _ => row.key_admission = Some(KeyAdmission::VerificationKeySha256(vec![9; 32])),
            }
            assert!(validate(&changed).is_err());
        }
    }
    Ok(())
}

#[test]
fn prepared_modes_bind_equal_statements_under_distinct_keys() -> Result<(), Error> {
    let record = fixture()?;
    for i in 0..record.linked_proofs.len() {
        let mut changed = record.clone();
        changed.linked_proofs[i].public_inputs_sha256[0] ^= 1;
        if record.linked_proofs[i].circuit_ref.stage
            == super::runtime::ZkCircuitStage::EvidencePrivateClaim
        {
            assert!(validate(&changed).is_err());
            let mut changed = record.clone();
            changed.linked_proofs[i].verification_key_sha256 = vec![5; 32];
            for row in &mut changed.constraints {
                if row.obligation.circuit_ref == changed.linked_proofs[i].circuit_ref {
                    row.key_admission = Some(KeyAdmission::VerificationKeySha256(vec![5; 32]));
                }
            }
            assert!(validate(&changed).is_err());
        }
    }
    Ok(())
}

#[test]
fn malformed_digests_coordinates_scopes_and_diagnostic_admission_fail_closed() -> Result<(), Error>
{
    let record = fixture()?;
    for field in 0..8 {
        let mut changed = record.clone();
        match field {
            0 => changed.constraints[0].source_closure_sha256.clear(),
            1 => changed.constraints[0].dependency_closure_sha256 = vec![0; 32],
            2 => {
                changed.constraints[0]
                    .obligation
                    .get_or_insert_default()
                    .scope = buffa::EnumValue::from(999)
            }
            3 => {
                changed.constraints[0]
                    .obligation
                    .get_or_insert_default()
                    .circuit_ref
                    .get_or_insert_default()
                    .circuit_revision = 999
            }
            4 => {
                changed.constraints[0].key_admission =
                    Some(KeyAdmission::from(super::OutsideReleaseIndex::default()))
            }
            5 => changed.linked_proofs[0].bytecode_sha256[0] ^= 1,
            6 => changed.linked_proofs[0].proof_sha256.clear(),
            _ => changed.linked_proofs[0].artifact_identity_sha256 = vec![0; 32],
        }
        assert!(validate(&changed).is_err());
    }
    Ok(())
}

#[test]
fn all_four_vector_sets_and_their_exact_counts_are_required() -> Result<(), Error> {
    let record = fixture()?;
    for i in 0..4 {
        let mut changed = record.clone();
        changed.verification_vectors.remove(i);
        assert!(validate(&changed).is_err());
        let mut changed = record.clone();
        changed.verification_vectors[i].vector_count = 17;
        assert!(validate(&changed).is_err());
        let mut changed = record.clone();
        changed.verification_vectors[i].hash_algorithm = buffa::EnumValue::from(999);
        assert!(validate(&changed).is_err());
        let mut changed = record.clone();
        changed.verification_vectors[i].bundle_kind =
            super::runtime::ZkClaimProofBundleKind::Unspecified.into();
        assert!(validate(&changed).is_err());
        let mut changed = record.clone();
        changed
            .verification_vectors
            .push(changed.verification_vectors[i].clone());
        assert!(validate(&changed).is_err());
    }
    Ok(())
}

#[test]
fn interrupted_oversized_unknown_and_duplicate_binary_fields_are_rejected() -> Result<(), Error> {
    let bytes = codec::binary_encode(&fixture()?)?;
    for length in [0, 1, 2, bytes.len() / 2, bytes.len() - 1] {
        assert!(
            codec::binary_decode::<SealedReleaseQualificationReport>(&bytes[..length])
                .and_then(|partial| validate(&partial))
                .is_err()
        );
    }
    for suffix in [&[0x08, 0x01][..], &[0x98, 0x06, 0x01][..]] {
        let mut changed = bytes.clone();
        changed.extend_from_slice(suffix);
        assert!(codec::binary_decode::<SealedReleaseQualificationReport>(&changed).is_err());
    }
    assert!(
        codec::binary_decode::<SealedReleaseQualificationReport>(&vec![
            0;
            super::super::MAX_RECORD_BYTES
                + 1
        ])
        .is_err()
    );
    Ok(())
}

#[test]
fn command_rejects_foreign_incomplete_and_duplicate_fragments_before_publishing(
) -> Result<(), Error> {
    use std::{
        ffi::OsString,
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    struct Directory(PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let directory = Directory(std::env::temp_dir().join(format!(
        "reallyme-qualification-command-test-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )));
    fs::create_dir(&directory.0).map_err(|_| Error::from(Reason::Io))?;
    let mut compiled = fixture()?;
    let mut linked = report(
        Some(Digest32::from_bytes([1; 32])),
        Digest32::from_bytes([2; 32]),
        Some(Digest32::from_bytes([3; 32])),
    );
    linked.linked_proofs = std::mem::take(&mut compiled.linked_proofs);
    linked.verification_vectors = std::mem::take(&mut compiled.verification_vectors);
    compiled.barretenberg_executable_sha256.clear();
    let compiled_path = directory.0.join("compiled.binpb");
    let linked_path = directory.0.join("linked.binpb");
    super::storage::write(&compiled_path, &codec::binary_encode(&compiled)?, false)?;
    super::storage::write(&linked_path, &codec::binary_encode(&linked)?, false)?;
    let invoke = |ids: [&str; 3], paths: &[&std::path::Path]| {
        let mut args: Vec<OsString> = ids.iter().map(OsString::from).collect();
        args.extend(paths.iter().map(|p| p.as_os_str().to_owned()));
        let mut output = Vec::new();
        let result = super::command("qualification-merge", &mut args.into_iter(), &mut output);
        (result, output)
    };
    let ids = ["01".repeat(32), "02".repeat(32), "03".repeat(32)];
    let reviewed = [ids[0].as_str(), ids[1].as_str(), ids[2].as_str()];
    let (result, bytes) = invoke(reviewed, &[&compiled_path, &linked_path]);
    result?;
    let (result, reversed) = invoke(reviewed, &[&linked_path, &compiled_path]);
    result?;
    assert_eq!(bytes, reversed);
    let record: SealedReleaseQualificationReport = codec::binary_decode(&bytes)?;
    validate(&record)?;
    let foreign = "04".repeat(32);
    for field in 0..3 {
        let mut changed = reviewed;
        changed[field] = &foreign;
        let (result, output) = invoke(changed, &[&compiled_path, &linked_path]);
        assert_eq!(result.map_err(|e| e.reason()), Err(Reason::Identity));
        assert!(output.is_empty());
    }
    for paths in [
        &[compiled_path.as_path()][..],
        &[
            compiled_path.as_path(),
            linked_path.as_path(),
            compiled_path.as_path(),
        ][..],
    ] {
        let (result, output) = invoke(reviewed, paths);
        assert!(result.is_err());
        assert!(output.is_empty());
    }
    Ok(())
}

#[test]
// This test inspects the shell inventory only; no prover or untrusted command
// is executed. Production subprocesses remain in the audited tool runner.
#[allow(clippy::disallowed_methods, clippy::disallowed_types)]
fn shell_constraint_selections_match_the_canonical_registry_without_running_a_prover(
) -> Result<(), Error> {
    use std::{collections::HashSet, process::Command};
    let script =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/check-claim-acir.sh");
    for selected in SCOPES {
        let output = Command::new("bash")
            .arg(&script)
            .args(["--list-circuits", selected])
            .output()
            .map_err(|_| Error::from(Reason::Io))?;
        assert!(output.status.success());
        let text = std::str::from_utf8(&output.stdout).map_err(|_| Error::from(Reason::Record))?;
        let mut observed = HashSet::new();
        for row in text.lines() {
            let parts: Vec<_> = row.split('/').collect();
            assert_eq!(parts.len(), 4);
            assert_eq!(parts[1], "families");
            let stable = format!("{}:{}:{}:v1", parts[0], parts[2], parts[3]);
            let circuit = ZkCircuitRef::try_from_stable_name(&stable)
                .map_err(|_| Error::from(Reason::Identity))?;
            assert!(observed.insert(circuit));
        }
        let expected: HashSet<_> = ZkCircuitRef::ALL
            .iter()
            .copied()
            .filter(|c| covers(selected, *c))
            .collect();
        assert_eq!(observed, expected);
    }
    Ok(())
}

#[test]
fn complete_report_has_a_bounded_generated_json_projection() -> Result<(), Error> {
    let record = fixture()?;
    let json = codec::encode(&record)?;
    let decoded: SealedReleaseQualificationReport = codec::decode(&json)?;
    assert_eq!(record, decoded);
    let mut text = String::from_utf8(json).map_err(|_| Error::from(Reason::Record))?;
    text.insert_str(1, "\"foreign\":0,");
    assert!(codec::decode::<SealedReleaseQualificationReport>(text.as_bytes()).is_err());
    Ok(())
}
