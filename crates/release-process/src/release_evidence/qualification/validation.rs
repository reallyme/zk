// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Require a complete, mutually consistent set of release obligations.

use super::{
    covers, registry, runtime, scope, valid_digest, Error, KeyAdmission, MessageField,
    QualificationObligation, QualificationScope, Reason, SealedReleaseQualificationReport,
    ZkCircuitFamily, ZkCircuitRef, ZkCircuitStage, FORMAT_VERSION, SCOPES, VECTORS_PER_SET,
};
use std::collections::{HashMap, HashSet};

pub(super) fn validate(record: &SealedReleaseQualificationReport) -> Result<(), Error> {
    let fail = Error::new(Reason::Incomplete);
    if record.format_version != FORMAT_VERSION
        || ![
            &record.release_index_sha256,
            &record.nargo_executable_sha256,
            &record.barretenberg_executable_sha256,
        ]
        .into_iter()
        .all(|d| valid_digest(d))
    {
        return Err(fail);
    }
    let registry = registry()?;
    let domain =
        |wire: &MessageField<runtime::ZkCircuitRef, buffa::Inline<runtime::ZkCircuitRef>>| {
            wire.as_option()
                .and_then(|wire| registry.iter().find_map(|(d, w)| (w == wire).then_some(*d)))
                .ok_or(fail)
        };
    let obligation = |row: &QualificationObligation| -> Result<_, Error> {
        let circuit = domain(&row.circuit_ref)?;
        let selected = row.scope.as_known().ok_or(fail)?;
        if !SCOPES
            .iter()
            .any(|s| scope(s).ok() == Some(selected) && covers(s, circuit))
        {
            return Err(fail);
        }
        Ok((selected, circuit))
    };
    let mut expected = HashSet::new();
    for selected in SCOPES {
        for circuit in ZkCircuitRef::ALL {
            if covers(selected, *circuit) {
                expected.insert((scope(selected)?, *circuit));
            }
        }
    }
    let mut declared = HashSet::new();
    for row in &record.required_obligations {
        if !declared.insert(obligation(row)?) {
            return Err(fail);
        }
    }
    if expected != declared {
        return Err(fail);
    }
    let mut primary = HashMap::new();
    let mut paired = Vec::new();
    let mut seen = HashSet::new();
    let mut diagnostic_count = 0usize;
    for row in &record.constraints {
        let key = obligation(row.obligation.as_option().ok_or(fail)?)?;
        if !expected.contains(&key)
            || !seen.insert(key)
            || ![
                &row.source_closure_sha256,
                &row.dependency_closure_sha256,
                &row.bytecode_sha256,
            ]
            .into_iter()
            .all(|d| valid_digest(d))
        {
            return Err(fail);
        }
        let diagnostic = matches!(
            key.0,
            QualificationScope::Bundle | QualificationScope::BundleHash
        );
        match (&row.key_admission, diagnostic) {
            (Some(KeyAdmission::Diagnostic(_)), true) => {
                diagnostic_count = diagnostic_count.checked_add(1).ok_or(fail)?;
            }
            (Some(KeyAdmission::VerificationKeySha256(digest)), false) if valid_digest(digest) => {
                if matches!(
                    key.0,
                    QualificationScope::BaselinePaired | QualificationScope::StatusQualifiedPaired
                ) {
                    paired.push((key.1, row));
                } else if primary.insert(key.1, row).is_some() {
                    return Err(fail);
                }
            }
            _ => return Err(fail),
        }
    }
    let expected_diagnostics = expected
        .iter()
        .filter(|(scope, _)| {
            matches!(
                *scope,
                QualificationScope::Bundle | QualificationScope::BundleHash
            )
        })
        .count();
    if seen != expected || diagnostic_count != expected_diagnostics {
        return Err(fail);
    }
    for (circuit, row) in paired {
        let checked = primary.get(&circuit).ok_or(fail)?;
        if checked.source_closure_sha256 != row.source_closure_sha256
            || checked.dependency_closure_sha256 != row.dependency_closure_sha256
            || checked.bytecode_sha256 != row.bytecode_sha256
            || checked.key_admission != row.key_admission
        {
            return Err(fail);
        }
    }
    let mut linked = HashMap::new();
    for row in &record.linked_proofs {
        let circuit = domain(&row.circuit_ref)?;
        let checked = primary.get(&circuit).ok_or(fail)?;
        if ![
            &row.artifact_identity_sha256,
            &row.public_inputs_sha256,
            &row.proof_sha256,
            &row.fixture_sha256,
        ]
        .into_iter()
        .all(|d| valid_digest(d))
            || checked.bytecode_sha256 != row.bytecode_sha256
            || checked.key_admission
                != Some(KeyAdmission::VerificationKeySha256(
                    row.verification_key_sha256.clone(),
                ))
            || linked.insert(circuit, row).is_some()
        {
            return Err(fail);
        }
    }
    let packaged = ZkCircuitRef::ALL
        .iter()
        .filter(|c| c.stage != ZkCircuitStage::ClaimBundle4)
        .count();
    if primary.len() != packaged || linked.len() != packaged {
        return Err(fail);
    }
    for lane in reallyme_zk_api::circuits::ZkCredentialHashAlgorithm::ALL {
        let find = |stage| {
            linked
                .get(&ZkCircuitRef::new(
                    *lane,
                    ZkCircuitFamily::PersonaCredentialEvidenceV1,
                    stage,
                ))
                .copied()
                .ok_or(fail)
        };
        let public = find(ZkCircuitStage::EvidencePublicClaim)?;
        let private = find(ZkCircuitStage::EvidencePrivateClaim)?;
        if public.public_inputs_sha256 != private.public_inputs_sha256
            || public.verification_key_sha256 == private.verification_key_sha256
        {
            return Err(fail);
        }
    }
    let mut vectors = HashSet::new();
    for row in &record.verification_vectors {
        let lane = row.hash_algorithm.as_known().ok_or(fail)?;
        let bundle = row.bundle_kind.as_known().ok_or(fail)?;
        if !matches!(
            lane,
            runtime::ZkCredentialHashAlgorithm::Sha256
                | runtime::ZkCredentialHashAlgorithm::Poseidon2
        ) || !matches!(
            bundle,
            runtime::ZkClaimProofBundleKind::CredentialSubjectClaimV1
                | runtime::ZkClaimProofBundleKind::PrivatePersonaClaimV1
        ) || row.vector_count != VECTORS_PER_SET
            || !valid_digest(&row.vector_set_sha256)
            || !vectors.insert((lane, bundle))
        {
            return Err(fail);
        }
    }
    if vectors.len() != 4 {
        return Err(fail);
    }
    Ok(())
}
