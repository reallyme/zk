// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    codec, command, decode, pb, validate, FixtureInventoryErrorReason as Reason, MAX_FIXTURE_FILES,
};
use crate::release_evidence::ReleaseEvidenceError;
use reallyme_zk_api::errors::{ZkError, ZkErrorReason};
use reallyme_zk_artifacts::Digest32;
use reallyme_zk_proto_codec::exchange::{decode_operation_request_kind, ZkProviderOperationKind};
use std::{collections::BTreeSet, ffi::OsString, fs, path::Path};

fn record() -> pb::FixtureInventory {
    pb::FixtureInventory {
        format_version: 1,
        files: vec![
            pb::FixtureFile {
                filename: "a.pb".to_owned(),
                sha256: vec![1; 32],
                ..Default::default()
            },
            pb::FixtureFile {
                filename: "b.pb".to_owned(),
                sha256: vec![2; 32],
                ..Default::default()
            },
        ],
        ..Default::default()
    }
}
#[test]
fn canonical_inventory_roundtrips_without_reencoding_requests() -> Result<(), ReleaseEvidenceError>
{
    let original = record();
    let bytes = codec::binary_encode(&original)?;
    assert_eq!(decode(&bytes).map_err(|e| e.reason()), Ok(original));
    let digest = "01".repeat(32);
    let mut output = Vec::new();
    command(
        "fixture-inventory-create",
        &mut ["a.pb", &digest].iter().map(OsString::from),
        &mut output,
    )?;
    assert_eq!(
        decode(&output)
            .map(|r| r.files.len())
            .map_err(|e| e.reason()),
        Ok(1)
    );
    Ok(())
}
#[test]
fn malformed_duplicate_missing_unsorted_and_foreign_records_are_rejected() {
    for variant in 0..8 {
        let mut changed = record();
        match variant {
            0 => changed.format_version = 0,
            1 => changed.files.clear(),
            2 => changed.files[0].filename = "../a.pb".to_owned(),
            3 => changed.files[0].sha256.clear(),
            4 => changed.files[0].sha256.fill(0),
            5 => changed.files.reverse(),
            6 => changed.files[1].filename = "a.pb".to_owned(),
            _ => changed.files = vec![changed.files[0].clone(); MAX_FIXTURE_FILES + 1],
        }
        assert!(validate(&changed).is_err());
    }
    assert_eq!(
        decode(b"filename\tsha256\n").map_err(|e| e.reason()),
        Err(Reason::Malformed)
    );
}
#[test]
fn noncanonical_unknown_duplicate_and_interrupted_wire_encodings_fail_closed(
) -> Result<(), ReleaseEvidenceError> {
    let bytes = codec::binary_encode(&record())?;
    for suffix in [&[0x08, 1][..], &[0x98, 6, 1][..]] {
        let mut changed = bytes.clone();
        changed.extend_from_slice(suffix);
        assert!(decode(&changed).is_err());
    }
    for end in 0..bytes.len() {
        let decoded = decode(&bytes[..end]);
        assert!(!decoded.is_ok_and(|r| r == record()));
    }
    Ok(())
}

#[test]
fn every_prepared_mobile_sample_is_pinned_and_admitted() -> Result<(), ZkError> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/persona-credential-evidence-mobile-requests-v1");
    let bytes = fs::read(root.join("inventory.binpb"))
        .map_err(|_| ZkError::new(ZkErrorReason::EmptyInput))?;
    // Exercise private fixture metadata beside its canonical generated decoder.
    // The public runtime codec must not acquire fixture-only schema dependencies.
    let inventory = decode(&bytes).map_err(|_| ZkError::new(ZkErrorReason::MalformedProtobuf))?;
    let mut remaining = BTreeSet::new();
    for lane in ["poseidon2", "sha256"] {
        for mode in ["private", "public"] {
            for stage in ["claim", "issuer", "root", "status", "validity"] {
                remaining.insert(format!("{lane}-{mode}-{stage}.pb"));
            }
        }
    }
    assert_eq!(inventory.files.len(), remaining.len());
    for file in inventory.files {
        assert!(remaining.remove(&file.filename));
        let request = fs::read(root.join(&file.filename))
            .map_err(|_| ZkError::new(ZkErrorReason::EmptyInput))?;
        if Digest32::sha256(&request).as_bytes().as_slice() != file.sha256.as_slice() {
            return Err(ZkError::new(ZkErrorReason::ArtifactMismatch));
        }
        assert_eq!(
            decode_operation_request_kind(&request)?,
            ZkProviderOperationKind::ProvePersonaCredentialEvidenceStage
        );
    }
    assert!(remaining.is_empty());
    Ok(())
}
