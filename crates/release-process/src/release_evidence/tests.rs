// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::unwrap_used)]

use super::{
    codec, pb, run, storage, validation, ReleaseEvidenceErrorReason as Reason, MAX_RECORD_BYTES,
};
use buffa::{DecodeOptions, Message};
use std::{
    ffi::OsString,
    fs,
    io::Cursor,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

const COMMIT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DIGEST: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn execute(args: &[&str], input: &[u8]) -> Result<Vec<u8>, Reason> {
    let mut output = Vec::new();
    run(
        args.iter().map(OsString::from),
        &mut Cursor::new(input),
        &mut output,
    )
    .map_err(|error| error.reason())?;
    Ok(output)
}

fn attestation() -> Vec<u8> {
    execute(
        &[
            "attestation-create",
            "reallyme/zk",
            COMMIT,
            "0.3.2",
            "43871417590",
            "2",
            "--crate",
            "reallyme-zk-api",
            "--crate",
            "reallyme-zk-artifacts",
            "--archive-hex",
            "reallyme-zk-api-0.3.2.crate",
            DIGEST,
            "32",
            "--archive-hex",
            "reallyme-zk-artifacts-0.3.2.crate",
            DIGEST,
            "64",
        ],
        &[],
    )
    .unwrap()
}

fn validate_attestation(bytes: &[u8]) -> Result<Vec<u8>, Reason> {
    execute(
        &[
            "attestation-validate",
            "reallyme/zk",
            COMMIT,
            "0.3.2",
            "43871417590",
            "3",
            "--crate",
            "reallyme-zk-api",
            "--crate",
            "reallyme-zk-artifacts",
            "--archive-hex",
            "reallyme-zk-api-0.3.2.crate",
            DIGEST,
            "32",
            "--archive-hex",
            "reallyme-zk-artifacts-0.3.2.crate",
            DIGEST,
            "64",
        ],
        bytes,
    )
}

#[test]
fn generated_json_and_binary_preserve_the_same_attestation() {
    let bytes = attestation();
    let record: pb::CratePreflightAttestation = codec::decode(&bytes).unwrap();
    assert_eq!(validate_attestation(&bytes), Ok(bytes.clone()));
    assert_eq!(record.run_id, 43_871_417_590);
    assert!(String::from_utf8_lossy(&bytes).contains("\"runId\":\"43871417590\""));
    let binary = record.encode_to_vec();
    let decoded: pb::CratePreflightAttestation = DecodeOptions::new()
        .with_unknown_field_limit(0)
        .decode_from_slice(&binary)
        .unwrap();
    assert_eq!(decoded, record);
}

#[test]
fn malformed_noncanonical_and_legacy_records_fail_closed() {
    for bytes in [
        b"".as_slice(),
        b"{",
        b"[]",
        b"null",
        br#"{"schema":"reallyme.zk.crates_preflight.v4"}"#,
        br#"{"formatVersion":1,"runId":"1","runId":"2"}"#,
    ] {
        assert!(execute(&["attestation-inspect"], bytes).is_err());
    }
    let original = attestation();
    let mut unknown = original[..original.len() - 2].to_vec();
    unknown.extend_from_slice(b",\"unknown\":true}\n");
    assert_eq!(
        execute(&["attestation-inspect"], &unknown),
        Err(Reason::Record)
    );
    let oversized = vec![b' '; MAX_RECORD_BYTES + 1];
    assert_eq!(
        execute(&["attestation-inspect"], &oversized),
        Err(Reason::Limit)
    );
}

#[test]
fn release_run_archive_order_and_digest_are_authenticated() {
    let original: pb::CratePreflightAttestation = codec::decode(&attestation()).unwrap();
    let mut changed = original.clone();
    changed.run_attempt = 4;
    assert_eq!(
        validate_attestation(&codec::encode(&changed).unwrap()),
        Err(Reason::Identity)
    );
    changed = original.clone();
    changed.source_commit.replace_range(..1, "c");
    assert_eq!(
        validate_attestation(&codec::encode(&changed).unwrap()),
        Err(Reason::Identity)
    );
    changed = original.clone();
    changed.crates.swap(0, 1);
    assert_eq!(
        validate_attestation(&codec::encode(&changed).unwrap()),
        Err(Reason::Archive)
    );
    changed = original.clone();
    changed.crates[0].sha256[0] ^= 1;
    assert_eq!(
        validate_attestation(&codec::encode(&changed).unwrap()),
        Err(Reason::Digest)
    );
    changed = original.clone();
    changed.crates[0].sha256.pop();
    assert_eq!(
        validation::attestation(&changed)
            .err()
            .map(|error| error.reason()),
        Some(Reason::Archive)
    );
    changed = original.clone();
    changed.format_version = 2;
    assert_eq!(
        validation::attestation(&changed)
            .err()
            .map(|error| error.reason()),
        Some(Reason::Record)
    );
}

#[test]
fn invalid_names_versions_counts_and_arithmetic_are_rejected() {
    for version in ["", "1.2", "01.2.3", "1.2.3.4", "1.2.3+extra"] {
        assert!(!validation::version(version));
    }
    assert!(validation::version("0.3.2"));
    assert!(!validation::identity("../zk", COMMIT, "0.3.2"));
    assert!(!validation::crate_name("reallyme-zk-"));
    assert!(execute(&["ledger-create", "reallyme/zk", COMMIT, "0.3.2"], &[]).is_err());
    assert!(execute(
        &[
            "ledger-create",
            "reallyme/zk",
            COMMIT,
            "0.3.2",
            "--crate",
            "../escape"
        ],
        &[]
    )
    .is_err());
    assert!(execute(
        &[
            "attestation-create",
            "reallyme/zk",
            COMMIT,
            "0.3.2",
            "18446744073709551616",
            "1"
        ],
        &[]
    )
    .is_err());
    assert!(execute(
        &[
            "attestation-create",
            "reallyme/zk",
            COMMIT,
            "0.3.2",
            "1",
            "4294967296"
        ],
        &[]
    )
    .is_err());
}

#[test]
fn publication_transitions_preserve_previous_evidence_on_failure() {
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let directory = std::env::temp_dir().join(format!(
        "zk-release-evidence-{}-{sequence}",
        std::process::id()
    ));
    fs::create_dir(&directory).unwrap();
    let path = directory.join("ledger.json");
    let text = path.to_str().unwrap();
    execute(
        &[
            "ledger-create",
            "reallyme/zk",
            COMMIT,
            "0.3.2",
            "--crate",
            "reallyme-zk-api",
            "--crate",
            "reallyme-zk-artifacts",
            "--output",
            text,
        ],
        &[],
    )
    .unwrap();
    let initial = fs::read(&path).unwrap();
    assert_eq!(
        execute(&["ledger-update", text, "overall", "completed"], &[]),
        Err(Reason::Transition)
    );
    assert_eq!(fs::read(&path).unwrap(), initial);
    execute(&["ledger-update", text, "overall", "in_progress"], &[]).unwrap();
    let before = fs::read(&path).unwrap();
    assert!(execute(
        &[
            "ledger-update",
            text,
            "crate",
            "reallyme-zk-artifacts",
            "attempting"
        ],
        &[]
    )
    .is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(
        execute(&["ledger-update", text, "overall", "completed"], &[]),
        Err(Reason::Incomplete)
    );
    assert_eq!(fs::read(&path).unwrap(), before);
    for (name, state) in [
        ("reallyme-zk-api", "published"),
        ("reallyme-zk-artifacts", "verified_existing"),
    ] {
        execute(&["ledger-update", text, "crate", name, "attempting"], &[]).unwrap();
        execute(&["ledger-update", text, "crate", name, state, DIGEST], &[]).unwrap();
    }
    execute(&["ledger-update", text, "overall", "completed"], &[]).unwrap();
    let completed: pb::CratePublicationLedger = codec::decode(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        completed.state.as_known(),
        Some(pb::PublicationState::Completed)
    );
    assert_eq!(
        execute(&["ledger-update", text, "overall", "in_progress"], &[]),
        Err(Reason::Transition)
    );
    fs::remove_dir_all(directory).unwrap();
}

#[cfg(unix)]
#[test]
fn record_reads_reject_symlinks_and_writes_do_not_clobber_files() {
    use std::os::unix::fs::symlink;
    let directory: PathBuf =
        std::env::temp_dir().join(format!("zk-release-record-paths-{}", std::process::id()));
    fs::create_dir(&directory).unwrap();
    let path = directory.join("record.json");
    let link = directory.join("link.json");
    storage::write(&path, &attestation(), false).unwrap();
    symlink(&path, &link).unwrap();
    assert_eq!(
        storage::read_file(&link).err().map(|error| error.reason()),
        Some(Reason::Io)
    );
    assert_eq!(
        storage::write(&path, b"replace", false)
            .err()
            .map(|error| error.reason()),
        Some(Reason::Io)
    );
    assert_eq!(fs::read(&path).unwrap(), attestation());
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn cli_error_statuses_are_derived_from_the_schema() {
    assert!(Reason::Unspecified.exit_code().is_err());
    assert_eq!(Reason::Record.exit_code().unwrap(), 3);
    assert_eq!(
        Reason::Digest.code(),
        "RELEASE_EVIDENCE_ERROR_REASON_DIGEST"
    );
}

#[test]
fn nested_unknown_fields_unknown_enums_and_deep_json_fail_closed() {
    let bytes = attestation();
    let text = String::from_utf8(bytes).unwrap();
    let nested = text.replacen("\"sizeBytes\":", "\"unreviewed\":true,\"sizeBytes\":", 1);
    assert_eq!(
        execute(&["attestation-inspect"], nested.as_bytes()),
        Err(Reason::Record)
    );
    let nesting = format!("{}0{}", "[".repeat(256), "]".repeat(256));
    assert_eq!(
        execute(&["attestation-inspect"], nesting.as_bytes()),
        Err(Reason::Record)
    );
    let mut record: pb::CratePublicationLedger = codec::decode(
        &execute(
            &[
                "ledger-create",
                "reallyme/zk",
                COMMIT,
                "0.3.2",
                "--crate",
                "reallyme-zk-api",
            ],
            &[],
        )
        .unwrap(),
    )
    .unwrap();
    record.state = buffa::EnumValue::from(99);
    assert_eq!(
        execute(&["ledger-inspect"], &codec::encode(&record).unwrap()),
        Err(Reason::Record)
    );
    record.state = pb::PublicationState::InProgress.into();
    record.crates[0].state = buffa::EnumValue::from(99);
    assert_eq!(
        execute(&["ledger-inspect"], &codec::encode(&record).unwrap()),
        Err(Reason::Archive)
    );
}

#[test]
fn exact_record_and_archive_limits_are_enforced() {
    let mut admitted = attestation();
    admitted.resize(MAX_RECORD_BYTES, b' ');
    assert_eq!(
        storage::read_stream(&mut Cursor::new(&admitted))
            .unwrap()
            .len(),
        MAX_RECORD_BYTES
    );
    assert!(execute(&["attestation-inspect"], &admitted).is_ok());
    admitted.push(b' ');
    assert_eq!(
        execute(&["attestation-inspect"], &admitted),
        Err(Reason::Limit)
    );
    let mut record: pb::CratePreflightAttestation = codec::decode(&attestation()).unwrap();
    record.crates[0].size_bytes = super::MAX_ARCHIVE_BYTES;
    assert!(validation::attestation(&record).is_ok());
    record.crates[0].size_bytes += 1;
    assert_eq!(
        validation::attestation(&record)
            .err()
            .map(|error| error.reason()),
        Some(Reason::Archive)
    );
}
