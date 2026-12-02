// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(missing_docs, clippy::expect_used)]
use reallyme_zk_release_process::release_evidence::{
    run, ReleaseEvidenceError, ReleaseEvidenceErrorReason,
};

const CATALOG: &[u8] = include_bytes!("../../../circuits/toolchain-lock.json");
fn admit(bytes: &[u8]) -> (Result<(), ReleaseEvidenceError>, Vec<u8>) {
    let mut input = bytes;
    let mut output = Vec::new();
    let result = run(
        [std::ffi::OsString::from("toolchain-catalog-validate")].into_iter(),
        &mut input,
        &mut output,
    );
    (result, output)
}
#[test]
fn generated_catalog_round_trips_every_admission_pin() {
    let (result, output) = admit(CATALOG);
    assert!(result.is_ok());
    let original: serde_json::Value = serde_json::from_slice(CATALOG).expect("catalog fixture");
    let normalized: serde_json::Value =
        serde_json::from_slice(&output).expect("generated ProtoJSON");
    assert_eq!(original, normalized);
}
#[test]
fn rejects_unknown_duplicate_overflow_and_invalid_admissions() {
    let original = String::from_utf8(CATALOG.to_vec()).expect("UTF-8 fixture");
    let candidates = [
        original.replacen(
            "\"schemaVersion\": 2",
            "\"schemaVersion\": 2, \"unknown\": 1",
            1,
        ),
        original.replacen(
            "\"schemaVersion\": 2",
            "\"schemaVersion\": 2, \"schema_version\": 2",
            1,
        ),
        original.replacen("\"schemaVersion\": 2", "\"schemaVersion\": 4294967296", 1),
        original.replacen(
            "\"status\": \"TOOLCHAIN_ADMISSION_STATUS_PROMOTED\"",
            "\"status\": \"unqualified\"",
            1,
        ),
        original.replacen("\"AVM\": false", "\"AVM\": false, \"AVM\": true", 1),
        original.replacen(
            "\"httplibVersion\": \"0.67.0\"",
            "\"httplibVersion\": \"0.15.3\"",
            1,
        ),
        original.replacen("\"fileName\": \"bb\"", "\"fileName\": \"../private\"", 1),
    ];
    for candidate in candidates {
        let (result, output) = admit(candidate.as_bytes());
        assert_eq!(
            result.err().map(|error| error.reason()),
            Some(ReleaseEvidenceErrorReason::Record)
        );
        assert!(output.is_empty());
    }
}
