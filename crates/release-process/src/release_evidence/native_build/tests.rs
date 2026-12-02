// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{codec, command, pb, Error, Reason};
use std::{
    ffi::OsString,
    fs,
    sync::atomic::{AtomicU64, Ordering},
};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);
const DIGEST: &str = "1111111111111111111111111111111111111111111111111111111111111111";

fn arguments(kind: &str) -> Vec<&str> {
    match kind {
        "apple" => vec![
            "apple",
            "mobile-release",
            "native",
            "27.0",
            "18.0",
            "6.1.0",
            DIGEST,
            DIGEST,
            DIGEST,
            DIGEST,
            DIGEST,
            DIGEST,
            DIGEST,
            DIGEST,
            DIGEST,
        ],
        "android-platform" => vec![
            "android-platform",
            "mobile-release",
            "native",
            DIGEST,
            DIGEST,
            DIGEST,
            DIGEST,
        ],
        "android-jni" => vec![
            "android-jni",
            DIGEST,
            DIGEST,
            DIGEST,
            DIGEST,
            DIGEST,
            DIGEST,
            DIGEST,
            DIGEST,
            DIGEST,
        ],
        "rust-cli" => vec![
            "rust-cli",
            "release",
            "none",
            "aarch64-apple-darwin",
            DIGEST,
        ],
        _ => vec![
            "android-barretenberg",
            DIGEST,
            DIGEST,
            DIGEST,
            "72002016",
            DIGEST,
            "24000",
            "27.2.12479018",
            "26",
            "arm64-v8a",
            "c++_shared",
            "3.31.0",
            "1.12.1",
        ],
    }
}
fn execute(mode: &str, args: &[&str]) -> Result<Vec<u8>, Error> {
    let mut output = Vec::new();
    command(mode, &mut args.iter().map(OsString::from), &mut output)?;
    Ok(output)
}

#[test]
fn every_receipt_variant_roundtrips_and_binds_all_expected_inputs() -> Result<(), Error> {
    for kind in [
        "apple",
        "android-platform",
        "android-jni",
        "rust-cli",
        "android-barretenberg",
    ] {
        let args = arguments(kind);
        let bytes = execute("native-build-create", &args)?;
        let record: pb::NativeBuildReceipt = codec::binary_decode(&bytes)?;
        assert_eq!(record.format_version, 1);
        assert!(record.build.is_some());
        let mut path = std::env::temp_dir();
        path.push(format!(
            "reallyme-native-receipt-test-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        let path_text = path.to_str().ok_or(Error::from(Reason::Io))?;
        super::super::storage::write(&path, &bytes, false)?;
        let mut expected = vec![path_text];
        expected.extend_from_slice(&args);
        let verified = execute("native-build-verify", &expected);
        let last = expected.last_mut().ok_or(Error::from(Reason::Arguments))?;
        *last = "2222222222222222222222222222222222222222222222222222222222222222";
        let changed = execute("native-build-verify", &expected);
        fs::remove_file(&path).map_err(|_| Error::from(Reason::Io))?;
        assert!(verified?.is_empty());
        assert!(changed.is_err());
    }
    Ok(())
}

#[test]
fn wrong_profiles_features_versions_and_archive_identities_are_rejected() {
    for (kind, position, value) in [
        ("apple", 1, "debug"),
        ("apple", 2, "native,diagnostic-exact-source"),
        ("apple", 3, "99.0"),
        ("apple", 4, "99.0"),
        ("apple", 5, "0.1.0"),
        ("android-platform", 1, "release"),
        ("android-platform", 2, "dev-cli"),
        ("rust-cli", 3, "aarch64-linux-android"),
        ("android-barretenberg", 8, "4294967296"),
        ("android-barretenberg", 9, "x86_64"),
    ] {
        let mut args = arguments(kind);
        args[position] = value;
        assert!(
            execute("native-build-create", &args).is_err(),
            "{kind} field {position}"
        );
    }
    let invalid = [
        "",
        "00",
        "0",
        "11",
        "x",
        "0000000000000000000000000000000000000000000000000000000000000000",
    ];
    for value in invalid {
        let mut args = arguments("android-jni");
        args[1] = value;
        assert!(execute("native-build-create", &args).is_err());
    }
}

#[test]
fn binary_receipts_reject_unknown_duplicate_truncated_and_oversized_records() -> Result<(), Error> {
    let bytes = execute("native-build-create", &arguments("apple"))?;
    let expected: pb::NativeBuildReceipt = codec::binary_decode(&bytes)?;
    // A field boundary can form a syntactically valid shorter message. The
    // freshness boundary must still reject it against the complete receipt.
    for end in 0..bytes.len() {
        assert!(
            !codec::binary_decode::<pb::NativeBuildReceipt>(&bytes[..end])
                .is_ok_and(|partial| partial == expected)
        );
    }
    for suffix in [&[0x08, 1][..], &[0x98, 0x06, 1][..]] {
        let mut changed = bytes.clone();
        changed.extend_from_slice(suffix);
        assert!(codec::binary_decode::<pb::NativeBuildReceipt>(&changed).is_err());
    }
    assert!(codec::binary_decode::<pb::NativeBuildReceipt>(&vec![
        0;
        super::super::MAX_RECORD_BYTES
            + 1
    ])
    .is_err());
    Ok(())
}

#[test]
fn android_diagnostic_mode_is_explicit_and_all_arguments_are_consumed() -> Result<(), Error> {
    let mut args = arguments("android-platform");
    args[2] = "native,diagnostic-exact-source";
    let bytes = execute("native-build-create", &args)?;
    let record: pb::NativeBuildReceipt = codec::binary_decode(&bytes)?;
    let Some(pb::native_build_receipt::Build::AndroidPlatform(build)) = record.build else {
        return Err(Reason::Record.into());
    };
    assert_eq!(build.cargo_features, ["native", "diagnostic-exact-source"]);
    args.push(DIGEST);
    assert!(execute("native-build-create", &args).is_err());
    Ok(())
}

#[test]
fn generated_protojson_rejects_unknown_fields_and_multiple_native_builds() -> Result<(), Error> {
    let binary = execute("native-build-create", &arguments("apple"))?;
    let record: pb::NativeBuildReceipt = codec::binary_decode(&binary)?;
    let json = codec::encode(&record)?;
    let decoded: pb::NativeBuildReceipt = codec::decode(&json)?;
    assert_eq!(record, decoded);
    for inserted in [
        "\"foreign\":0,",
        "\"androidJni\":{},",
        "\"formatVersion\":1,",
        "\"format_version\":null,",
    ] {
        let mut text = String::from_utf8(json.clone()).map_err(|_| Error::from(Reason::Record))?;
        text.insert_str(1, inserted);
        assert!(
            codec::decode::<pb::NativeBuildReceipt>(text.as_bytes()).is_err(),
            "{inserted}"
        );
    }
    Ok(())
}
