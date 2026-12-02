// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{codec, command, pb, validate, Error, Reason};
use std::ffi::OsString;

const DIGEST: &str = "1111111111111111111111111111111111111111111111111111111111111111";
fn args() -> Vec<&'static str> {
    vec![
        "https://crs.aztec-cdn.foundation/g1.dat",
        "1794870000",
        "75497472",
        DIGEST,
        "https://crs.aztec-cdn.foundation/g2.dat",
        "1794870001",
        "128",
        DIGEST,
    ]
}
fn create(args: &[&str]) -> Result<Vec<u8>, Error> {
    let mut output = Vec::new();
    command(
        "crs-receipt-create",
        &mut args.iter().map(OsString::from),
        &mut output,
    )?;
    Ok(output)
}
#[test]
fn receipt_binds_both_public_assets_urls_retrieval_instants_sizes_and_digests() -> Result<(), Error>
{
    let bytes = create(&args())?;
    let record: pb::CrsDownloadReceipt = codec::binary_decode(&bytes)?;
    validate(&record)?;
    assert_eq!(record.downloads.len(), 2);
    assert_eq!(record.downloads[0].retrieved_unix_seconds, 1794870000);
    for i in 0..record.downloads.len() {
        let mut changed = record.clone();
        changed.downloads[i].asset = pb::CrsAsset::Unspecified.into();
        assert!(validate(&changed).is_err());
        let mut changed = record.clone();
        changed.downloads[i].requested_url.push('x');
        assert!(validate(&changed).is_err());
        let mut changed = record.clone();
        changed.downloads[i].sha256.clear();
        assert!(validate(&changed).is_err());
    }
    let mut changed = record.clone();
    changed.downloads.push(changed.downloads[0].clone());
    assert!(validate(&changed).is_err());
    Ok(())
}
#[test]
fn malformed_urls_sizes_times_digests_and_surplus_arguments_fail_without_output() {
    for (position, value) in [
        (0, "http://example.test/g1"),
        (0, "https://user@example.test/g1"),
        (0, "https://example.test/\n"),
        (1, "0"),
        (1, "-1"),
        (1, "18446744073709551616"),
        (2, "1073741825"),
        (2, "0"),
        (3, "00"),
        (4, "https://"),
    ] {
        let mut values = args();
        values[position] = value;
        let mut output = Vec::new();
        let error = command(
            "crs-receipt-create",
            &mut values.iter().map(OsString::from),
            &mut output,
        );
        assert!(error.is_err());
        assert!(output.is_empty());
    }
    let mut values = args();
    values.push(DIGEST);
    assert!(create(&values).is_err());
}
#[test]
fn cached_receipts_require_the_independently_pinned_sizes_and_hashes() -> Result<(), Error> {
    let bytes = create(&args())?;
    let mut path = std::env::temp_dir();
    path.push(format!("reallyme-crs-receipt-test-{}", std::process::id()));
    super::super::storage::write(&path, &bytes, false)?;
    let text = path.to_str().ok_or(Error::from(Reason::Io))?;
    let check = |size| {
        let mut output = Vec::new();
        command(
            "crs-receipt-verify",
            &mut [text, size, DIGEST, "128", DIGEST]
                .iter()
                .map(OsString::from),
            &mut output,
        )
    };
    let accepted = check("75497472");
    let rejected = check("67108929");
    std::fs::remove_file(&path).map_err(|_| Error::from(Reason::Io))?;
    accepted?;
    assert_eq!(rejected.map_err(|e| e.reason()), Err(Reason::Digest));
    Ok(())
}
