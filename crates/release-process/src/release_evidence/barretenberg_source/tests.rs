// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{codec, pb, Error};
use std::ffi::OsString;

const HASH: &str = "1111111111111111111111111111111111111111111111111111111111111111";

fn arguments(target: &str, deployment: &str) -> Vec<OsString> {
    [
        target, "6.1.0", HASH, HASH, "0.67.0", HASH, HASH, "4.5.1", "1.13.2", HASH, HASH,
        deployment,
    ]
    .into_iter()
    .map(OsString::from)
    .collect()
}

#[test]
fn recipes_and_receipts_bind_each_supported_target() -> Result<(), Error> {
    for (target, deployment, android, cli) in [
        ("darwinArm64", "14.0", false, true),
        ("darwinX86_64", "14.0", false, false),
        ("iosArm64", "18.0", false, false),
        ("iosSimulatorArm64", "18.0", false, false),
        ("linuxAmd64", "native", false, true),
        ("androidArm64", "26", true, false),
        ("androidX86_64", "26", true, false),
    ] {
        let mut args = arguments(target, deployment);
        let mut bytes = Vec::new();
        super::command(&mut args.clone().into_iter(), &mut bytes)?;
        let recipe: pb::BarretenbergSourceRecipe = codec::binary_decode(&bytes)?;
        super::validate(&recipe)?;
        args.insert(0, "barretenberg-source".into());
        args.extend([HASH.into(), "1024".into()]);
        for present in [android, cli] {
            args.extend(if present {
                vec![HASH.into(), "512".into()]
            } else {
                vec!["none".into()]
            });
        }
        let mut receipt = Vec::new();
        super::super::native_build::command(
            "native-build-create",
            &mut args.clone().into_iter(),
            &mut receipt,
        )?;
        let record: pb::NativeBuildReceipt = codec::binary_decode(&receipt)?;
        let Some(pb::native_build_receipt::Build::BarretenbergSource(value)) = record.build else {
            return Err(super::Reason::Record.into());
        };
        assert_eq!(&*value.recipe, &recipe);
        assert_eq!(value.libdeflate_archive_size > 0, android);
        assert_eq!(value.cli_size > 0, cli);
        // A source archive cannot be substituted for a host CLI or companion.
        args.push(HASH.into());
        assert!(super::super::native_build::command(
            "native-build-create",
            &mut args.into_iter(),
            &mut Vec::new()
        )
        .is_err());
    }
    Ok(())
}

#[test]
fn obsolete_http_and_invalid_identities_fail_closed() {
    for (position, bad) in [
        (0, "windows"),
        (1, "6.0.0"),
        (2, "00"),
        (4, "0.15.3"),
        (7, "3.31.0"),
        (8, "1.12.1"),
        (11, "13.0"),
    ] {
        let mut args = arguments("darwinArm64", "14.0");
        args[position] = bad.into();
        assert!(super::recipe(&mut args.into_iter()).is_err());
    }
    let mut args = arguments("darwinArm64", "14.0");
    args[5] = "0".repeat(64).into();
    assert!(super::recipe(&mut args.into_iter()).is_err());
    for companion in ["none", HASH] {
        let mut args = vec![OsString::from("barretenberg-source")];
        args.extend(arguments("androidArm64", "26"));
        args.extend([HASH.into(), "1024".into(), companion.into()]);
        assert!(super::super::native_build::command(
            "native-build-create",
            &mut args.into_iter(),
            &mut Vec::new()
        )
        .is_err());
    }
}
