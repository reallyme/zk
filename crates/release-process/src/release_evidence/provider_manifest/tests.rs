// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{codec, pb, validate, Error, Reason};

const MANIFEST: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../provider_manifest.json"
));

#[test]
fn existing_provider_declaration_round_trips_through_the_generated_contract() -> Result<(), Error> {
    let record: pb::ProviderManifest = codec::decode(MANIFEST)?;
    validate(&record)?;
    let encoded = codec::encode(&record)?;
    let again: pb::ProviderManifest = codec::decode(&encoded)?;
    assert_eq!(record, again);
    Ok(())
}

#[test]
fn generated_manifest_decoder_rejects_unknown_duplicate_and_alias_fields() -> Result<(), Error> {
    let original = std::str::from_utf8(MANIFEST).map_err(|_| Error::new(Reason::Record))?;
    for injected in [
        original.replacen('{', "{\"unexpected\":true,", 1),
        original.replacen('{', "{\"schemaVersion\":1,", 1),
        original.replacen('{', "{\"schema_version\":1,", 1),
        original.replacen("\"status\":", "\"unknown\":false,\"status\":", 1),
        original.replacen("\"status\":", "\"status\":\"contract_only\",\"status\":", 1),
        original.replacen("\"schemaVersion\": 1", "\"schemaVersion\": 4294967296", 1),
    ] {
        let result = codec::decode::<pb::ProviderManifest>(injected.as_bytes());
        assert!(matches!(result, Err(error) if error.reason() == Reason::Record));
    }
    Ok(())
}

#[test]
fn manifest_rejects_omissions_and_unreviewed_policy_changes() -> Result<(), Error> {
    let mut record: pb::ProviderManifest = codec::decode(MANIFEST)?;
    record.schema_version = 0;
    assert_eq!(validate(&record), Err(Error::new(Reason::Record)));
    record.schema_version = super::super::FORMAT_VERSION;
    record.fallback_behaviors.reverse();
    assert_eq!(validate(&record), Err(Error::new(Reason::Record)));
    record.fallback_behaviors.reverse();
    record.production_proof_suite.clear();
    assert_eq!(validate(&record), Err(Error::new(Reason::Record)));
    record.production_proof_suite = super::SUITE.to_owned();
    record.lanes = Default::default();
    assert_eq!(validate(&record), Err(Error::new(Reason::Incomplete)));
    Ok(())
}

#[test]
fn every_route_and_native_contract_is_required() -> Result<(), Error> {
    let record: pb::ProviderManifest = codec::decode(MANIFEST)?;
    let lanes = record
        .lanes
        .as_option()
        .ok_or(Error::new(Reason::Incomplete))?;
    for lane in [
        super::Lane::RustNative,
        super::Lane::Swift,
        super::Lane::KotlinJvm,
        super::Lane::KotlinAndroid,
        super::Lane::TypeScriptWasm,
    ] {
        assert_eq!(
            super::route(
                lane,
                &buffa::MessageField::<pb::ProviderManifestRoute>::default()
            ),
            Err(Error::new(Reason::Incomplete))
        );
        let incorrect: buffa::MessageField<pb::ProviderManifestRoute> = pb::ProviderManifestRoute {
            status: "compatible".to_owned(),
            ..Default::default()
        }
        .into();
        assert_eq!(
            super::route(lane, &incorrect),
            Err(Error::new(Reason::Record))
        );
    }
    super::route(super::Lane::RustNative, &lanes.rust_native)?;
    let dependencies = record
        .mobile_dependencies
        .as_option()
        .ok_or(Error::new(Reason::Incomplete))?;
    assert_eq!(
        super::backend(
            &dependencies.apple_proof_backend,
            "packages/kotlin",
            &super::APPLE_CONTRACT
        ),
        Err(Error::new(Reason::Record))
    );
    assert_eq!(
        super::backend(
            &dependencies.android_proof_backend,
            "packages/kotlin",
            &super::APPLE_CONTRACT
        ),
        Err(Error::new(Reason::Record))
    );
    Ok(())
}
