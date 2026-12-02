// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{ffi::OsString, io::Write, path::Path};

use super::{
    codec, pb, storage, ReleaseEvidenceError as Error, ReleaseEvidenceErrorReason as Reason,
};

const LICENSE: &str = "MIT OR Apache-2.0";
const COPYRIGHT: &str = "Copyright © 2026 ReallyMe Technologies Limited. All rights reserved";
const SUITE: &str = "barretenberg_ultra_honk_keccak_zk_no_ipa";
const FALLBACKS: [&str; 2] = ["explicit_provider_required", "typed_unsupported_provider"];
const APPLE_CONTRACT: [&str; 13] = [
    "official_matched_noir_barretenberg_pair_pending_gate",
    "ultra_honk",
    "keccak_transcript",
    "zero_knowledge_enabled",
    "ipa_accumulation_disabled",
    "separate_public_inputs",
    "narrow_typed_native_abi",
    "bounded_owned_buffers",
    "crs_hash_pinning",
    "zeroized_witness_copies",
    "ios_27_minimum",
    "retained_proof_verification",
    "self_verified_generated_proofs",
];
const ANDROID_CONTRACT: [&str; 12] = [
    "official_matched_noir_barretenberg_pair_pending_gate",
    "ultra_honk",
    "keccak_transcript",
    "zero_knowledge_enabled",
    "ipa_accumulation_disabled",
    "separate_public_inputs",
    "narrow_typed_jni_abi",
    "typed_status_codes",
    "bounded_owned_buffers",
    "zeroized_witness_copies",
    "deterministic_aars",
    "retained_proof_verification",
];

// These route states are repository policy, not an assertion that the pending
// circuit/backend qualification has completed. Keep that decision in Rust.
#[derive(Clone, Copy)]
enum Lane {
    RustNative,
    Swift,
    KotlinJvm,
    KotlinAndroid,
    TypeScriptWasm,
}

impl Lane {
    fn expected(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::RustNative => (
                "first_party_candidate_gate_pending",
                "linked Barretenberg backend implemented here and injected at application boundary",
                FALLBACKS[0],
            ),
            Self::Swift => (
                "first_party_package_in_progress",
                "packages/swift modern linked provider pending full gate",
                FALLBACKS[1],
            ),
            Self::KotlinJvm => ("contract_only", "none", FALLBACKS[0]),
            Self::KotlinAndroid => (
                "first_party_package_in_progress",
                "packages/kotlin modern linked provider pending full gate",
                FALLBACKS[0],
            ),
            Self::TypeScriptWasm => (
                "blocked_modern_provider_migration",
                "reallyme/identity modern Barretenberg provider required",
                FALLBACKS[1],
            ),
        }
    }
}

fn route(
    lane: Lane,
    value: &buffa::MessageField<
        pb::ProviderManifestRoute,
        impl buffa::ProtoBox<pb::ProviderManifestRoute>,
    >,
) -> Result<(), Error> {
    let (status, provider, fallback) = lane.expected();
    let value = value.as_option().ok_or(Error::new(Reason::Incomplete))?;
    if value.status != status || value.provider != provider || value.fallback != fallback {
        return Err(Reason::Record.into());
    }
    Ok(())
}

fn backend(
    value: &buffa::MessageField<
        pb::ProviderManifestBackend,
        impl buffa::ProtoBox<pb::ProviderManifestBackend>,
    >,
    repository: &str,
    contract: &[&str],
) -> Result<(), Error> {
    let value = value.as_option().ok_or(Error::new(Reason::Incomplete))?;
    if value.repository != repository
        || value.status != "in_progress"
        || !value
            .required_contract
            .iter()
            .map(String::as_str)
            .eq(contract.iter().copied())
    {
        return Err(Reason::Record.into());
    }
    Ok(())
}

fn validate(value: &pb::ProviderManifest) -> Result<(), Error> {
    if value.schema_version != super::FORMAT_VERSION
        || value.spdx_license_identifier != LICENSE
        || value.spdx_file_copyright_text != COPYRIGHT
        || value.production_proof_suite != SUITE
        || !value
            .fallback_behaviors
            .iter()
            .map(String::as_str)
            .eq(FALLBACKS)
    {
        return Err(Reason::Record.into());
    }
    let lanes = value
        .lanes
        .as_option()
        .ok_or(Error::new(Reason::Incomplete))?;
    for (lane, value) in [
        (Lane::RustNative, &lanes.rust_native),
        (Lane::Swift, &lanes.swift),
        (Lane::KotlinJvm, &lanes.kotlin_jvm),
        (Lane::KotlinAndroid, &lanes.kotlin_android),
        (Lane::TypeScriptWasm, &lanes.typescript_wasm),
    ] {
        route(lane, value)?;
    }
    let dependencies = value
        .mobile_dependencies
        .as_option()
        .ok_or(Error::new(Reason::Incomplete))?;
    backend(
        &dependencies.apple_proof_backend,
        "packages/swift",
        &APPLE_CONTRACT,
    )?;
    backend(
        &dependencies.android_proof_backend,
        "packages/kotlin",
        &ANDROID_CONTRACT,
    )?;
    let crypto = dependencies
        .crypto_utilities
        .as_option()
        .ok_or(Error::new(Reason::Incomplete))?;
    if crypto.repository != "reallyme/crypto"
        || crypto.status != "compatible"
        || crypto.contract != "platform utilities only; not circuit Poseidon2 or the proof backend"
    {
        return Err(Reason::Record.into());
    }
    let witness = dependencies
        .witness_generation
        .as_option()
        .ok_or(Error::new(Reason::Incomplete))?;
    if witness.repository != "reallyme/zk"
        || witness.status != "in_progress"
        || witness.revision != "pending-modern-toolchain-gate"
        || witness.contract != "repository-owned typed inputs and NoirWitnessStackV1 output only"
    {
        return Err(Reason::Record.into());
    }
    Ok(())
}

pub(super) fn command(
    values: &mut impl Iterator<Item = OsString>,
    output: &mut dyn Write,
) -> Result<(), Error> {
    let path = values.next().ok_or(Error::new(Reason::Arguments))?;
    if values.next().is_some() {
        return Err(Reason::Arguments.into());
    }
    let value: pb::ProviderManifest = codec::decode(&storage::read_file(Path::new(&path))?)?;
    validate(&value)?;
    output
        .write_all(&codec::encode(&value)?)
        .map_err(|_| Reason::Io.into())
}

#[cfg(test)]
mod tests;
