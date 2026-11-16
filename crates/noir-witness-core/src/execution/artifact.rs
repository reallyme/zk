// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{
    borrow::Cow,
    io::{self, BufReader, Read, Take},
};

use base64::{engine::general_purpose::STANDARD, read::DecoderReader};
use flate2::read::{DeflateDecoder, GzDecoder};
use noirc_artifacts::program::ProgramArtifact;
use serde::Deserialize;

use crate::{CompiledProgramArtifactJson, WitnessError, WitnessErrorReason};

mod json;
mod message_pack;
mod shape;

// The pinned corpus expands to at most 13,911,233 ACIR bytes and 1,250,401
// debug bytes. The ceilings leave room for reviewed circuit growth.
const MAX_EXPANDED_BYTECODE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_EXPANDED_DEBUG_BYTES: u64 = 4 * 1024 * 1024;
const INVALID_ARTIFACT: WitnessError = WitnessError::new(WitnessErrorReason::ArtifactJsonInvalid);
const OVERSIZED_ARTIFACT: WitnessError = WitnessError::new(WitnessErrorReason::ArtifactTooLarge);

#[derive(Deserialize)]
struct CompressedPayloads<'a> {
    #[serde(borrow)]
    bytecode: Cow<'a, str>,
    #[serde(borrow)]
    debug_symbols: Cow<'a, str>,
}

pub(super) fn parse_program_artifact(
    artifact_json: CompiledProgramArtifactJson<'_>,
) -> Result<ProgramArtifact, WitnessError> {
    let source = std::str::from_utf8(artifact_json.as_bytes())
        .map_err(|_| WitnessError::new(WitnessErrorReason::ArtifactUtf8Invalid))?;
    json::check(
        serde_json::Deserializer::from_str(source),
        json::ARTIFACT_LIMITS,
    )?;
    preflight_expansion(
        source,
        MAX_EXPANDED_BYTECODE_BYTES,
        MAX_EXPANDED_DEBUG_BYTES,
    )?;

    // Pass the same immutable JSON to the pinned decoder. It remains
    // responsible for the artifact version, ABI, and MessagePack schema.
    serde_json::from_str(source).map_err(|_| INVALID_ARTIFACT)
}

fn preflight_expansion(
    source: &str,
    bytecode_limit: u64,
    debug_limit: u64,
) -> Result<(), WitnessError> {
    let payloads: CompressedPayloads<'_> =
        serde_json::from_str(source).map_err(|_| INVALID_ARTIFACT)?;
    let bytecode = DecoderReader::new(payloads.bytecode.as_bytes(), &STANDARD);
    check_expansion(GzDecoder::new(bytecode), bytecode_limit, |reader| {
        message_pack::check(reader)
    })?;
    let debug = DecoderReader::new(payloads.debug_symbols.as_bytes(), &STANDARD);
    check_expansion(DeflateDecoder::new(debug), debug_limit, |reader| {
        json::check(
            serde_json::Deserializer::from_reader(reader),
            json::DEBUG_LIMITS,
        )
    })
}

fn check_expansion<R: Read>(
    reader: R,
    limit: u64,
    inspect: impl FnOnce(&mut BufReader<Take<R>>) -> Result<(), WitnessError>,
) -> Result<(), WitnessError> {
    // Reading one extra byte distinguishes an oversized stream from one
    // that ends at the limit and still needs its final read or checksum.
    let probe = expansion_probe_limit(limit)?;
    let mut bounded = BufReader::new(reader.take(probe));
    let structure = inspect(&mut bounded);
    if structure == Err(OVERSIZED_ARTIFACT) {
        return structure;
    }
    // Keep the byte limit authoritative even if the structure ended early
    // or failed syntax validation before reaching the end of the stream.
    io::copy(&mut bounded, &mut io::sink()).map_err(|_| INVALID_ARTIFACT)?;
    let expanded = probe
        .checked_sub(bounded.get_ref().limit())
        .ok_or(INVALID_ARTIFACT)?;
    admit_expanded_length(expanded, limit)?;
    structure
}

fn expansion_probe_limit(limit: u64) -> Result<u64, WitnessError> {
    limit.checked_add(1).ok_or(OVERSIZED_ARTIFACT)
}

fn admit_expanded_length(expanded: u64, limit: u64) -> Result<(), WitnessError> {
    if expanded == 0 {
        return Err(INVALID_ARTIFACT);
    }
    if expanded > limit {
        return Err(OVERSIZED_ARTIFACT);
    }
    Ok(())
}

#[cfg(kani)]
#[path = "artifact/tests/proofs.rs"]
mod proofs;
#[cfg(test)]
mod tests;
