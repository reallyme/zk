// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{
    borrow::Cow,
    io::{self, Read},
};

use base64::{engine::general_purpose::STANDARD, read::DecoderReader};
use flate2::read::{DeflateDecoder, GzDecoder};
use noirc_artifacts::program::ProgramArtifact;
use serde::Deserialize;

use crate::{CompiledProgramArtifactJson, WitnessError, WitnessErrorReason};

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
    check_expansion(GzDecoder::new(bytecode), bytecode_limit)?;
    let debug = DecoderReader::new(payloads.debug_symbols.as_bytes(), &STANDARD);
    check_expansion(DeflateDecoder::new(debug), debug_limit)
}

fn check_expansion(reader: impl Read, limit: u64) -> Result<(), WitnessError> {
    // Reading one extra byte distinguishes an oversized stream from one
    // that ends at the limit and still needs its final read or checksum.
    // Discard decoded bytes so the preflight never buffers a payload.
    let mut bounded = reader.take(expansion_probe_limit(limit)?);
    let expanded = io::copy(&mut bounded, &mut io::sink()).map_err(|_| INVALID_ARTIFACT)?;
    admit_expanded_length(expanded, limit)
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
mod proofs;
#[cfg(test)]
mod tests;
