// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{
    collections::BTreeSet,
    io::{self, Read, Write},
};

use acir::{
    circuit::{Circuit, Opcode, Program},
    native_types::{Expression, Witness},
    SerializationFormat,
};
use acvm::FieldElement;
use base64::Engine as _;
use flate2::{
    write::{DeflateEncoder, GzEncoder},
    Compression,
};
use noirc_abi::Abi;
use noirc_artifacts::{debug::ProgramDebugInfo, ARTIFACT_VERSION};
use rmp::Marker;
use serde_json::{json, Value};

use super::{
    check_expansion, parse_program_artifact, preflight_expansion, CompiledProgramArtifactJson,
    ProgramArtifact, WitnessError, INVALID_ARTIFACT, MAX_EXPANDED_BYTECODE_BYTES,
    MAX_EXPANDED_DEBUG_BYTES, OVERSIZED_ARTIFACT, STANDARD,
};

#[test]
fn both_compressed_fields_are_admitted_at_the_limit_and_rejected_at_the_next_byte(
) -> Result<(), WitnessError> {
    let bytecode_data = scalar_bytecode();
    let debug_data = b"{}";
    let bytecode = gzip(&bytecode_data)?;
    let debug = deflate(debug_data)?;
    let json = compressed_fields(&bytecode, &debug);
    let bytecode_limit = u64::try_from(bytecode_data.len()).map_err(|_| INVALID_ARTIFACT)?;
    let debug_limit = u64::try_from(debug_data.len()).map_err(|_| INVALID_ARTIFACT)?;
    preflight_expansion(&json, bytecode_limit, debug_limit)?;
    assert_eq!(
        preflight_expansion(&json, bytecode_limit - 1, debug_limit),
        Err(OVERSIZED_ARTIFACT)
    );
    assert_eq!(
        preflight_expansion(&json, bytecode_limit, debug_limit - 1),
        Err(OVERSIZED_ARTIFACT)
    );
    Ok(())
}

#[test]
fn production_parser_rejects_either_excess_before_parsing_typed_artifact_fields(
) -> Result<(), WitnessError> {
    let bytecode_size = MAX_EXPANDED_BYTECODE_BYTES
        .checked_add(1)
        .ok_or(INVALID_ARTIFACT)?;
    let mut bytecode = GzEncoder::new(Vec::new(), Compression::fast());
    io::copy(&mut io::repeat(0).take(bytecode_size), &mut bytecode)
        .map_err(|_| INVALID_ARTIFACT)?;
    let bytecode = bytecode.finish().map_err(|_| INVALID_ARTIFACT)?;
    let debug_size = MAX_EXPANDED_DEBUG_BYTES
        .checked_add(1)
        .ok_or(INVALID_ARTIFACT)?;
    let mut debug = DeflateEncoder::new(Vec::new(), Compression::fast());
    io::copy(&mut io::repeat(0).take(debug_size), &mut debug).map_err(|_| INVALID_ARTIFACT)?;
    let debug = debug.finish().map_err(|_| INVALID_ARTIFACT)?;

    // Both JSON objects intentionally omit the other typed artifact fields.
    // The size error establishes that expansion admission happened first.
    let oversized = [
        compressed_fields(&bytecode, &deflate(b"0")?),
        compressed_fields(&gzip(&scalar_bytecode())?, &debug),
    ];
    for json in oversized {
        let artifact = CompiledProgramArtifactJson::try_from_bytes(json.as_bytes())?;
        assert_eq!(
            parse_program_artifact(artifact).err(),
            Some(OVERSIZED_ARTIFACT)
        );
    }
    Ok(())
}

#[test]
fn oversized_expansion_reads_only_through_the_first_excess_byte() {
    const LIMIT: u64 = 16;
    let bytes = [1_u8; 64];
    let mut source = io::Cursor::new(bytes);
    assert_eq!(
        check_expansion(&mut source, LIMIT, |_| Ok(())),
        Err(OVERSIZED_ARTIFACT)
    );
    assert_eq!(source.position(), 17);
}

#[test]
fn exact_gzip_limit_still_validates_the_trailer() -> Result<(), WitnessError> {
    let mut bytecode = gzip(&scalar_bytecode())?;
    let debug = deflate(b"0")?;
    bytecode.pop().ok_or(INVALID_ARTIFACT)?;
    let json = compressed_fields(&bytecode, &debug);
    assert_eq!(preflight_expansion(&json, 2, 1), Err(INVALID_ARTIFACT));
    Ok(())
}

#[test]
fn malformed_and_empty_compressed_fields_return_the_artifact_error() -> Result<(), WitnessError> {
    let good_gzip = gzip(&scalar_bytecode())?;
    let good_deflate = deflate(b"0")?;
    let empty_gzip = gzip(b"")?;
    let empty_deflate = deflate(b"")?;
    let invalid = [
        compressed_fields(&empty_gzip, &good_deflate),
        compressed_fields(&good_gzip, &empty_deflate),
        json!({ "bytecode": "!", "debug_symbols": STANDARD.encode(good_deflate) }).to_string(),
        json!({ "bytecode": STANDARD.encode(good_gzip), "debug_symbols": "!" }).to_string(),
    ];
    for json in invalid {
        assert_eq!(preflight_expansion(&json, 2, 1), Err(INVALID_ARTIFACT));
    }
    Ok(())
}

#[test]
fn duplicate_compressed_fields_fail_admission() -> Result<(), WitnessError> {
    let bytecode = STANDARD.encode(gzip(&scalar_bytecode())?);
    let debug = STANDARD.encode(deflate(b"0")?);
    let values = [
        format!(r#"{{"bytecode":"{bytecode}","bytecode":"{bytecode}","debug_symbols":"{debug}"}}"#),
        format!(
            r#"{{"bytecode":"{bytecode}","debug_symbols":"{debug}","debug_symbols":"{debug}"}}"#
        ),
    ];
    for json in values {
        assert_eq!(preflight_expansion(&json, 2, 1), Err(INVALID_ARTIFACT));
    }
    Ok(())
}

#[test]
fn bounded_parser_preserves_escaped_payloads_and_legacy_schema_version() -> Result<(), WitnessError>
{
    let mut value = sample_artifact()?;
    let object = value.as_object_mut().ok_or(INVALID_ARTIFACT)?;
    object.remove("artifact_version");
    let debug = object
        .get("debug_symbols")
        .and_then(Value::as_str)
        .ok_or(INVALID_ARTIFACT)?;
    let first = debug.chars().next().ok_or(INVALID_ARTIFACT)?;
    let escaped = serde_json::to_string(&value)
        .map_err(|_| INVALID_ARTIFACT)?
        .replace(
            &format!("\"debug_symbols\":\"{first}"),
            &format!("\"debug_symbols\":\"\\u{:04x}", u32::from(first)),
        );
    let artifact = CompiledProgramArtifactJson::try_from_bytes(escaped.as_bytes())?;
    let parsed = parse_program_artifact(artifact)?;
    assert_eq!(parsed.artifact_version, ARTIFACT_VERSION);
    assert_eq!(parsed.noir_version, "1.0.0");
    Ok(())
}

#[test]
fn bounded_payloads_still_require_a_supported_noir_schema() -> Result<(), WitnessError> {
    let mut value = sample_artifact()?;
    let version = ARTIFACT_VERSION.checked_add(1).ok_or(INVALID_ARTIFACT)?;
    value["artifact_version"] = version.into();
    let source = serde_json::to_vec(&value).map_err(|_| INVALID_ARTIFACT)?;
    let artifact = CompiledProgramArtifactJson::try_from_bytes(&source)?;
    assert_eq!(
        parse_program_artifact(artifact).err(),
        Some(INVALID_ARTIFACT)
    );
    Ok(())
}

#[test]
fn structural_preflight_accepts_all_pinned_program_encodings() -> Result<(), WitnessError> {
    let program = Program::<FieldElement> {
        functions: vec![Circuit {
            function_name: "scope_check".to_owned(),
            opcodes: vec![Opcode::AssertZero(Expression::default())],
            private_parameters: BTreeSet::from([Witness::new(0)]),
            ..Circuit::default()
        }],
        ..Program::default()
    };
    for format in [
        SerializationFormat::Msgpack,
        SerializationFormat::MsgpackCompact,
        SerializationFormat::MsgpackTagged,
    ] {
        let mut value = sample_artifact()?;
        value["bytecode"] = STANDARD
            .encode(Program::serialize_program_with_format(&program, format))
            .into();
        let source = serde_json::to_vec(&value).map_err(|_| INVALID_ARTIFACT)?;
        let artifact = CompiledProgramArtifactJson::try_from_bytes(&source)?;
        assert_eq!(parse_program_artifact(artifact)?.bytecode, program);
    }
    Ok(())
}

#[test]
fn production_parser_applies_shape_limits_to_all_three_sources() -> Result<(), WitnessError> {
    let overflowing_depth = super::shape::MAX_COLLECTION_DEPTH
        .checked_add(1)
        .ok_or(INVALID_ARTIFACT)?;
    let depth = usize::try_from(overflowing_depth).map_err(|_| INVALID_ARTIFACT)?;
    let nested_json = "[".repeat(depth) + &"]".repeat(depth);

    let mut bytecode = vec![u8::from(SerializationFormat::MsgpackTagged)];
    let chunk_count = u32::from(u16::MAX);
    bytecode.push(Marker::Map32.to_u8());
    bytecode.extend_from_slice(&chunk_count.to_be_bytes());
    let oversized_bytecode = compressed_fields(&gzip(&bytecode)?, &deflate(b"0")?);
    let oversized_debug = compressed_fields(
        &gzip(&scalar_bytecode())?,
        &deflate(nested_json.as_bytes())?,
    );
    for source in [nested_json, oversized_bytecode, oversized_debug] {
        let artifact = CompiledProgramArtifactJson::try_from_bytes(source.as_bytes())?;
        assert_eq!(
            parse_program_artifact(artifact).err(),
            Some(OVERSIZED_ARTIFACT)
        );
    }
    Ok(())
}

fn scalar_bytecode() -> [u8; 2] {
    [
        u8::from(SerializationFormat::MsgpackCompact),
        Marker::Null.to_u8(),
    ]
}

fn sample_artifact() -> Result<Value, WitnessError> {
    serde_json::to_value(ProgramArtifact {
        artifact_version: ARTIFACT_VERSION,
        noir_version: "1.0.0".to_owned(),
        hash: 0,
        abi: Abi::default(),
        bytecode: Program::default(),
        debug_symbols: ProgramDebugInfo::default(),
        file_map: Default::default(),
    })
    .map_err(|_| INVALID_ARTIFACT)
}

fn compressed_fields(bytecode: &[u8], debug: &[u8]) -> String {
    json!({ "bytecode": STANDARD.encode(bytecode), "debug_symbols": STANDARD.encode(debug) })
        .to_string()
}

fn gzip(bytes: &[u8]) -> Result<Vec<u8>, WitnessError> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(bytes).map_err(|_| INVALID_ARTIFACT)?;
    encoder.finish().map_err(|_| INVALID_ARTIFACT)
}

fn deflate(bytes: &[u8]) -> Result<Vec<u8>, WitnessError> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(bytes).map_err(|_| INVALID_ARTIFACT)?;
    encoder.finish().map_err(|_| INVALID_ARTIFACT)
}
