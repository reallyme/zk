// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// This policy concerns application serialization. Generated ProtoJSON, Noir's
// compiler artifact format, and build-tool configuration have different owners.
const REVIEWED_JSON_ADAPTERS = new Set([
  "crates/backend-bb/src/bbapi_abi/compiled_program_json.rs",
  "crates/demo-fixture-generator/src/generate-demo-flow-inputs/fields.rs",
  "crates/noir-witness-core/src/execution/artifact.rs",
  "crates/noir-witness-core/src/execution/artifact/json.rs",
  "crates/noir-witness-core/src/witness_serialization.rs",
  "crates/proto-codec/src/protojson.rs",
  "crates/proto-codec/src/protojson/budget.rs",
  "crates/release-process/src/artifact_compatibility.rs",
  "crates/release-process/src/release_evidence/codec.rs",
]);

const RUST_JSON_USE = /\bserde_json\b|\bjson\s*!\s*\(/u;
const RUST_SERDE_USE = /\bserde\b|\b(?:Serialize|Deserialize)\b/u;
// This adapter reads three public fields from a Noir-owned TOML fixture.
// Its Serde projection does not authorize an application JSON implementation.
const NOIR_FIXTURE_SERDE_ADAPTERS = new Set([
  "crates/release-assembly/src/acir_evidence/linked.rs",
]);

export function isRuntimeRustSource(path) {
  return /^crates\/[^/]+\/src\/.+\.rs$/u.test(path)
    && !path.startsWith("crates/proto/src/")
    && !path.startsWith("crates/release-process/src/release_evidence/generated/")
    && !/(?:^|\/)tests(?:\/|\.rs$)|(?:_tests|_test|_proofs)\.rs$/u.test(path);
}

export function unreviewedRustJsonBoundary(path, source) {
  if (!isRuntimeRustSource(path) || REVIEWED_JSON_ADAPTERS.has(path)) return false;
  // Inspect the entire file: a cfg(test) module must not hide production
  // functions that appear later. Test-only modules live in excluded test paths.
  const code = source.split("\n").filter((line) => !/^\s*\/\//u.test(line)).join("\n");
  return RUST_JSON_USE.test(code)
    || (RUST_SERDE_USE.test(code) && !NOIR_FIXTURE_SERDE_ADAPTERS.has(path));
}

export function isSdkRuntimeSource(path) {
  return (path.startsWith("packages/swift/Sources/")
    && !path.startsWith("packages/swift/Sources/Generated/"))
    || (path.startsWith("packages/swift/Examples/") && path.endsWith(".swift"))
    || /^packages\/kotlin\/(?:[^/]+\/)?src\/main\//u.test(path)
    || path.startsWith("packages/bbjs-provider/src/")
    || path.startsWith("packages/ts/src/");
}

export function unreviewedSdkJsonBoundary(path, source) {
  if (!isSdkRuntimeSource(path)) return false;
  const code = source.split("\n").filter((line) => !/^\s*\/\//u.test(line)).join("\n");
  return /\bJSON\s*\.\s*(?:parse|stringify)\s*\(|\b(?:JSONEncoder|JSONDecoder|JSONSerialization|JSONObject|JsonObject|Codable|Decodable|Encodable)\b|kotlinx\.serialization/u.test(code);
}
