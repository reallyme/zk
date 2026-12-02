// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";

import {
  isRuntimeRustSource, unreviewedRustJsonBoundary, unreviewedSdkJsonBoundary,
} from "./json-boundary-policy.mjs";

test("JSON checks cover every runtime crate including future source roots", () => {
  for (const crate of ["api", "artifacts", "platform-ffi", "root-status-authority", "new-crate"]) {
    const path = `crates/${crate}/src/nested/boundary.rs`;
    assert.equal(isRuntimeRustSource(path), true);
    assert.equal(unreviewedRustJsonBoundary(path, "use serde_json as wire;"), true);
  }
});

test("qualified, imported, and aliased JSON helpers cannot add another contract", () => {
  for (const source of [
    "serde_json::from_slice(bytes)", "use serde_json::{from_str, Value};",
    "use serde_json as wire;", "use serde_json::json;", "json!({})",
    "#[cfg(test)] mod tests;\nfn boundary() { serde_json::to_vec(&value) }",
  ]) {
    assert.equal(unreviewedRustJsonBoundary("crates/api/src/boundary.rs", source), true, source);
  }
});

test("Serde owners cannot introduce another contract through an indirect encoder", () => {
  for (const source of [
    "#[derive(serde::Serialize)] struct Record { sequence: u64 }",
    "use serde::{Deserialize as Decode}; #[derive(Decode)] struct Record {}",
    "#[derive(Serialize, Deserialize)] struct Record { sequence: u64 }",
    "impl serde::Serialize for Record {}",
  ]) {
    assert.equal(unreviewedRustJsonBoundary("crates/artifacts/src/record.rs", source), true, source);
  }
});

test("the Noir fixture adapter permits only its external-format Serde projection", () => {
  const path = "crates/release-assembly/src/acir_evidence/linked.rs";
  assert.equal(unreviewedRustJsonBoundary(path, "#[derive(serde::Deserialize)] struct Binding {}"), false);
  assert.equal(unreviewedRustJsonBoundary(path, "serde_json::to_vec(&record)"), true);
  assert.equal(unreviewedRustJsonBoundary(path, "json!({})"), true);
});

test("generated and witness formats retain their authoritative serialization", () => {
  for (const path of [
    "crates/proto/src/generated/buffa/message.rs",
    "crates/release-process/src/release_evidence/generated/reallyme.zk.release.v1.evidence.rs",
    "crates/noir-witness-core/src/execution/artifact.rs",
    "crates/demo-fixture-generator/src/generate-demo-flow-inputs/fields.rs",
    "crates/backend-bb/src/bbapi_abi/compiled_program_json.rs",
    "crates/proto-codec/src/protojson.rs",
    "crates/proto-codec/src/protojson/budget.rs",
    "crates/release-process/src/artifact_compatibility.rs",
    "crates/release-process/src/release_evidence/codec.rs",
  ]) {
    assert.equal(unreviewedRustJsonBoundary(path, "serde_json::from_slice(bytes)"), false, path);
  }
});

test("Noir format adapters do not exempt the rest of the witness crate", () => {
  for (const path of [
    "crates/noir-witness-core/src/owned_record.rs",
    "crates/noir-witness-core/src/domain/persisted_inputs.rs",
    "crates/noir-witness-core/src/execution/new_boundary.rs",
  ]) {
    assert.equal(unreviewedRustJsonBoundary(path, "#[derive(serde::Serialize)] struct Record {}"), true);
    assert.equal(unreviewedRustJsonBoundary(path, "serde_json::to_vec(&record)"), true);
  }
});

test("ordinary runtime code and test fixtures are not JSON boundaries", () => {
  const path = "crates/api/src/boundary.rs";
  assert.equal(unreviewedRustJsonBoundary(path, "// serde_json::to_vec is forbidden\nfn run() {}"), false);
  assert.equal(unreviewedRustJsonBoundary(path, "fn run() { generated.encode_to_vec() }"), false);
  assert.equal(unreviewedRustJsonBoundary(path, "fn run() { toml::from_str(source); key.from_slice(bytes); }"), false);
  for (const fixture of [
    "crates/api/src/tests.rs", "crates/api/src/identity_tests.rs",
    "crates/api/src/tests/proofs.rs", "crates/api/tests/json_contract.rs",
  ]) {
    assert.equal(isRuntimeRustSource(fixture), false, fixture);
  }
});

test("SDK adapters cannot introduce another JSON DTO or protocol parser", () => {
  for (const [path, source] of [
    ["packages/swift/Sources/Provider/Dto.swift", "struct Dto: Codable {}"],
    ["packages/swift/Sources/Provider/Provider.swift", "let decoder = JSONDecoder()"],
    ["packages/swift/Examples/Demo/Request.swift", "struct Request: Codable {}"],
    ["packages/kotlin/src/main/kotlin/Provider.kt", "import org.json.JSONObject"],
    ["packages/kotlin/proto-codec/src/main/kotlin/Codec.kt", "import kotlinx.serialization.json.Json"],
    ["packages/bbjs-provider/src/index.mjs", "const input = JSON.parse(bytes)"],
    ["packages/ts/src/request.ts", "const input = JSON.parse(bytes)"],
  ]) {
    assert.equal(unreviewedSdkJsonBoundary(path, source), true, path);
  }
  for (const path of [
    "packages/swift/Sources/Generated/ReallyMeZkProtoGenerated/Manifest.swift",
    "packages/swift/Tests/ProviderTests.swift",
    "packages/kotlin/src/test/kotlin/ProviderTest.kt",
    "packages/bbjs-provider/test/provider.test.mjs",
  ]) {
    assert.equal(unreviewedSdkJsonBoundary(path, "JSON.parse(bytes); JSONDecoder()"), false, path);
  }
});
