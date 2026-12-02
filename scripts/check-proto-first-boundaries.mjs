#!/usr/bin/env node
// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { existsSync, readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { platformContractFailures } from "./platform-contract-policy.mjs";
import { ZK_SCALAR_FIELD_CLASSIFICATIONS } from "./proto-hardening/zk-scalar-policy.mjs";
import {
  isSdkRuntimeSource, unreviewedRustJsonBoundary, unreviewedSdkJsonBoundary,
} from "./json-boundary-policy.mjs";

const repoRoot = resolve(fileURLToPath(new URL("..", import.meta.url)));
const failures = [];


function read(path) {
  return readFileSync(resolve(repoRoot, path), "utf8");
}

function requireText(path, needle) {
  if (!read(path).includes(needle)) {
    failures.push(`${path}: missing required proto-first marker ${JSON.stringify(needle)}`);
  }
}

function rejectText(path, needle) {
  if (read(path).includes(needle)) {
    failures.push(`${path}: forbidden proto-first boundary text ${JSON.stringify(needle)}`);
  }
}

function cargoDependencies(path) {
  const manifest = read(path);
  const start = manifest.indexOf("[dependencies]\n");
  if (start === -1) {
    failures.push(`${path}: missing production dependency section`);
    return "";
  }
  const body = manifest.slice(start + "[dependencies]\n".length);
  const nextSection = body.search(/^\[/mu);
  return nextSection === -1 ? body : body.slice(0, nextSection);
}

function requireExactDirectoryFiles(directory, expectedFiles) {
  const absolute = resolve(repoRoot, directory);
  const entries = readdirSync(absolute, { withFileTypes: true });
  const actualFiles = entries
    .filter((entry) => entry.isFile())
    .map((entry) => entry.name)
    .sort();
  const unexpectedEntry = entries.some((entry) => !entry.isFile());
  const expected = [...expectedFiles].sort();
  if (
    unexpectedEntry ||
    actualFiles.length !== expected.length ||
    expected.some((file, index) => actualFiles[index] !== file)
  ) {
    failures.push(`${directory}: directory inventory differs from the reviewed contract`);
  }
}

function requireExactDirectoryEntries(directory, expectedEntries) {
  const absolute = resolve(repoRoot, directory);
  const actual = readdirSync(absolute)
    .filter((entry) => entry !== ".DS_Store")
    .sort();
  const expected = [...expectedEntries].sort();
  if (
    actual.length !== expected.length ||
    expected.some((entry, index) => actual[index] !== entry)
  ) {
    failures.push(`${directory}: directory layout differs from the reviewed architecture`);
  }
}

function sourceFiles(directory, suffixes) {
  const absolute = resolve(repoRoot, directory);
  const files = [];
  for (const entry of readdirSync(absolute, { withFileTypes: true })) {
    // Inspect owned source, without following links into local build caches or
    // third-party checkouts that have their own serialization contracts.
    if (entry.name.startsWith(".") || ["build", "target", "node_modules"].includes(entry.name)) continue;
    if (entry.isDirectory()) {
      files.push(...sourceFiles(`${directory}/${entry.name}`, suffixes));
    } else if (entry.isFile() && suffixes.some((suffix) => entry.name.endsWith(suffix))) {
      files.push(`${directory}/${entry.name}`);
    }
  }
  return files;
}

function rejectDirectJsonCalls(paths) {
  for (const path of paths) {
    if (unreviewedRustJsonBoundary(path, read(path))) {
      failures.push(`${path}: application JSON must use the generated protobuf boundary`);
    }
  }
}

for (const path of ["Cargo.toml", "crates/proto/Cargo.toml", "crates/proto-codec/Cargo.toml"]) {
  rejectText(path, "connectrpc");
}
// Persisted release records have the same schema ownership as runtime DTOs.
// Keep orchestration delegated to the generated, validated Rust boundary.
requireText("buf.release.gen.yaml", "local: protoc-gen-reallyme-buffa");
requireText("scripts/generate-zk-platform-protos.sh", "--template buf.release.gen.yaml");
requireText("scripts/check-generated-protos.sh", "crates/release-process/src/release_evidence/generated");
requireText("crates/release-process/src/release_evidence.rs", "generated/reallyme.zk.release.v1.mod.rs");
requireText("crates/proto/proto/reallyme/zk/release/v1/qualification.proto", "message SealedReleaseQualificationReport");
requireText("crates/proto/proto/reallyme/zk/release/v1/native_build.proto", "message NativeBuildReceipt");
requireText("buf.fixture.gen.yaml", "local: protoc-gen-reallyme-buffa");
requireText("buf.fixture.gen.yaml", "remote: buf.build/apple/swift:v1.41.0");
requireText("buf.fixture.gen.yaml", "remote: buf.build/protocolbuffers/java:v36.2");
requireText("crates/proto/proto/reallyme/zk/fixture/v1/inventory.proto", "message FixtureInventory");
requireText("scripts/generate-zk-platform-protos.sh", "--template buf.fixture.gen.yaml");
for (const name of ["qualification", "native_build"]) {
  requireText("scripts/generate-zk-platform-protos.sh", `--path crates/proto/proto/reallyme/zk/release/v1/${name}.proto`);
}
requireText("crates/proto/proto/reallyme/zk/release/v1/evidence.proto", "message CratePreflightAttestation");
requireText("crates/proto/proto/reallyme/zk/release/v1/evidence.proto", "message CratePublicationLedger");
requireText("crates/proto/proto/reallyme/zk/release/v1/evidence.proto", "message ProviderManifest");
requireText("scripts/check-provider-manifest.mjs", "inspectProviderManifest(manifestPath)");
requireText("crates/release-process/src/release_evidence/provider_manifest.rs", "pb::ProviderManifest");
for (const legacy of ["JSON.parse", "requireExactKeys", "requireLane"]) {
  rejectText("scripts/check-provider-manifest.mjs", legacy);
}
for (const [path, operation] of [
  ["scripts/write_release_attestation.mjs", "createPreflightAttestation"],
  ["scripts/publish-crates-in-order.mjs", "updatePublicationLedger"],
  ["scripts/verify_release_attestation.mjs", "validatePreflightAttestation"],
  ["scripts/verify_crate_publication.mjs", "validatePublicationLedger"],
]) {
  requireText(path, 'from "./release-evidence.mjs"');
  requireText(path, operation);
  for (const legacy of ["crates_preflight.v4", "crates-publication-ledger.v1", "ATTESTATION_KEYS", "LEDGER_KEYS", "CRATE_KEYS"]) {
    rejectText(path, legacy);
  }
}
requireExactDirectoryEntries("crates", [
  "api",
  "artifact-package",
  "artifacts",
  "backend-bb",
  "cli",
  "demo-fixture-generator",
  "noir-witness-core",
  "platform-ffi",
  "proto",
  "proto-codec",
  "release-assembly",
  "release-process",
  "root-status-authority",
]);
requireExactDirectoryEntries("crates/proto", [
  "Cargo.toml",
  "LICENSE-APACHE",
  "LICENSE-MIT",
  "README.md",
  "baselines",
  "proto",
  "src",
  "tests",
]);

for (const dependency of [
  "reallyme-zk-api",
  "reallyme-zk-artifacts",
  "reallyme-zk-backend-bb",
  "reallyme-zk-proto-codec",
]) {
  rejectText("crates/proto/Cargo.toml", dependency);
}
for (const dependency of [
  "buffa",
  "serde_json",
  "reallyme-zk-artifacts",
  "reallyme-zk-backend-bb",
  "reallyme-zk-proto",
  "reallyme-zk-proto-codec",
]) {
  rejectText("crates/api/Cargo.toml", dependency);
}
requireText("crates/proto-codec/Cargo.toml", "reallyme-zk-api =");
requireText("crates/proto-codec/Cargo.toml", "reallyme-zk-artifacts =");
requireText("crates/proto-codec/Cargo.toml", "reallyme-zk-proto =");
rejectText("crates/proto-codec/Cargo.toml", "reallyme-zk-backend-bb");
requireText("crates/backend-bb/Cargo.toml", "reallyme-zk-api =");
requireText("crates/backend-bb/Cargo.toml", "reallyme-zk-artifacts =");
for (const dependency of ["reallyme-zk-proto", "reallyme-zk-proto-codec"]) {
  if (cargoDependencies("crates/backend-bb/Cargo.toml").includes(dependency)) {
    failures.push(`crates/backend-bb/Cargo.toml: production backend dependency on ${dependency}`);
  }
}
requireText("crates/platform-ffi/Cargo.toml", "reallyme-zk-backend-bb =");
requireText("crates/platform-ffi/Cargo.toml", "reallyme-zk-proto-codec =");
requireText("crates/platform-ffi/src/lib.rs", "typed platform ABI adapter");
rejectText("buf.gen.yaml", "protoc-gen-connect");
requireText("buf.gen.yaml", "borrowed_views_only_in=.");
{
  const expected = [...new Set(ZK_SCALAR_FIELD_CLASSIFICATIONS
    .filter((field) => field.sensitivity === "sensitive")
    .map((field) => field.message))].sort();
  const actual = [...read("buf.gen.yaml").matchAll(/^      - deny_view_json=[.]reallyme[.]zk[.]v1[.](\w+)$/gmu)]
    .map((match) => match[1]).sort();
  if (actual.length !== expected.length || expected.some((name, index) => name !== actual[index])) {
    failures.push("buf.gen.yaml: native view JSON selectors must cover every sensitive message root");
  }
}
{
  const allowedSwiftGeneratedTarget =
    "packages/swift/Sources/Generated/ReallyMeZkProtoGenerated";
  const bufGenWithoutAllowedSwiftTarget = read("buf.gen.yaml").replaceAll(
    allowedSwiftGeneratedTarget,
    "",
  );
  if (bufGenWithoutAllowedSwiftTarget.includes("packages/")) {
    failures.push("buf.gen.yaml: forbidden package generator target outside reviewed Swift proto output");
  }
}
requireText("buf.gen.yaml", "buf.build/apple/swift:v1.41.0");
requireText("buf.gen.yaml", "buf.build/protocolbuffers/java:v36.2");
requireText("buf.gen.yaml", "buf.build/protocolbuffers/kotlin:v36.2");
requireText("buf.gen.yaml", "packages/swift/Sources/Generated/ReallyMeZkProtoGenerated");
requireText("buf.gen.yaml", "gen/java/zk");
requireText("buf.gen.yaml", "gen/kotlin/zk");
rejectText(
  "crates/proto/proto/reallyme/zk/v1/manifest.proto",
  "service ZkProviderService",
);
requireText(
  "crates/proto/proto/reallyme/zk/v1/manifest.proto",
  "enum ZkWitnessEncoding",
);
requireText(
  "crates/proto/proto/reallyme/zk/v1/manifest.proto",
  "ZkWitnessEncoding encoding = 3;",
);
requireText(
  "crates/proto/proto/reallyme/zk/v1/zk_service.proto",
  "service ZkProviderService",
);
requireText(
  "crates/proto/proto/reallyme/zk/v1/zk_service.proto",
  "rpc ZkProviderOperation(ZkProviderOperationRequest) returns (ZkProviderOperationResponse);",
);
requireExactDirectoryFiles("crates/proto/proto/reallyme/zk/v1", [
  "adapter.proto",
  "capabilities.proto",
  "manifest.proto",
  "zk_service.proto",
]);
requireText("scripts/harden-zk-generated.mjs", 'from "./proto-hardening/core.mjs"');
requireText("scripts/harden-zk-generated.mjs", "syncZkErrorReasonCodes({ manifestPath, outputPath: errorCodesPath, checkIdempotent });");
requireText("crates/api/src/error_reason.rs", 'include!("generated/error_reason_codes.rs");');
requireText("scripts/check-generated-protos.sh", '"crates/api/src/generated"');
requireText(".github/workflows/rust-ci.yml", "run: scripts/check-demo-flow-inputs.sh");
requireText("crates/artifacts/Cargo.toml", "crypto-sha2-256 = { workspace = true }");
rejectText("crates/artifacts/Cargo.toml", "sha2 =");
requireText(
  "crates/demo-fixture-generator/src/generate-demo-flow-inputs/fixture_io.rs",
  "let message = stage_witness_input(profile, stage, &fields)?;",
);
requireText(
  "scripts/harden-zk-generated.mjs",
  'binaryOnlyJsonMessages: ["ZkWitness"]',
);
requireText("scripts/proto-hardening/core.mjs", "export function hardenGeneratedProto");
requireText("scripts/proto-hardening/core.mjs", "parseProtoContracts");
requireText("scripts/proto-hardening/core.mjs", "messageReferences");
requireText("scripts/proto-hardening/core.mjs", "transitivelySensitiveMessages");
requireText("scripts/proto-hardening/core.mjs", "hardenSensitiveByteSerializers");
requireText("scripts/proto-hardening/core.mjs", "hardenUnknownFieldOwners");
requireText("scripts/proto-hardening/core.mjs", "ReallyMeZeroizingUnknownFields");
requireText("scripts/proto-hardening/core.mjs", "hardenBinaryOnlyJsonMessages");
requireText("scripts/proto-hardening/core.mjs", "__reallyme_reject_binary_only_bytes");
requireText("scripts/proto-hardening/core.mjs", "zeroizingSerializationHelper");
requireText("scripts/proto-hardening/core.mjs", "::reallyme_codec::base64::bytes_to_base64");
requireText("scripts/proto-hardening/core.mjs", "decoded.as_mut_slice().zeroize()");
requireText(
  "scripts/proto-hardening/zk-scalar-policy.mjs",
  "ZK_SCALAR_FIELD_CLASSIFICATIONS",
);
requireText(
  "crates/proto/src/generated/buffa/reallyme.zk.v1.manifest.rs",
  'serialize_with = "__reallyme_reject_binary_only_bytes"',
);
requireText(
  "crates/proto/src/generated/buffa/reallyme.zk.v1.manifest.rs",
  "binary-only protobuf transport",
);
requireText(
  "crates/proto/tests/generated_tests.rs",
  "fn witness_protojson_is_binary_only()",
);
requireText(
  "crates/proto/tests/generated_tests/sensitive_bindings.rs",
  "fn sensitive_borrowed_views_are_binary_only()",
);
requireText(
  "crates/proto/src/generated/buffa/reallyme.zk.v1.manifest.__view.rs",
  "::buffa::json_helpers::ViewJsonErrorReason::Denied",
);
for (const ownedView of [
  "DigestOwnedView",
  "ZkArtifactManifestOwnedView",
  "ZkPublicInputsOwnedView",
  "NamedPublicInputOwnedView",
  "ZkProofPackageOwnedView",
  "ZkClaimProofBundleStageProofPackageOwnedView",
  "ZkClaimProofBundleOwnedView",
  "ZkSessionBindingOwnedView",
  "ZkExpectedStageProofShapeOwnedView",
  "ZkExpectedClaimProofBundleProofShapeOwnedView",
  "ZkWitnessOwnedView",
  "ZkClaimProofBundleWitnessOwnedView",
  "ZkClaimProofBundleProveOperationOwnedView",
  "ZkClaimProofBundleVerifyOperationOwnedView",
  "ZkStageProveOperationOwnedView",
  "ZkStageVerifyOperationOwnedView",
  "ZkProviderOperationRequestOwnedView",
  "ZkProviderOperationResultOwnedView",
  "ZkProviderOperationResponseOwnedView",
  "ZkProvingVectorOwnedView",
  "ZkProvingVectorSetOwnedView",
  "ZkReleaseArtifactPinOwnedView",
  "ZkVerificationVectorOwnedView",
  "ZkVerificationVectorSetOwnedView",
  "ZkReleaseVerificationVectorPinOwnedView",
  "ZkReleaseIndexOwnedView",
]) {
  rejectText(
    "crates/proto/src/generated/buffa/reallyme.zk.v1.manifest.__view.rs",
    ownedView,
  );
  rejectText("crates/proto/src/generated/buffa/reallyme.zk.v1.mod.rs", ownedView);
}
rejectText(
  "crates/proto/src/generated/buffa/reallyme.zk.v1.manifest.__view.rs",
  "OwnedView",
);
rejectText("crates/proto/src/generated/buffa/reallyme.zk.v1.mod.rs", "OwnedView");

for (const sdkOwnedPath of [
  "crates/wasm",
  "crates/proto/src/generated/connect",
]) {
  if (existsSync(resolve(repoRoot, sdkOwnedPath))) {
    failures.push(`${sdkOwnedPath}: platform or Connect output must remain outside ZK`);
  }
}
if (existsSync(resolve(repoRoot, "packages"))) {
  requireExactDirectoryEntries("packages", ["bbjs-provider", "kotlin", "swift"]);
  requireText(
    "PACKAGING.md",
    "ReallyMe ZK provides Rust protocol contracts, native Swift and Kotlin provider",
  );
  requireText("PACKAGING.md", "`packages/bbjs-provider`");
  requireText("docs/platform-binding-contract.md", "`packages/swift`");
  requireText("docs/platform-binding-contract.md", "`packages/kotlin`");
  requireText("docs/platform-binding-contract.md", "`packages/bbjs-provider`");
}

for (const crate of readdirSync(resolve(repoRoot, "crates"))) {
  const directory = `crates/${crate}/src`;
  if (existsSync(resolve(repoRoot, directory))) {
    rejectDirectJsonCalls(sourceFiles(directory, [".rs"]));
  }
}
const sdkSourceRoots = [
  "packages/swift/Sources", "packages/swift/Examples", "packages/kotlin/src/main",
  "packages/bbjs-provider/src", "packages/ts/src",
  ...readdirSync(resolve(repoRoot, "packages/kotlin"), { withFileTypes: true })
    .filter((entry) => entry.isDirectory() && !entry.name.startsWith("."))
    .map((entry) => `packages/kotlin/${entry.name}/src/main`),
];
for (const directory of sdkSourceRoots) {
  if (!existsSync(resolve(repoRoot, directory))) continue;
  for (const path of sourceFiles(directory, [".swift", ".kt", ".mjs", ".js", ".ts"])) {
    if (isSdkRuntimeSource(path) && unreviewedSdkJsonBoundary(path, read(path))) {
      failures.push(`${path}: SDK adapters must use the shared protobuf/FFI contract`);
    }
  }
}
requireText(
  "crates/backend-bb/src/bbapi_abi/compiled_program_json.rs",
  "let container: CompiledProgramContainer<'_> = serde_json::from_slice(program_json)",
);
requireText(
  "crates/backend-bb/src/bbapi_abi/compiled_program_json.rs",
  "provider operation boundary",
);
rejectText("crates/backend-bb/src/bbapi_abi/command.rs", "serde_json::from_");
rejectText("crates/backend-bb/src/bbapi_abi/command.rs", "serde_json::to_");
rejectText("crates/backend-bb/src/bbapi_abi/command.rs", "serde_json::json!");

requireText("crates/proto-codec/src/protojson.rs", "MAX_ZK_PROTO_JSON_BYTES");
requireText("crates/proto-codec/src/protojson.rs", "BoundedJsonWriter");
requireText("crates/proto-codec/src/protojson.rs", "Zeroizing<String>");
requireText("crates/proto-codec/src/protojson.rs", "ZkProtoJson");
requireText("crates/proto-codec/src/operation.rs", "zk_proto_from_json");
requireText("crates/proto-codec/src/operation.rs", "encode_canonical_operation");
requireText("crates/proto-codec/src/operation.rs", "Zeroizing<Vec<u8>>");
requireText(
  "crates/proto-codec/src/operation.rs",
  "ZK_WITNESS_ENCODING_NOIR_WITNESS_STACK_V1",
);
requireText(
  "crates/proto-codec/tests/operation_tests/validation_failure_tests.rs",
  "fn unspecified_witness_encoding_fails_closed()",
);
requireText(
  "crates/proto-codec/tests/operation_tests/validation_failure_tests.rs",
  "fn unknown_witness_encoding_fails_closed()",
);
requireText("crates/api/src/proof.rs", "pub enum ZkWitnessEncoding");
requireText(
  "crates/api/src/proof.rs",
  "try_from_noir_witness_stack_v1_zeroizing",
);
requireText("crates/proto-codec/src/result.rs", "encode_canonical_response");
requireText("crates/proto-codec/src/result.rs", "Zeroizing<Vec<u8>>");
rejectText("crates/proto-codec/src/operation.rs", "request.encode_to_vec()");
rejectText("crates/proto-codec/src/result.rs", "response.encode_to_vec()");
requireText(
  "crates/proto-codec/src/vector.rs",
  "let mutated = Zeroizing::new(request.encode_to_vec())",
);
requireText(
  "crates/proto-codec/src/verification_vector.rs",
  "let mutated = Zeroizing::new(request.encode_to_vec())",
);
rejectText("crates/proto-codec/src/vector.rs", "let mut canonical = vector_set.encode_to_vec()");
rejectText(
  "crates/proto-codec/src/verification_vector.rs",
  "let mut canonical = vector_set.encode_to_vec()",
);
requireText(
  "crates/proto-codec/src/vector/decoding.rs",
  "canonical::decode_generated::<pb::ZkProvingVectorSet>",
);
requireText(
  "crates/proto-codec/src/verification_vector/decoding.rs",
  "canonical::decode_generated::<pb::ZkVerificationVectorSet>",
);
requireText("crates/proto-codec/src/protojson.rs", "enforce_operation_request_json_policy");
requireText("crates/proto-codec/src/protojson.rs", "SecretOperationUnsupported");
requireText("crates/proto-codec/src/protojson.rs", "advance_json_cursor");
rejectText("crates/proto-codec/src/protojson.rs", "pb::ZkProvingVectorSet");
rejectText("crates/proto-codec/src/protojson.rs", "saturating_add");
requireText(
  "crates/proto-codec/tests/protojson_fixtures.rs",
  "generic_protojson_cannot_bypass_binary_only_proving_policy",
);
requireText(
  "crates/proto/src/generated/buffa/reallyme.zk.v1.manifest.rs",
  "fn __reallyme_serialize_zeroizing_bytes",
);
requireText(
  "crates/proto/tests/generated_tests/sensitive_bindings.rs",
  "sensitive_protojson_bytes_use_zeroizing_base64_staging",
);
requireText(
  "crates/proto/tests/generated_tests/sensitive_bindings.rs",
  "sensitive_generated_fields_are_redacted_and_zeroized_on_drop",
);
requireText(
  "crates/proto/tests/generated_tests/sensitive_bindings.rs",
  "sensitive_protojson_bytes_reject_malformed_base64",
);
requireText(
  "crates/proto/tests/generated_tests/sensitive_bindings.rs",
  "sensitive_protojson_bytes_preserve_protojson_base64_compatibility",
);
requireText("fuzz/fuzz_targets/protojson_contracts.rs", "ZkProviderOperationRequest");
requireText("fuzz/fuzz_targets/protojson_contracts.rs", "zk_proto_to_json");
requireExactDirectoryFiles("fuzz/corpus/protojson_contracts", [
  "malicious-secret-operation",
  "valid-artifact-request",
  "valid-backend-response",
]);
requireText("fuzz/.gitignore", "!corpus/protojson_contracts/malicious-secret-operation");
requireText(
  "crates/release-process/src/artifact_compatibility.rs",
  "struct CompiledProgramArtifact",
);
requireText(
  "crates/release-process/src/artifact_compatibility.rs",
  "MAX_COMPILED_PROGRAM_ARTIFACT_BYTES",
);
requireText(
  "crates/release-process/src/artifact_compatibility.rs",
  "PINNED_NOIRC_VERSION_PREFIX",
);
requireText(
  "crates/release-process/src/process/tests.rs",
  "compiled_artifact_boundary_rejects_duplicate_and_recursive_fields",
);
requireText(
  "crates/release-process/src/process/tests.rs",
  "compiled_artifact_boundary_rejects_empty_and_oversized_inputs",
);

const protoJsonFixtures = [
  "artifact-operation.json",
  "backend-unavailable-response.json",
  "malicious-duplicate-field.json",
  "malicious-unknown-enum.json",
];
for (const fixture of protoJsonFixtures) {
  const path = `crates/proto/tests/fixtures/protojson/${fixture}`;
  if (!existsSync(resolve(repoRoot, path))) {
    failures.push(`${path}: required generated ProtoJSON fixture is missing`);
  }
}
requireExactDirectoryFiles("crates/proto/tests/fixtures/protojson", protoJsonFixtures);

const protobufFixtures = [
  "artifact-operation.pb.hex",
  "backend-unavailable-response.pb.hex",
];
for (const fixture of protobufFixtures) {
  const path = `crates/proto/tests/fixtures/protobuf/${fixture}`;
  if (!existsSync(resolve(repoRoot, path))) {
    failures.push(`${path}: required protobuf wire fixture is missing`);
  }
}
requireExactDirectoryFiles("crates/proto/tests/fixtures/protobuf", protobufFixtures);
requireText(
  "crates/proto-codec/tests/protojson_fixtures.rs",
  "protobuf_wire_fixtures_match_protojson_contracts",
);
rejectText("docs/platform-binding-contract.md", "identity-sdk");
requireText("docs/platform-binding-contract.md", "canonical `reallyme.zk.v1` messages");
requireText("docs/platform-binding-contract.md", "They must not duplicate");
requireText("docs/platform-binding-contract.md", "tests/fixtures/protobuf");
requireText("docs/platform-binding-contract.md", "tests/fixtures/protojson");

failures.push(...platformContractFailures(new Map([
  ...sourceFiles("packages/swift/Sources", [".swift"]),
  ...sourceFiles("packages/kotlin/src/main", [".kt"]),
  ...sourceFiles("packages/kotlin/native", [".cc", ".h"]),
  ...sourceFiles("packages/bbjs-provider/src", [".mjs"]),
  ...sourceFiles("scripts", [".py"]),
  "crates/proto/proto/reallyme/zk/v1/manifest.proto",
  "crates/proto/proto/reallyme/zk/v1/adapter.proto",
  "crates/proto/proto/reallyme/zk/toolchain/v1/catalog.proto",
  "crates/proto-codec/src/platform_abi.rs",
  "crates/proto-codec/src/exchange/admission.rs",
  "crates/backend-bb/build_support/catalog.rs", "crates/backend-bb/build.rs",
].map((path) => [path, read(path)]))));

if (failures.length !== 0) {
  console.error("proto-first boundary checks failed:");
  for (const failure of failures) {
    console.error(`- ${failure}`);
  }
  process.exit(1);
}

console.log("proto-first boundary checks passed");
