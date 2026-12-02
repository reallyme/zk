// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import test from "node:test";
import { platformContractFailures } from "./platform-contract-policy.mjs";
const paths = [
  "crates/proto/proto/reallyme/zk/v1/manifest.proto",
  "crates/proto/proto/reallyme/zk/v1/adapter.proto",
  "crates/proto/proto/reallyme/zk/toolchain/v1/catalog.proto",
  "crates/backend-bb/build_support/catalog.rs", "crates/backend-bb/build.rs",
  "packages/bbjs-provider/src/index.mjs",
  "packages/swift/Sources/ReallyMeZK/ReallyMeZKNativeProvider.swift",
  "packages/swift/Sources/ReallyMeZKPlatformNative/ReallyMeZKPlatformNative.swift",
  "packages/kotlin/src/main/kotlin/me/really/zk/ReallyMeZkNativeTransport.kt",
  "packages/kotlin/src/main/kotlin/me/really/zk/ReallyMeZkNativeBridge.kt",
  "crates/proto-codec/src/platform_abi.rs",
  "crates/proto-codec/src/exchange.rs",
  "crates/proto-codec/src/exchange/admission.rs",
];
const sources = new Map(paths.map((path) => [path, readFileSync(new URL(`../${path}`, import.meta.url), "utf8")]));
test("all four shared boundaries have schema ownership", () => assert.deepEqual(platformContractFailures(sources), []));
for (const [name, path, addition] of [
  ["native mode numbers", paths[7], "public enum Mode { case verifierOnly = 1 }"],
  ["SDK request hashing", paths[8], "import java.security.MessageDigest"],
  ["independent failure vocabulary", paths[5], "export const ReallyMeZkBbjsErrorReason = {};"],
  ["untyped admission records", paths[4], "use serde_json::Value;"],
  ["SDK lifetime policy", paths[6], "func requireFreshPresentation() {}"],
]) test(`rejects ${name}`, () => {
  const changed = new Map(sources); changed.set(path, `${sources.get(path)}\n${addition}`);
  assert.ok(platformContractFailures(changed).length > 0);
});
test("rejects a provider bypassing the independent validator", () => {
  const changed = new Map(sources);
  changed.set(paths[6], sources.get(paths[6]).replace("reallyme_zk_platform_validate_exchange(", "transport.validateExchange("));
  assert.ok(platformContractFailures(changed).length > 0);
});

test("rejects a provider bypassing request admission", () => {
  const changed = new Map(sources);
  changed.set(paths[6], sources.get(paths[6]).replace("reallyme_zk_platform_validate_request(", "transport.validateRequest("));
  assert.ok(platformContractFailures(changed).length > 0);
});

test("public bindings do not reopen local owners", () => {
  const publicPaths = [
    "crates/backend-bb/build_support/generated/reallyme.zk.toolchain.v1.catalog.rs",
    "packages/bbjs-provider/src/generated/failures.mjs",
  ];
  const privatePaths = [
    "crates/backend-bb/build_support/generated/AGENTS.md",
    "packages/bbjs-provider/src/generated/.local/private",
    "packages/bbjs-provider/src/generated/.build/private",
  ];
  const result = spawnSync("git", ["check-ignore", "--no-index", "--stdin", "-z"], {
    cwd: new URL("../", import.meta.url), encoding: "utf8",
    input: [...publicPaths, ...privatePaths].join("\0") + "\0",
  });
  assert.equal(result.status, 0);
  assert.deepEqual(result.stdout.split("\0").filter(Boolean), privatePaths);
});
