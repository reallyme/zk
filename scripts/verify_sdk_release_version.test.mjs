// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

const script = fileURLToPath(new URL("./verify_sdk_release_version.mjs", import.meta.url));
const version = "0.3.1";
const packageAssignments = [
  ["packages/kotlin/build.gradle.kts", `version = "${version}"\n`],
  ["packages/kotlin/demo-android/build.gradle.kts", `    versionName = "${version}"\n`],
  ["Package.swift", `let ffiArtifactVersion = "${version}"\n`],
];

function checkFixture({ overridePath, overrideSource } = {}) {
  const root = mkdtempSync(join(tmpdir(), "zk-sdk-version-"));
  const write = (path, content) => {
    const destination = join(root, path);
    mkdirSync(dirname(destination), { recursive: true });
    writeFileSync(destination, content);
  };
  try {
    for (const [path, content] of packageAssignments) {
      write(path, content);
    }
    if (overridePath !== undefined) {
      write(overridePath, overrideSource);
    }
    return spawnSync(process.execPath, [script, version], { cwd: root, encoding: "utf8" });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

test("Swift and Kotlin must have the prepared candidate version", () => {
  const result = checkFixture();
  assert.equal(result.status, 0, result.stderr);
});

for (const [path, source] of packageAssignments) {
  for (const [reason, changed] of [
    ["stale", source.replace(version, "0.3.0")],
    ["missing", ""],
    ["duplicate", source + source],
    ["malformed", source.replace(version, "0.3.1-rc.1")],
  ]) {
    test(`rejects ${reason} SDK version in ${path}`, () => {
      const result = checkFixture({ overridePath: path, overrideSource: changed });
      assert.equal(result.status, 1);
      assert.ok(result.stderr.includes(path));
    });
  }
}
