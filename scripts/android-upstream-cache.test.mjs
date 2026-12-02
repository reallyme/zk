// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, readFileSync, mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

const script = fileURLToPath(new URL("./build_android_barretenberg_static_archive.sh", import.meta.url));
const digest = (value) => createHash("sha256").update(value).digest("hex");

function fixture(action) {
  const root = mkdtempSync(join(tmpdir(), "zk-android-cache-test-"));
  const output = join(root, "libraries");
  const lock = join(root, "circuits/toolchain-lock.json");
  mkdirSync(join(root, "circuits"));
  mkdirSync(join(root, "scripts"));
  const isolatedScript = join(root, "scripts/build_android_barretenberg_static_archive.sh");
  copyFileSync(script, isolatedScript);
  copyFileSync(new URL("./install_barretenberg_native.py", import.meta.url), join(root, "scripts/install_barretenberg_native.py"));
  copyFileSync(new URL("./toolchain_catalog.py", import.meta.url), join(root, "scripts/toolchain_catalog.py"));
  copyFileSync(new URL("./release-evidence.sh", import.meta.url), join(root, "scripts/release-evidence.sh"));
  const catalog = JSON.parse(readFileSync(new URL("../circuits/toolchain-lock.json", import.meta.url), "utf8"));
  const bb = Buffer.from("approved archive fixture");
  const companion = Buffer.from("approved companion fixture");
  const receipt = Buffer.from("public receipt fixture");
  const identity = {
    fileName: "libbb-external.a", size: bb.length, sha256: digest(bb),
    httplibVersion: "0.67.0", httplibCommit: "7800c3dc5b33285cbb18baa5998de4ff7ef63515",
    companionStaticLibraries: [{ fileName: "libdeflate.a", size: companion.length, sha256: digest(companion) }],
  };
  const writeLock = (value = identity) => {
    const candidate = structuredClone(catalog);
    const previous = candidate.candidateMatchedPair.barretenberg.linkableStaticLibraries.androidArm64;
    candidate.candidateMatchedPair.barretenberg.linkableStaticLibraries.androidArm64 = {
      ...previous, ...value, package: { ...previous.package, files: [
        { fileName: "libbb-external.a", size: value.size, sha256: value.sha256 },
        { fileName: "libdeflate.a", size: companion.length, sha256: digest(companion) },
        { fileName: "build.binpb", size: receipt.length, sha256: digest(receipt) },
      ] },
    };
    writeFileSync(lock, JSON.stringify(candidate));
  };
  const run = (args = ["--verify-only"]) => spawnSync("bash", [isolatedScript, ...args], {
    encoding: "utf8", timeout: 10_000,
    env: {
      ...process.env, TOOLCHAIN_LOCK: lock, OUTPUT_DIR: output,
      REALLYME_ZK_RELEASE_EVIDENCE_BIN: process.env.REALLYME_ZK_RELEASE_EVIDENCE_BIN ??
        fileURLToPath(new URL("../target/debug/release-evidence", import.meta.url)),
      ANDROID_NDK_HOME: join(root, "no-ndk"), CMAKE_BIN: "no-compiler-may-run", NINJA_BIN: "no-ninja-may-run",
    },
  });
  try {
    mkdirSync(output);
    writeFileSync(join(output, "libbb-external.a"), bb);
    writeFileSync(join(output, "libdeflate.a"), companion);
    writeFileSync(join(output, "build.binpb"), receipt);
    writeLock();
    action({ root, output, run, bb, companion, writeLock, identity });
  } finally {
    rmSync(root, { force: true, recursive: true });
  }
}

test("Android cache verification accepts a complete pinned pair without any build tools", () => {
  fixture(({ run }) => {
    const result = run();
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout, "");
    assert.equal(result.stderr, "");
  });
});

test("Android cache verification rejects truncated and same-size modified archives", () => {
  fixture(({ output, run, bb, companion }) => {
    for (const [name, contents] of [["libbb-external.a", bb], ["libdeflate.a", companion]]) {
      const path = join(output, name);
      for (const changed of [contents.subarray(1), Buffer.alloc(contents.length)]) {
        writeFileSync(path, changed);
        const result = run();
        assert.equal(result.status, 2);
        assert.match(result.stderr, /(?:size_mismatch|digest_mismatch)/u);
        assert.ok(!result.stderr.includes("no-compiler-may-run"));
      }
      writeFileSync(path, contents);
    }
  });
});

test("Android cache verification rejects missing and symlinked archives", () => {
  fixture(({ root, output, run, bb }) => {
    const archive = join(output, "libbb-external.a");
    rmSync(archive);
    assert.equal(run().status, 2);
    const target = join(root, "outside.a");
    writeFileSync(target, bb);
    symlinkSync(target, archive);
    const result = run();
    assert.equal(result.status, 2);
    assert.match(result.stderr, /link_rejected/u);
  });
});

test("Android cache verification rejects a pair approved by a different pin", () => {
  fixture(({ run, writeLock, identity }) => {
    writeLock({ ...identity, sha256: digest("different approved archive fixture") });
    const result = run();
    assert.equal(result.status, 2);
    assert.match(result.stderr, /digest_mismatch/u);
  });
});

test("Android archive builder rejects unknown cache controls before attempting a build", () => {
  fixture(({ run }) => {
    for (const args of [["--unknown"], ["--verify-only", "extra"]]) {
      const result = run(args);
      assert.equal(result.status, 2);
      assert.match(result.stderr, /unsupported argument/u);
    }
  });
});
