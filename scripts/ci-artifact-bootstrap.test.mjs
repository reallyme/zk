// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import test from "node:test";

const read = (path) => readFileSync(path, "utf8");
const jobSource = (source, name) => {
  const marker = `  ${name}:\n`;
  const start = source.indexOf(marker);
  assert.notEqual(start, -1, name);
  const remaining = source.slice(start + marker.length);
  const end = remaining.search(/^  [a-z][a-z0-9-]*:\n/mu);
  return end === -1 ? source.slice(start) : source.slice(start, start + marker.length + end);
};

test("only a verified main dispatch seeds public CI inputs with R2 credentials", () => {
  const producer = read(".github/workflows/prepare-ci-artifacts.yml");
  assert.match(producer, /on:\n  workflow_dispatch:\n/u);
  assert.doesNotMatch(producer, /pull_request|workflow_run|contents: write/u);
  assert.match(producer, /github[.]repository == 'reallyme\/zk' && github[.]ref == 'refs\/heads\/main'/u);
  const verify = producer.indexOf('git ls-remote origin refs/heads/main');
  const download = producer.indexOf("--hydrate --check --ci-inputs-only");
  const privacy = producer.indexOf("scripts/check-repository-privacy.py --upload-artifact");
  const save = producer.indexOf("uses: actions/cache/save@");
  assert.ok(verify >= 0 && verify < download && download < privacy && privacy < save);
  assert.match(producer, /if: steps[.]privacy_upload_1[.]outcome == 'success'/u);
  assert.match(producer, /REALLYME_ZK_ARTIFACT_TRANSPORT: r2/u);
  assert.match(producer, /R2_SECRET_ACCESS_KEY: \$\{\{ secrets[.]R2_SECRET_ACCESS_KEY \}\}/u);
});

test("CI consumers prepare the decoder and use read-only public cache restoration", () => {
  const action = read(".github/actions/prepare-release-tooling/action.yml");
  assert.ok(action.indexOf("cargo build --locked") < action.indexOf("uses: actions/cache/restore@"));
  assert.match(action, /fail-on-cache-miss: true/u);
  const producer = read(".github/workflows/prepare-ci-artifacts.yml");
  assert.match(action, /path: build\/r2\n/u);
  assert.match(producer, /path: build\/r2\n/u);
  assert.doesNotMatch(action, /secrets[.]|cache\/save@/u);
  const restorePrefixes = [...action.matchAll(/^        restore-keys: ([^\n]+)$/gmu)];
  assert.deepEqual(restorePrefixes.map((match) => match[1]), ["zk-public-inputs-v2-"]);
  const restore = action.indexOf("uses: actions/cache/restore@");
  const stage = action.indexOf("name: Stage public inputs under the checkout");
  const admission = action.indexOf("node scripts/release-artifact-cache.mjs --check --ci-inputs-only");
  assert.ok(restore >= 0 && stage > restore && admission > stage);
  for (const path of ["circuits/toolchain-lock.json", "scripts/release-artifact-manifest.mjs"]) {
    assert.ok(action.includes(path));
    assert.ok(read(".github/workflows/prepare-ci-artifacts.yml").includes(path));
  }
  const workflow = read(".github/workflows/rust-ci.yml");
  const consumers = new Map([
    ["public-artifacts", "--hydrate --mobile-only"],
    ["rust-checks", "python3 zk/scripts/install_barretenberg_native.py"],
    ["workspace-tests", "python3 zk/scripts/install_barretenberg_native.py"],
    ["release-tests", "python3 scripts/install_barretenberg_native.py"],
    ["package-archives", "python3 zk/scripts/install_barretenberg_native.py"],
    ["semver", "python3 zk/scripts/install_barretenberg_native.py"],
    ["swift-package", "scripts/build_swift_xcframework.sh"],
    ["kotlin-package", "cargo fetch --locked"],
    ["public-crate-msrv", "python3 scripts/install_barretenberg_native.py"],
    ["ios-target", "python3 zk/scripts/install_barretenberg_native.py"],
    ["android-target", "scripts/install-android-native-ci-toolchain.sh"],
    ["production-circuits", "--check --mobile-only --unpack-mobile-public-artifacts"],
  ]);
  for (const [name, consumer] of consumers) {
    const job = jobSource(workflow, name);
    const nested = job.includes("          path: zk\n");
    assert.ok(job.includes(nested
      ? "uses: ./zk/.github/actions/prepare-release-tooling"
      : "uses: ./.github/actions/prepare-release-tooling"), name);
    const prepare = job.indexOf("/.github/actions/prepare-release-tooling");
    assert.ok(prepare >= 0 && prepare < job.indexOf(consumer), name);
    assert.doesNotMatch(job, /secrets[.]R2_/u);
  }
});

test("native cache admission accepts exact packages and rejects invalid inputs", () => {
  const result = spawnSync("python3", ["scripts/test_install_barretenberg_native.py"], {
    encoding: "utf8", timeout: 30_000, maxBuffer: 65_536,
  });
  assert.equal(result.status, 0, result.stderr);
});
