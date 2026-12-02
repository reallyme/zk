// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import test from "node:test";

// The Rust qualification tests exercise the generated codec and every semantic
// reconciliation check. These tests cover orchestration failure and retry: no
// report or attestation digest may escape a failed phase.
test("interrupted qualification publishes no evidence or digest and retry uses fresh staging", (context) => {
  const workflow = readFileSync(new URL("../.github/workflows/sealed-release-attestation.yml", import.meta.url), "utf8");
  const step = workflow.split("\n        id: qualification\n", 2)[1];
  const command = /^        run: \|\n((?:^ {10}.*\n)+)/mu.exec(step)?.[1];
  assert.ok(command);
  const workspace = mkdtempSync(join(tmpdir(), "reallyme-qualification-retry-"));
  context.after(() => rmSync(workspace, { recursive: true, force: true }));
  const repo = join(workspace, "zk");
  const scripts = join(repo, "scripts");
  const bin = join(workspace, "bin");
  const scratch = join(workspace, "scratch");
  for (const directory of [scripts, join(repo, "circuits"), bin, scratch]) mkdirSync(directory, { recursive: true });
  copyFileSync(new URL("./check-sealed-release-qualification.sh", import.meta.url), join(scripts, "check-sealed-release-qualification.sh"));
  const index = "1".repeat(64);
  for (const name of ["toolchain-catalog.mjs", "release-evidence.mjs", "public-crates.mjs"]) {
    copyFileSync(new URL(`./${name}`, import.meta.url), join(scripts, name));
  }
  const catalog = JSON.parse(readFileSync(new URL("../circuits/toolchain-lock.json", import.meta.url), "utf8"));
  catalog.candidateMatchedPair.localBinaryIdentities.linuxX86_64 = {
    nargoExecutableSha256: "2".repeat(64), barretenbergExecutableSha256: "3".repeat(64),
  };
  writeFileSync(join(repo, "circuits/toolchain-lock.json"), JSON.stringify(catalog));
  writeFileSync(join(bin, "uname"), '#!/bin/bash\ncase "$1" in -s) echo Linux ;; -m) echo x86_64 ;; *) exit 1 ;; esac\n', { mode: 0o755 });
  writeFileSync(join(scripts, "install-modern-ci-toolchain.sh"), "set -eu\n");
  writeFileSync(join(scripts, "check-sealed-release-acir.sh"), `set -eu
if [[ "$FAIL_PHASE" == acir ]]; then kill -TERM "$$"; fi
for scope in claim split-authorization private-claim baseline-paired status-qualified-paired bundle bundle-hash prepared common-root; do
  printf 'compiled fixture' > "$5/$scope.binpb"
done
`);
  writeFileSync(join(bin, "cargo"), `#!/bin/bash
set -eu
while [[ "$1" != linked ]]; do shift; done
if [[ "$FAIL_PHASE" == linked ]]; then kill -TERM "$$"; fi
if [[ "$FAIL_PHASE" != missing-linked ]]; then printf 'linked fixture' > "$3/linked.binpb"; fi
`, { mode: 0o755 });
  writeFileSync(join(scripts, "release-evidence.sh"), `#!/bin/bash
set -euo pipefail
if [[ "$1" == toolchain-catalog-validate ]]; then exec "$CATALOG_VALIDATOR" "$1"; fi
[[ "$1" == qualification-merge && "$2" == "$REVIEWED_INDEX" ]] || exit 1
shift 4
[[ "$#" == 10 ]] || exit 1
for path in "$@"; do test -s "$path"; done
# Substitute the already-tested schema reconciler, never the real driver.
if [[ "$FAIL_PHASE" == reconcile ]]; then exit 1; fi
printf 'validated protobuf fixture'
`, { mode: 0o755 });
  const output = join(workspace, "outputs");
  const report = join(workspace, "qualification.binpb");
  for (const [attempt, phase, review, success] of [
    [1, "", index, true], [2, "acir", index, false], [3, "linked", index, false],
    [4, "missing-linked", index, false], [5, "reconcile", index, false], [6, "", "9".repeat(64), false], [7, "", index, true],
  ]) {
    writeFileSync(output, "");
    const run = spawnSync("bash", ["-c", command], { cwd: repo, encoding: "utf8", timeout: 5000,
      env: { ...process.env, PATH: [bin, process.env.PATH].join(delimiter), TMPDIR: scratch, RUNNER_TEMP: workspace,
        GITHUB_OUTPUT: output, GITHUB_SHA: "7".repeat(40), GITHUB_WORKSPACE: workspace,
        GITHUB_RUN_ATTEMPT: String(attempt), RELEASE_VERSION: "0.3.3", EXPECTED_INDEX_SHA256: review,
        CATALOG_VALIDATOR: process.env.REALLYME_ZK_RELEASE_EVIDENCE_BIN ??
          fileURLToPath(new URL("../target/debug/release-evidence", import.meta.url)),
        REVIEWED_INDEX: index, FAIL_PHASE: phase } });
    assert.ifError(run.error);
    assert.equal(run.status === 0, success, `${phase || "complete"}: ${run.stderr}`);
    assert.deepEqual(readdirSync(scratch), []);
    assert.match(run.stderr, /Qualification phase elapsed:/u);
    if (success) { assert.equal(readFileSync(report, "utf8"), "validated protobuf fixture"); assert.match(readFileSync(output, "utf8"), /^sha256=[a-f0-9]{64}\nartifact=/u); }
    else { assert.equal(readFileSync(report, "utf8"), ""); assert.equal(readFileSync(output, "utf8"), ""); }
  }
});

test("qualification has one generated binary contract and signs its exact admitted bytes", () => {
  const workflow = readFileSync(new URL("../.github/workflows/sealed-release-attestation.yml", import.meta.url), "utf8");
  assert.match(workflow, /subject-name: reallyme-zk-release-qualification-\$\{\{ inputs.release_version \}\}\.binpb/u);
  assert.match(workflow, /admitted-qualification\/qualification\.binpb/u);
  assert.doesNotMatch(workflow, /qualification\.tsv/u);
  const rust = readFileSync(new URL("../crates/release-process/src/release_evidence/qualification/command.rs", import.meta.url), "utf8");
  assert.match(readFileSync(new URL("../crates/release-process/src/release_evidence/qualification.rs", import.meta.url), "utf8"), /build_capability_registry/u);
  assert.match(rust, /validate\(&record\)\?/u);
});
