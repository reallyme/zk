// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import test from "node:test";

const expression = (value) => `\u0024{{ ${value} }}`;
const release = readFileSync(".github/workflows/crates-release.yml", "utf8");
const preflight = readFileSync(".github/workflows/crates-package-preflight.yml", "utf8");
const currentRun = expression("github.run_id");
const evidenceJob = preflight.split("  attest-reviewed-evidence:\n")[1]?.split(/^  [a-z][a-z-]+:\n/mu)[0];
assert.ok(evidenceJob);
const steps = [...evidenceJob.matchAll(/      - name: (Download [^\n]+)\n        env:\n((?: {10}[^\n]*\n)+)        run: >-\n((?: {10}[^\n]*\n)+)/gu)];
const destinations = ["release-attestation", "reviewed-crates"];

test("publication downloads the exact IDs admitted by the public gate", () => {
  const download = release.split("      - name: Download verified package\n")[1]?.split("\n      - name: ")[0];
  assert.ok(download);
  assert.match(download, /uses: actions\/download-artifact@[0-9a-f]{40}/u);
  assert.match(download, /digest-mismatch: error/u);
  for (const [input, output] of [["run-id", "preflight_run_id"], ["artifact-ids", "package_artifact_ids"]]) {
    assert.ok(download.includes(`${input}: ${expression(`needs.verify-preflight.outputs.${output}`)}`));
    assert.ok(release.includes(`${output}: ${expression(`steps.candidate.outputs.${output}`)}`));
  }
});

test("provenance signing downloads reviewed artifacts from its own preflight run", () => {
  const prefixes = ["crates-preflight", "crate-archives"];
  assert.equal(steps.length, destinations.length);
  steps.forEach(([, , environment, command], index) => {
    assert.ok(environment.includes(`GH_TOKEN: ${expression("github.token")}\n`));
    assert.ok(environment.includes(`ARTIFACT_RUN_ID: ${currentRun}\n`));
    assert.ok(environment.includes(`ARTIFACT_NAME: reallyme-zk-${prefixes[index]}-${expression("needs.verify-source-sha.outputs.release_version")}-${expression("needs.verify-source-sha.outputs.release_sha")}\n`));
    assert.equal(command.trim().split(/\n\s*/u).join(" "),
      `gh run download "$ARTIFACT_RUN_ID" --repo "$GITHUB_REPOSITORY" --name "$ARTIFACT_NAME" --dir ${destinations[index]}`);
  });
});

test("download commands preserve quoted arguments and propagate GitHub CLI failure", () => {
  const directory = mkdtempSync(join(tmpdir(), "zk-download-test-"));
  try {
    const argumentsPath = join(directory, "arguments.json");
    writeFileSync(join(directory, "gh"), `#!/usr/bin/env node
import { writeFileSync } from "node:fs";
writeFileSync(process.env.DOWNLOAD_ARGUMENTS_PATH, JSON.stringify(process.argv.slice(2)));
process.exit(Number(process.env.DOWNLOAD_STATUS));
`, { mode: 0o755 });
    for (const [index, [, , , command]] of steps.entries()) {
      for (const status of [0, 17]) {
        const result = spawnSync("bash", ["-e", "-c", command.trim().split(/\n\s*/u).join(" ")], {
          cwd: directory,
          encoding: "utf8",
          timeout: 10_000,
          env: {
            ...process.env,
            PATH: `${directory}${delimiter}${process.env.PATH}`,
            ARTIFACT_RUN_ID: "12345",
            GITHUB_REPOSITORY: "reallyme/zk",
            ARTIFACT_NAME: "fixture with spaces;$(false)",
            DOWNLOAD_ARGUMENTS_PATH: argumentsPath,
            DOWNLOAD_STATUS: String(status),
          },
        });
        assert.equal(result.error, undefined);
        assert.equal(result.status, status, result.stderr);
        assert.deepEqual(JSON.parse(readFileSync(argumentsPath, "utf8")), [
          "run", "download", "12345", "--repo", "reallyme/zk",
          "--name", "fixture with spaces;$(false)", "--dir", destinations[index],
        ]);
      }
    }
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
