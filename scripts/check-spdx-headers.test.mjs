// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";

function check(path, transform = (source) => source, args = []) {
  const root = mkdtempSync(join(tmpdir(), "zk-spdx-policy-"));
  const env = Object.fromEntries(Object.entries(process.env)
    .filter(([name]) => !name.startsWith("GIT_")));
  try {
    const script = join(root, "check-spdx-headers.mjs");
    copyFileSync("scripts/check-spdx-headers.mjs", script);
    const target = join(root, path);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, transform(readFileSync(".github/dependabot.yml", "utf8")));
    for (const gitArgs of [["init", "--quiet", "--initial-branch=main"], ["add", "--", path, "check-spdx-headers.mjs"]]) {
      const result = spawnSync("git", gitArgs, { cwd: root, env, encoding: "utf8" });
      assert.equal(result.error, undefined);
      assert.equal(result.status, 0, result.stderr);
    }
    return {
      ...spawnSync(process.execPath, [script, ...args], { cwd: root, env, encoding: "utf8" }),
      contents: readFileSync(target, "utf8"),
    };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

test("managed Dependabot configuration retains its canonical SPDX header", () => {
  const result = check(".github/dependabot.yml");
  assert.equal(result.error, undefined);
  assert.equal(result.status, 0, result.stderr);
});

test("managed configuration still requires copyright and license attribution", () => {
  for (const field of ["SPDX-FileCopyrightText", "SPDX-License-Identifier"]) {
    const result = check(".github/dependabot.yml", (source) => source.split("\n")
      .filter((line) => !line.includes(field)).join("\n"));
    assert.equal(result.error, undefined);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /missing the required header/u);
  }
});

test("handwritten configuration continues to require the repository header", () => {
  const result = check(".github/manual.yml");
  assert.equal(result.error, undefined);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /missing the required header/u);
});

test("automatic header repair preserves managed configuration bytes", () => {
  const transform = (source) => source.split("\n")
    .filter((line) => !line.includes("SPDX-License-Identifier")).join("\n");
  const result = check(".github/dependabot.yml", transform, ["--fix"]);
  assert.equal(result.error, undefined);
  assert.equal(result.status, 1);
  assert.equal(result.contents, transform(readFileSync(".github/dependabot.yml", "utf8")));
});
