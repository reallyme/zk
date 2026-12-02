// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import test from "node:test";

const root = new URL("../", import.meta.url);
const baselineDirectory = "crates/proto/baselines";

function fixture(context, scenario = "success") {
  const directory = mkdtempSync(join(tmpdir(), "reallyme-proto-baseline-test-"));
  context.after(() => rmSync(directory, { recursive: true, force: true }));
  const scripts = join(directory, "scripts");
  const tools = join(directory, "tools");
  mkdirSync(scripts);
  mkdirSync(tools);
  mkdirSync(join(directory, baselineDirectory), { recursive: true });
  copyFileSync(new URL("scripts/check-proto-breaking.sh", root), join(scripts, "check-proto-breaking.sh"));
  for (const name of ["reallyme-zk-v1.binpb", "release-evidence-v1.binpb", "fixture-inventory-v1.binpb", "toolchain-admission-v1.binpb"]) {
    copyFileSync(new URL(`${baselineDirectory}/${name}`, root), join(directory, baselineDirectory, name));
  }
  const calls = join(directory, "calls");
  writeFileSync(calls, "");
  writeFileSync(join(tools, "buf"), String.raw`#!/usr/bin/env bash
set -euo pipefail
phase="$1"
shift
if [[ "$phase" == build ]]; then
  paths=""
  output=""
  while (($#)); do
    case "$1" in
      --path) paths="$paths|$2"; shift 2 ;;
      -o) output="$2"; shift 2 ;;
      *) exit 70 ;;
    esac
  done
  case "$paths" in
    '|crates/proto/proto/reallyme/zk/v1/capabilities.proto|crates/proto/proto/reallyme/zk/v1/manifest.proto|crates/proto/proto/reallyme/zk/v1/zk_service.proto|crates/proto/proto/reallyme/zk/v1/adapter.proto')
      contract=runtime; baseline=reallyme-zk-v1.binpb ;;
    '|crates/proto/proto/reallyme/zk/release/v1/evidence.proto|crates/proto/proto/reallyme/zk/release/v1/qualification.proto|crates/proto/proto/reallyme/zk/release/v1/native_build.proto')
      contract=release; baseline=release-evidence-v1.binpb ;;
    '|crates/proto/proto/reallyme/zk/fixture/v1/inventory.proto')
      contract=fixture; baseline=fixture-inventory-v1.binpb ;;
    '|crates/proto/proto/reallyme/zk/toolchain/v1/catalog.proto')
      contract=toolchain; baseline=toolchain-admission-v1.binpb ;;
    *) exit 71 ;;
  esac
  cp "$FIXTURE_ROOT/crates/proto/baselines/$baseline" "$output"
  if [[ "$SCENARIO" == "$contract-drift" ]]; then
    printf 'changed descriptor' >> "$output"
  fi
elif [[ "$phase" == breaking && "$1" == --against && "$#" == 3 ]]; then
  case "$2" in
    */reallyme-zk-v1.binpb) contract=runtime ;;
    */release-evidence-v1.binpb) contract=release ;;
    */fixture-inventory-v1.binpb) contract=fixture ;;
    */toolchain-admission-v1.binpb) contract=toolchain ;;
    *) exit 72 ;;
  esac
  test -s "$3"
  if [[ "$SCENARIO" == "$contract-breaking" ]]; then
    printf 'incompatible contract\n' >&2
    exit 73
  fi
else
  exit 74
fi
printf '%s %s\n' "$phase" "$contract" >> "$CALLS"
`, { mode: 0o755 });
  return {
    directory,
    run() {
      return spawnSync("bash", [join(scripts, "check-proto-breaking.sh")], {
        encoding: "utf8",
        env: { ...process.env, PATH: `${tools}${delimiter}${process.env.PATH}`, FIXTURE_ROOT: directory, CALLS: calls, SCENARIO: scenario },
        timeout: 10_000,
      });
    },
    calls: () => readFileSync(calls, "utf8").trim().split("\n"),
  };
}

test("public runtime and private release records have independent compatibility checks", (context) => {
  const state = fixture(context);
  const result = state.run();
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(state.calls(), ["build runtime", "breaking runtime", "build release", "breaking release", "build fixture", "breaking fixture", "build toolchain", "breaking toolchain"]);
});

for (const contract of ["runtime", "release", "fixture", "toolchain"]) {
  test(`${contract} incompatible changes fail the gate`, (context) => {
    const result = fixture(context, `${contract}-breaking`).run();
    assert.equal(result.status, 73, result.stderr);
  });
  test(`${contract} additions cannot bypass the reviewed exact descriptor`, (context) => {
    const result = fixture(context, `${contract}-drift`).run();
    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stderr, /baseline does not match the current schema/u);
  });
}

for (const corruption of ["missing", "modified"]) {
  test(`${corruption} private release baseline fails before its decoder runs`, (context) => {
    const state = fixture(context);
    const path = join(state.directory, baselineDirectory, "release-evidence-v1.binpb");
    if (corruption === "missing") rmSync(path);
    else writeFileSync(path, "unreviewed descriptor");
    const result = state.run();
    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stderr, /baseline (?:is unavailable|digest mismatch)/u);
    assert.deepEqual(state.calls(), ["build runtime", "breaking runtime"]);
  });
}
