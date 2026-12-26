// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

test("poseidon2 crypto contract uses the published crates.io package", () => {
  const script = readFileSync("scripts/check-poseidon2-crypto-contract.sh", "utf8");
  const manifest = readFileSync("Cargo.toml", "utf8");
  assert.match(
    manifest,
    /^crypto-poseidon2 = \{ package = "reallyme-crypto-poseidon2", version = "\^[0-9]+[.][0-9]+[.][0-9]+"/mu,
    "workspace Poseidon2 dependency must declare a caret requirement",
  );

  assert.match(script, /crypto_poseidon2_package="reallyme-crypto-poseidon2"/u);
  assert.ok(script.includes('workspace_versions="$(locked_crypto_versions "${repo_root}/Cargo.lock")"'));
  assert.ok(script.includes('runner_versions="$(locked_crypto_versions "${contract_root}/Cargo.lock")"'));
  assert.ok(script.includes('"${runner_versions}" != "${workspace_versions}"'));
  assert.ok(script.includes('reallyme-crypto-core = { version = "=${crypto_core_version}"'));
  assert.match(script, /lock = tomllib[.]load\(source\)/u);
  assert.ok(script.includes('require_contains "${contract_root}/Cargo.lock" "version = \\"${crypto_poseidon2_version}\\""'));
  assert.match(script, /version = "=\$\{crypto_poseidon2_version\}"/u);
  assert.match(script, /cargo generate-lockfile/u);
  assert.match(script, /cargo run[\s\S]*--locked/u);
  assert.match(script, /source = "registry\+https:\/\/github[.]com\/rust-lang\/crates[.]io-index"/u);
  assert.doesNotMatch(script, /REALLYME_CRYPTO_REPO/u);
  assert.doesNotMatch(script, /sibling checkout/u);
});

test("the oracle rejects stale, ambiguous and non-registry runtime or error dependencies before building", (t) => {
  const root = mkdtempSync(join(tmpdir(), "zk-contract-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(join(root, "scripts"));
  const script = join(root, "scripts/check-poseidon2-crypto-contract.sh");
  copyFileSync("scripts/check-poseidon2-crypto-contract.sh", script);

  function dependency(name, version, source = "registry+https://github.com/rust-lang/crates.io-index") {
    return `[[package]]\nname = "reallyme-crypto-${name}"\nversion = "${version}"\nsource = "${source}"\n`;
  }

  function invoke(packages) {
    writeFileSync(join(root, "Cargo.lock"), packages);
    const result = spawnSync("bash", [script], { cwd: root, encoding: "utf8" });
    assert.equal(result.status, 1, result.stderr);
    return result.stderr;
  }

  const poseidon = dependency("poseidon2", "0.6.1");
  const core = dependency("core", "0.6.2");
  // Distinct compatible patches must reach the independent fixture check.
  assert.match(invoke(poseidon + core), /missing .*poseidon2-bounded-fixture[.]rs/u);
  for (const [name, peer] of [["poseidon2", core], ["core", poseidon]]) {
    assert.match(invoke(peer), /ambiguous or missing dependency/u);
    assert.match(invoke(poseidon + core + dependency(name, "0.6.3")), /ambiguous or missing dependency/u);
    for (const version of ["0.5.7", "0.6.0", "0.6.01", "0.6.1-beta", "0.7.0"]) {
      assert.match(invoke(peer + dependency(name, version)), /invalid dependency source or version/u);
    }
    assert.match(invoke(peer + dependency(name, "0.6.1", "path+file:///test")), /invalid dependency source or version/u);
  }
});
