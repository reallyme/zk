// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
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
  assert.match(script, /crypto_poseidon2_version="\$\(python3 - "\$\{repo_root\}\/Cargo[.]lock"/u);
  assert.match(script, /lock = tomllib[.]load\(source\)/u);
  assert.ok(script.includes('require_contains "${contract_root}/Cargo.lock" "version = \\"${crypto_poseidon2_version}\\""'));
  assert.match(script, /version = "=\$\{crypto_poseidon2_version\}"/u);
  assert.match(script, /cargo generate-lockfile/u);
  assert.match(script, /cargo run[\s\S]*--locked/u);
  assert.match(script, /source = "registry\+https:\/\/github[.]com\/rust-lang\/crates[.]io-index"/u);
  assert.doesNotMatch(script, /REALLYME_CRYPTO_REPO/u);
  assert.doesNotMatch(script, /sibling checkout/u);
});
