// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";

const builder = fileURLToPath(new URL("./build_rust_cli_release.sh", import.meta.url));

test("release CLI rejects a feature override without the linked native backend", () => {
  for (const features of ["wasm", "native-other", "dev-cli"]) {
    // Admission happens before Cargo or any output directory is touched, even
    // on hosts where producing the macOS release artifact is unsupported.
    const result = spawnSync("bash", [builder], {
      encoding: "utf8",
      env: { ...process.env, CLI_FEATURES: features },
    });
    assert.equal(result.status, 2, features);
    assert.equal(result.stdout, "");
    assert.match(result.stderr, /a release CLI requires the native backend feature/u);
  }
});
