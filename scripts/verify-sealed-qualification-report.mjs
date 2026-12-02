// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

// This orchestration entry point delegates decoding and reconciliation to the
// schema-owned Rust boundary; JavaScript must not define another report shape.
const command = fileURLToPath(new URL("./release-evidence.sh", import.meta.url));
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const result = spawnSync(command, ["qualification-merge", ...process.argv.slice(2)], {
    stdio: "inherit", timeout: 120_000,
  });
  process.exitCode = result.error === undefined && result.status === 0 ? 0 : 1;
}
