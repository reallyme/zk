// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

export class RepositoryPrivacyError extends Error {
  constructor() {
    super("repository-privacy-check-failed");
    this.name = "RepositoryPrivacyError";
    this.code = "repository-privacy-check-failed";
  }
}

export function assertPublicationAllowed(paths, { run = spawnSync } = {}) {
  const root = fileURLToPath(new URL("..", import.meta.url));
  const checker = fileURLToPath(new URL("./check-repository-privacy.py", import.meta.url));
  const checks = [["--history"]];
  if (paths.length > 0) checks.push(["--generated-publication", ...paths]);
  for (const args of checks) {
    const result = run("python3", [checker, ...args], {
      cwd: root, stdio: "ignore", timeout: 600_000,
    });
    if (result.error !== undefined || result.status !== 0) throw new RepositoryPrivacyError();
  }
}
