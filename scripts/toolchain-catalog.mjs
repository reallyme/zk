#!/usr/bin/env node
// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { spawnSync } from "node:child_process";
import { readFileSync, statSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";
import { ReleaseEvidenceError } from "./release-evidence.mjs";

const MAX_CATALOG_BYTES = 128 * 1024;
const validator = fileURLToPath(new URL("./release-evidence.sh", import.meta.url));

export function readToolchainCatalog(path) {
  if (statSync(path).size > MAX_CATALOG_BYTES) {
    throw new ReleaseEvidenceError("RELEASE_EVIDENCE_ERROR_REASON_LIMIT");
  }
  const result = spawnSync(validator, ["toolchain-catalog-validate"], {
    input: readFileSync(path), encoding: "utf8", maxBuffer: MAX_CATALOG_BYTES, timeout: 120_000,
  });
  if (result.error !== undefined || result.status !== 0) {
    throw new ReleaseEvidenceError("RELEASE_EVIDENCE_ERROR_REASON_RECORD");
  }
  // This is generated ProtoJSON already admitted by the shared Rust codec.
  return JSON.parse(result.stdout);
}

if (process.argv[1] !== undefined && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const [path, ...queries] = process.argv.slice(2);
    const catalog = readToolchainCatalog(path);
    const results = queries.map((query) => {
      const keys = query.includes("/") ? query.split("/") : query.split(".");
      let value = catalog;
      for (const key of keys) {
        if (typeof value !== "object" || value === null || !Object.hasOwn(value, key)) {
          throw new ReleaseEvidenceError("RELEASE_EVIDENCE_ERROR_REASON_RECORD");
        }
        value = value[key];
      }
      return typeof value === "object" ? JSON.stringify(value) : String(value);
    });
    process.stdout.write(queries.length === 0 ? JSON.stringify(catalog) : results.join("\t"));
  } catch {
    console.error("toolchain catalog admission failed");
    process.exitCode = 2;
  }
}
