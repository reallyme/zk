#!/usr/bin/env node
// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { inspectProviderManifest } from "./release-evidence.mjs";

const manifestPath = fileURLToPath(new URL("../provider_manifest.json", import.meta.url));
const policyPath = new URL("../PROVIDER_POLICY.md", import.meta.url);

function fail(reason) {
  console.error(`provider manifest check failed: ${reason}`);
  process.exit(1);
}

try {
  // The generated protobuf decoder and Rust policy own every record field.
  inspectProviderManifest(manifestPath);
} catch {
  fail("generated provider policy admission failed");
}

const policy = readFileSync(policyPath, "utf8");
for (const requiredText of [
  "Applications must explicitly select a provider",
  "Uses the exact `barretenberg_ultra_honk_keccak_zk_no_ipa` proof suite",
  "Verifiers requiring credential revocation status must reject the four-stage",
  "Passes all retained positive and negative conformance tests",
  "If a provider is unavailable or incompatible, the operation must fail",
  "First-party Swift and Kotlin provider packages",
  "Witness material must be held in a short-lived, zeroizing owner",
  "Incorrect transaction-data bindings",
]) {
  if (!policy.includes(requiredText)) {
    fail("provider policy documentation is incomplete");
  }
}

console.log("provider manifest checks passed");
