// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { PUBLIC_CRATE_NAMES } from "./public-crates.mjs";

const MAX_EVIDENCE_BYTES = 128 * 1024;
const MAX_ARGUMENT_BYTES = 4096;
const binary = process.env.REALLYME_ZK_RELEASE_EVIDENCE_BIN
  ?? fileURLToPath(new URL("../target/debug/release-evidence", import.meta.url));

export class ReleaseEvidenceError extends Error {
  constructor(code) {
    super(code);
    this.name = "ReleaseEvidenceError";
    this.code = code;
  }
}

function invoke(args, input) {
  if (args.some((argument) => typeof argument !== "string" || argument.includes("\0")
    || Buffer.byteLength(argument) > MAX_ARGUMENT_BYTES)) {
    throw new ReleaseEvidenceError("RELEASE_EVIDENCE_ERROR_REASON_ARGUMENTS");
  }
  let encoded;
  if (input !== undefined) {
    try { encoded = JSON.stringify(input); } catch {
      throw new ReleaseEvidenceError("RELEASE_EVIDENCE_ERROR_REASON_RECORD");
    }
    if (typeof encoded !== "string" || Buffer.byteLength(encoded) > MAX_EVIDENCE_BYTES) {
      throw new ReleaseEvidenceError("RELEASE_EVIDENCE_ERROR_REASON_LIMIT");
    }
  }
  let result;
  try {
    result = spawnSync(binary, args, {
      input: encoded, encoding: "utf8", timeout: 30_000, maxBuffer: MAX_EVIDENCE_BYTES,
      stdio: [encoded === undefined ? "ignore" : "pipe", "pipe", "pipe"],
    });
  } catch {
    throw new ReleaseEvidenceError("RELEASE_EVIDENCE_ERROR_REASON_IO");
  }
  if (result.error !== undefined || result.status !== 0) {
    const code = typeof result.stderr === "string" ? result.stderr.trim() : "";
    throw new ReleaseEvidenceError(/^RELEASE_EVIDENCE_ERROR_REASON_[A-Z_]+$/u.test(code)
      ? code : "RELEASE_EVIDENCE_ERROR_REASON_IO");
  }
  try {
    // Only generated ProtoJSON, validated and re-encoded by the Rust adapter,
    // reaches this projection. JavaScript does not define another wire schema.
    return JSON.parse(result.stdout);
  } catch {
    throw new ReleaseEvidenceError("RELEASE_EVIDENCE_ERROR_REASON_RECORD");
  }
}

const identityArgs = ({ repository, releaseSha, releaseVersion }) =>
  [repository, releaseSha, releaseVersion];
const crateArgs = () => PUBLIC_CRATE_NAMES.flatMap((name) => ["--crate", name]);
const archiveArgs = (archives, encoding) => archives.flatMap((archive) =>
  [`--archive-${encoding}`, archive.file, archive.sha256, String(archive.size ?? archive.sizeBytes)]);

export function createPreflightAttestation(identity, archives, output) {
  return invoke([
    "attestation-create", ...identityArgs(identity), String(identity.runId), String(identity.runAttempt),
    ...crateArgs(), ...archiveArgs(archives, "hex"), "--output", output,
  ]);
}

export function inspectAttestation(path) {
  return invoke(["attestation-inspect", "--input", path]);
}

export function inspectPublicationLedger(path) {
  return invoke(["ledger-inspect", "--input", path]);
}

export function validatePreflightAttestation(record, expected) {
  return invoke([
    "attestation-validate", ...identityArgs(expected), String(expected.runId), String(expected.runAttempt),
    ...crateArgs(), ...(expected.packageArchives === undefined ? [] : archiveArgs(expected.packageArchives, "hex")),
  ], record);
}

export function createPublicationLedger(identity, output) {
  return invoke(["ledger-create", ...identityArgs(identity), ...crateArgs(), "--output", output]);
}

export function updatePublicationLedger(path, scope, state, name, digest) {
  const operation = scope === "overall" ? [scope, state] : [scope, name, state];
  return invoke(["ledger-update", path, ...operation, ...(digest === undefined ? [] : [digest])]);
}

export function validatePublicationLedger(record, expected) {
  return invoke([
    "ledger-validate", ...identityArgs(expected), ...crateArgs(), ...archiveArgs(expected.archives, "base64"),
  ], record);
}

export function inspectQualification(path, expectedIndex) {
  return invoke(["qualification-inspect", path, expectedIndex]);
}

export function inspectFixtureInventory(path) {
  return invoke(["fixture-inventory-inspect", path]);
}

export function inspectProviderManifest(path) {
  return invoke(["provider-manifest-inspect", path]);
}
