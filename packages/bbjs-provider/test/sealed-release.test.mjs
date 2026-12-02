import { readToolchainCatalog } from "../../../scripts/toolchain-catalog.mjs";
// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { inspectQualification } from "../../../scripts/release-evidence.mjs";

import { ReallyMeZkBbjsErrorReason } from "../src/index.mjs";
import { FIELD_BYTES, verifySealedCircuit } from "./support/sealed-release-verification.mjs";

const qualification = process.env.REALLYME_ZK_BBJS_TEST_QUALIFICATION_DIR;
const browser = process.env.REALLYME_ZK_BBJS_TEST_BROWSER;
const runtimeName = browser === undefined ? "Node WebAssembly" : "browser WebAssembly worker";
const SHA256_HEX = /^[0-9a-f]{64}$/u;
const CIRCUIT_COORDINATE = /^(sha256|poseidon2):[a-z0-9_]+:[a-z0-9_]+:v1$/u;
const CIRCUITS_PER_LANE = 21;

test(`bb.js ${runtimeName} verifies all sealed circuit proofs with the exact key and inputs`, {
  skip: qualification === undefined,
}, async (suite) => {
  const records = await readReviewedReport(qualification);
  const crs = await readPinnedCrs(process.env.REALLYME_ZK_BBJS_TEST_CRS_DIR);
  const peerEntry = import.meta.resolve("@aztec-foundation/bb.js");
  const peerRoot = new URL("../../", peerEntry);
  const peer = JSON.parse(await readFile(new URL("package.json", peerRoot), "utf8"));
  const consumer = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(peer.version, consumer.peerDependencies["@aztec-foundation/bb.js"]);
  const verify = await verifierForRuntime(suite, peerRoot, crs);

  for (const record of records) {
    await suite.test(record.coordinate, async () => {
      const fixture = await readCircuit(record, qualification);
      const result = await verify(fixture);
      assert.deepEqual(result.open, { success: true });
      assert.deepEqual(result.original, {
        success: true,
        value: true,
      });
      assert.deepEqual(result.changed, {
        success: false,
        reason: ReallyMeZkBbjsErrorReason.InvalidProof,
      });
      assert.deepEqual(result.malformed, {
        success: false,
        reason: ReallyMeZkBbjsErrorReason.InvalidProofData,
      });
      assert.equal(result.destroy.success, true);
      // Two commands reached WebAssembly. Both must use the key actually
      // derived by bb.js and preserve the exact field streams handed to it.
      assert.deepEqual(result.commands, [record.inputs, sha256(fixture.changedInputs)].map((inputs) => ({
        key: record.key,
        inputs,
        proof: record.proof,
      })));
    });
  }
});

async function verifierForRuntime(suite, peerRoot, crs) {
  if (browser !== undefined) {
    assert.ok(browser, "the Chromium executable path is required");
    const { openBrowserWorker } = await import("./support/browser-worker.mjs");
    return openBrowserWorker(suite, browser, fileURLToPath(peerRoot), crs);
  }
  const runtime = await import("@aztec-foundation/bb.js");
  return (fixture) => verifySealedCircuit(runtime, runtime.BackendType.Wasm, crs, fixture, 1);
}

async function readReviewedReport(root) {
  assert.ok(root.length > 0, "the qualification directory is required");
  const reviewedReport = process.env.REALLYME_ZK_BBJS_TEST_REPORT_SHA256;
  const reviewedIndex = process.env.REALLYME_ZK_BBJS_TEST_INDEX_SHA256;
  assert.match(reviewedReport, SHA256_HEX);
  assert.match(reviewedIndex, SHA256_HEX);
  const bytes = await readFile(join(root, "reconciled.binpb"));
  assert.equal(sha256(bytes), reviewedReport);

  const report = inspectQualification(join(root, "reconciled.binpb"), reviewedIndex);
  const records = new Map();
  for (const row of report.linkedProofs) {
    const ref = row.circuitRef;
    const lane = ref.credentialHashAlgorithm.replace(/^ZK_CREDENTIAL_HASH_ALGORITHM_/u, "").toLowerCase();
    const family = ref.family.replace(/^ZK_CIRCUIT_FAMILY_/u, "").toLowerCase();
    const stage = ref.stage.replace(/^ZK_CIRCUIT_STAGE_(?:EVIDENCE_)?/u, "").toLowerCase();
    const coordinate = `${lane}:${family}:${stage}:v${ref.circuitRevision}`;
    assert.match(coordinate, CIRCUIT_COORDINATE);
    const [program, key, inputs, proof] = [row.bytecodeSha256, row.verificationKeySha256,
      row.publicInputsSha256, row.proofSha256].map((value) => Buffer.from(value, "base64").toString("hex"));
    assert.ok([program, key, inputs, proof].every((digest) => SHA256_HEX.test(digest)));
    assert.equal(records.has(coordinate), false);
    records.set(coordinate, { coordinate, program, key, inputs, proof });
  }
  assert.equal(records.size, 2 * CIRCUITS_PER_LANE);
  for (const lane of ["sha256", "poseidon2"]) {
    assert.equal([...records.keys()].filter((value) => value.startsWith(`${lane}:`)).length,
      CIRCUITS_PER_LANE);
  }
  return records.values();
}

async function readPinnedCrs(root) {
  assert.ok(root, "the pinned CRS directory is required");
  const lock = readToolchainCatalog(new URL("../../../circuits/toolchain-lock.json", import.meta.url));
  const identity = lock.candidateMatchedPair.barretenberg.crsIdentities
    .bn254FullProver1179648Points;
  const g1 = await readFile(join(root, "bn254_g1.dat"));
  const g2Point = await readFile(join(root, "bn254_g2.dat"));
  const pointsBuf = g1.subarray(0, identity.g1PrefixBytes);
  assert.equal(pointsBuf.length, identity.g1PrefixBytes);
  assert.equal(sha256(pointsBuf), identity.g1PrefixSha256);
  assert.equal(g2Point.length, identity.g2Bytes);
  assert.equal(sha256(g2Point), identity.g2Sha256);
  return { pointsBuf, g2Point, numPoints: identity.bbapiNumPoints };
}

async function readCircuit(record, root) {
  const [lane, family, stage] = record.coordinate.split(":");
  const directory = join(root, "linked", lane, "families", family, stage);
  const [program, inputs, proof] = await Promise.all([
    readFile(join(directory, "program.json")),
    readFile(join(directory, "public-inputs")),
    readFile(join(directory, "proof")),
  ]);
  assert.equal(sha256(program), record.program);
  assert.equal(sha256(inputs), record.inputs);
  assert.equal(sha256(proof), record.proof);
  assert.ok(inputs.length >= FIELD_BYTES);
  assert.equal(inputs.length % FIELD_BYTES, 0);
  const { bytecode } = JSON.parse(program);
  assert.equal(typeof bytecode, "string");
  const changedInputs = Buffer.from(inputs);
  if (inputs.subarray(0, FIELD_BYTES).every((byte) => byte === 0)) {
    changedInputs[FIELD_BYTES - 1] = 1;
  } else {
    changedInputs.fill(0, 0, FIELD_BYTES);
  }
  return { bytecode, bytecodeSha256: sha256(bytecode), inputs, changedInputs, proof };
}

function sha256(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}
