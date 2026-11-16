// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";

import { createReallyMeZkBbjsVerifier, ReallyMeZkBbjsErrorReason } from "../src/index.mjs";

const qualification = process.env.REALLYME_ZK_BBJS_TEST_QUALIFICATION_DIR;
const SHA256_HEX = /^[0-9a-f]{64}$/u;
const CIRCUIT_COORDINATE = /^(sha256|poseidon2):[a-z0-9_]+:[a-z0-9_]+:v1$/u;
const FIELD_BYTES = 32;
const BN254_MODULUS = "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001";
const CIRCUITS_PER_LANE = 21;

test("bb.js WebAssembly verifies all sealed circuit proofs with the exact key and inputs", {
  skip: qualification === undefined,
}, async (suite) => {
  const records = await readReviewedReport(qualification);
  const crs = await readPinnedCrs(process.env.REALLYME_ZK_BBJS_TEST_CRS_DIR);
  const runtime = await import("@aztec-foundation/bb.js");
  const peerEntry = import.meta.resolve("@aztec-foundation/bb.js");
  const peer = JSON.parse(await readFile(new URL("../../package.json", peerEntry), "utf8"));
  const consumer = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(peer.version, consumer.peerDependencies["@aztec-foundation/bb.js"]);

  for (const record of records) {
    await suite.test(record.coordinate, async (caseTest) => {
      const fixture = await readCircuit(record, qualification);
      const commands = [];
      const open = await createReallyMeZkBbjsVerifier({
        acirBytecode: fixture.bytecode,
        acirBytecodeSha256: sha256(fixture.bytecode),
        publicInputCount: fixture.inputs.length / FIELD_BYTES,
        threads: 1,
        loadBbjs: async () => observeWasmVerification(runtime, crs, commands),
      });
      assert.equal(open.success, true);
      caseTest.after(async () => assert.equal((await open.value.destroy()).success, true));

      const publicInputs = fieldStrings(fixture.inputs);
      assert.deepEqual(await open.value.verify({ proof: fixture.proof, publicInputs }), {
        success: true,
        value: true,
      });

      const changed = Buffer.from(fixture.inputs);
      const original = changed.subarray(0, FIELD_BYTES);
      if (original.every((byte) => byte === 0)) {
        changed[FIELD_BYTES - 1] = 1;
      } else {
        changed.fill(0, 0, FIELD_BYTES);
      }
      assert.deepEqual(await open.value.verify({
        proof: fixture.proof,
        publicInputs: fieldStrings(changed),
      }), { success: false, reason: ReallyMeZkBbjsErrorReason.InvalidProof });

      publicInputs[0] = BN254_MODULUS;
      assert.deepEqual(await open.value.verify({ proof: fixture.proof, publicInputs }), {
        success: false,
        reason: ReallyMeZkBbjsErrorReason.InvalidProofData,
      });
      // Two commands reached WebAssembly. Both must use the key actually
      // derived by bb.js and preserve the exact field streams handed to it.
      assert.deepEqual(commands, [record.inputs, sha256(changed)].map((inputs) => ({
        key: record.key,
        inputs,
        proof: record.proof,
      })));
    });
  }
});

async function readReviewedReport(root) {
  assert.ok(root.length > 0, "the qualification directory is required");
  const reviewedReport = process.env.REALLYME_ZK_BBJS_TEST_REPORT_SHA256;
  const reviewedIndex = process.env.REALLYME_ZK_BBJS_TEST_INDEX_SHA256;
  assert.match(reviewedReport, SHA256_HEX);
  assert.match(reviewedIndex, SHA256_HEX);
  const bytes = await readFile(join(root, "reconciled.tsv"));
  assert.equal(sha256(bytes), reviewedReport);

  const rows = bytes.toString("utf8").trimEnd().split("\n")
    .filter((line) => line.startsWith("linked-v1\t"));
  const records = new Map();
  for (const row of rows) {
    const columns = row.split("\t");
    assert.equal(columns.length, 10);
    const [, coordinate, index, , program, key, inputs, proof] = columns;
    assert.match(coordinate, CIRCUIT_COORDINATE);
    assert.equal(index, reviewedIndex);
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
  const lock = JSON.parse(await readFile(
    new URL("../../../circuits/toolchain-lock.json", import.meta.url), "utf8",
  ));
  const identity = lock.candidateMatchedPair.barretenberg.crsIdentities
    .bn254FullProver1048577Points;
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
  return { bytecode, inputs, proof };
}

function observeWasmVerification(runtime, crs, commands) {
  class ObservedWasm {
    static async new(options) {
      const api = await runtime.Barretenberg.new({
        ...options,
        backend: runtime.BackendType.Wasm,
        skipSrsInit: true,
      });
      try {
        await api.srsInitSrs(crs);
        const verify = api.circuitVerify.bind(api);
        api.circuitVerify = (request) => {
          commands.push({
            key: sha256(request.verificationKey),
            inputs: hashFields(request.publicInputs),
            proof: hashFields(request.proof),
          });
          return verify(request);
        };
        return api;
      } catch (error) {
        await api.destroy();
        throw error;
      }
    }
  }
  return { Barretenberg: ObservedWasm, UltraHonkBackend: runtime.UltraHonkBackend };
}

function fieldStrings(input) {
  const fields = [];
  for (let offset = 0; offset < input.length; offset += FIELD_BYTES) {
    fields.push(`0x${input.subarray(offset, offset + FIELD_BYTES).toString("hex")}`);
  }
  return fields;
}

function hashFields(fields) {
  const hash = createHash("sha256");
  for (const field of fields) {
    assert.equal(field.length, FIELD_BYTES);
    hash.update(field);
  }
  return hash.digest("hex");
}

function sha256(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}
