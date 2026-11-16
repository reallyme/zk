// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFile, realpath } from "node:fs/promises";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const bindings = process.env.REALLYME_ZK_IDENTITY_WASM_TEST_MODULE;
const workspace = fileURLToPath(new URL("../../../", import.meta.url));
const digestBytes = 32;
const maximumOperationBytes = (256 * 1024 * 4) + (4 * 1024 * 1024 * 4) + (3 * 1024 * 1024);

test("Identity WebAssembly preserves the exact released request and typed response bytes", {
  skip: bindings === undefined,
}, async (suite) => {
  const fixtures = process.env.REALLYME_ZK_SDK_TEST_FIXTURE_DIR;
  const typescriptEntry = process.env.REALLYME_ZK_IDENTITY_TS_TEST_ENTRY;
  assert.ok(fixtures, "the sealed SDK fixtures are required");
  assert.ok(bindings.length > 0, "the Node-target bindings are required");
  assert.ok(typescriptEntry, "the built Identity TypeScript SDK is required");
  const require = createRequire(import.meta.url);
  const wasm = require(resolve(bindings));
  const { ReallyMeZkOperationExecutorV1: Executor, ReallyMeZkOperationState: State,
    ReallyMeZkWasmErrorCode: ErrorCode } = wasm;
  const sdkEntry = pathToFileURL(resolve(typescriptEntry));
  const sdk = await import(sdkEntry.href);
  const protobuf = createRequire(sdkEntry)("@bufbuild/protobuf");

  const release = await realpath(join(fixtures, "release"));
  const version = (await readFile(join(fixtures, "version"), "utf8")).trimEnd();
  const versionRoot = join(release, "v1", version);
  const indexBytes = await readFile(join(versionRoot, "index.pb"));
  const reviewedDigest = await readFile(join(fixtures, "index-sha256.bin"));
  assert.equal(reviewedDigest.length, digestBytes);
  assert.deepEqual(sha256(indexBytes), reviewedDigest);
  const index = decode("ZkReleaseIndex", indexBytes);
  assert.equal(index.releaseVersion, version);
  assert.equal(index.verificationVectors.length, 4);
  const remaining = new Set(index.verificationVectors.map((pin) => pin.vectorSetSha256.value));
  assert.equal(remaining.size, index.verificationVectors.length);

  for (const lane of ["sha256", "poseidon2"]) {
    for (const bundle of ["credential_subject_claim_v1", "private_persona_claim_v1"]) {
      await suite.test(`${lane}/${bundle}`, async () => {
        const bytes = await readFile(join(versionRoot, "verification-vectors", lane, `${bundle}.pb`));
        assert.ok(remaining.delete(sha256(bytes).toString("base64")));
        const { vectors } = decode("ZkVerificationVectorSet", bytes);
        assert.ok(Array.isArray(vectors));
        const valid = vectors.find((vector) => vector.mutation === "ZK_VERIFICATION_VECTOR_MUTATION_NONE");
        const wrongNonce = vectors.find((vector) => vector.mutation === "ZK_VERIFICATION_VECTOR_MUTATION_WRONG_NONCE");
        assert.ok(valid?.expectedResponse?.result);
        assert.equal(wrongNonce?.expectedResponse?.error?.reason, "ZK_ERROR_REASON_BINDING_MISMATCH");

        const binding = wrongNonce.baseOperation.verifyClaimProofBundle.expectedBinding;
        const nonce = Buffer.from(binding.nonceHash, "base64");
        assert.equal(nonce.length, digestBytes);
        nonce[0] ^= 1;
        binding.nonceHash = nonce.toString("base64");

        const cases = [valid, wrongNonce].map(encodeExchange);
        assert.ok(!cases[0].request.equals(cases[1].request));
        verifyExchange(Executor, State, ErrorCode, cases[0], cases[1].response);
        verifyPreflightRejection(Executor, State, ErrorCode, cases[1]);
        await verifySdkExchange(wasm, sdk, protobuf, cases[0], 1);
        await verifySdkExchange(wasm, sdk, protobuf, cases[1], 0);
      });
    }
  }
  assert.equal(remaining.size, 0);

  for (const request of [new Uint8Array(0), new Uint8Array(maximumOperationBytes + 1)]) {
    assert.throws(() => new Executor(request), (error) => error === ErrorCode.InvalidInput);
    assert.throws(() => Executor.start(request), (error) => error === ErrorCode.InvalidInput);
  }
});

function encodeExchange(vector) {
  const request = convert("ZkProviderOperationRequest", JSON.stringify(vector.baseOperation), "json", "binpb");
  assert.equal(sha256(request).toString("base64"), vector.expectedResponse.requestSha256);
  const response = convert("ZkProviderOperationResponse", JSON.stringify(vector.expectedResponse), "json", "binpb");
  return { request, response };
}

function verifyExchange(Executor, State, ErrorCode, { request, response }, mismatchedResponse) {
  const operation = Executor.start(request);
  try {
    assert.equal(operation.state, State.AwaitingProvider);
    assert.ok(Buffer.from(operation.providerRequest()).equals(request), "request bytes changed on export");
    assert.throws(() => operation.provideResponse(mismatchedResponse),
      (error) => error === ErrorCode.ProviderResponseInvalid);
    assert.equal(operation.state, State.AwaitingProvider);
    assert.ok(Buffer.from(operation.providerRequest()).equals(request), "request bytes changed after rejection");
    operation.provideResponse(response);
    assert.equal(operation.state, State.Complete);
    assert.equal(operation.providerRequest(), undefined);
    assert.ok(Buffer.from(operation.takeOperationResponse()).equals(response), "response bytes changed on export");
    assert.equal(operation.state, State.ResponseTaken);
    assert.throws(() => operation.takeOperationResponse(), (error) => error === ErrorCode.InvalidState);
  } finally {
    operation.free();
  }
}

function verifyPreflightRejection(Executor, State, ErrorCode, { request, response }) {
  assert.throws(() => new Executor(request), (error) => error === ErrorCode.InvalidInput);
  const operation = Executor.start(request);
  try {
    assert.equal(operation.state, State.Complete);
    assert.equal(operation.providerRequest(), undefined);
    assert.throws(() => operation.provideResponse(response), (error) => error === ErrorCode.InvalidState);
    assert.ok(Buffer.from(operation.takeOperationResponse()).equals(response));
    assert.equal(operation.state, State.ResponseTaken);
    assert.throws(() => operation.takeOperationResponse(), (error) => error === ErrorCode.InvalidState);
  } finally {
    operation.free();
  }
}

async function verifySdkExchange(wasm, sdk, protobuf, { request, response }, expectedCalls) {
  let calls = 0;
  const provider = sdk.createWasmZkProvider(sdk.createStaticWasmProvider(wasm), {
    invokeV1: async (bytes, maximum) => {
      calls += 1;
      assert.equal(maximum, maximumOperationBytes);
      assert.ok(Buffer.from(bytes).equals(request), "TypeScript changed the provider request bytes");
      return sdk.ok(Uint8Array.from(response));
    },
  });
  const result = await provider.executeV1(protobuf.fromBinary(sdk.ZkProviderOperationRequestSchema, request));
  assert.equal(calls, expectedCalls);
  assert.equal(result.success, true);
  const actual = protobuf.toBinary(sdk.ZkProviderOperationResponseSchema, result.data);
  assert.ok(Buffer.from(actual).equals(response), "TypeScript changed the canonical response");
}

function decode(message, bytes) {
  return JSON.parse(convert(message, bytes, "binpb", "json"));
}

function convert(message, input, from, to) {
  // Use the canonical protobuf schema for fixtures and keep the test focused
  // on the actual Rust exchange and the generated JavaScript boundary.
  return execFileSync("buf", ["convert", `--type=reallyme.zk.v1.${message}`,
    `--from=-#format=${from}`, `--to=-#format=${to}`], {
    cwd: workspace,
    input,
    maxBuffer: 32 * 1024 * 1024,
  });
}

function sha256(bytes) {
  return createHash("sha256").update(bytes).digest();
}
