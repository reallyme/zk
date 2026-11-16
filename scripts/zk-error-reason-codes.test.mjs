// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { renderZkErrorReasonCodes, syncZkErrorReasonCodes } from "./proto-hardening/zk-error-reason-codes.mjs";

const manifestPath = new URL("../crates/proto/proto/reallyme/zk/v1/manifest.proto", import.meta.url);
const schema = readFileSync(manifestPath, "utf8");
const generated = new URL("../crates/api/src/generated/error_reason_codes.rs", import.meta.url);

test("the API error numbers are generated from the current protobuf enum", () => {
  assert.equal(renderZkErrorReasonCodes(schema), readFileSync(generated, "utf8"));
  const newerSchema = schema.replace(
    "ZK_ERROR_REASON_RESOURCE_EXHAUSTED = 31;",
    "ZK_ERROR_REASON_RESOURCE_EXHAUSTED = 31;\n  ZK_ERROR_REASON_TEST_ONLY = 400;",
  );
  assert.match(renderZkErrorReasonCodes(newerSchema), /const ZK_ERROR_REASON_TEST_ONLY_CODE: u32 = 400;/u);
});

test("rejects a missing enum or invalid, duplicate, or out-of-range reason codes", () => {
  for (const [input, code] of [
    [schema.replace("enum ZkErrorReason {", "enum RenamedErrorReason {"), "invalid-error-enum"],
    [schema.replace("ZK_ERROR_REASON_UNSPECIFIED = 0;", ""), "invalid-error-default"],
    [schema.replace("ZK_ERROR_REASON_LENGTH_OVERFLOW = 6;", "ZK_ERROR_REASON_LENGTH_OVERFLOW = 3;"), "invalid-error-number"],
    [schema.replace("ZK_ERROR_REASON_LENGTH_OVERFLOW = 6;", "ZK_ERROR_REASON_EMPTY_INPUT = 6;"), "invalid-error-number"],
    [schema.replace("ZK_ERROR_REASON_LENGTH_OVERFLOW = 6;", "ZK_ERROR_REASON_LENGTH_OVERFLOW = 2147483648;"), "invalid-error-number"],
    [schema.replace("ZK_ERROR_REASON_LENGTH_OVERFLOW = 6;", "ZK_ERROR_REASON_LENGTH_OVERFLOW = -1;"), "invalid-error-declaration"],
  ]) {
    assert.throws(() => renderZkErrorReasonCodes(input), { name: "ZkErrorReasonSchemaError", code });
  }
});

test("freshness checks reject drift without overwriting the generated file", (context) => {
  const directory = mkdtempSync(join(tmpdir(), "zk-error-reason-codes-"));
  context.after(() => rmSync(directory, { recursive: true, force: true }));
  const outputPath = join(directory, "generated", "error_reason_codes.rs");

  syncZkErrorReasonCodes({ manifestPath, outputPath, checkIdempotent: false });
  assert.doesNotThrow(() => syncZkErrorReasonCodes({ manifestPath, outputPath, checkIdempotent: true }));
  writeFileSync(outputPath, "stale", "utf8");
  assert.throws(() => syncZkErrorReasonCodes({ manifestPath, outputPath, checkIdempotent: true }), {
    name: "ZkErrorReasonSchemaError",
    code: "generated-error-codes-differ-from-schema",
  });
  assert.equal(readFileSync(outputPath, "utf8"), "stale");
});
