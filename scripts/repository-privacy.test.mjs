// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { assertPublicationAllowed, RepositoryPrivacyError } from "./repository-privacy.mjs";

test("publication checks full history and every upload input before proceeding", () => {
  const calls = [];
  assertPublicationAllowed(["/reviewed/package.crate"], { run: (command, args) => {
    calls.push({ command, args });
    return { status: 0 };
  } });
  assert.equal(calls.length, 2);
  assert.equal(calls[0].command, "python3");
  assert.deepEqual(calls[0].args.slice(1), ["--history"]);
  assert.deepEqual(calls[1].args.slice(1), ["--generated-publication", "/reviewed/package.crate"]);
});

test("privacy failures and an unavailable checker fail closed before the next operation", () => {
  for (const result of [{ status: 1 }, { status: null }, { error: { code: "ENOENT" } }]) {
    let calls = 0;
    assert.throws(() => assertPublicationAllowed(["/reviewed/package.crate"], { run: () => {
      calls += 1;
      return result;
    } }), RepositoryPrivacyError);
    assert.equal(calls, 1);
  }
});
