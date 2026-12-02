// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { CrateBuildCacheError, crateBuildCacheKey } from "./crate-build-cache.mjs";

test("identical archive waves reuse their isolated compiler cache", () => {
  const digests = [new Uint8Array(32).fill(1), new Uint8Array(32).fill(2)];
  assert.match(crateBuildCacheKey(digests), /^[a-f0-9]{64}$/u);
  assert.equal(crateBuildCacheKey(digests), crateBuildCacheKey(digests.map((d) => d.slice())));
});
test("source changes, dependency waves, and archive order cannot reuse an older cache", () => {
  const first = new Uint8Array(32).fill(1);
  const second = new Uint8Array(32).fill(2);
  const changed = first.slice(); changed[31] = 3;
  assert.notEqual(crateBuildCacheKey([first, second]), crateBuildCacheKey([changed, second]));
  assert.notEqual(crateBuildCacheKey([first, second]), crateBuildCacheKey([second, first]));
  assert.notEqual(crateBuildCacheKey([first]), crateBuildCacheKey([first, second]));
});
test("incomplete or unvalidated archive identities fail closed", () => {
  for (const values of [undefined, [], ["a".repeat(64)], [new Uint8Array(31)], Array.from({ length: 65 }, () => new Uint8Array(32))]) {
    assert.throws(() => crateBuildCacheKey(values), CrateBuildCacheError);
  }
});
