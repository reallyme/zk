// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { createHash } from "node:crypto";

const DIGEST_BYTES = 32;
const MAX_ARCHIVES = 64;
const CACHE_DOMAIN = "reallyme-normalized-crate-build-v1\0";

export class CrateBuildCacheError extends Error {
  constructor() {
    super("invalid-crate-build-inputs");
    this.code = "invalid-crate-build-inputs";
  }
}

// Archive identities partition compiler caches. A changed source wave gets a
// fresh directory even when reproducible extraction preserves old file mtimes.
export function crateBuildCacheKey(digests) {
  if (!Array.isArray(digests) || digests.length === 0 || digests.length > MAX_ARCHIVES
    || digests.some((value) => !(value instanceof Uint8Array) || value.byteLength !== DIGEST_BYTES)) {
    throw new CrateBuildCacheError();
  }
  const hash = createHash("sha256").update(CACHE_DOMAIN);
  for (const digest of digests) hash.update(digest);
  return hash.digest("hex");
}
