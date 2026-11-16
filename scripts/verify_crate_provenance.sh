#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

if [[ ! "${RELEASE_SHA:-}" =~ ^[a-f0-9]{40}$ || "${GITHUB_REPOSITORY:-}" != reallyme/zk ]]; then
  echo "::error::Invalid crate provenance source identity"
  exit 1
fi

verify_subject() {
  gh attestation verify "$1" \
    --repo "$GITHUB_REPOSITORY" \
    --signer-workflow "$GITHUB_REPOSITORY/.github/workflows/crates-package-preflight.yml" \
    --source-digest "$RELEASE_SHA" \
    --source-ref refs/heads/main \
    --deny-self-hosted-runners
}

verify_subject release-attestation/crates-preflight.json

# Admit exactly the reviewed set. The caller additionally compares these
# archives with the preflight manifest and, for the combined release, ledger.
expected_archive_count="$(node --input-type=module -e '
  import { PUBLIC_CRATE_NAMES } from "./scripts/public-crates.mjs";
  process.stdout.write(String(PUBLIC_CRATE_NAMES.length));
')"
shopt -s nullglob
archives=(reviewed-crates/*.crate)
test "${#archives[@]}" -eq "$expected_archive_count"
for archive in "${archives[@]}"; do
  verify_subject "$archive"
done
