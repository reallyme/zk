#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

if [[ "$#" -ne 4 || ! "${4:-}" =~ ^[0-9a-f]{64}$ ]]; then
  printf 'usage: %s <pinned-nargo> <sealed-release-root> <release-version> <reviewed-index-sha256>\n' "$0" >&2
  exit 2
fi

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
export REALLYME_ZK_ACIR_RELEASE_ROOT="$2"
export REALLYME_ZK_ACIR_RELEASE_VERSION="$3"
export REALLYME_ZK_ACIR_INDEX_SHA256="$4"

# Hold all records until every obligation has passed against the reviewed
# release. A subset of passing scopes is insufficient release evidence.
stage_dir="$(mktemp -d "${TMPDIR:-/tmp}/reallyme-release-acir.XXXXXXXX")"
trap 'rm -rf -- "$stage_dir"' EXIT
for scope in claim split-authorization private-claim baseline-paired bundle bundle-hash prepared common-root; do
  "$root/scripts/check-claim-acir.sh" "$1" "$scope" |
    tee -a "$stage_dir/checks.log" |
    awk -F '\t' '$1 != "acir-v1" { print }' >&2
done
awk -F '\t' '$1 == "acir-v1" { print }' "$stage_dir/checks.log"
