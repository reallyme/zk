#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
scopes=(claim split-authorization private-claim baseline-paired status-qualified-paired bundle bundle-hash prepared common-root)

# Reconciliation uses the same selections that drive the sealed checks.
if [[ "$#" -eq 1 && "$1" == --list-obligations ]]; then
  for scope in "${scopes[@]}"; do
    "$root/scripts/check-claim-acir.sh" --list-circuits "$scope" |
      awk -F / -v scope="$scope" '
        NF != 4 || $2 != "families" { exit 1 }
        { printf "%s\t%s:%s:%s:v1\n", scope, $1, $3, $4 }
      '
  done
  exit 0
fi

if [[ "$#" -ne 4 || ! "${4:-}" =~ ^[0-9a-f]{64}$ ]]; then
  printf 'usage: %s <pinned-nargo> <sealed-release-root> <release-version> <reviewed-index-sha256>\n' "$0" >&2
  printf '       %s --list-obligations\n' "$0" >&2
  exit 2
fi

export REALLYME_ZK_ACIR_RELEASE_ROOT="$2"
export REALLYME_ZK_ACIR_RELEASE_VERSION="$3"
export REALLYME_ZK_ACIR_INDEX_SHA256="$4"

# Hold all records until every obligation has passed against the reviewed
# release. A subset of passing scopes is insufficient release evidence.
stage_dir="$(mktemp -d "${TMPDIR:-/tmp}/reallyme-release-acir.XXXXXXXX")"
trap 'rm -rf -- "$stage_dir"' EXIT
for scope in "${scopes[@]}"; do
  "$root/scripts/check-claim-acir.sh" "$1" "$scope" |
    tee -a "$stage_dir/checks.log" |
    awk -F '\t' '$1 != "acir-v1" { print }' >&2
done
awk -F '\t' '$1 == "acir-v1" { print }' "$stage_dir/checks.log"
