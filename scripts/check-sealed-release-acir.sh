#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
scopes=(claim split-authorization private-claim baseline-paired status-qualified-paired bundle bundle-hash prepared common-root)

# The machine-readable inventory is generated from the canonical Rust registry.
if [[ "$#" -eq 1 && "$1" == --list-obligations ]]; then
  exec "$root/scripts/release-evidence.sh" qualification-obligations
fi
if [[ "$#" -ne 5 || ! "${4:-}" =~ ^[0-9a-f]{64}$ || ! -d "${5:-}" ]]; then
  printf 'usage: %s <pinned-nargo> <sealed-release-root> <release-version> <reviewed-index-sha256> <private-output-directory>\n' "$0" >&2
  exit 2
fi

export REALLYME_ZK_ACIR_RELEASE_ROOT="$2"
export REALLYME_ZK_ACIR_RELEASE_VERSION="$3"
export REALLYME_ZK_ACIR_INDEX_SHA256="$4"

# The caller owns this staging directory. A failed scope never becomes a final
# report: only the generated Rust reconciler can publish the complete record.
for scope in "${scopes[@]}"; do
  output="$5/$scope.binpb"
  [[ ! -e "$output" ]] || { printf 'qualification staging file already exists\n' >&2; exit 2; }
  "$root/scripts/check-claim-acir.sh" "$1" "$scope" > "$output"
done
