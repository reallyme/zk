#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

if [[ "$#" -ne 4 || "${1:-}" != /* || "${2:-}" != /* || ! "${4:-}" =~ ^[0-9a-f]{64}$ ]]; then
  printf 'usage: %s <pinned-toolchain-root> <sealed-release-root> <release-version> <reviewed-index-sha256>\n' "$0" >&2
  exit 2
fi

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
toolchain="$1"
candidate="$2"
version="$3"
index_sha256="$4"
case "$(uname -s):$(uname -m)" in
  Darwin:arm64) platform=darwinArm64 ;;
  Linux:x86_64) platform=linuxX86_64 ;;
  *) printf 'No pinned release qualification toolchain for this platform.\n' >&2; exit 2 ;;
esac

digests="$(node "${root}/scripts/toolchain-catalog.mjs" "$root/circuits/toolchain-lock.json" "candidateMatchedPair.localBinaryIdentities.${platform}.nargoExecutableSha256" "candidateMatchedPair.localBinaryIdentities.${platform}.barretenbergExecutableSha256")"
IFS=$'\t' read -r nargo_sha256 bb_sha256 <<< "$digests"

# Keep phase diagnostics off stdout. Only reconciled evidence may reach it.
TIMEFORMAT='Qualification phase elapsed: %3R seconds'
printf 'Qualification phase: install pinned toolchain\n' >&2
time bash "$root/scripts/install-modern-ci-toolchain.sh" "$toolchain" >&2
export REALLYME_BARRETENBERG_LIB_DIR="$toolchain/lib/$platform"
scratch="$(mktemp -d "${TMPDIR:-/tmp}/reallyme-release-qualification.XXXXXXXX")"
trap 'rm -rf -- "$scratch"' EXIT
mkdir "$scratch/linked" "$scratch/compiled"

cd "$root"
printf 'Qualification phase: compiled constraints\n' >&2
time bash scripts/check-sealed-release-acir.sh "$toolchain/bin/nargo" "$candidate" "$version" "$index_sha256" "$scratch/compiled" >&2
printf 'Qualification phase: linked proofs and vector replay\n' >&2
time cargo run --quiet --locked --offline -p reallyme-zk-release-assembly --features native \
  --bin prepare-acir-evidence -- linked "$root" "$scratch/linked" "$toolchain" \
  "$nargo_sha256" "$bb_sha256" "$candidate" "$version" "$index_sha256" >&2
printf 'Qualification phase: reconcile release evidence\n' >&2
time "$root/scripts/release-evidence.sh" qualification-merge "$index_sha256" "$nargo_sha256" "$bb_sha256" \
  "$scratch/compiled/claim.binpb" "$scratch/compiled/split-authorization.binpb" \
  "$scratch/compiled/private-claim.binpb" "$scratch/compiled/baseline-paired.binpb" \
  "$scratch/compiled/status-qualified-paired.binpb" "$scratch/compiled/bundle.binpb" \
  "$scratch/compiled/bundle-hash.binpb" "$scratch/compiled/prepared.binpb" \
  "$scratch/compiled/common-root.binpb" "$scratch/linked/linked.binpb"
