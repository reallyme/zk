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

digests="$(node -e '
const fs = require("node:fs");
const lock = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
const platform = lock.candidateMatchedPair?.localBinaryIdentities?.[process.argv[2]];
const hashes = [platform?.nargoExecutableSha256, platform?.barretenbergExecutableSha256];
if (hashes.some((hash) => typeof hash !== "string" || !/^[a-f0-9]{64}$/u.test(hash))) process.exit(1);
process.stdout.write(hashes.join("\t"));
' "$root/circuits/toolchain-lock.json" "$platform")"
IFS=$'\t' read -r nargo_sha256 bb_sha256 <<< "$digests"

# Keep phase diagnostics off stdout. Only reconciled evidence may reach it.
TIMEFORMAT='Qualification phase elapsed: %3R seconds'
printf 'Qualification phase: install pinned toolchain\n' >&2
time bash "$root/scripts/install-modern-ci-toolchain.sh" "$toolchain" >&2
export REALLYME_BARRETENBERG_LIB_DIR="$toolchain/lib/$platform"
scratch="$(mktemp -d "${TMPDIR:-/tmp}/reallyme-release-qualification.XXXXXXXX")"
trap 'rm -rf -- "$scratch"' EXIT
mkdir "$scratch/linked"

cd "$root"
bash scripts/check-sealed-release-acir.sh --list-obligations > "$scratch/obligations.tsv"
printf 'Qualification phase: compiled constraints\n' >&2
time bash scripts/check-sealed-release-acir.sh "$toolchain/bin/nargo" "$candidate" "$version" "$index_sha256" \
  > "$scratch/acir.tsv"
printf 'Qualification phase: linked proofs and vector replay\n' >&2
time cargo run --quiet --locked --offline -p reallyme-zk-release-assembly --features native \
  --bin prepare-acir-evidence -- linked "$root" "$scratch/linked" "$toolchain" \
  "$nargo_sha256" "$bb_sha256" "$candidate" "$version" "$index_sha256" >&2
printf 'Qualification phase: reconcile release evidence\n' >&2
time node scripts/verify-sealed-qualification-report.mjs "$scratch/acir.tsv" "$scratch/linked/linked.tsv" \
  "$index_sha256" "$nargo_sha256" "$bb_sha256" "$scratch/obligations.tsv"
