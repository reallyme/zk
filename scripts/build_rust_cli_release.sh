#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
OUTPUT_DIR="${OUTPUT_DIR:-${ROOT}/build/cli}"
METADATA_PATH="${OUTPUT_DIR}/reallyme-zk.build.binpb"
CARGO_PROFILE="${CARGO_PROFILE:-release}"
CLI_FEATURES="${CLI_FEATURES:-native}"
CRATE="reallyme-zk-cli"
BIN="reallyme-zk"

fail() {
  echo "rust cli release build failed: $1" >&2
  exit 2
}

sha256_file() {
  shasum -a 256 "$1" | awk '{ print $1 }'
}

if [[ -z "${HOME:-}" || "${HOME}" != /* ]]; then
  fail "HOME must be an absolute path for source remapping"
fi

# The distributed client must preserve linked proving and verification. Cargo's
# feature-free build remains available for contract-only development checks.
case ",${CLI_FEATURES}," in
  *,native,*) ;;
  *) fail "a release CLI requires the native backend feature" ;;
esac

case "$(uname -s):$(uname -m)" in
  Darwin:arm64) TARGET_TRIPLE="aarch64-apple-darwin" ;;
  *) fail "unsupported Rust CLI release host $(uname -s):$(uname -m)" ;;
esac

# Keep panic locations and embedded source paths independent of the checkout.
# Rust uses the last matching map, so the repository map follows the home map.
SOURCE_REMAP_FLAG="--remap-path-prefix=${HOME}=source-root --remap-path-prefix=${ROOT}=reallyme-zk"
TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT}/target}"
if [[ "${TARGET_DIR}" != /* ]]; then
  TARGET_DIR="${ROOT}/${TARGET_DIR}"
fi
TARGET_BIN="${TARGET_DIR}/${TARGET_TRIPLE}/${CARGO_PROFILE}/${BIN}"

cargo_args=(
  build
  --locked
  --profile "${CARGO_PROFILE}"
  --target "${TARGET_TRIPLE}"
  -p "${CRATE}"
)
if [[ -n "${CLI_FEATURES}" ]]; then
  cargo_args+=(--features "${CLI_FEATURES}")
fi

(
  cd "${ROOT}"
  RUSTFLAGS="${RUSTFLAGS:+${RUSTFLAGS} }${SOURCE_REMAP_FLAG}" \
    cargo "${cargo_args[@]}"
)

if [[ ! -f "${TARGET_BIN}" ]]; then
  fail "cargo did not produce ${TARGET_BIN}"
fi

mkdir -p "${OUTPUT_DIR}"
cp "${TARGET_BIN}" "${OUTPUT_DIR}/${BIN}"

if command -v strip >/dev/null 2>&1; then
  strip -x -S "${OUTPUT_DIR}/${BIN}" || fail "strip failed"
fi

if ! nm -g "${OUTPUT_DIR}/${BIN}" | awk '$NF == "_bbapi" { found = 1 } END { exit !found }'; then
  fail "release CLI does not contain the linked Barretenberg entry point"
fi

if strings "${OUTPUT_DIR}/${BIN}" | grep -E '/Users/|Documents/GitHub|/private/tmp|/var/folders' >/dev/null; then
  fail "Rust CLI binary contains build-host paths"
fi

BINARY_SHA256="$(sha256_file "${OUTPUT_DIR}/${BIN}")"
R2_BIN="$(node "${ROOT}/scripts/release-artifact-manifest.mjs" rust-cli/darwin-arm64/reallyme-zk "${BINARY_SHA256}")"
mkdir -p "$(dirname "${R2_BIN}")"
mv "${OUTPUT_DIR}/${BIN}" "${R2_BIN}"

"${ROOT}/scripts/release-evidence.sh" native-build-create rust-cli \
  "${CARGO_PROFILE}" "${CLI_FEATURES:-none}" "${TARGET_TRIPLE}" "${BINARY_SHA256}" >"${METADATA_PATH}"

printf '%s\n' "${R2_BIN}"
