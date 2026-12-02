#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

SNAPSHOT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/reallyme-zk-proto-baselines.XXXXXXXX")"
trap 'rm -rf -- "${SNAPSHOT_DIR}"' EXIT

check_contract() {
  local baseline_path="$1"
  local expected_sha256="$2"
  shift 2

  if [[ ! -f "${baseline_path}" ]]; then
    echo "protobuf compatibility baseline is unavailable: ${baseline_path}" >&2
    return 1
  fi
  local actual_sha256
  actual_sha256="$(shasum -a 256 "${baseline_path}" | awk '{print $1}')"
  if [[ "${actual_sha256}" != "${expected_sha256}" ]]; then
    echo "protobuf compatibility baseline digest mismatch: ${baseline_path}" >&2
    return 1
  fi

  # Pin additions as well: otherwise a new message could later disappear
  # without violating compatibility with an older, incomplete descriptor.
  local current_descriptor="${SNAPSHOT_DIR}/current.binpb"
  buf build "$@" -o "${current_descriptor}"
  buf breaking --against "${baseline_path}" "${current_descriptor}"
  if ! cmp -s "${baseline_path}" "${current_descriptor}"; then
    echo "protobuf compatibility baseline does not match the current schema: ${baseline_path}" >&2
    return 1
  fi
}

# Private release-tool records must not change the public runtime descriptor.
# Each persisted contract retains an independent, digest-pinned baseline.
check_contract \
  "crates/proto/baselines/reallyme-zk-v1.binpb" \
  "2050453c5d0a1ee07b1627021c7cc974bf96665e40e2d6cb2222d8166119a88a" \
  --path crates/proto/proto/reallyme/zk/v1/capabilities.proto \
  --path crates/proto/proto/reallyme/zk/v1/manifest.proto \
  --path crates/proto/proto/reallyme/zk/v1/zk_service.proto \
  --path crates/proto/proto/reallyme/zk/v1/adapter.proto

check_contract \
  "crates/proto/baselines/release-evidence-v1.binpb" \
  "83d00bbf3fe2e43d164cf50460b13c04184575c7a35eb5a6778dd5268386ea42" \
  --path crates/proto/proto/reallyme/zk/release/v1/evidence.proto \
  --path crates/proto/proto/reallyme/zk/release/v1/qualification.proto \
  --path crates/proto/proto/reallyme/zk/release/v1/native_build.proto

check_contract \
  "crates/proto/baselines/fixture-inventory-v1.binpb" \
  "84a003a72f857c52a1f99fd96292b107cfd09633178281dbc5102f641d52a56d" \
  --path crates/proto/proto/reallyme/zk/fixture/v1/inventory.proto

check_contract \
  "crates/proto/baselines/toolchain-admission-v1.binpb" \
  "607d7641c64e393638d7c8807d929746cda7f434b8a8193ca1d829ace99d2ea9" \
  --path crates/proto/proto/reallyme/zk/toolchain/v1/catalog.proto
