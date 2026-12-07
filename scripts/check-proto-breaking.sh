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
  "1d977e7ea48b8e646c7fe63fb55e776933163caf612a171aee44d82f0a58035c" \
  --path crates/proto/proto/reallyme/zk/v1/capabilities.proto \
  --path crates/proto/proto/reallyme/zk/v1/manifest.proto \
  --path crates/proto/proto/reallyme/zk/v1/zk_service.proto \
  --path crates/proto/proto/reallyme/zk/v1/adapter.proto

check_contract \
  "crates/proto/baselines/release-evidence-v1.binpb" \
  "217aa5c92c705f83646a065f4af87316bfb18d8e5417d9a0489908d24b3f0050" \
  --path crates/proto/proto/reallyme/zk/release/v1/evidence.proto \
  --path crates/proto/proto/reallyme/zk/release/v1/qualification.proto \
  --path crates/proto/proto/reallyme/zk/release/v1/native_build.proto

check_contract \
  "crates/proto/baselines/fixture-inventory-v1.binpb" \
  "84a003a72f857c52a1f99fd96292b107cfd09633178281dbc5102f641d52a56d" \
  --path crates/proto/proto/reallyme/zk/fixture/v1/inventory.proto

check_contract \
  "crates/proto/baselines/toolchain-admission-v1.binpb" \
  "6369da12c3b827aa56fc7dd7fa142c002ee5c4f0e14ae6e41ac81870cee28c0e" \
  --path crates/proto/proto/reallyme/zk/toolchain/v1/catalog.proto
