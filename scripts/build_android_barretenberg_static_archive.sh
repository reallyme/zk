#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
LOCAL_ARTIFACT_ROOT="${REALLYME_ZK_LOCAL_ARTIFACT_ROOT:-${ROOT}/build/native}"
OUTPUT_DIR="${OUTPUT_DIR:-${LOCAL_ARTIFACT_ROOT}/android-barretenberg-static/arm64-v8a}"
if [[ $# -gt 1 ]]; then
  printf '%s\n' 'unsupported argument' >&2
  exit 2
fi
case "${1:-}" in
  '')
    python3 "${ROOT}/scripts/install_barretenberg_native.py" \
      --target androidArm64 --destination "${OUTPUT_DIR}"
    ;;
  --verify-only)
    python3 "${ROOT}/scripts/install_barretenberg_native.py" \
      --target androidArm64 --destination "${OUTPUT_DIR}" --verify-only >/dev/null
    exit 0
    ;;
  *) printf '%s\n' 'unsupported argument' >&2; exit 2 ;;
esac
printf '%s\n' "${OUTPUT_DIR}"
