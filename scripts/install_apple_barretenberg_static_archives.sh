#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
STACK_ROOT="${REALLYME_ZK_LOCAL_ARTIFACT_ROOT:-${ROOT}/build/native}"
LIB_ROOT="${REALLYME_ZK_APPLE_STATIC_LIB_ROOT:-${STACK_ROOT}/apple-static-libs}"
# Original upstream binaries embed the obsolete HTTP implementation. Every
# active lane admits the separately qualified, source-built security update.
for target in darwinArm64 iosArm64 iosSimulatorArm64; do
  python3 "${ROOT}/scripts/install_barretenberg_native.py" \
    --target "${target}" --destination "${LIB_ROOT}/${target}"
done
printf 'MACOS_BB_LIB_DIR=%s\n' "${LIB_ROOT}/darwinArm64"
printf 'IOS_BB_LIB_DIR=%s\n' "${LIB_ROOT}/iosArm64"
printf 'IOS_SIM_BB_LIB_DIR=%s\n' "${LIB_ROOT}/iosSimulatorArm64"
