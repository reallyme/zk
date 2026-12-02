#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
LOCAL_ARTIFACT_ROOT="${REALLYME_ZK_LOCAL_ARTIFACT_ROOT:-${ROOT}/build/native}"
OUTPUT_DIR="${OUTPUT_DIR:-${LOCAL_ARTIFACT_ROOT}/apple-platform-ffi}"
XCFRAMEWORK_PATH="${OUTPUT_DIR}/ReallyMeZKPlatformFFI.xcframework"
METADATA_PATH="${OUTPUT_DIR}/ReallyMeZKPlatformFFI.xcframework.build.binpb"
HEADER_SOURCE="${ROOT}/crates/proto-codec/include/reallyme_zk_platform_abi.h"
MODULE_MAP_SOURCE="${ROOT}/scripts/apple-platform-ffi.modulemap"
TOOLCHAIN_LOCK="${ROOT}/circuits/toolchain-lock.json"
EXPECTED_BARRETENBERG_VERSION="6.1.0"
EXPECTED_CARGO_PROFILE="mobile-release"
EXPECTED_CARGO_FEATURES="native"
EXPECTED_MACOS_DEPLOYMENT_TARGET="27.0"
EXPECTED_IOS_DEPLOYMENT_TARGET="18.0"
EXPECTED_MACOS_BB_LIB_SHA256="$(node "${ROOT}/scripts/toolchain-catalog.mjs" "${ROOT}/circuits/toolchain-lock.json" "candidateMatchedPair.barretenberg.linkableStaticLibraries.darwinArm64.sha256")"
EXPECTED_IOS_BB_LIB_SHA256="$(node "${ROOT}/scripts/toolchain-catalog.mjs" "${ROOT}/circuits/toolchain-lock.json" "candidateMatchedPair.barretenberg.linkableStaticLibraries.iosArm64.sha256")"
EXPECTED_IOS_SIM_BB_LIB_SHA256="$(node "${ROOT}/scripts/toolchain-catalog.mjs" "${ROOT}/circuits/toolchain-lock.json" "candidateMatchedPair.barretenberg.linkableStaticLibraries.iosSimulatorArm64.sha256")"

fail() {
  echo "apple platform ffi freshness check failed: $1" >&2
  exit 2
}

sha256_file() {
  if [[ ! -f "$1" ]]; then
    fail "missing file $1"
  fi
  shasum -a 256 "$1" | awk '{ print $1 }'
}

require_toolchain_lock_pin() {
  local value="$1"
  if ! grep -Fq "\"${value}\"" "${TOOLCHAIN_LOCK}"; then
    fail "toolchain lock does not contain reviewed pin ${value}"
  fi
}

source_closure_file_hash_lines() {
  (
    cd "${ROOT}"
    {
      printf '%s\n' Cargo.lock Cargo.toml circuits/toolchain-lock.json rust-toolchain.toml \
        scripts/apple-platform-ffi.modulemap scripts/apple-platform-ffi-linker.py \
        scripts/build_apple_platform_ffi_xcframework.sh
      find \
        crates/api \
        crates/artifacts \
        crates/backend-bb \
        crates/noir-witness-core \
        crates/platform-ffi \
        crates/proto \
        crates/proto-codec \
        -type f \
        \( -name '*.rs' -o -name '*.toml' -o -name '*.cc' -o -name '*.h' -o -name '*.modulemap' \) \
        -not -path '*/tests/*' \
        -not -name 'tests.rs' \
        -not -name '*_tests.rs' \
        -not -path '*/src/bin/*' \
        -not -path '*/target/*' \
        -print
    } | LC_ALL=C sort | while IFS= read -r source_path; do
      printf '%s\t%s\n' "${source_path}" "$(sha256_file "${ROOT}/${source_path}")"
    done
  )
}

source_closure_sha256() {
  source_closure_file_hash_lines | shasum -a 256 | awk '{ print $1 }'
}

if [[ ! -d "${XCFRAMEWORK_PATH}" ]]; then
  fail "missing ${XCFRAMEWORK_PATH}; run scripts/build_apple_platform_ffi_xcframework.sh"
fi
if [[ ! -f "${METADATA_PATH}" ]]; then
  fail "missing build metadata; rebuild the Apple platform FFI XCFramework"
fi
require_toolchain_lock_pin "${EXPECTED_BARRETENBERG_VERSION}"
require_toolchain_lock_pin "${EXPECTED_MACOS_BB_LIB_SHA256}"
require_toolchain_lock_pin "${EXPECTED_IOS_BB_LIB_SHA256}"
require_toolchain_lock_pin "${EXPECTED_IOS_SIM_BB_LIB_SHA256}"
  "${ROOT}/scripts/release-evidence.sh" native-build-verify "${METADATA_PATH}" apple \
    "${EXPECTED_CARGO_PROFILE}" "${EXPECTED_CARGO_FEATURES}" "${EXPECTED_MACOS_DEPLOYMENT_TARGET}" "${EXPECTED_IOS_DEPLOYMENT_TARGET}" \
    "${EXPECTED_BARRETENBERG_VERSION}" "$(source_closure_sha256)" \
    "$(sha256_file "${HEADER_SOURCE}")" "$(sha256_file "${MODULE_MAP_SOURCE}")" \
    "${EXPECTED_MACOS_BB_LIB_SHA256}" "$(sha256_file "${XCFRAMEWORK_PATH}/macos-arm64/ReallyMeZKPlatformFFI.framework/ReallyMeZKPlatformFFI")" \
    "${EXPECTED_IOS_BB_LIB_SHA256}" "$(sha256_file "${XCFRAMEWORK_PATH}/ios-arm64/ReallyMeZKPlatformFFI.framework/ReallyMeZKPlatformFFI")" \
    "${EXPECTED_IOS_SIM_BB_LIB_SHA256}" "$(sha256_file "${XCFRAMEWORK_PATH}/ios-arm64-simulator/ReallyMeZKPlatformFFI.framework/ReallyMeZKPlatformFFI")" || fail "protobuf build receipt does not match reviewed inputs and libraries"

echo "apple platform ffi freshness check passed"
