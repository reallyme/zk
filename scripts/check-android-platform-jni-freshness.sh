#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
LOCAL_ARTIFACT_ROOT="${REALLYME_ZK_LOCAL_ARTIFACT_ROOT:-${ROOT}/build/native}"
PLATFORM_FFI_DIR="${PLATFORM_FFI_DIR:-${LOCAL_ARTIFACT_ROOT}/android-platform-ffi/arm64-v8a}"
OUTPUT_ROOT="${OUTPUT_ROOT:-${LOCAL_ARTIFACT_ROOT}/android-platform-jni}"
EXPECTED_CARGO_FEATURES="${EXPECTED_CARGO_FEATURES:-native}"
OUTPUT_DIR="${OUTPUT_DIR:-${OUTPUT_ROOT}/arm64-v8a}"
METADATA_PATH="${METADATA_PATH:-${OUTPUT_ROOT}/ReallyMeZKPlatformJNI.build.binpb}"
JNI_SOURCE="${ROOT}/packages/kotlin/native/jni/reallyme_zk_platform_jni.cc"
JNI_EXPORTS="${ROOT}/packages/kotlin/native/jni/reallyme_zk_platform_jni.map"
PLATFORM_ARCHIVE="${PLATFORM_FFI_DIR}/libreallyme_zk_platform_ffi.a"
PLATFORM_LIBDEFLATE="${PLATFORM_FFI_DIR}/libdeflate.a"
PLATFORM_METADATA="${PLATFORM_FFI_DIR}/ReallyMeZKPlatformFFI.build.binpb"
PLATFORM_HEADER="${PLATFORM_FFI_DIR}/reallyme_zk_platform_abi.h"
JNI_LIBRARY="${OUTPUT_DIR}/libreallyme_zk_platform_jni.so"
LIBCXX_SHARED="${OUTPUT_DIR}/libc++_shared.so"
SOURCE_CLOSURE_SCRIPT="${ROOT}/scripts/android-platform-jni-source-closure.sh"

fail() {
  echo "android platform jni freshness check failed: $1" >&2
  exit 2
}

sha256_file() {
  shasum -a 256 "$1" | awk '{print $1}'
}

source_closure_sha256() {
  "${SOURCE_CLOSURE_SCRIPT}" | shasum -a 256 | awk '{print $1}'
}

platform_source_closure_sha256() {
  (
    cd "${ROOT}"
    {
      printf '%s\n' Cargo.lock Cargo.toml circuits/toolchain-lock.json rust-toolchain.toml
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
    } | sort | while IFS= read -r source_path; do
      printf '%s\t%s\n' "${source_path}" "$(sha256_file "${ROOT}/${source_path}")"
    done
  ) | shasum -a 256 | awk '{ print $1 }'
}

require_file() {
  if [[ ! -f "$1" ]]; then
    fail "missing required file $1"
  fi
}

require_file "${METADATA_PATH}"
require_file "${PLATFORM_ARCHIVE}"
require_file "${PLATFORM_LIBDEFLATE}"
require_file "${PLATFORM_METADATA}"
require_file "${PLATFORM_HEADER}"
require_file "${JNI_SOURCE}"
require_file "${JNI_EXPORTS}"
require_file "${JNI_LIBRARY}"
require_file "${LIBCXX_SHARED}"
require_file "${SOURCE_CLOSURE_SCRIPT}"
if [[ ! -x "${SOURCE_CLOSURE_SCRIPT}" ]]; then
  fail "Android JNI source closure script is not executable"
fi

if [[ "${EXPECTED_CARGO_FEATURES}" != "native" &&
      "${EXPECTED_CARGO_FEATURES}" != "native,diagnostic-exact-source" ]]; then
  fail "requested Android Cargo feature set is unsupported"
fi
if [[ "${EXPECTED_CARGO_FEATURES}" == "native,diagnostic-exact-source" &&
      "${OUTPUT_ROOT}" == "${LOCAL_ARTIFACT_ROOT}/android-platform-jni" ]]; then
  fail "diagnostic freshness must use a separate output root"
fi
"${ROOT}/scripts/release-evidence.sh" native-build-verify "${PLATFORM_METADATA}" android-platform \
  mobile-release "${EXPECTED_CARGO_FEATURES}" "$(platform_source_closure_sha256)" \
  "$(sha256_file "${PLATFORM_ARCHIVE}")" "$(sha256_file "${PLATFORM_HEADER}")" \
  "$(sha256_file "${PLATFORM_LIBDEFLATE}")" || fail "Android platform protobuf receipt is stale"
  "${ROOT}/scripts/release-evidence.sh" native-build-verify "${METADATA_PATH}" android-jni \
    "$(source_closure_sha256)" "$(sha256_file "${PLATFORM_ARCHIVE}")" \
    "$(sha256_file "${PLATFORM_LIBDEFLATE}")" "$(sha256_file "${PLATFORM_HEADER}")" \
    "$(sha256_file "${PLATFORM_METADATA}")" "$(sha256_file "${JNI_SOURCE}")" \
    "$(sha256_file "${JNI_EXPORTS}")" \
    "$(sha256_file "${OUTPUT_DIR}/libreallyme_zk_platform_jni.so")" \
    "$(sha256_file "${OUTPUT_DIR}/libc++_shared.so")" || fail "Android JNI protobuf receipt is stale"

"${ROOT}/scripts/check-platform-ffi-symbols.sh" android-jni "${JNI_LIBRARY}"
printf '%s\n' "android platform jni freshness check passed"
