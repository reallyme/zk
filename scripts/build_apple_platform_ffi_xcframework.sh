#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

# Release packaging owns the panic strategy and source remapping. Encoded
# ambient flags would otherwise silently take precedence over RUSTFLAGS.
unset CARGO_ENCODED_RUSTFLAGS

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
MACOS_BB_LIB_DIR="${MACOS_BB_LIB_DIR:-}"
IOS_BB_LIB_DIR="${IOS_BB_LIB_DIR:-}"
IOS_SIM_BB_LIB_DIR="${IOS_SIM_BB_LIB_DIR:-}"
LOCAL_ARTIFACT_ROOT="${REALLYME_ZK_LOCAL_ARTIFACT_ROOT:-${ROOT}/build/native}"
OUTPUT_DIR="${OUTPUT_DIR:-${LOCAL_ARTIFACT_ROOT}/apple-platform-ffi}"
TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT}/target}"
if [[ "${TARGET_DIR}" != /* ]]; then
  TARGET_DIR="${ROOT}/${TARGET_DIR}"
fi
CARGO_PROFILE="${CARGO_PROFILE:-mobile-release}"
PLATFORM_FFI_FEATURES="${PLATFORM_FFI_FEATURES:-native}"
MACOS_DEPLOYMENT_TARGET="27.0"
IOS_DEPLOYMENT_TARGET="18.0"
if [[ -z "${HOME:-}" || "${HOME}" != /* ]]; then
  echo "apple platform ffi build failed: HOME must be an absolute path for source remapping" >&2
  exit 2
fi
# Keep panic locations and embedded source paths independent of the checkout.
# Rust uses the last matching map, so the repository map follows the home map.
SOURCE_REMAP_FLAG="--remap-path-prefix=${HOME}=source-root --remap-path-prefix=${ROOT}=reallyme-zk"
HEADER_DIR="${OUTPUT_DIR}/include"
XCFRAMEWORK_PATH="${OUTPUT_DIR}/ReallyMeZKPlatformFFI.xcframework"
METADATA_PATH="${OUTPUT_DIR}/ReallyMeZKPlatformFFI.xcframework.build.binpb"
CRATE="reallyme-zk-platform-ffi"
HEADER_SOURCE="${ROOT}/crates/proto-codec/include/reallyme_zk_platform_abi.h"
MODULE_MAP_SOURCE="${ROOT}/scripts/apple-platform-ffi.modulemap"
FRAMEWORK_NAME="ReallyMeZKPlatformFFI"
DYLIB_INSTALL_NAME="@rpath/${FRAMEWORK_NAME}.framework/${FRAMEWORK_NAME}"
PACKAGE_VERSION="$(sed -n 's/^version = "\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)"$/\1/p' "${ROOT}/crates/api/Cargo.toml")"
if [[ ! "${PACKAGE_VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "apple platform ffi build failed: invalid public API version" >&2
  exit 2
fi
TOOLCHAIN_LOCK="${ROOT}/circuits/toolchain-lock.json"
EXPECTED_BARRETENBERG_VERSION="6.1.0"
EXPECTED_MACOS_BB_LIB_SHA256="$(node "${ROOT}/scripts/toolchain-catalog.mjs" "${ROOT}/circuits/toolchain-lock.json" "candidateMatchedPair.barretenberg.linkableStaticLibraries.darwinArm64.sha256")"
EXPECTED_IOS_BB_LIB_SHA256="$(node "${ROOT}/scripts/toolchain-catalog.mjs" "${ROOT}/circuits/toolchain-lock.json" "candidateMatchedPair.barretenberg.linkableStaticLibraries.iosArm64.sha256")"
EXPECTED_IOS_SIM_BB_LIB_SHA256="$(node "${ROOT}/scripts/toolchain-catalog.mjs" "${ROOT}/circuits/toolchain-lock.json" "candidateMatchedPair.barretenberg.linkableStaticLibraries.iosSimulatorArm64.sha256")"

fail() {
  echo "apple platform ffi build failed: $1" >&2
  exit 2
}

require_dir() {
  local name="$1"
  local value="${!name:-}"
  if [[ -z "${value}" ]]; then
    fail "${name} must be set"
  fi
  if [[ ! -d "${value}" ]]; then
    fail "${name} does not name a directory"
  fi
  if [[ ! -f "${value}/libbb-external.a" ]]; then
    fail "${name} must contain libbb-external.a"
  fi
}

require_dir MACOS_BB_LIB_DIR
require_dir IOS_BB_LIB_DIR
require_dir IOS_SIM_BB_LIB_DIR

sha256_file() {
  shasum -a 256 "$1" | awk '{ print $1 }'
}

require_toolchain_lock_pin() {
  local value="$1"
  if ! grep -Fq "\"${value}\"" "${TOOLCHAIN_LOCK}"; then
    fail "toolchain lock does not contain reviewed pin ${value}"
  fi
}

verify_bb_lib_identity() {
  local name="$1"
  local lib_dir="$2"
  local expected_sha256="$3"
  local actual_sha256
  actual_sha256="$(sha256_file "${lib_dir}/libbb-external.a")"
  if [[ "${actual_sha256}" != "${expected_sha256}" ]]; then
    fail "${name} libbb-external.a does not match circuits/toolchain-lock.json"
  fi
}

verify_archive_deployment_target() {
  local archive="$1"
  local expected_maximum="$2"
  local incompatible_target

  incompatible_target="$(
    otool -l "${archive}" | awk -v expected_maximum="${expected_maximum}" '
      function is_greater(actual, expected, actual_parts, expected_parts, component) {
        split(actual, actual_parts, ".")
        split(expected, expected_parts, ".")
        for (component = 1; component <= 3; component += 1) {
          if ((actual_parts[component] + 0) > (expected_parts[component] + 0)) {
            return 1
          }
          if ((actual_parts[component] + 0) < (expected_parts[component] + 0)) {
            return 0
          }
        }
        return 0
      }
      $1 == "minos" && is_greater($2, expected_maximum) {
        print $2
        exit
      }
    '
  )"
  if [[ -n "${incompatible_target}" ]]; then
    fail "archive contains an object requiring deployment target ${incompatible_target}, later than ${expected_maximum}"
  fi
}

require_toolchain_lock_pin "${EXPECTED_BARRETENBERG_VERSION}"
require_toolchain_lock_pin "${EXPECTED_MACOS_BB_LIB_SHA256}"
require_toolchain_lock_pin "${EXPECTED_IOS_BB_LIB_SHA256}"
require_toolchain_lock_pin "${EXPECTED_IOS_SIM_BB_LIB_SHA256}"
verify_bb_lib_identity \
  "MACOS_BB_LIB_DIR" \
  "${MACOS_BB_LIB_DIR}" \
  "${EXPECTED_MACOS_BB_LIB_SHA256}"
verify_bb_lib_identity "IOS_BB_LIB_DIR" "${IOS_BB_LIB_DIR}" "${EXPECTED_IOS_BB_LIB_SHA256}"
verify_bb_lib_identity \
  "IOS_SIM_BB_LIB_DIR" \
  "${IOS_SIM_BB_LIB_DIR}" \
  "${EXPECTED_IOS_SIM_BB_LIB_SHA256}"
if [[ "${PLATFORM_FFI_FEATURES}" != *native* ]]; then
  fail "PLATFORM_FFI_FEATURES must include native"
fi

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

write_metadata() {
  "${ROOT}/scripts/release-evidence.sh" native-build-create apple \
    "${CARGO_PROFILE}" "${PLATFORM_FFI_FEATURES}" "${MACOS_DEPLOYMENT_TARGET}" "${IOS_DEPLOYMENT_TARGET}" \
    "${EXPECTED_BARRETENBERG_VERSION}" "$(source_closure_sha256)" \
    "$(sha256_file "${HEADER_SOURCE}")" "$(sha256_file "${MODULE_MAP_SOURCE}")" \
    "${EXPECTED_MACOS_BB_LIB_SHA256}" "$(sha256_file "${TARGET_DIR}/aarch64-apple-darwin/${CARGO_PROFILE}/libreallyme_zk_platform_ffi.dylib")" \
    "${EXPECTED_IOS_BB_LIB_SHA256}" "$(sha256_file "${TARGET_DIR}/aarch64-apple-ios/${CARGO_PROFILE}/libreallyme_zk_platform_ffi.dylib")" \
    "${EXPECTED_IOS_SIM_BB_LIB_SHA256}" "$(sha256_file "${TARGET_DIR}/aarch64-apple-ios-sim/${CARGO_PROFILE}/libreallyme_zk_platform_ffi.dylib")" >"${METADATA_PATH}"
}

rm -rf "${OUTPUT_DIR}"
mkdir -p "${HEADER_DIR}"
cp "${HEADER_SOURCE}" "${HEADER_DIR}/reallyme_zk_platform_abi.h"
cp "${MODULE_MAP_SOURCE}" "${HEADER_DIR}/module.modulemap"

build_target() {
  local target="$1"
  local bb_lib_dir="$2"
  local target_cflags=""

  case "${target}" in
    aarch64-apple-darwin)
      target_cflags="-mmacosx-version-min=${MACOS_DEPLOYMENT_TARGET}"
      ;;
    aarch64-apple-ios)
      target_cflags="-miphoneos-version-min=${IOS_DEPLOYMENT_TARGET}"
      ;;
    aarch64-apple-ios-sim)
      target_cflags="-mios-simulator-version-min=${IOS_DEPLOYMENT_TARGET}"
      ;;
  esac

  (
    cd "${ROOT}"
    MACOSX_DEPLOYMENT_TARGET="${MACOS_DEPLOYMENT_TARGET}" \
      IPHONEOS_DEPLOYMENT_TARGET="${IOS_DEPLOYMENT_TARGET}" \
      CFLAGS="${CFLAGS:+${CFLAGS} }${target_cflags}" \
      REALLYME_BARRETENBERG_LIB_DIR="${bb_lib_dir}" \
      RUSTFLAGS="${SOURCE_REMAP_FLAG}" \
      cargo rustc \
        --lib --crate-type cdylib \
        --manifest-path "${ROOT}/Cargo.toml" \
        --target-dir "${TARGET_DIR}" \
        --profile "${CARGO_PROFILE}" \
        --locked \
        --target "${target}" \
        -p "${CRATE}" \
        --features "${PLATFORM_FFI_FEATURES}" \
        -- -C "link-arg=-Wl,-install_name,${DYLIB_INSTALL_NAME}" \
        -C "linker=${ROOT}/scripts/apple-platform-ffi-linker.py"
  )
}

build_target "aarch64-apple-darwin" "${MACOS_BB_LIB_DIR}"
build_target "aarch64-apple-ios" "${IOS_BB_LIB_DIR}"
build_target "aarch64-apple-ios-sim" "${IOS_SIM_BB_LIB_DIR}"

verify_archive_deployment_target "${MACOS_BB_LIB_DIR}/libbb-external.a" "${MACOS_DEPLOYMENT_TARGET}"
verify_archive_deployment_target "${IOS_BB_LIB_DIR}/libbb-external.a" "${IOS_DEPLOYMENT_TARGET}"
verify_archive_deployment_target "${IOS_SIM_BB_LIB_DIR}/libbb-external.a" "${IOS_DEPLOYMENT_TARGET}"

make_framework() {
  local target="$1"
  local deployment_target="$2"
  local library="${TARGET_DIR}/${target}/${CARGO_PROFILE}/libreallyme_zk_platform_ffi.dylib"
  local framework="${OUTPUT_DIR}/frameworks/${target}/${FRAMEWORK_NAME}.framework"

  verify_archive_deployment_target "${library}" "${deployment_target}"
  "${ROOT}/scripts/check-platform-ffi-symbols.sh" apple "${library}"
  if strings "${library}" | grep -F "${HOME}" >/dev/null; then
    fail "${target} library contains a build-host home path"
  fi
  mkdir -p "${framework}/Headers" "${framework}/Modules"
  cp "${library}" "${framework}/${FRAMEWORK_NAME}"
  cp "${HEADER_SOURCE}" "${framework}/Headers/"
  cp "${MODULE_MAP_SOURCE}" "${framework}/Modules/module.modulemap"
  cat >"${framework}/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "https://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key><string>${FRAMEWORK_NAME}</string>
  <key>CFBundleIdentifier</key><string>me.really.zk.platform.ffi</string>
  <key>CFBundleName</key><string>${FRAMEWORK_NAME}</string>
  <key>CFBundlePackageType</key><string>FMWK</string>
  <key>CFBundleShortVersionString</key><string>${PACKAGE_VERSION}</string>
  <key>CFBundleVersion</key><string>${PACKAGE_VERSION}</string>
</dict>
</plist>
PLIST
}

# A separate dynamic image keeps ZK's Rust unwind runtime private when an app
# also links another Rust provider, such as Codec's static XCFramework.
make_framework aarch64-apple-darwin "${MACOS_DEPLOYMENT_TARGET}"
make_framework aarch64-apple-ios "${IOS_DEPLOYMENT_TARGET}"
make_framework aarch64-apple-ios-sim "${IOS_DEPLOYMENT_TARGET}"

xcodebuild -create-xcframework \
  -framework "${OUTPUT_DIR}/frameworks/aarch64-apple-darwin/${FRAMEWORK_NAME}.framework" \
  -framework "${OUTPUT_DIR}/frameworks/aarch64-apple-ios/${FRAMEWORK_NAME}.framework" \
  -framework "${OUTPUT_DIR}/frameworks/aarch64-apple-ios-sim/${FRAMEWORK_NAME}.framework" \
  -output "${XCFRAMEWORK_PATH}"

python3 "${ROOT}/scripts/normalize_xcframework_info.py" "${XCFRAMEWORK_PATH}/Info.plist"

write_metadata
printf '%s\n' "${XCFRAMEWORK_PATH}"
