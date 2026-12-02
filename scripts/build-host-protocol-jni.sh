#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
OUTPUT="${ROOT}/build/native/host-protocol-jni"
: "${JAVA_HOME:?JAVA_HOME must identify the test JDK}"
mkdir -p "${OUTPUT}"
cd "${ROOT}"
cargo rustc --locked --offline -p reallyme-zk-proto-codec --features native --lib \
  --crate-type staticlib --target-dir "${OUTPUT}/cargo"
case "$(uname -s)" in
  Darwin)
    platform=darwin
    library=libreallyme_zk_platform_jni.dylib
    runtime=(-framework Security -framework CoreFoundation)
    ;;
  Linux)
    platform=linux
    library=libreallyme_zk_platform_jni.so
    runtime=(-ldl -lpthread -lm)
    ;;
  *) echo "unsupported host protocol validation platform" >&2; exit 2 ;;
esac
c++ -std=c++20 -shared -fPIC -Wall -Wextra -Werror \
  -I "${JAVA_HOME}/include" -I "${JAVA_HOME}/include/${platform}" \
  -I "${ROOT}/crates/proto-codec/include" \
  -x c++ "${ROOT}/packages/kotlin/native/jni/protocol_exchange_jni.h" \
  -x none "${OUTPUT}/cargo/debug/libreallyme_zk_proto_codec.a" \
  "${runtime[@]}" -o "${OUTPUT}/${library}"
