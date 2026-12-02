// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#ifndef REALLYME_ZK_PROTOCOL_EXCHANGE_JNI_H_
#define REALLYME_ZK_PROTOCOL_EXCHANGE_JNI_H_

#include <jni.h>
#include <cstdint>
#include <vector>
#include <new>
#include "reallyme_zk_platform_abi.h"

namespace reallyme_protocol {
constexpr jsize kMaxExchangeBytes = 21 * 1024 * 1024;
// Copying avoids holding a managed array pinned while Rust admits a request.
// The temporary owner is unique and wipes on every success or unwind path.
struct WipingInputCopy {
  std::vector<uint8_t> bytes;
  uint32_t error_reason = REALLYME_ZK_ERROR_REASON_MALFORMED_PROTOBUF;
  WipingInputCopy() = default;
  WipingInputCopy(const WipingInputCopy &) = delete;
  WipingInputCopy &operator=(const WipingInputCopy &) = delete;
  ~WipingInputCopy() {
    volatile uint8_t *cursor = bytes.data();
    for (size_t index = 0; index < bytes.size(); ++index) cursor[index] = 0;
  }
  bool copy(JNIEnv *env, jbyteArray input) {
    if (input == nullptr) return false;
    const auto length = env->GetArrayLength(input);
    if (length < 0) return false;
    if (length > kMaxExchangeBytes) {
      error_reason = REALLYME_ZK_ERROR_REASON_MESSAGE_TOO_LARGE;
      return false;
    }
    bytes.resize(static_cast<size_t>(length));
    if (length != 0) env->GetByteArrayRegion(input, 0, length, reinterpret_cast<jbyte *>(bytes.data()));
    return env->ExceptionCheck() != JNI_TRUE;
  }
};
}  // namespace reallyme_protocol

extern "C" JNIEXPORT jint JNICALL
Java_me_really_zk_JniReallyMeZkPlatformNativeBridge_nativeValidateExchange(
    JNIEnv *env, jobject, jbyteArray request, jbyteArray response) {
  try {
    reallyme_protocol::WipingInputCopy request_copy;
    reallyme_protocol::WipingInputCopy response_copy;
    if (!request_copy.copy(env, request)) return static_cast<jint>(request_copy.error_reason);
    if (!response_copy.copy(env, response)) return static_cast<jint>(response_copy.error_reason);
    const auto result = reallyme_zk_platform_validate_exchange(
        request_copy.bytes.data(), request_copy.bytes.size(),
        response_copy.bytes.data(), response_copy.bytes.size());
    return static_cast<jint>(result.error_reason_code);
  } catch (const std::bad_alloc &) {
    return REALLYME_ZK_ERROR_REASON_RESOURCE_EXHAUSTED;
  } catch (...) {
    return REALLYME_ZK_ERROR_REASON_BACKEND_FAILURE;
  }
}
extern "C" JNIEXPORT jint JNICALL
Java_me_really_zk_JniReallyMeZkPlatformNativeBridge_nativeValidateRequest(
    JNIEnv *env, jobject, jbyteArray request) {
  try {
    reallyme_protocol::WipingInputCopy input;
    if (!input.copy(env, request)) return static_cast<jint>(input.error_reason);
    const auto result = reallyme_zk_platform_validate_request(input.bytes.data(), input.bytes.size());
    return static_cast<jint>(result.error_reason_code);
  } catch (const std::bad_alloc &) {
    return REALLYME_ZK_ERROR_REASON_RESOURCE_EXHAUSTED;
  } catch (...) {
    return REALLYME_ZK_ERROR_REASON_BACKEND_FAILURE;
  }
}
#endif  // REALLYME_ZK_PROTOCOL_EXCHANGE_JNI_H_
