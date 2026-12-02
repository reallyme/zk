// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#include "reallyme_zk_platform_abi.h"

#include <jni.h>
#include <stdint.h>
#include <string.h>

#include <limits>
#include <new>
#include <vector>

namespace {

constexpr uint32_t kReallyMeZkPlatformStatusOk = REALLYME_ZK_PLATFORM_STATUS_OK;
constexpr uint32_t kReallyMeZkPlatformStatusNullArgument = REALLYME_ZK_PLATFORM_STATUS_NULL_ARGUMENT;
constexpr uint32_t kReallyMeZkPlatformStatusInternalFailure = REALLYME_ZK_PLATFORM_STATUS_INTERNAL_PANIC;
constexpr uint32_t kReallyMeZkPlatformStatusInvalidContext = REALLYME_ZK_PLATFORM_STATUS_INVALID_CONTEXT;
constexpr uint32_t kReallyMeZkErrorReasonBackendFailure = REALLYME_ZK_ERROR_REASON_BACKEND_FAILURE;
constexpr uint32_t kReallyMeZkErrorReasonMalformedProtobuf = REALLYME_ZK_ERROR_REASON_MALFORMED_PROTOBUF;
constexpr uint32_t kReallyMeZkErrorReasonMessageTooLarge = REALLYME_ZK_ERROR_REASON_MESSAGE_TOO_LARGE;
constexpr jsize kReallyMeMaxNativeOutputBytes = 4 * 1024 * 1024;
constexpr jsize kReallyMeMaxProviderOperationBytes =
    (256 * 1024 * 4) + (4 * 1024 * 1024 * 4) + (3 * 1024 * 1024);

void wipe_bytes(uint8_t *ptr, size_t len) noexcept {
  if (ptr == nullptr) {
    return;
  }
  volatile uint8_t *cursor = ptr;
  for (size_t index = 0; index < len; ++index) {
    cursor[index] = 0;
  }
}

struct WipingBytes {
  std::vector<uint8_t> bytes;

  WipingBytes() = default;
  WipingBytes(const WipingBytes &) = delete;
  WipingBytes &operator=(const WipingBytes &) = delete;

  ~WipingBytes() noexcept {
    wipe_bytes(bytes.data(), bytes.size());
  }
};

jlong checked_u32(uint32_t value) noexcept {
  return static_cast<jlong>(value);
}

jlongArray make_status(JNIEnv *env, uint32_t status_code, uint32_t reason_code) {
  jlong fields[2] = {
      checked_u32(status_code),
      checked_u32(reason_code),
  };
  jlongArray result = env->NewLongArray(2);
  if (result == nullptr) {
    return nullptr;
  }
  env->SetLongArrayRegion(result, 0, 2, fields);
  return result;
}

jlongArray make_context_result(JNIEnv *env,
                               uint32_t status_code,
                               uint32_t reason_code,
                               reallyme_zk_platform_context_t *context) {
  jlong handle = 0;
  static_assert(sizeof(jlong) >= sizeof(uintptr_t),
                "JNI handle must carry a native pointer");
  if (context != nullptr) {
    handle = static_cast<jlong>(reinterpret_cast<uintptr_t>(context));
  }
  jlong fields[3] = {
      checked_u32(status_code),
      checked_u32(reason_code),
      handle,
  };
  jlongArray result = env->NewLongArray(3);
  if (result != nullptr) {
    env->SetLongArrayRegion(result, 0, 3, fields);
    if (env->ExceptionCheck() == JNI_FALSE) {
      return result;
    }
  }
  // Java only owns the handle after the array write succeeds. Drop the
  // unpublished context without clearing the VM's pending exception.
  if (context != nullptr) {
    reallyme_zk_platform_context_destroy(context);
  }
  return nullptr;
}

bool copy_byte_array(JNIEnv *env,
                     jbyteArray input,
                     jsize minimum_len,
                     jsize maximum_len,
                     WipingBytes *output) {
  if (input == nullptr || output == nullptr) {
    return false;
  }
  const jsize len = env->GetArrayLength(input);
  if (len < minimum_len || len > maximum_len) {
    return false;
  }
  output->bytes.resize(static_cast<size_t>(len));
  env->GetByteArrayRegion(input,
                          0,
                          len,
                          reinterpret_cast<jbyte *>(output->bytes.data()));
  if (env->ExceptionCheck() == JNI_TRUE) {
    wipe_bytes(output->bytes.data(), output->bytes.size());
    output->bytes.clear();
    return false;
  }
  return true;
}

jobject make_dispatch_result(JNIEnv *env,
                             uint32_t status_code,
                             uint32_t reason_code,
                             jbyteArray output) {
  jclass result_class = env->FindClass("me/really/zk/ZkNativeDispatchResult");
  if (result_class == nullptr) {
    return nullptr;
  }
  jmethodID constructor = env->GetMethodID(result_class, "<init>", "(II[B)V");
  if (constructor == nullptr) {
    return nullptr;
  }
  return env->NewObject(result_class,
                        constructor,
                        static_cast<jint>(status_code),
                        static_cast<jint>(reason_code),
                        output);
}

jbyteArray empty_byte_array(JNIEnv *env) {
  return env->NewByteArray(0);
}

jobject make_failure_dispatch_result(JNIEnv *env,
                                     uint32_t status_code,
                                     uint32_t reason_code) {
  jbyteArray output = empty_byte_array(env);
  if (output == nullptr) {
    return nullptr;
  }
  return make_dispatch_result(env, status_code, reason_code, output);
}

jbyteArray copy_output(JNIEnv *env, reallyme_zk_platform_buffer_t buffer) {
  if (buffer.ptr == nullptr || buffer.len == 0 ||
      buffer.len > static_cast<size_t>(kReallyMeMaxNativeOutputBytes) ||
      buffer.len > static_cast<size_t>(std::numeric_limits<jsize>::max())) {
    return nullptr;
  }
  jbyteArray output = env->NewByteArray(static_cast<jsize>(buffer.len));
  if (output == nullptr) {
    return nullptr;
  }
  env->SetByteArrayRegion(output,
                          0,
                          static_cast<jsize>(buffer.len),
                          reinterpret_cast<const jbyte *>(buffer.ptr));
  if (env->ExceptionCheck() == JNI_TRUE) {
    return nullptr;
  }
  return output;
}

reallyme_zk_platform_context_t *context_from_handle(jlong handle) noexcept {
  if (handle == 0) {
    return nullptr;
  }
  return reinterpret_cast<reallyme_zk_platform_context_t *>(
      static_cast<uintptr_t>(handle));
}

}  // namespace

extern "C" JNIEXPORT jlongArray JNICALL
Java_me_really_zk_JniReallyMeZkPlatformNativeBridge_nativeContextCreateFromConfiguration(
    JNIEnv *env, jobject, jbyteArray configuration, jbyteArray crs_g1, jbyteArray crs_g2) {
  try {
    WipingBytes config;
    WipingBytes g1;
    WipingBytes g2;
    // Semantic mode, paths, digests and exact CRS sizes are validated in Rust.
    // These bounds only prevent the JNI adapter allocating unbounded storage.
    if (!copy_byte_array(env, configuration, 1, 2 * 1024 * 1024, &config) ||
        !copy_byte_array(env, crs_g1, 0, 128 * 1024 * 1024, &g1) ||
        !copy_byte_array(env, crs_g2, 0, 128, &g2)) {
      return make_context_result(env, kReallyMeZkPlatformStatusNullArgument,
                                 kReallyMeZkErrorReasonMalformedProtobuf, nullptr);
    }
    const auto result = reallyme_zk_platform_context_create_from_configuration(
        config.bytes.data(), config.bytes.size(), g1.bytes.data(), g1.bytes.size(),
        g2.bytes.data(), g2.bytes.size());
    return make_context_result(env, result.status_code, result.error_reason_code, result.context);
  } catch (...) {
    return make_context_result(env, kReallyMeZkPlatformStatusInternalFailure,
                               kReallyMeZkErrorReasonBackendFailure, nullptr);
  }
}

extern "C" JNIEXPORT jobject JNICALL
Java_me_really_zk_JniReallyMeZkPlatformNativeBridge_nativeDispatch(
    JNIEnv *env,
    jobject,
    jlong context_handle,
    jbyteArray request) {
  try {
    reallyme_zk_platform_context_t *context = context_from_handle(context_handle);
    if (context == nullptr) {
      return make_failure_dispatch_result(env,
                                          kReallyMeZkPlatformStatusInvalidContext,
                                          kReallyMeZkErrorReasonBackendFailure);
    }

    // Match Rust's ingress result while rejecting the length before a JNI copy.
    if (request != nullptr &&
        env->GetArrayLength(request) > kReallyMeMaxProviderOperationBytes) {
      return make_failure_dispatch_result(env,
                                          REALLYME_ZK_PLATFORM_STATUS_REQUEST_TOO_LARGE,
                                          kReallyMeZkErrorReasonMessageTooLarge);
    }

    WipingBytes request_bytes;
    if (!copy_byte_array(
            env, request, 1, kReallyMeMaxProviderOperationBytes, &request_bytes)) {
      return make_failure_dispatch_result(env,
                                          kReallyMeZkPlatformStatusNullArgument,
                                          kReallyMeZkErrorReasonMalformedProtobuf);
    }

    reallyme_zk_platform_result_t result =
        reallyme_zk_platform_dispatch(context,
                                      request_bytes.bytes.data(),
                                      request_bytes.bytes.size());

    if (result.status_code != kReallyMeZkPlatformStatusOk) {
      return make_failure_dispatch_result(env,
                                          result.status_code,
                                          result.error_reason_code);
    }
    jbyteArray output = copy_output(env, result.output);
    reallyme_zk_platform_status_t destroy_status =
        reallyme_zk_platform_buffer_destroy(result.output);
    if (output == nullptr ||
        destroy_status.status_code != kReallyMeZkPlatformStatusOk) {
      if (env->ExceptionCheck() == JNI_TRUE) {
        env->ExceptionClear();
      }
      return make_failure_dispatch_result(env,
                                          kReallyMeZkPlatformStatusInternalFailure,
                                          kReallyMeZkErrorReasonBackendFailure);
    }
    return make_dispatch_result(env,
                                result.status_code,
                                result.error_reason_code,
                                output);
  } catch (...) {
    if (env->ExceptionCheck() == JNI_TRUE) {
      env->ExceptionClear();
    }
    return make_failure_dispatch_result(env,
                                        kReallyMeZkPlatformStatusInternalFailure,
                                        kReallyMeZkErrorReasonBackendFailure);
  }
}

extern "C" JNIEXPORT jlongArray JNICALL
Java_me_really_zk_JniReallyMeZkPlatformNativeBridge_nativeContextDestroy(
    JNIEnv *env,
    jobject,
    jlong context_handle) {
  try {
    reallyme_zk_platform_context_t *context = context_from_handle(context_handle);
    reallyme_zk_platform_status_t status =
        reallyme_zk_platform_context_destroy(context);
    return make_status(env, status.status_code, status.error_reason_code);
  } catch (...) {
    if (env->ExceptionCheck() == JNI_TRUE) {
      env->ExceptionClear();
    }
    return make_status(env,
                       kReallyMeZkPlatformStatusInternalFailure,
                       kReallyMeZkErrorReasonBackendFailure);
  }
}

#include "protocol_exchange_jni.h"
