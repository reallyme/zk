// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Exercise the private handoff used by both JNI context constructors without
// adding a production export for fault injection.
#include "../jni/reallyme_zk_platform_jni.cc"

#include <array>
#include <cassert>
#include <cstdlib>

namespace {

enum class Fault { None, Allocate, Write };

struct Handoff {
  Fault fault;
  bool exception = false;
  size_t writes = 0;
  size_t destroyed = 0;
  std::array<jlong, 3> fields{};
};

Handoff handoff{};
_jlongArray array;
uint8_t context_token = 0;

reallyme_zk_platform_context_t *test_context() {
  // The test uses this address as an opaque, non-null identity.
  return reinterpret_cast<reallyme_zk_platform_context_t *>(&context_token);
}

jlongArray JNICALL new_long_array(JNIEnv *, jsize length) {
  assert(length == 3);
  if (handoff.fault == Fault::Allocate) {
    handoff.exception = true;
    return nullptr;
  }
  return &array;
}

void JNICALL set_long_array_region(JNIEnv *, jlongArray output, jsize start,
                                   jsize length, const jlong *fields) {
  assert(output == &array && start == 0 && length == 3);
  ++handoff.writes;
  for (size_t field = 0; field < handoff.fields.size(); ++field) {
    handoff.fields[field] = fields[field];
  }
  handoff.exception = handoff.fault == Fault::Write;
}

jboolean JNICALL exception_check(JNIEnv *) {
  return handoff.exception ? JNI_TRUE : JNI_FALSE;
}

}  // namespace

// The other ABI calls are outside this test. Trap if the handoff invokes one.
extern "C" reallyme_zk_platform_context_result_t
reallyme_zk_platform_context_create(const uint8_t *, size_t, const uint8_t *,
                                    size_t, const uint8_t *, size_t,
                                    const uint8_t *, size_t, const uint8_t *,
                                    size_t, uint32_t) {
  std::abort();
}

extern "C" reallyme_zk_platform_context_result_t
reallyme_zk_platform_context_create_with_crs_files(
    const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t,
    const uint8_t *, size_t, const uint8_t *, size_t, uint32_t) {
  std::abort();
}

extern "C" reallyme_zk_platform_result_t reallyme_zk_platform_dispatch(
    reallyme_zk_platform_context_t *, const uint8_t *, size_t) {
  std::abort();
}

extern "C" reallyme_zk_platform_status_t reallyme_zk_platform_buffer_destroy(
    reallyme_zk_platform_buffer_t) {
  std::abort();
}

extern "C" reallyme_zk_platform_status_t reallyme_zk_platform_context_destroy(
    reallyme_zk_platform_context_t *context) {
  assert(context == test_context());
  ++handoff.destroyed;
  return {};
}

int main() {
  JNINativeInterface_ functions{};
  functions.NewLongArray = new_long_array;
  functions.SetLongArrayRegion = set_long_array_region;
  functions.ExceptionCheck = exception_check;
  JNIEnv env{&functions};

  handoff = Handoff{Fault::None};
  assert(make_context_result(&env, 0, 0, test_context()) == &array);
  assert(handoff.writes == 1 && handoff.destroyed == 0 && !handoff.exception);
  assert(handoff.fields[0] == 0 && handoff.fields[1] == 0);
  assert(handoff.fields[2] ==
         static_cast<jlong>(reinterpret_cast<uintptr_t>(test_context())));

  for (Fault fault : {Fault::Allocate, Fault::Write}) {
    handoff = Handoff{fault};
    assert(make_context_result(&env, 0, 0, test_context()) == nullptr);
    assert(handoff.writes == (fault == Fault::Write ? 1U : 0U));
    assert(handoff.destroyed == 1 && handoff.exception);

    handoff = Handoff{fault};
    assert(make_context_result(&env, 7, 12, nullptr) == nullptr);
    assert(handoff.destroyed == 0 && handoff.exception);
  }
}
