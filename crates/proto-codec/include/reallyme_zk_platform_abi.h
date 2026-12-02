// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#ifndef REALLYME_ZK_PLATFORM_ABI_H_
#define REALLYME_ZK_PLATFORM_ABI_H_

#include <stddef.h>
#include <stdint.h>
// BEGIN PROTOBUF CONTRACT
// Generated from the canonical protobuf descriptor. DO NOT EDIT.
#define REALLYME_ZK_ERROR_REASON_UNSPECIFIED 0u
#define REALLYME_ZK_ERROR_REASON_UNKNOWN_CIRCUIT 1u
#define REALLYME_ZK_ERROR_REASON_UNSUPPORTED_CIRCUIT 2u
#define REALLYME_ZK_ERROR_REASON_EMPTY_INPUT 3u
#define REALLYME_ZK_ERROR_REASON_PROOF_TOO_LARGE 4u
#define REALLYME_ZK_ERROR_REASON_PUBLIC_INPUTS_TOO_LARGE 5u
#define REALLYME_ZK_ERROR_REASON_LENGTH_OVERFLOW 6u
#define REALLYME_ZK_ERROR_REASON_INVALID_PROOF_ENCODING 7u
#define REALLYME_ZK_ERROR_REASON_INVALID_PROOF 8u
#define REALLYME_ZK_ERROR_REASON_BINDING_MISMATCH 9u
#define REALLYME_ZK_ERROR_REASON_ARTIFACT_MISMATCH 10u
#define REALLYME_ZK_ERROR_REASON_BACKEND_UNAVAILABLE 11u
#define REALLYME_ZK_ERROR_REASON_BACKEND_FAILURE 12u
#define REALLYME_ZK_ERROR_REASON_INVALID_PUBLIC_INPUT_NAME 13u
#define REALLYME_ZK_ERROR_REASON_PUBLIC_KEY_TOO_LARGE 14u
#define REALLYME_ZK_ERROR_REASON_CLAIM_PAYLOAD_TOO_LARGE 15u
#define REALLYME_ZK_ERROR_REASON_INVALID_CLAIM_PROOF_BUNDLE 16u
#define REALLYME_ZK_ERROR_REASON_DUPLICATE_STAGE 17u
#define REALLYME_ZK_ERROR_REASON_MISSING_STAGE 18u
#define REALLYME_ZK_ERROR_REASON_STAGE_MISMATCH 19u
#define REALLYME_ZK_ERROR_REASON_WITNESS_TOO_LARGE 20u
#define REALLYME_ZK_ERROR_REASON_MALFORMED_PROTOBUF 21u
#define REALLYME_ZK_ERROR_REASON_MALFORMED_JSON 22u
#define REALLYME_ZK_ERROR_REASON_MISSING_OPERATION 23u
#define REALLYME_ZK_ERROR_REASON_UNSUPPORTED_TRANSPORT 24u
#define REALLYME_ZK_ERROR_REASON_MESSAGE_TOO_LARGE 25u
#define REALLYME_ZK_ERROR_REASON_ARTIFACT_TOO_LARGE 26u
#define REALLYME_ZK_ERROR_REASON_UNSUPPORTED_PROOF_SUITE 27u
#define REALLYME_ZK_ERROR_REASON_UNTRUSTED_ISSUER 28u
#define REALLYME_ZK_ERROR_REASON_PRESENTATION_EXPIRED 29u
#define REALLYME_ZK_ERROR_REASON_PRESENTATION_EXPIRY_TOO_FAR 30u
#define REALLYME_ZK_ERROR_REASON_RESOURCE_EXHAUSTED 31u
#define REALLYME_ZK_PLATFORM_CRS_MODE_UNSPECIFIED 0u
#define REALLYME_ZK_PLATFORM_CRS_MODE_VERIFIER_ONLY 1u
#define REALLYME_ZK_PLATFORM_CRS_MODE_FULL_PROVER 2u
#define REALLYME_ZK_PLATFORM_STATUS_OK 0u
#define REALLYME_ZK_PLATFORM_STATUS_NULL_ARGUMENT 1u
#define REALLYME_ZK_PLATFORM_STATUS_INVALID_ERROR_REASON 2u
#define REALLYME_ZK_PLATFORM_STATUS_REQUEST_TOO_LARGE 3u
#define REALLYME_ZK_PLATFORM_STATUS_ENCODE_FAILURE 4u
#define REALLYME_ZK_PLATFORM_STATUS_INTERNAL_PANIC 5u
#define REALLYME_ZK_PLATFORM_STATUS_INVALID_BUFFER 6u
#define REALLYME_ZK_PLATFORM_STATUS_INVALID_CONTEXT 7u
#define REALLYME_ZK_PLATFORM_STATUS_INVALID_MODE 8u
#define REALLYME_ZK_PLATFORM_STATUS_DISPATCH_BUSY 9u
// END PROTOBUF CONTRACT

#ifdef __cplusplus
extern "C" {
#endif



typedef struct reallyme_zk_platform_buffer {
  uint8_t *ptr;
  size_t len;
  size_t capacity;
  size_t owner_id;
} reallyme_zk_platform_buffer_t;

typedef struct reallyme_zk_platform_status {
  uint32_t status_code;
  uint32_t error_reason_code;
} reallyme_zk_platform_status_t;

typedef struct reallyme_zk_platform_result {
  uint32_t status_code;
  uint32_t error_reason_code;
  reallyme_zk_platform_buffer_t output;
} reallyme_zk_platform_result_t;

typedef struct reallyme_zk_platform_context reallyme_zk_platform_context_t;

typedef struct reallyme_zk_platform_context_result {
  uint32_t status_code;
  uint32_t error_reason_code;
  reallyme_zk_platform_context_t *context;
} reallyme_zk_platform_context_result_t;

// Encodes a canonical reallyme.zk.v1.ZkProviderOperationResponse failure
// envelope bound to the SHA-256 of the supplied request bytes. The request may
// be malformed; the error_reason_code must be a defined ZkErrorReason value.
reallyme_zk_platform_result_t reallyme_zk_platform_encode_failure_response(
    const uint8_t *request_ptr, size_t request_len,
    uint32_t error_reason_code);

// Validates a canonical request before invoking an injected transport.
reallyme_zk_platform_status_t reallyme_zk_platform_validate_request(
    const uint8_t *request_ptr, size_t request_len);

// Validates both canonical envelopes, request digest, operation kind, circuit,
// suite and session bindings independently of the transport implementation.
reallyme_zk_platform_status_t reallyme_zk_platform_validate_exchange(
    const uint8_t *request_ptr, size_t request_len,
    const uint8_t *response_ptr, size_t response_len);

// Accepts canonical reallyme.zk.v1.ZkPlatformContextConfiguration bytes.
// CRS buffers are borrowed resources only for the buffers source; pass empty
// buffers for file-backed CRS. All semantic configuration is protobuf-owned.
reallyme_zk_platform_context_result_t
reallyme_zk_platform_context_create_from_configuration(
    const uint8_t *configuration_ptr, size_t configuration_len,
    const uint8_t *crs_g1_ptr, size_t crs_g1_len,
    const uint8_t *crs_g2_ptr, size_t crs_g2_len);

// Creates a pinned platform provider context. The artifact root is a UTF-8
// absolute path. The release index is a canonical ZkReleaseIndex protobuf and
// must match the caller's out-of-band approved SHA-256 digest. The CRS buffers
// must match the repository-pinned hashes for the selected mode.
reallyme_zk_platform_context_result_t reallyme_zk_platform_context_create(
    const uint8_t *artifact_root_ptr, size_t artifact_root_len,
    const uint8_t *release_index_ptr, size_t release_index_len,
    const uint8_t *release_index_sha256_ptr, size_t release_index_sha256_len,
    const uint8_t *crs_g1_ptr, size_t crs_g1_len, const uint8_t *crs_g2_ptr,
    size_t crs_g2_len, uint32_t crs_mode);

// Creates a pinned platform provider context from UTF-8 absolute CRS file
// paths. The native implementation opens the CRS files, enforces exact profile
// lengths, and validates repository-pinned hashes before initialization.
reallyme_zk_platform_context_result_t
reallyme_zk_platform_context_create_with_crs_files(
    const uint8_t *artifact_root_ptr, size_t artifact_root_len,
    const uint8_t *release_index_ptr, size_t release_index_len,
    const uint8_t *release_index_sha256_ptr, size_t release_index_sha256_len,
    const uint8_t *crs_g1_path_ptr, size_t crs_g1_path_len,
    const uint8_t *crs_g2_path_ptr, size_t crs_g2_path_len,
    uint32_t crs_mode);

// Dispatches one canonical ZkProviderOperationRequest through the pinned
// context and returns a canonical ZkProviderOperationResponse on success.
reallyme_zk_platform_result_t reallyme_zk_platform_dispatch(
    reallyme_zk_platform_context_t *context, const uint8_t *request_ptr,
    size_t request_len);

// Destroys a context returned by reallyme_zk_platform_context_create.
reallyme_zk_platform_status_t reallyme_zk_platform_context_destroy(
    reallyme_zk_platform_context_t *context);

// Zeroizes and releases a non-null output returned by this ABI. The buffer
// descriptor is opaque to callers and must be destroyed exactly once.
reallyme_zk_platform_status_t reallyme_zk_platform_buffer_destroy(
    reallyme_zk_platform_buffer_t buffer);

#ifdef __cplusplus
}
#endif

#endif  // REALLYME_ZK_PLATFORM_ABI_H_
