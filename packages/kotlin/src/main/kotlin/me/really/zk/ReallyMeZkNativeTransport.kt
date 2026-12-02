// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.zk

import reallyme.zk.v1.Manifest

internal fun dispatchNativeOperation(
    contextHandle: Long,
    bridgeProvider: () -> ReallyMeZkPlatformNativeBridge,
    request: Manifest.ZkProviderOperationRequest,
): Manifest.ZkProviderOperationResponse = dispatchEncodedRequest(contextHandle, bridgeProvider, request.toByteArray())

internal fun dispatchEncodedRequest(
    contextHandle: Long,
    bridgeProvider: () -> ReallyMeZkPlatformNativeBridge,
    requestBytes: ByteArray,
): Manifest.ZkProviderOperationResponse {
    try {
        JniReallyMeZkPlatformNativeBridge.validateRequest(requestBytes)
        val result = mapNativeLinkageFailure { bridgeProvider().dispatch(contextHandle, requestBytes) }
        return try {
            validateNativeDispatchStatus(result.statusCode)
            // Validation is linked Rust code, independent of the injected bridge.
            JniReallyMeZkPlatformNativeBridge.validateExchange(requestBytes, result.output)
            parseOperationResponse(result.output)
        } finally {
            result.output.fill(0)
        }
    } finally {
        requestBytes.fill(0)
    }
}

internal fun validateNativeDispatchStatus(statusCode: Int) {
    if (statusCode != REALLYME_ZK_PLATFORM_STATUS_OK) {
        val reason =
            when (statusCode) {
                REALLYME_ZK_PLATFORM_STATUS_INVALID_CONTEXT -> ZkProviderFailureReason.PROVIDER_UNAVAILABLE
                REALLYME_ZK_PLATFORM_STATUS_DISPATCH_BUSY -> ZkProviderFailureReason.PROVIDER_BUSY
                REALLYME_ZK_PLATFORM_STATUS_REQUEST_TOO_LARGE -> ZkProviderFailureReason.OVERSIZED_BUFFER
                REALLYME_ZK_PLATFORM_STATUS_INVALID_BUFFER -> ZkProviderFailureReason.MALFORMED_PROOF
                else -> ZkProviderFailureReason.INTERNAL_FAILURE
            }
        throw ReallyMeZkProviderException(reason)
    }
}

private val REALLYME_ZK_PLATFORM_STATUS_OK: Int =
    Manifest.ZkPlatformAbiFailure.ZK_PLATFORM_ABI_FAILURE_UNSPECIFIED.number
private val REALLYME_ZK_PLATFORM_STATUS_REQUEST_TOO_LARGE: Int =
    Manifest.ZkPlatformAbiFailure.ZK_PLATFORM_ABI_FAILURE_REQUEST_TOO_LARGE.number
private val REALLYME_ZK_PLATFORM_STATUS_INVALID_BUFFER: Int =
    Manifest.ZkPlatformAbiFailure.ZK_PLATFORM_ABI_FAILURE_INVALID_BUFFER.number
private val REALLYME_ZK_PLATFORM_STATUS_INVALID_CONTEXT: Int =
    Manifest.ZkPlatformAbiFailure.ZK_PLATFORM_ABI_FAILURE_INVALID_CONTEXT.number
private val REALLYME_ZK_PLATFORM_STATUS_DISPATCH_BUSY: Int =
    Manifest.ZkPlatformAbiFailure.ZK_PLATFORM_ABI_FAILURE_DISPATCH_BUSY.number
