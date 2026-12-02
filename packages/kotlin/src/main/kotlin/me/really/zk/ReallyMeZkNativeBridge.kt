// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.zk

import com.google.protobuf.ByteString
import reallyme.zk.v1.Manifest

public enum class ZkNativeCrsMode(
    public val code: Int,
) {
    VERIFIER_ONLY(Manifest.ZkPlatformCrsMode.ZK_PLATFORM_CRS_MODE_VERIFIER_ONLY.number),
    FULL_PROVER(Manifest.ZkPlatformCrsMode.ZK_PLATFORM_CRS_MODE_FULL_PROVER.number),
}

public data class ZkNativeContextResult(
    public val statusCode: Int,
    public val errorReasonCode: Int,
    public val contextHandle: Long,
) {
    init {
        validateNativeCode(statusCode)
        validateNativeCode(errorReasonCode)
        if (statusCode != REALLYME_ZK_PLATFORM_STATUS_OK && contextHandle != 0L) {
            throw ReallyMeZkProviderException(ZkProviderFailureReason.INTERNAL_FAILURE)
        }
    }
}

/**
 * Result of one native dispatch call.
 *
 * [output] carries the serialized provider response, which can contain proof and public-input
 * bytes. This is deliberately not a data class: the caller owns and clears [output], instances
 * compare by identity, and [toString] never renders the bytes.
 */
public class ZkNativeDispatchResult(
    public val statusCode: Int,
    public val errorReasonCode: Int,
    public val output: ByteArray,
) {
    init {
        validateNativeCode(statusCode)
        validateNativeCode(errorReasonCode)
        if (statusCode == REALLYME_ZK_PLATFORM_STATUS_OK && output.isEmpty()) {
            throw ReallyMeZkProviderException(ZkProviderFailureReason.EMPTY_BUFFER)
        }
        if (output.size > MAX_PROVIDER_OPERATION_RESPONSE_BYTES) {
            output.fill(0)
            throw ReallyMeZkProviderException(ZkProviderFailureReason.OVERSIZED_BUFFER)
        }
    }

    override fun toString(): String =
        "ZkNativeDispatchResult(" +
            "statusCode=$statusCode, " +
            "errorReasonCode=$errorReasonCode, " +
            "output=<redacted ${output.size} bytes>" +
            ")"
}

public data class ZkNativeStatus(
    public val statusCode: Int,
    public val errorReasonCode: Int,
) {
    init {
        validateNativeCode(statusCode)
        validateNativeCode(errorReasonCode)
    }
}

public interface ReallyMeZkPlatformNativeBridge {
    public fun contextCreate(request: ZkNativeContextCreateRequest): ZkNativeContextResult

    /**
     * Dispatches one canonical operation request.
     *
     * Implementations must treat [request] as borrowed for the duration of the call, must not
     * retain it, and must not log it. [ReallyMeZkNativeProvider] clears the serialized request
     * owner after this method returns.
     */
    public fun dispatch(
        contextHandle: Long,
        request: ByteArray,
    ): ZkNativeDispatchResult

    public fun contextDestroy(contextHandle: Long): ZkNativeStatus
}

public class ReallyMeZkNativeContextFactory private constructor(
    private val bridgeProvider: () -> ReallyMeZkPlatformNativeBridge,
) {
    public constructor() : this({ JniReallyMeZkPlatformNativeBridge })

    public constructor(bridge: ReallyMeZkPlatformNativeBridge) : this({ bridge })

    public fun createContext(request: ZkNativeContextCreateRequest): ZkNativeContextResult =
        mapNativeLinkageFailure {
            bridgeProvider().contextCreate(request)
        }
}

public object JniReallyMeZkPlatformNativeBridge : ReallyMeZkPlatformNativeBridge {
    private val loadState: ZkNativeLibraryLoadState =
        detectNativeLibraryLoadState {
            System.loadLibrary("reallyme_zk_platform_jni")
        }

    internal fun validateRequest(request: ByteArray) {
        requireNativeLibraryLoaded(loadState)
        requireValidationReason(mapNativeLinkageFailure { nativeValidateRequest(request) })
    }

    private external fun nativeValidateRequest(request: ByteArray): Int

    internal fun validateExchange(
        request: ByteArray,
        response: ByteArray,
    ) {
        requireNativeLibraryLoaded(loadState)
        val reasonCode = mapNativeLinkageFailure { nativeValidateExchange(request, response) }
        requireValidationReason(reasonCode)
    }

    private external fun nativeValidateExchange(
        request: ByteArray,
        response: ByteArray,
    ): Int

    override fun contextCreate(request: ZkNativeContextCreateRequest): ZkNativeContextResult {
        requireNativeLibraryLoaded(loadState)
        val digest = request.approvedReleaseIndexSha256Copy()
        try {
            val raw =
                if (request.usesCrsFilePaths()) {
                    request.withBorrowedContextCreateFilePathBuffers(digest) { buffers ->
                        createConfiguredContext(buffers, request.crsMode, true, ::nativeContextCreateFromConfiguration)
                    }
                } else {
                    request.withBorrowedContextCreateBuffers(digest) { buffers ->
                        createConfiguredContext(buffers, request.crsMode, false, ::nativeContextCreateFromConfiguration)
                    }
                }
            return contextResultFromRaw(raw)
        } finally {
            digest.fill(0)
        }
    }

    private external fun nativeContextCreateFromConfiguration(
        configuration: ByteArray,
        crsG1: ByteArray,
        crsG2: ByteArray,
    ): LongArray

    override fun dispatch(
        contextHandle: Long,
        request: ByteArray,
    ): ZkNativeDispatchResult {
        if (contextHandle == 0L) {
            throw ReallyMeZkProviderException(ZkProviderFailureReason.INTERNAL_FAILURE)
        }
        validateNonEmpty(request)
        requireNativeLibraryLoaded(loadState)
        return mapNativeLinkageFailure {
            nativeDispatch(contextHandle, request)
        }
    }

    override fun contextDestroy(contextHandle: Long): ZkNativeStatus {
        requireNativeLibraryLoaded(loadState)
        val raw =
            mapNativeLinkageFailure {
                nativeContextDestroy(contextHandle)
            }
        if (raw.size != NATIVE_STATUS_FIELD_COUNT) {
            throw ReallyMeZkProviderException(ZkProviderFailureReason.INTERNAL_FAILURE)
        }
        return ZkNativeStatus(
            statusCode = checkedLongToInt(raw[NATIVE_STATUS_INDEX_STATUS]),
            errorReasonCode = checkedLongToInt(raw[NATIVE_STATUS_INDEX_REASON]),
        )
    }

    private external fun nativeDispatch(
        contextHandle: Long,
        request: ByteArray,
    ): ZkNativeDispatchResult

    private external fun nativeContextDestroy(contextHandle: Long): LongArray
}

private fun createConfiguredContext(
    buffers: Array<ByteArray>,
    mode: ZkNativeCrsMode,
    files: Boolean,
    create: (ByteArray, ByteArray, ByteArray) -> LongArray,
): LongArray {
    val configuration =
        Manifest.ZkPlatformContextConfiguration
            .newBuilder()
            .setArtifactRootBytes(
                com.google.protobuf.ByteString
                    .copyFrom(buffers[CONTEXT_BUFFER_INDEX_ARTIFACT_ROOT]),
            ).setReleaseIndex(
                com.google.protobuf.ByteString
                    .copyFrom(buffers[CONTEXT_BUFFER_INDEX_RELEASE_INDEX]),
            ).setApprovedReleaseIndexSha256(
                com.google.protobuf.ByteString
                    .copyFrom(buffers[CONTEXT_BUFFER_INDEX_APPROVED_DIGEST]),
            ).setCrsModeValue(mode.code)
    if (files) {
        configuration.setFiles(
            Manifest.ZkPlatformCrsFiles
                .newBuilder()
                .setG1PathBytes(
                    com.google.protobuf.ByteString
                        .copyFrom(buffers[CONTEXT_BUFFER_INDEX_CRS_G1]),
                ).setG2PathBytes(
                    com.google.protobuf.ByteString
                        .copyFrom(buffers[CONTEXT_BUFFER_INDEX_CRS_G2]),
                ),
        )
    } else {
        configuration.setBuffers(
            Manifest.ZkPlatformCrsBuffers
                .getDefaultInstance(),
        )
    }
    val encoded = configuration.build().toByteArray()
    return try {
        mapNativeLinkageFailure {
            create(
                encoded,
                if (files) byteArrayOf() else buffers[CONTEXT_BUFFER_INDEX_CRS_G1],
                if (files) byteArrayOf() else buffers[CONTEXT_BUFFER_INDEX_CRS_G2],
            )
        }
    } finally {
        encoded.fill(0)
    }
}

private fun requireValidationReason(reasonCode: Int) {
    if (reasonCode != 0) {
        val reason = Manifest.ZkErrorReason.forNumber(reasonCode)
        throw ReallyMeZkProviderException(
            reason?.let { providerFailureReason(it) } ?: ZkProviderFailureReason.INTERNAL_FAILURE,
        )
    }
}

internal enum class ZkNativeLibraryLoadState {
    LOADED,
    PROVIDER_UNAVAILABLE,
}

internal fun detectNativeLibraryLoadState(loadLibrary: () -> Unit): ZkNativeLibraryLoadState =
    try {
        loadLibrary()
        ZkNativeLibraryLoadState.LOADED
    } catch (ignored: LinkageError) {
        ZkNativeLibraryLoadState.PROVIDER_UNAVAILABLE
    } catch (ignored: SecurityException) {
        ZkNativeLibraryLoadState.PROVIDER_UNAVAILABLE
    }

internal inline fun <Value> mapNativeLinkageFailure(operation: () -> Value): Value =
    try {
        operation()
    } catch (ignored: LinkageError) {
        throw ReallyMeZkProviderException(ZkProviderFailureReason.PROVIDER_UNAVAILABLE)
    } catch (ignored: SecurityException) {
        throw ReallyMeZkProviderException(ZkProviderFailureReason.PROVIDER_UNAVAILABLE)
    }

private fun requireNativeLibraryLoaded(loadState: ZkNativeLibraryLoadState) {
    if (loadState != ZkNativeLibraryLoadState.LOADED) {
        throw ReallyMeZkProviderException(ZkProviderFailureReason.PROVIDER_UNAVAILABLE)
    }
}

private fun contextResultFromRaw(raw: LongArray): ZkNativeContextResult {
    if (raw.size != NATIVE_CONTEXT_RESULT_FIELD_COUNT) {
        throw ReallyMeZkProviderException(ZkProviderFailureReason.INTERNAL_FAILURE)
    }
    return ZkNativeContextResult(
        statusCode = checkedLongToInt(raw[NATIVE_CONTEXT_INDEX_STATUS]),
        errorReasonCode = checkedLongToInt(raw[NATIVE_CONTEXT_INDEX_REASON]),
        contextHandle = raw[NATIVE_CONTEXT_INDEX_HANDLE],
    )
}

private fun checkedLongToInt(value: Long): Int {
    if (value < 0 || value > Int.MAX_VALUE) {
        throw ReallyMeZkProviderException(ZkProviderFailureReason.INTERNAL_FAILURE)
    }
    return value.toInt()
}

private fun validateNativeCode(value: Int) {
    if (value < 0) {
        throw ReallyMeZkProviderException(ZkProviderFailureReason.INTERNAL_FAILURE)
    }
}

private fun validateNonEmpty(bytes: ByteArray) {
    if (bytes.isEmpty()) {
        throw ReallyMeZkProviderException(ZkProviderFailureReason.EMPTY_BUFFER)
    }
}

private val REALLYME_ZK_PLATFORM_STATUS_OK =
    Manifest.ZkPlatformAbiFailure.ZK_PLATFORM_ABI_FAILURE_UNSPECIFIED.number
private const val MAX_PROVIDER_OPERATION_RESPONSE_BYTES = 4 * 1024 * 1024
private const val NATIVE_STATUS_FIELD_COUNT = 2
private const val NATIVE_STATUS_INDEX_STATUS = 0
private const val NATIVE_STATUS_INDEX_REASON = 1
private const val NATIVE_CONTEXT_RESULT_FIELD_COUNT = 3
private const val NATIVE_CONTEXT_INDEX_STATUS = 0
private const val NATIVE_CONTEXT_INDEX_REASON = 1
private const val NATIVE_CONTEXT_INDEX_HANDLE = 2

private const val CONTEXT_BUFFER_INDEX_ARTIFACT_ROOT = 0
private const val CONTEXT_BUFFER_INDEX_RELEASE_INDEX = 1
private const val CONTEXT_BUFFER_INDEX_APPROVED_DIGEST = 2
private const val CONTEXT_BUFFER_INDEX_CRS_G1 = 3
private const val CONTEXT_BUFFER_INDEX_CRS_G2 = 4
