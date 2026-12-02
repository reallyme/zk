// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.zk

import com.google.protobuf.ByteString
import me.really.zk.commonroot.ZkCommonCredentialRootPersonaMode
import me.really.zk.commonroot.ZkCommonCredentialRootVerifyRequest
import org.junit.Assume.assumeNotNull
import reallyme.zk.v1.Manifest
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class ReallyMeZkNativeCommonRootVectorTest {
    @Test
    fun verifierAdmitsOnlyTheBoundCommonRootReport() {
        for (lane in CommonRootHash.entries) {
            for (mode in CommonRootMode.entries) {
                checkCommonRootResponseCases(readCommonRootCase(lane, mode), mode.sdkMode)
            }
        }
    }

    @Test
    fun linkedVerifierPreservesCommonRootResults() {
        val configured = System.getenv("REALLYME_ZK_SDK_COMMON_ROOT_FIXTURE_DIR")
        assumeNotNull(configured)
        val fixtures = Path.of(assertNotNull(configured))
        val bridge = JniReallyMeZkPlatformNativeBridge
        val context =
            ZkNativeContextCreateRequest(
                artifactRootUtf8 =
                    fixtures
                        .resolve("artifacts")
                        .toRealPath()
                        .toString()
                        .encodeToByteArray(),
                releaseIndex = Files.readAllBytes(fixtures.resolve("release-index.pb")),
                approvedReleaseIndexPin =
                    ZkApprovedReleaseIndexPin.fromTrustedBytes(
                        Files.readAllBytes(fixtures.resolve("index-sha256.bin")),
                    ),
                crsG1 = Files.readAllBytes(fixtures.resolve("bn254_g1.dat")),
                crsG2 = Files.readAllBytes(fixtures.resolve("bn254_g2.dat")),
                crsMode = ZkNativeCrsMode.VERIFIER_ONLY,
            ).use { ReallyMeZkNativeContextFactory(bridge).createContext(it) }
        assertEquals(0, context.statusCode)
        try {
            val provider = ReallyMeZkNativeProvider(context.contextHandle, bridge)
            for (lane in CommonRootHash.entries) {
                for (mode in CommonRootMode.entries) {
                    checkCommonRootCase(readCommonRootCase(lane, mode), mode.sdkMode, provider)
                }
            }
        } finally {
            assertEquals(0, bridge.contextDestroy(context.contextHandle).statusCode)
        }
    }
}

private fun checkCommonRootResponseCases(
    operation: Manifest.ZkCommonCredentialRootVerifyOperation,
    mode: ZkCommonCredentialRootPersonaMode,
) {
    val request = ZkCommonCredentialRootVerifyRequest(mode, operation.presentation, operation.joinPolicy)
    for (outcome in CommonRootResponseCase.entries) {
        val provider = ReallyMeZkNativeProvider(7L, CommonRootResponseBridge(operation, outcome))
        val expectedError = outcome.expectedError
        if (expectedError == null) {
            val result = provider.verifyCommonCredentialRoot(request)
            assertEquals(mode, result.mode)
            assertEquals(9, result.verifiedProofCount)
        } else {
            val error =
                assertFailsWith<ReallyMeZkProviderException>(
                    outcome.name,
                ) { provider.verifyCommonCredentialRoot(request) }
            assertEquals(expectedError, error.reason, outcome.name)
        }
    }
}

private enum class CommonRootResponseCase {
    MATCHING,
    OTHER_MODE,
    UNSPECIFIED_MODE,
    UNKNOWN_MODE,
    OTHER_SUITE,
    UNSPECIFIED_SUITE,
    UNKNOWN_SUITE,
    ZERO_PROOFS,
    INCOMPLETE,
    SURPLUS,
    EMPTY_RESULT,
    OTHER_RESULT,
    WRONG_REQUEST,
    FAILED_JOIN,
    ;

    val expectedError: ZkProviderFailureReason?
        get() =
            when (this) {
                MATCHING -> null
                FAILED_JOIN -> ZkProviderFailureReason.PROOF_REJECTED
                OTHER_RESULT -> ZkProviderFailureReason.UNSUPPORTED_CIRCUIT
                OTHER_SUITE, UNSPECIFIED_SUITE, UNKNOWN_SUITE -> ZkProviderFailureReason.UNSUPPORTED_SUITE
                else -> ZkProviderFailureReason.INTERNAL_FAILURE
            }
}

private class CommonRootResponseBridge(
    private val operation: Manifest.ZkCommonCredentialRootVerifyOperation,
    private val outcome: CommonRootResponseCase,
) : ReallyMeZkPlatformNativeBridge {
    override fun contextCreate(request: ZkNativeContextCreateRequest): ZkNativeContextResult =
        ZkNativeContextResult(statusCode = 0, errorReasonCode = 0, contextHandle = 7L)

    override fun contextDestroy(contextHandle: Long): ZkNativeStatus =
        ZkNativeStatus(statusCode = 0, errorReasonCode = 0)

    override fun dispatch(
        contextHandle: Long,
        request: ByteArray,
    ): ZkNativeDispatchResult {
        assertEquals(7L, contextHandle)
        val decoded = Manifest.ZkProviderOperationRequest.parseFrom(request)
        assertTrue(decoded.verifyCommonCredentialRoot == operation)
        val digest = MessageDigest.getInstance("SHA-256").digest(request)
        return ZkNativeDispatchResult(statusCode = 0, errorReasonCode = 0, output = response(digest).toByteArray())
    }

    private fun response(digest: ByteArray): Manifest.ZkProviderOperationResponse {
        val result = Manifest.ZkProviderOperationResult.newBuilder()
        val response = Manifest.ZkProviderOperationResponse.newBuilder().setRequestSha256(ByteString.copyFrom(digest))
        return when (outcome) {
            CommonRootResponseCase.EMPTY_RESULT -> {
                response.setResult(result).build()
            }

            CommonRootResponseCase.OTHER_RESULT -> {
                response.setResult(result.setStageVerification(Manifest.ZkVerification.getDefaultInstance())).build()
            }

            CommonRootResponseCase.FAILED_JOIN -> {
                response
                    .setError(
                        NativeContractFixtures.error(Manifest.ZkErrorReason.ZK_ERROR_REASON_BINDING_MISMATCH),
                    ).build()
            }

            else -> {
                if (outcome == CommonRootResponseCase.WRONG_REQUEST) {
                    digest[0] = (digest[0].toInt() xor 1).toByte()
                    response.setRequestSha256(ByteString.copyFrom(digest))
                }
                response.setResult(result.setCommonCredentialRootVerification(verificationReport())).build()
            }
        }
    }

    private fun verificationReport(): Manifest.ZkCommonCredentialRootVerification {
        val report =
            Manifest.ZkCommonCredentialRootVerification
                .newBuilder()
                .setPersonaMode(operation.presentation.personaMode)
                .setVerifiedProofCount(9)
                .setProofSuite(Manifest.ZkProofSuite.ZK_PROOF_SUITE_BARRETENBERG_ULTRA_HONK_KECCAK_ZK_NO_IPA)

        // Change one part of an otherwise admissible verification report.
        when (outcome) {
            CommonRootResponseCase.OTHER_MODE -> {
                val mode =
                    ZkCommonCredentialRootPersonaMode.entries.single {
                        it.protoPersonaMode != report.personaMode
                    }
                report.setPersonaMode(mode.protoPersonaMode)
            }

            CommonRootResponseCase.UNSPECIFIED_MODE -> {
                report.setPersonaModeValue(0)
            }

            CommonRootResponseCase.UNKNOWN_MODE -> {
                report.setPersonaModeValue(127)
            }

            CommonRootResponseCase.OTHER_SUITE -> {
                report.setProofSuite(Manifest.ZkProofSuite.ZK_PROOF_SUITE_BARRETENBERG_ULTRA_HONK_POSEIDON2_ZK_NO_IPA)
            }

            CommonRootResponseCase.UNSPECIFIED_SUITE -> {
                report.setProofSuiteValue(0)
            }

            CommonRootResponseCase.UNKNOWN_SUITE -> {
                report.setProofSuiteValue(127)
            }

            CommonRootResponseCase.ZERO_PROOFS -> {
                report.setVerifiedProofCount(0)
            }

            CommonRootResponseCase.INCOMPLETE -> {
                report.setVerifiedProofCount(8)
            }

            CommonRootResponseCase.SURPLUS -> {
                report.setVerifiedProofCount(10)
            }

            else -> {}
        }
        return report.build()
    }
}

private enum class CommonRootMode(
    val fixtureName: String,
    val sdkMode: ZkCommonCredentialRootPersonaMode,
) {
    PRIVATE("private", ZkCommonCredentialRootPersonaMode.PRIVATE_PERSONA),
    PUBLIC("public", ZkCommonCredentialRootPersonaMode.PUBLIC_PERSONA),
}

private enum class CommonRootHash(
    val fixtureName: String,
    val wireHash: Manifest.ZkCredentialHashAlgorithm,
) {
    SHA256("sha256", Manifest.ZkCredentialHashAlgorithm.ZK_CREDENTIAL_HASH_ALGORITHM_SHA256),
    POSEIDON2("poseidon2", Manifest.ZkCredentialHashAlgorithm.ZK_CREDENTIAL_HASH_ALGORITHM_POSEIDON2),
}

private fun readCommonRootCase(
    lane: CommonRootHash,
    mode: CommonRootMode,
): Manifest.ZkCommonCredentialRootVerifyOperation {
    val path =
        Path.of(
            "..",
            "..",
            "vectors",
            "common-credential-root-mobile-fixtures-v1",
            "common-credential-root-${lane.fixtureName}-${mode.fixtureName}.pb",
        )
    val request = Manifest.ZkProviderOperationRequest.parseFrom(Files.readAllBytes(path))
    assertEquals(Manifest.ZkProviderOperationRequest.OperationCase.VERIFY_COMMON_CREDENTIAL_ROOT, request.operationCase)
    val operation = request.verifyCommonCredentialRoot
    assertEquals(lane.wireHash, operation.presentation.credentialHashAlgorithm)
    return operation
}

private fun checkCommonRootCase(
    operation: Manifest.ZkCommonCredentialRootVerifyOperation,
    mode: ZkCommonCredentialRootPersonaMode,
    provider: ReallyMeZkNativeProvider,
) {
    val request = ZkCommonCredentialRootVerifyRequest(mode, operation.presentation, operation.joinPolicy)
    val result = provider.verifyCommonCredentialRoot(request)
    assertEquals(mode, result.mode)
    assertEquals(9, result.verifiedProofCount)

    // Keep the proof, request binding, and other role fixed. Scalar one is
    // canonical in both lanes, so admission reaches the native join.
    val differentRoot = ByteString.copyFrom(ByteArray(BYTES_32).apply { this[lastIndex] = 1 })
    assertEquals(2, operation.joinPolicy.issuerStatusCount)
    for (role in 0..<2) {
        val status = operation.joinPolicy.getIssuerStatus(role)
        assertTrue(status.root != differentRoot)
        val mismatchedPolicy =
            operation.joinPolicy
                .toBuilder()
                .setIssuerStatus(role, status.toBuilder().setRoot(differentRoot))
                .build()
        val mismatched = ZkCommonCredentialRootVerifyRequest(mode, operation.presentation, mismatchedPolicy)
        val error = assertFailsWith<ReallyMeZkProviderException> { provider.verifyCommonCredentialRoot(mismatched) }
        assertEquals(ZkProviderFailureReason.PROOF_REJECTED, error.reason)
    }

    // A failed join must leave the same verifier context usable.
    val retried = provider.verifyCommonCredentialRoot(request)
    assertEquals(mode, retried.mode)
    assertEquals(9, retried.verifiedProofCount)
}
