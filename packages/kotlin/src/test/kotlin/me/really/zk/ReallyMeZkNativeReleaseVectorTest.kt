// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.zk

import com.google.protobuf.ByteString
import org.junit.Assume.assumeNotNull
import reallyme.zk.v1.Manifest
import reallyme.zk.v1.Manifest.ZkVerificationVectorMutation.ZK_VERIFICATION_VECTOR_MUTATION_NONE
import reallyme.zk.v1.Manifest.ZkVerificationVectorMutation.ZK_VERIFICATION_VECTOR_MUTATION_WRONG_NONCE
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class ReallyMeZkNativeReleaseVectorTest {
    @Test
    fun nativeVerifierReturnsTheExactReleasedResults() {
        val configured = System.getenv("REALLYME_ZK_SDK_TEST_FIXTURE_DIR")
        assumeNotNull(configured)
        val fixtures = Path.of(assertNotNull(configured))
        val release = fixtures.resolve("release").toRealPath()
        val version = Files.readString(fixtures.resolve("version")).trimEnd()
        val versionRoot = release.resolve("v1").resolve(version)
        val indexBytes = Files.readAllBytes(versionRoot.resolve("index.pb"))
        val approvedDigest = Files.readAllBytes(fixtures.resolve("index-sha256.bin"))
        val bridge = JniReallyMeZkPlatformNativeBridge
        val context =
            ZkNativeContextCreateRequest(
                artifactRootUtf8 = release.toString().encodeToByteArray(),
                releaseIndex = indexBytes,
                approvedReleaseIndexPin = ZkApprovedReleaseIndexPin.fromTrustedBytes(approvedDigest),
                crsG1 = Files.readAllBytes(fixtures.resolve("bn254_g1.dat")),
                crsG2 = Files.readAllBytes(fixtures.resolve("bn254_g2.dat")),
                crsMode = ZkNativeCrsMode.VERIFIER_ONLY,
            ).use { ReallyMeZkNativeContextFactory(bridge).createContext(it) }
        assertEquals(0, context.statusCode)
        try {
            val index = Manifest.ZkReleaseIndex.parseFrom(indexBytes)
            val uncheckedPins = index.verificationVectorsList.map { it.vectorSetSha256.value }.toMutableSet()
            // Check the JNI status and the caller's error type before using
            // the same live context to verify the exact released vectors.
            val oversized = bridge.dispatch(context.contextHandle, ByteArray(MAXIMUM_OPERATION_BYTES + 1))
            assertEquals(
                Manifest.ZkErrorReason.ZK_ERROR_REASON_MESSAGE_TOO_LARGE.number,
                oversized.errorReasonCode,
            )
            assertTrue(oversized.output.isEmpty())
            val error =
                assertFailsWith<ReallyMeZkProviderException> {
                    validateNativeDispatchStatus(oversized.statusCode)
                }
            assertEquals(ZkProviderFailureReason.OVERSIZED_BUFFER, error.reason)
            for (lane in listOf("sha256", "poseidon2")) {
                for (bundle in listOf("credential_subject_claim_v1", "private_persona_claim_v1")) {
                    val path = versionRoot.resolve("verification-vectors").resolve(lane).resolve("$bundle.pb")
                    val bytes = Files.readAllBytes(path)
                    assertTrue(uncheckedPins.remove(ByteString.copyFrom(sha256(bytes))))
                    val vectors = Manifest.ZkVerificationVectorSet.parseFrom(bytes)
                    verifyCases(vectors, context.contextHandle, bridge)
                }
            }
            assertTrue(uncheckedPins.isEmpty())
        } finally {
            assertEquals(0, bridge.contextDestroy(context.contextHandle).statusCode)
        }
    }

    private fun verifyCases(
        vectors: Manifest.ZkVerificationVectorSet,
        contextHandle: Long,
        bridge: JniReallyMeZkPlatformNativeBridge,
    ) {
        val valid = vectors.vectorsList.single { it.mutation == ZK_VERIFICATION_VECTOR_MUTATION_NONE }
        val wrongNonce = vectors.vectorsList.single { it.mutation == ZK_VERIFICATION_VECTOR_MUTATION_WRONG_NONCE }
        assertTrue(valid.expectedResponse.hasResult())
        assertEquals(Manifest.ZkErrorReason.ZK_ERROR_REASON_BINDING_MISMATCH, wrongNonce.expectedResponse.error.reason)

        val operation = wrongNonce.baseOperation.verifyClaimProofBundle
        val binding = operation.expectedBinding
        val nonce = binding.nonceHash.toByteArray()
        nonce[0] = (nonce[0].toInt() xor 1).toByte()
        val modifiedBinding = binding.toBuilder().setNonceHash(ByteString.copyFrom(nonce))
        val modifiedOperation = operation.toBuilder().setExpectedBinding(modifiedBinding)
        val modifiedRequest =
            wrongNonce.baseOperation
                .toBuilder()
                .setVerifyClaimProofBundle(modifiedOperation)
                .build()
        val verified = dispatchEncodedRequest(contextHandle, { bridge }, valid.baseOperation.toByteArray())
        val rejected = dispatchEncodedRequest(contextHandle, { bridge }, modifiedRequest.toByteArray())
        assertTrue(verified == valid.expectedResponse)
        assertTrue(rejected == wrongNonce.expectedResponse)
    }
}

private const val MAXIMUM_OPERATION_BYTES = (256 * 1_024 * 4) + (4 * 1_024 * 1_024 * 4) + (3 * 1_024 * 1_024)

private fun sha256(bytes: ByteArray): ByteArray =
    java.security.MessageDigest
        .getInstance("SHA-256")
        .digest(bytes)
