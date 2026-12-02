// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.zk

import com.google.protobuf.ByteString
import me.really.zk.circuits.ZkCredentialHashAlgorithm
import me.really.zk.commonroot.COMMON_CREDENTIAL_ROOT_PROOF_COUNT
import me.really.zk.commonroot.ZkCommonCredentialRootPersonaMode
import me.really.zk.commonroot.ZkCommonCredentialRootPresentationProveRequest
import me.really.zk.commonroot.ZkCommonCredentialRootStageProveRequest
import me.really.zk.commonroot.ZkCommonCredentialRootVerifyRequest
import reallyme.zk.v1.Manifest
import java.security.MessageDigest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ReallyMeZkCommonCredentialRootRequestTest {
    @Test
    fun admitsOrderedNineSlotShapeWithoutRenderingPrivatePolicy() {
        val (presentation, policy) = commonCredentialRootInput()
        val request =
            ZkCommonCredentialRootVerifyRequest(
                ZkCommonCredentialRootPersonaMode.PRIVATE_PERSONA,
                presentation,
                policy,
            )

        assertEquals(COMMON_CREDENTIAL_ROOT_PROOF_COUNT, request.presentation.proofsCount)
        assertTrue(request.toString().contains("<redacted>"))
        assertFalse(request.toString().contains("claimValue"))
    }

    @Test
    fun rejectsReorderedProofSlots() {
        val (presentation, policy) = commonCredentialRootInput()
        val proofs = presentation.proofsList.toMutableList()
        val firstLineage = proofs[2]
        proofs[2] = proofs[3]
        proofs[3] = firstLineage
        val reordered =
            presentation
                .toBuilder()
                .clearProofs()
                .addAllProofs(proofs)
                .build()

        val error =
            assertFailsWith<ReallyMeZkProviderException> {
                ZkCommonCredentialRootVerifyRequest(
                    ZkCommonCredentialRootPersonaMode.PRIVATE_PERSONA,
                    reordered,
                    policy,
                )
            }
        assertEquals(ZkProviderFailureReason.PROOF_REJECTED, error.reason)
    }

    @Test
    fun rejectsVerifierBindingMismatch() {
        val (presentation, policy) = commonCredentialRootInput()
        val changed = policy.toBuilder().setChallenge(ByteString.copyFrom(ByteArray(BYTES_32) { 9 })).build()

        val error =
            assertFailsWith<ReallyMeZkProviderException> {
                ZkCommonCredentialRootVerifyRequest(
                    ZkCommonCredentialRootPersonaMode.PRIVATE_PERSONA,
                    presentation,
                    changed,
                )
            }
        assertEquals(ZkProviderFailureReason.PROOF_REJECTED, error.reason)
    }

    @Test
    fun rejectsOversizedProofBeforeNativeDispatch() {
        val (presentation, policy) = commonCredentialRootInput()
        val proofs = presentation.proofsList.toMutableList()
        proofs[0] =
            proofs[0]
                .toBuilder()
                .setProof(ByteString.copyFrom(ByteArray(256 * 1_024 + 1)))
                .build()
        val oversized =
            presentation
                .toBuilder()
                .clearProofs()
                .addAllProofs(proofs)
                .build()

        val error =
            assertFailsWith<ReallyMeZkProviderException> {
                ZkCommonCredentialRootVerifyRequest(
                    ZkCommonCredentialRootPersonaMode.PRIVATE_PERSONA,
                    oversized,
                    policy,
                )
            }
        assertEquals(ZkProviderFailureReason.PROOF_REJECTED, error.reason)
    }

    @Test
    fun nativeProviderAdmitsOnlyNineProofVerificationResult() {
        val (presentation, policy) = commonCredentialRootInput()
        val request =
            ZkCommonCredentialRootVerifyRequest(
                ZkCommonCredentialRootPersonaMode.PRIVATE_PERSONA,
                presentation,
                policy,
            )
        val bridge = CommonCredentialRootRecordingBridge(COMMON_CREDENTIAL_ROOT_PROOF_COUNT)
        val provider = ReallyMeZkNativeProvider(7L, bridge)

        val result = provider.verifyCommonCredentialRoot(request)

        assertEquals(ZkCommonCredentialRootPersonaMode.PRIVATE_PERSONA, result.mode)
        assertEquals(COMMON_CREDENTIAL_ROOT_PROOF_COUNT, result.verifiedProofCount)
        assertEquals(1, bridge.verifyCalls)
    }

    @Test
    fun nativeProviderRejectsIncompleteVerificationResult() {
        val (presentation, policy) = commonCredentialRootInput()
        val request =
            ZkCommonCredentialRootVerifyRequest(
                ZkCommonCredentialRootPersonaMode.PRIVATE_PERSONA,
                presentation,
                policy,
            )
        val bridge = CommonCredentialRootRecordingBridge(COMMON_CREDENTIAL_ROOT_PROOF_COUNT - 1)
        val provider = ReallyMeZkNativeProvider(7L, bridge)

        val error = assertFailsWith<ReallyMeZkProviderException> { provider.verifyCommonCredentialRoot(request) }

        assertEquals(ZkProviderFailureReason.INTERNAL_FAILURE, error.reason)
    }

    @Test
    fun rejectsMissingIssuerStatusPolicyBeforeNativeDispatch() {
        val (presentation, policy) = commonCredentialRootInput()
        val changed = policy.toBuilder().removeIssuerStatus(1).build()

        val error =
            assertFailsWith<ReallyMeZkProviderException> {
                ZkCommonCredentialRootVerifyRequest(
                    ZkCommonCredentialRootPersonaMode.PRIVATE_PERSONA,
                    presentation,
                    changed,
                )
            }
        assertEquals(ZkProviderFailureReason.PROOF_REJECTED, error.reason)
    }

    @Test
    fun rejectsMalformedIssuerStatusPolicyBeforeNativeDispatch() {
        val (presentation, policy) = commonCredentialRootInput()
        val invalidStatus =
            policy
                .getIssuerStatus(0)
                .toBuilder()
                .clearListId()
                .build()
        val changed =
            policy
                .toBuilder()
                .setIssuerStatus(0, invalidStatus)
                .build()

        val error =
            assertFailsWith<ReallyMeZkProviderException> {
                ZkCommonCredentialRootVerifyRequest(
                    ZkCommonCredentialRootPersonaMode.PRIVATE_PERSONA,
                    presentation,
                    changed,
                )
            }
        assertEquals(ZkProviderFailureReason.PROOF_REJECTED, error.reason)
    }

    @Test
    fun typedStageRequestRejectsWrongCircuitAndInputBeforeDispatch() {
        val valid = commonCredentialRootStageOperation()
        val wrongStage =
            valid
                .toBuilder()
                .setCircuitRef(
                    valid.circuitRef
                        .toBuilder()
                        .setStage(Manifest.ZkCircuitStage.ZK_CIRCUIT_STAGE_LINEAGE),
                ).build()
        val wrongInput =
            valid
                .toBuilder()
                .clearRootAttestation()
                .setRootStatus(Manifest.ZkCommonCredentialRootStatusInput.getDefaultInstance())
                .build()

        for (operation in listOf(wrongStage, wrongInput)) {
            val error =
                assertFailsWith<ReallyMeZkProviderException> {
                    ZkCommonCredentialRootStageProveRequest(operation)
                }
            assertEquals(ZkProviderFailureReason.MALFORMED_WITNESS, error.reason)
        }
    }

    @Test
    fun typedStageRequestRejectsMalformedBindingAndRedactsInput() {
        val valid = commonCredentialRootStageOperation()
        val accepted = ZkCommonCredentialRootStageProveRequest(valid)
        assertTrue(accepted.toString().contains("<redacted>"))
        val malformed =
            valid
                .toBuilder()
                .setExpectedBinding(valid.expectedBinding.toBuilder().clearNonceHash())
                .build()
        val error = assertFailsWith<ReallyMeZkProviderException> { ZkCommonCredentialRootStageProveRequest(malformed) }
        assertEquals(ZkProviderFailureReason.MALFORMED_WITNESS, error.reason)
    }

    @Test
    fun issuerCredentialStatusStageRequiresMatchingInput() {
        val baseline = commonCredentialRootStageOperation()
        val operation =
            baseline
                .toBuilder()
                .setSlot(
                    Manifest.ZkCommonCredentialRootProofSlot
                        .ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_ISSUER_CREDENTIAL_STATUS_0,
                ).setCircuitRef(
                    baseline.circuitRef
                        .toBuilder()
                        .setStage(Manifest.ZkCircuitStage.ZK_CIRCUIT_STAGE_ISSUER_CREDENTIAL_STATUS),
                ).setIssuerCredentialStatus(
                    Manifest.ZkCommonCredentialRootIssuerCredentialStatusInput.getDefaultInstance(),
                ).build()
        ZkCommonCredentialRootStageProveRequest(operation)

        val wrongInput =
            operation
                .toBuilder()
                .setRootAttestation(Manifest.ZkCommonCredentialRootAttestationInput.getDefaultInstance())
                .build()
        val error = assertFailsWith<ReallyMeZkProviderException> { ZkCommonCredentialRootStageProveRequest(wrongInput) }
        assertEquals(ZkProviderFailureReason.MALFORMED_WITNESS, error.reason)
    }

    @Test
    fun canonicalStageRequestDispatchesExactBytesAndWipesTransport() {
        val operation = commonCredentialRootStageOperation()
        val canonicalBytes = commonCredentialRootStageRequestBytes(operation)
        val expectedBytes = canonicalBytes.copyOf()
        val request = ZkCommonCredentialRootStageProveRequest.fromCanonicalRequestBytes(canonicalBytes)
        val bridge = CommonCredentialRootStageProofRecordingBridge(operation)
        val provider = ReallyMeZkNativeProvider(7L, bridge)

        val proof = provider.proveCommonCredentialRootStage(request)

        assertEquals(operation.slot, proof.proofPackage.slot)
        assertContentEquals(expectedBytes, bridge.requestBytes)
        assertContentEquals(ByteArray(canonicalBytes.size), canonicalBytes)
    }

    @Test
    fun canonicalStageRequestCloseWipesUndispatchedBytes() {
        val canonicalBytes = commonCredentialRootStageRequestBytes(commonCredentialRootStageOperation())
        val request = ZkCommonCredentialRootStageProveRequest.fromCanonicalRequestBytes(canonicalBytes)

        request.close()

        assertContentEquals(ByteArray(canonicalBytes.size), canonicalBytes)
    }

    @Test
    fun canonicalStageRequestRejectsMutatedTransportBeforeDispatch() {
        val canonicalBytes = commonCredentialRootStageRequestBytes(commonCredentialRootStageOperation())
        val request = ZkCommonCredentialRootStageProveRequest.fromCanonicalRequestBytes(canonicalBytes)
        canonicalBytes[0] = (canonicalBytes[0].toInt() xor 0x01).toByte()
        val bridge = CommonCredentialRootStageProofRecordingBridge(commonCredentialRootStageOperation())
        val provider = ReallyMeZkNativeProvider(7L, bridge)

        val error = assertFailsWith<ReallyMeZkProviderException> { provider.proveCommonCredentialRootStage(request) }

        assertEquals(ZkProviderFailureReason.MALFORMED_WITNESS, error.reason)
        assertEquals(0, bridge.dispatchCalls)
        assertContentEquals(ByteArray(canonicalBytes.size), canonicalBytes)
    }

    @Test
    fun objectConstructedCommonCredentialRootStageProvingFailsClosedBeforeNativeDispatch() {
        val request = ZkCommonCredentialRootStageProveRequest(issuerCredentialStatusStageOperation())
        val bridge = CommonCredentialRootStageProofRecordingBridge(request.operation)
        val provider = ReallyMeZkNativeProvider(7L, bridge)

        val error = assertFailsWith<ReallyMeZkProviderException> { provider.proveCommonCredentialRootStage(request) }

        assertEquals(ZkProviderFailureReason.UNSUPPORTED_TRANSPORT, error.reason)
        assertEquals(0, bridge.dispatchCalls)
    }

    @Test
    fun canonicalPresentationRequestDispatchesExactBytesAndWipesTransport() {
        val operation = commonCredentialRootPresentationOperation()
        val canonicalBytes = commonCredentialRootPresentationRequestBytes(operation)
        val expectedBytes = canonicalBytes.copyOf()
        val request = ZkCommonCredentialRootPresentationProveRequest.fromCanonicalRequestBytes(canonicalBytes)
        val bridge = CommonCredentialRootPresentationRecordingBridge(operation)
        val provider = ReallyMeZkNativeProvider(7L, bridge)

        val proof = provider.proveCommonCredentialRootPresentation(request)

        assertEquals(COMMON_CREDENTIAL_ROOT_PROOF_COUNT, proof.presentation.proofsCount)
        assertContentEquals(expectedBytes, bridge.requestBytes)
        assertContentEquals(ByteArray(canonicalBytes.size), canonicalBytes)
    }

    @Test
    fun canonicalPresentationRequestCloseWipesUndispatchedBytes() {
        val canonicalBytes = commonCredentialRootPresentationRequestBytes(commonCredentialRootPresentationOperation())
        val request = ZkCommonCredentialRootPresentationProveRequest.fromCanonicalRequestBytes(canonicalBytes)

        request.close()

        assertContentEquals(ByteArray(canonicalBytes.size), canonicalBytes)
    }

    @Test
    fun canonicalPresentationRequestRejectsMutatedTransportBeforeDispatch() {
        val canonicalBytes = commonCredentialRootPresentationRequestBytes(commonCredentialRootPresentationOperation())
        val request = ZkCommonCredentialRootPresentationProveRequest.fromCanonicalRequestBytes(canonicalBytes)
        canonicalBytes[0] = (canonicalBytes[0].toInt() xor 0x01).toByte()
        val bridge = CommonCredentialRootPresentationRecordingBridge(commonCredentialRootPresentationOperation())
        val provider = ReallyMeZkNativeProvider(7L, bridge)

        val error =
            assertFailsWith<ReallyMeZkProviderException> {
                provider.proveCommonCredentialRootPresentation(request)
            }

        assertEquals(ZkProviderFailureReason.MALFORMED_WITNESS, error.reason)
        assertEquals(0, bridge.dispatchCalls)
        assertContentEquals(ByteArray(canonicalBytes.size), canonicalBytes)
    }

    @Test
    fun objectConstructedCommonCredentialRootPresentationProvingFailsClosedBeforeNativeDispatch() {
        val request = ZkCommonCredentialRootPresentationProveRequest(commonCredentialRootPresentationOperation())
        val bridge = CommonCredentialRootPresentationRecordingBridge(request.operation)
        val provider = ReallyMeZkNativeProvider(7L, bridge)

        val error =
            assertFailsWith<ReallyMeZkProviderException> {
                provider.proveCommonCredentialRootPresentation(request)
            }

        assertEquals(ZkProviderFailureReason.UNSUPPORTED_TRANSPORT, error.reason)
        assertEquals(0, bridge.dispatchCalls)
    }
}
