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

internal typealias RootSlot = Manifest.ZkCommonCredentialRootProofSlot
internal typealias RootStageOperation = Manifest.ZkCommonCredentialRootStageProveOperation
internal typealias RootPresentationOperation = Manifest.ZkCommonCredentialRootPresentationProveOperation

internal fun commonCredentialRootStageRequestBytes(operation: RootStageOperation): ByteArray =
    Manifest.ZkProviderOperationRequest
        .newBuilder()
        .setProveCommonCredentialRootStage(operation)
        .build()
        .toByteArray()

internal fun commonCredentialRootPresentationRequestBytes(operation: RootPresentationOperation): ByteArray =
    Manifest.ZkProviderOperationRequest
        .newBuilder()
        .setProveCommonCredentialRootPresentation(operation)
        .build()
        .toByteArray()

internal fun commonCredentialRootStageOperation(): Manifest.ZkCommonCredentialRootStageProveOperation =
    Manifest.ZkProviderOperationRequest
        .parseFrom(
            NativeContractFixtures.bytes("../common-credential-root-stage-requests-v1/sha256-private-0"),
        ).proveCommonCredentialRootStage

internal fun issuerCredentialStatusStageOperation(): Manifest.ZkCommonCredentialRootStageProveOperation {
    val baseline = commonCredentialRootStageOperation()
    return baseline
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
}

internal fun commonCredentialRootPresentationOperation(): Manifest.ZkCommonCredentialRootPresentationProveOperation {
    val rootAttestation =
        commonCredentialRootStageOperationForSlot(
            Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_ROOT_ATTESTATION,
        )
    return Manifest.ZkCommonCredentialRootPresentationProveOperation
        .newBuilder()
        .setPersonaMode(rootAttestation.personaMode)
        .setProofSuite(PROOF_SUITE)
        .setExpectedBinding(rootAttestation.expectedBinding)
        .setRootAttestation(rootAttestation)
        .setRootStatus(
            commonCredentialRootStageOperationForSlot(
                Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_ROOT_STATUS,
            ),
        ).setLineage0(
            commonCredentialRootStageOperationForSlot(
                Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_LINEAGE_0,
            ),
        ).setLineage1(
            commonCredentialRootStageOperationForSlot(
                Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_LINEAGE_1,
            ),
        ).setSelectedClaim0(
            commonCredentialRootStageOperationForSlot(
                Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_SELECTED_CLAIM_0,
            ),
        ).setSelectedClaim1(
            commonCredentialRootStageOperationForSlot(
                Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_SELECTED_CLAIM_1,
            ),
        ).setSession(
            commonCredentialRootStageOperationForSlot(
                Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_SESSION,
            ),
        ).setIssuerCredentialStatus0(
            commonCredentialRootStageOperationForSlot(
                Manifest.ZkCommonCredentialRootProofSlot
                    .ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_ISSUER_CREDENTIAL_STATUS_0,
            ),
        ).setIssuerCredentialStatus1(
            commonCredentialRootStageOperationForSlot(
                Manifest.ZkCommonCredentialRootProofSlot
                    .ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_ISSUER_CREDENTIAL_STATUS_1,
            ),
        ).build()
}

internal fun commonCredentialRootStageOperationForSlot(slot: RootSlot): RootStageOperation {
    val index = slot.number - 1
    return Manifest.ZkProviderOperationRequest
        .parseFrom(
            NativeContractFixtures.bytes("../common-credential-root-stage-requests-v1/sha256-private-$index"),
        ).proveCommonCredentialRootStage
}

internal fun commonCredentialRootCircuitFamily(slot: RootSlot): Manifest.ZkCircuitFamily =
    if (slot == Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_SESSION) {
        Manifest.ZkCircuitFamily.ZK_CIRCUIT_FAMILY_PRIVATE_PERSONA_CLAIM_V1
    } else {
        Manifest.ZkCircuitFamily.ZK_CIRCUIT_FAMILY_COMMON_CREDENTIAL_ROOT_V1
    }

internal fun commonCredentialRootCircuitStage(slot: Manifest.ZkCommonCredentialRootProofSlot): Manifest.ZkCircuitStage =
    when (slot) {
        Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_ROOT_ATTESTATION -> {
            Manifest.ZkCircuitStage.ZK_CIRCUIT_STAGE_ROOT_ATTESTATION
        }

        Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_ROOT_STATUS -> {
            Manifest.ZkCircuitStage.ZK_CIRCUIT_STAGE_ROOT_STATUS
        }

        Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_LINEAGE_0,
        Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_LINEAGE_1,
        -> {
            Manifest.ZkCircuitStage.ZK_CIRCUIT_STAGE_LINEAGE
        }

        Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_SELECTED_CLAIM_0,
        Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_SELECTED_CLAIM_1,
        -> {
            Manifest.ZkCircuitStage.ZK_CIRCUIT_STAGE_PRIVATE_PERSONA_CLAIM
        }

        Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_SESSION -> {
            Manifest.ZkCircuitStage.ZK_CIRCUIT_STAGE_SESSION
        }

        Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_ISSUER_CREDENTIAL_STATUS_0,
        Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_ISSUER_CREDENTIAL_STATUS_1,
        -> {
            Manifest.ZkCircuitStage.ZK_CIRCUIT_STAGE_ISSUER_CREDENTIAL_STATUS
        }

        else -> {
            Manifest.ZkCircuitStage.ZK_CIRCUIT_STAGE_UNSPECIFIED
        }
    }

internal fun setCommonCredentialRootStageInput(
    builder: Manifest.ZkCommonCredentialRootStageProveOperation.Builder,
    slot: Manifest.ZkCommonCredentialRootProofSlot,
) {
    when (slot) {
        Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_ROOT_ATTESTATION -> {
            builder.setRootAttestation(Manifest.ZkCommonCredentialRootAttestationInput.getDefaultInstance())
        }

        Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_ROOT_STATUS -> {
            builder.setRootStatus(Manifest.ZkCommonCredentialRootStatusInput.getDefaultInstance())
        }

        Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_LINEAGE_0,
        Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_LINEAGE_1,
        -> {
            builder.setLineage(Manifest.ZkCommonCredentialRootLineageInput.getDefaultInstance())
        }

        Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_SELECTED_CLAIM_0,
        Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_SELECTED_CLAIM_1,
        -> {
            builder.setPrivatePersonaClaim(Manifest.ZkCommonCredentialRootPrivatePersonaClaimInput.getDefaultInstance())
        }

        Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_SESSION -> {
            builder.setPrivatePersonaSession(Manifest.ZkPrivatePersonaSessionInput.getDefaultInstance())
        }

        Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_ISSUER_CREDENTIAL_STATUS_0,
        Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_ISSUER_CREDENTIAL_STATUS_1,
        -> {
            builder.setIssuerCredentialStatus(
                Manifest.ZkCommonCredentialRootIssuerCredentialStatusInput.getDefaultInstance(),
            )
        }

        else -> {
            builder.clearRootAttestation()
        }
    }
}

internal class CommonCredentialRootStageProofRecordingBridge(
    private val operation: Manifest.ZkCommonCredentialRootStageProveOperation,
) : ReallyMeZkPlatformNativeBridge {
    lateinit var requestBytes: ByteArray
        private set
    var dispatchCalls: Int = 0
        private set

    override fun contextCreate(request: ZkNativeContextCreateRequest): ZkNativeContextResult =
        ZkNativeContextResult(statusCode = 0, errorReasonCode = 0, contextHandle = 7L)

    override fun dispatch(
        contextHandle: Long,
        request: ByteArray,
    ): ZkNativeDispatchResult {
        assertEquals(7L, contextHandle)
        dispatchCalls += 1
        requestBytes = request.copyOf()
        val proof = commonCredentialRootInput().presentation.proofsList.single { it.slot == operation.slot }
        val response =
            Manifest.ZkProviderOperationResponse
                .newBuilder()
                .setRequestSha256(ByteString.copyFrom(MessageDigest.getInstance("SHA-256").digest(request)))
                .setResult(
                    Manifest.ZkProviderOperationResult
                        .newBuilder()
                        .setCommonCredentialRootStageProof(proof)
                        .build(),
                ).build()
        return ZkNativeDispatchResult(statusCode = 0, errorReasonCode = 0, output = response.toByteArray())
    }

    override fun contextDestroy(contextHandle: Long) = ZkNativeStatus(statusCode = 0, errorReasonCode = 0)
}

internal class CommonCredentialRootPresentationRecordingBridge(
    private val operation: Manifest.ZkCommonCredentialRootPresentationProveOperation,
) : ReallyMeZkPlatformNativeBridge {
    lateinit var requestBytes: ByteArray
        private set
    var dispatchCalls: Int = 0
        private set

    override fun contextCreate(request: ZkNativeContextCreateRequest): ZkNativeContextResult =
        ZkNativeContextResult(statusCode = 0, errorReasonCode = 0, contextHandle = 7L)

    override fun dispatch(
        contextHandle: Long,
        request: ByteArray,
    ): ZkNativeDispatchResult {
        assertEquals(7L, contextHandle)
        dispatchCalls += 1
        requestBytes = request.copyOf()
        val providerRequest = Manifest.ZkProviderOperationRequest.parseFrom(request)
        assertEquals(
            Manifest.ZkProviderOperationRequest.OperationCase.PROVE_COMMON_CREDENTIAL_ROOT_PRESENTATION,
            providerRequest.operationCase,
        )
        val presentation = commonCredentialRootPresentationFromOperation(operation)
        val response =
            Manifest.ZkProviderOperationResponse
                .newBuilder()
                .setRequestSha256(ByteString.copyFrom(MessageDigest.getInstance("SHA-256").digest(request)))
                .setResult(
                    Manifest.ZkProviderOperationResult
                        .newBuilder()
                        .setCommonCredentialRootPresentation(presentation)
                        .build(),
                ).build()
        return ZkNativeDispatchResult(statusCode = 0, errorReasonCode = 0, output = response.toByteArray())
    }

    override fun contextDestroy(contextHandle: Long) = ZkNativeStatus(statusCode = 0, errorReasonCode = 0)
}

internal data class CommonCredentialRootFixture(
    val presentation: Manifest.ZkCommonCredentialRootPresentation,
    val policy: Manifest.ZkCommonCredentialRootJoinPolicy,
)

internal fun commonCredentialRootInput(): CommonCredentialRootFixture {
    val request =
        Manifest.ZkProviderOperationRequest.parseFrom(
            NativeContractFixtures.bytes(
                "../common-credential-root-mobile-fixtures-v1/common-credential-root-sha256-private",
            ),
        )
    return CommonCredentialRootFixture(
        request.verifyCommonCredentialRoot.presentation,
        request.verifyCommonCredentialRoot.joinPolicy,
    )
}

internal fun commonCredentialRootPresentation(
    digest: ByteString,
    artifactDigest: Manifest.ZkArtifactSetIdentity,
): Manifest.ZkCommonCredentialRootPresentation {
    val slots =
        listOf(
            Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_ROOT_ATTESTATION,
            Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_ROOT_STATUS,
            Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_LINEAGE_0,
            Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_LINEAGE_1,
            Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_SELECTED_CLAIM_0,
            Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_SELECTED_CLAIM_1,
            Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_SESSION,
            Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_ISSUER_CREDENTIAL_STATUS_0,
            Manifest.ZkCommonCredentialRootProofSlot.ZK_COMMON_CREDENTIAL_ROOT_PROOF_SLOT_ISSUER_CREDENTIAL_STATUS_1,
        )
    val circuitRef =
        Manifest.ZkCircuitRef
            .newBuilder()
            .setCredentialHashAlgorithm(Manifest.ZkCredentialHashAlgorithm.ZK_CREDENTIAL_HASH_ALGORITHM_SHA256)
            .setFamily(Manifest.ZkCircuitFamily.ZK_CIRCUIT_FAMILY_COMMON_CREDENTIAL_ROOT_V1)
            .setStage(Manifest.ZkCircuitStage.ZK_CIRCUIT_STAGE_ROOT_ATTESTATION)
            .setCircuitRevision(1)
            .build()
    val personaMode =
        Manifest.ZkCommonCredentialRootPersonaMode.ZK_COMMON_CREDENTIAL_ROOT_PERSONA_MODE_PRIVATE_PERSONA_V1
    val sessionBinding =
        Manifest.ZkSessionBinding
            .newBuilder()
            .setNonceHash(digest)
            .setAudienceHash(digest)
            .setTransactionDataHash(digest)
            .build()
    val presentation =
        Manifest.ZkCommonCredentialRootPresentation
            .newBuilder()
            .setPersonaMode(personaMode)
            .setCredentialHashAlgorithm(Manifest.ZkCredentialHashAlgorithm.ZK_CREDENTIAL_HASH_ALGORITHM_SHA256)
            .setProofSuite(PROOF_SUITE)
            .setSessionBinding(sessionBinding)
            .addAllProofs(
                slots.map { slot ->
                    commonCredentialRootProof(slot, personaMode, circuitRef, artifactDigest)
                },
            ).build()
    return presentation
}

internal fun commonCredentialRootPresentationFromOperation(
    operation: Manifest.ZkCommonCredentialRootPresentationProveOperation,
): Manifest.ZkCommonCredentialRootPresentation =
    commonCredentialRootInput()
        .presentation
        .toBuilder()
        .setPersonaMode(operation.personaMode)
        .setProofSuite(operation.proofSuite)
        .setSessionBinding(operation.expectedBinding)
        .build()

internal fun commonCredentialRootProof(
    slot: Manifest.ZkCommonCredentialRootProofSlot,
    personaMode: Manifest.ZkCommonCredentialRootPersonaMode,
    circuitRef: Manifest.ZkCircuitRef,
    artifactDigest: Manifest.ZkArtifactSetIdentity,
): Manifest.ZkCommonCredentialRootRawProofPackage {
    val inputs =
        Manifest.ZkCommonCredentialRootRawPublicInputs
            .newBuilder()
            .setPersonaMode(personaMode)
            .setSlot(slot)
            .setCircuitRef(circuitRef)
            .setRawFields(ByteString.copyFrom(ByteArray(BYTES_32)))
            .build()
    return Manifest.ZkCommonCredentialRootRawProofPackage
        .newBuilder()
        .setPersonaMode(personaMode)
        .setSlot(slot)
        .setCircuitRef(circuitRef)
        .setPublicInputs(inputs)
        .setProof(ByteString.copyFrom(byteArrayOf(1)))
        .setProofSuite(PROOF_SUITE)
        .setArtifactSetIdentitySha256(artifactDigest)
        .build()
}

internal fun commonCredentialRootPolicy(digest: ByteString): Manifest.ZkCommonCredentialRootJoinPolicy {
    val signer =
        Manifest.ZkP256PublicKey
            .newBuilder()
            .setX(digest)
            .setY(digest)
            .build()
    return Manifest.ZkCommonCredentialRootJoinPolicy
        .newBuilder()
        .setChallenge(digest)
        .setAudienceHash(digest)
        .setTransactionDataHash(digest)
        .setRequestTimeUnix(1)
        .setAttestationSigner(signer)
        .setAssurancePolicyId(digest)
        .setStatusRoot(digest)
        .addAllClaims(
            (0 until 2).map {
                Manifest.ZkCommonCredentialRootClaimExpectation
                    .newBuilder()
                    .setIssuer(signer)
                    .setClaimNameHash(digest)
                    .setClaimValue(ByteString.copyFrom(byteArrayOf(1)))
                    .setClaimValueLength(1)
                    .build()
            },
        ).addAllIssuerStatus(
            (0 until 2).map {
                Manifest.ZkCommonCredentialRootIssuerStatusExpectation
                    .newBuilder()
                    .setRoot(digest)
                    .setLength(1)
                    .setListId(digest)
                    .setUrlHash(digest)
                    .setPurpose(Manifest.ZkIssuerStatusPurpose.ZK_ISSUER_STATUS_PURPOSE_REVOCATION)
                    .build()
            },
        ).build()
}
