// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.zk

import com.google.protobuf.ByteString
import me.really.zk.claimbundle.ZkPresentationBoundClaimBundleVerification
import me.really.zk.claimbundle.ZkPresentationBoundClaimBundleVerifyRequest
import reallyme.zk.v1.Manifest
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest

/** Rust-generated synthetic records test admission and correlation without a prover. */
internal object NativeContractFixtures {
    private val directory: Path =
        Path
            .of(checkNotNull(System.getProperty("reallyme.zk.repositoryRoot")))
            .resolve("vectors/sdk-provider-contract-v1")

    fun bytes(name: String): ByteArray = Files.readAllBytes(directory.resolve("$name.pb"))

    fun request(name: String): Manifest.ZkProviderOperationRequest =
        Manifest.ZkProviderOperationRequest.parseFrom(bytes("$name-request"))

    fun response(name: String): Manifest.ZkProviderOperationResponse =
        Manifest.ZkProviderOperationResponse.parseFrom(bytes("$name-response"))

    fun error(reason: Manifest.ZkErrorReason): Manifest.ZkError =
        Manifest.ZkError.parseFrom(bytes("error-${reason.number}"))

    fun witnessName(stage: Manifest.ZkCircuitStage): String =
        when (stage) {
            Manifest.ZkCircuitStage.ZK_CIRCUIT_STAGE_SESSION -> "session"
            Manifest.ZkCircuitStage.ZK_CIRCUIT_STAGE_CREDENTIAL_ENVELOPE -> "envelope"
            Manifest.ZkCircuitStage.ZK_CIRCUIT_STAGE_CREDENTIAL_ROOT -> "credential-root"
            Manifest.ZkCircuitStage.ZK_CIRCUIT_STAGE_CLAIM -> "claim"
            else -> throw ReallyMeZkProviderException(ZkProviderFailureReason.UNSUPPORTED_CIRCUIT)
        }

    fun validateRequest(name: String) {
        val bytes = bytes(name)
        try {
            JniReallyMeZkPlatformNativeBridge.validateRequest(bytes)
        } finally {
            bytes.fill(0)
        }
    }

    fun verifiedClaimProofBundle(
        verification: Manifest.ZkPresentationBoundClaimBundleVerification,
        request: ZkPresentationBoundClaimBundleVerifyRequest,
        claimProofBundle: Manifest.ZkClaimProofBundle,
    ): ZkPresentationBoundClaimBundleVerification {
        val operation =
            Manifest.ZkClaimProofBundleVerifyOperation
                .newBuilder()
                .setClaimProofBundle(claimProofBundle)
                .setExpectedBinding(request.expectedSessionBinding)
                .setExpectedProofSuite(PROOF_SUITE)
                .setVerificationTimeUnix(request.verificationTimeUnix)
                .addAllTrustedIssuers(request.trustedIssuers)
        val encoded =
            Manifest.ZkProviderOperationRequest
                .newBuilder()
                .setVerifyClaimProofBundle(
                    operation,
                ).build()
                .toByteArray()
        val response =
            Manifest.ZkProviderOperationResponse
                .newBuilder()
                .setRequestSha256(ByteString.copyFrom(MessageDigest.getInstance("SHA-256").digest(encoded)))
                .setResult(
                    Manifest.ZkProviderOperationResult
                        .newBuilder()
                        .setClaimProofBundleVerification(verification),
                ).build()
                .toByteArray()
        try {
            JniReallyMeZkPlatformNativeBridge.validateRequest(encoded)
            JniReallyMeZkPlatformNativeBridge.validateExchange(encoded, response)
            return me.really.zk.verifiedClaimProofBundle(verification, request)
        } finally {
            encoded.fill(0)
            response.fill(0)
        }
    }
}
