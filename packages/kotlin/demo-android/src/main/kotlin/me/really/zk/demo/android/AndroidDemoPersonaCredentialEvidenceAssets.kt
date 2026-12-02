// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.zk.demo.android

import me.really.zk.ReallyMeZkProviderException
import me.really.zk.ZkProviderFailureReason
import me.really.zk.circuits.ZkCredentialHashAlgorithm
import me.really.zk.commonroot.ZkCommonCredentialRootPersonaMode
import me.really.zk.demo.shared.FixtureInventoryCodec
import me.really.zk.demo.shared.FixtureInventoryResult
import me.really.zk.personaevidence.ZkPersonaCredentialEvidenceStageProveRequest
import reallyme.zk.v1.Manifest

private typealias PersonaEvidenceMode = Manifest.ZkPersonaCredentialEvidenceMode

internal fun AndroidDemoAssetStore.personaCredentialEvidenceRequest(
    mode: ZkCommonCredentialRootPersonaMode,
    credentialHashAlgorithm: ZkCredentialHashAlgorithm,
    part: PersonaCredentialEvidenceSamplePart,
): ZkPersonaCredentialEvidenceStageProveRequest {
    val lane =
        when (credentialHashAlgorithm) {
            ZkCredentialHashAlgorithm.ZK_CREDENTIAL_HASH_ALGORITHM_SHA256 -> "sha256"
            ZkCredentialHashAlgorithm.ZK_CREDENTIAL_HASH_ALGORITHM_POSEIDON2 -> "poseidon2"
            else -> fail(ZkProviderFailureReason.UNSUPPORTED_CIRCUIT)
        }
    val persona = if (mode == ZkCommonCredentialRootPersonaMode.PRIVATE_PERSONA) "private" else "public"
    val name = "$lane-$persona-${part.fileName}.pb"
    val digest = personaCredentialEvidenceDigests()[name] ?: fail(ZkProviderFailureReason.MALFORMED_WITNESS)
    val bytes =
        reader.readAssetBounded(
            "$PERSONA_CREDENTIAL_EVIDENCE_SAMPLE_ROOT/$name",
            MAX_PERSONA_CREDENTIAL_EVIDENCE_REQUEST_BYTES,
        )
    var transferred = false
    return try {
        if (sha256Hex(bytes) != digest) {
            fail(ZkProviderFailureReason.MALFORMED_WITNESS)
        }
        val expectedMode = personaCredentialEvidenceMode(mode)
        val stage = personaCredentialEvidenceStage(mode, part)
        val reference =
            Manifest.ZkCircuitRef
                .newBuilder()
                .setFamily(Manifest.ZkCircuitFamily.ZK_CIRCUIT_FAMILY_PERSONA_CREDENTIAL_EVIDENCE_V1)
                .setStage(stage)
                .setCredentialHashAlgorithm(credentialHashAlgorithm)
                .setCircuitRevision(1)
                .build()
        val request = ZkPersonaCredentialEvidenceStageProveRequest(bytes, expectedMode, reference)
        transferred = true
        request
    } catch (error: ReallyMeZkProviderException) {
        throw error
    } catch (ignored: RuntimeException) {
        fail(ZkProviderFailureReason.MALFORMED_WITNESS)
    } finally {
        if (!transferred) {
            bytes.fill(0)
        }
    }
}

private fun AndroidDemoAssetStore.personaCredentialEvidenceDigests(): Map<String, String> {
    val bytes =
        reader.readAssetBounded(
            "$PERSONA_CREDENTIAL_EVIDENCE_SAMPLE_ROOT/inventory.binpb",
            MAX_PERSONA_CREDENTIAL_EVIDENCE_MANIFEST_BYTES,
        )
    return try {
        if (sha256Hex(bytes) != PERSONA_CREDENTIAL_EVIDENCE_MANIFEST_SHA256) {
            fail(ZkProviderFailureReason.MALFORMED_WITNESS)
        }
        val expected =
            buildSet {
                for (lane in listOf("sha256", "poseidon2")) {
                    for (mode in listOf("private", "public")) {
                        for (part in PersonaCredentialEvidenceSamplePart.entries) add("$lane-$mode-${part.fileName}.pb")
                    }
                }
            }
        when (val result = FixtureInventoryCodec.decode(bytes, expected)) {
            is FixtureInventoryResult.Success -> result.files
            is FixtureInventoryResult.Failure -> fail(ZkProviderFailureReason.MALFORMED_WITNESS)
        }
    } finally {
        bytes.fill(0)
    }
}

private fun personaCredentialEvidenceMode(mode: ZkCommonCredentialRootPersonaMode): PersonaEvidenceMode =
    when (mode) {
        ZkCommonCredentialRootPersonaMode.PRIVATE_PERSONA -> {
            Manifest.ZkPersonaCredentialEvidenceMode
                .ZK_PERSONA_CREDENTIAL_EVIDENCE_MODE_PRIVATE_PERSONA_ONE_TIME_V1
        }

        ZkCommonCredentialRootPersonaMode.PUBLIC_PERSONA -> {
            Manifest.ZkPersonaCredentialEvidenceMode.ZK_PERSONA_CREDENTIAL_EVIDENCE_MODE_PUBLIC_PERSONA_V1
        }
    }

private fun personaCredentialEvidenceStage(
    mode: ZkCommonCredentialRootPersonaMode,
    part: PersonaCredentialEvidenceSamplePart,
): Manifest.ZkCircuitStage =
    when (part) {
        PersonaCredentialEvidenceSamplePart.ISSUER -> {
            Manifest.ZkCircuitStage.ZK_CIRCUIT_STAGE_EVIDENCE_ISSUER_ENVELOPE
        }

        PersonaCredentialEvidenceSamplePart.ROOT -> {
            Manifest.ZkCircuitStage.ZK_CIRCUIT_STAGE_EVIDENCE_CLAIM_ROOT
        }

        PersonaCredentialEvidenceSamplePart.VALIDITY -> {
            Manifest.ZkCircuitStage.ZK_CIRCUIT_STAGE_EVIDENCE_SIGNED_VALIDITY
        }

        PersonaCredentialEvidenceSamplePart.STATUS -> {
            Manifest.ZkCircuitStage.ZK_CIRCUIT_STAGE_EVIDENCE_CURRENT_STATE
        }

        PersonaCredentialEvidenceSamplePart.CLAIM -> {
            when (mode) {
                ZkCommonCredentialRootPersonaMode.PRIVATE_PERSONA -> {
                    Manifest.ZkCircuitStage.ZK_CIRCUIT_STAGE_EVIDENCE_PRIVATE_CLAIM
                }

                ZkCommonCredentialRootPersonaMode.PUBLIC_PERSONA -> {
                    Manifest.ZkCircuitStage.ZK_CIRCUIT_STAGE_EVIDENCE_PUBLIC_CLAIM
                }
            }
        }
    }

internal enum class PersonaCredentialEvidenceSamplePart(
    internal val fileName: String,
) {
    ISSUER("issuer"),
    ROOT("root"),
    VALIDITY("validity"),
    CLAIM("claim"),
    STATUS("status"),
}

private const val PERSONA_CREDENTIAL_EVIDENCE_SAMPLE_ROOT =
    "$ZK_DEMO_ASSET_ROOT/persona-credential-evidence-mobile-requests-v1"
private const val MAX_PERSONA_CREDENTIAL_EVIDENCE_MANIFEST_BYTES = 2 * 1_024
private const val MAX_PERSONA_CREDENTIAL_EVIDENCE_REQUEST_BYTES = 1 * 1_024 * 1_024
private const val PERSONA_CREDENTIAL_EVIDENCE_MANIFEST_SHA256 =
    "c60869e2fe2e91ecb699ed23d805b9862db0b4fcc6b714a3ae33a5323789e553"
