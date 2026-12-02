// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.zk

import me.really.zk.commonroot.ZkCommonCredentialRootPresentationProof
import me.really.zk.commonroot.ZkCommonCredentialRootStageProof
import reallyme.zk.v1.Manifest

private typealias RootVerification = Manifest.ZkCommonCredentialRootVerification

internal fun rootVerification(response: Manifest.ZkProviderOperationResponse): RootVerification {
    val result = requireResult(response)
    if (result.resultCase != Manifest.ZkProviderOperationResult.ResultCase.COMMON_CREDENTIAL_ROOT_VERIFICATION) {
        throw ReallyMeZkProviderException(ZkProviderFailureReason.MALFORMED_PROOF)
    }
    return result.commonCredentialRootVerification
}

internal fun requireCommonCredentialRootStageProof(
    response: Manifest.ZkProviderOperationResponse,
): ZkCommonCredentialRootStageProof {
    val result = requireResult(response)
    if (result.resultCase != Manifest.ZkProviderOperationResult.ResultCase.COMMON_CREDENTIAL_ROOT_STAGE_PROOF) {
        throw ReallyMeZkProviderException(ZkProviderFailureReason.MALFORMED_PROOF)
    }
    val proof = result.commonCredentialRootStageProof
    return ZkCommonCredentialRootStageProof(proof)
}

internal fun requireCommonCredentialRootPresentation(
    response: Manifest.ZkProviderOperationResponse,
): ZkCommonCredentialRootPresentationProof {
    val result = requireResult(response)
    if (result.resultCase != Manifest.ZkProviderOperationResult.ResultCase.COMMON_CREDENTIAL_ROOT_PRESENTATION) {
        throw ReallyMeZkProviderException(ZkProviderFailureReason.MALFORMED_PROOF)
    }
    val presentation = result.commonCredentialRootPresentation
    return ZkCommonCredentialRootPresentationProof(presentation)
}

/** Preserve the identity construction until the native verifier resolves its trusted pin. */
internal fun commonCredentialRootArtifactIdentityIsValid(
    proof: Manifest.ZkCommonCredentialRootRawProofPackage,
): Boolean {
    val bytes =
        when (proof.artifactIdentityCase) {
            Manifest.ZkCommonCredentialRootRawProofPackage.ArtifactIdentityCase.ARTIFACT_MANIFEST_SHA256 -> {
                proof.artifactManifestSha256.value
            }

            Manifest.ZkCommonCredentialRootRawProofPackage.ArtifactIdentityCase.ARTIFACT_SET_IDENTITY_SHA256 -> {
                proof.artifactSetIdentitySha256.value
            }

            else -> {
                return false
            }
        }
    return bytes.size() == BYTES_32 && bytes.any { it != 0.toByte() }
}
