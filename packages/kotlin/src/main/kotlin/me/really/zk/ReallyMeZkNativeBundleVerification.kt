// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.zk

import me.really.zk.claimbundle.ZkPresentationBoundClaimBundlePolicyBinding
import me.really.zk.claimbundle.ZkPresentationBoundClaimBundleProofShape
import me.really.zk.claimbundle.ZkPresentationBoundClaimBundleSensitiveClaim
import me.really.zk.claimbundle.ZkPresentationBoundClaimBundleVerification
import me.really.zk.claimbundle.ZkPresentationBoundClaimBundleVerifyRequest
import reallyme.zk.v1.Manifest

internal fun verifiedClaimProofBundle(
    verification: Manifest.ZkPresentationBoundClaimBundleVerification,
    request: ZkPresentationBoundClaimBundleVerifyRequest,
): ZkPresentationBoundClaimBundleVerification = verifiedClaimProofBundleFromStatement(verification, request)

internal fun claimProofBundleByteCount(claimProofBundle: Manifest.ZkClaimProofBundle): Int {
    var total = 0
    for (stage in claimProofBundle.stagesList) {
        val next =
            total.toLong() +
                stage.proof.proof
                    .size()
                    .toLong()
        if (next > Int.MAX_VALUE) {
            throw ReallyMeZkProviderException(ZkProviderFailureReason.ARITHMETIC_OVERFLOW)
        }
        total = next.toInt()
    }
    return total
}

private fun verifiedClaimProofBundleFromStatement(
    verification: Manifest.ZkPresentationBoundClaimBundleVerification,
    request: ZkPresentationBoundClaimBundleVerifyRequest,
): ZkPresentationBoundClaimBundleVerification {
    val statement = verification.statement
    return ZkPresentationBoundClaimBundleVerification(
        proofShape =
            ZkPresentationBoundClaimBundleProofShape(
                bundleKind = verification.bundleKind,
                verifiedStageCount = verification.verifiedStageCount,
            ),
        policyBinding =
            ZkPresentationBoundClaimBundlePolicyBinding(
                sessionBinding = request.expectedSessionBinding,
                issuer = statement.issuer,
                persona = if (statement.hasPersona()) statement.persona else null,
                presentationExpiryUnix = statement.presentationExpiryUnix,
            ),
        sensitiveClaim =
            ZkPresentationBoundClaimBundleSensitiveClaim(
                claimNameHash = ZkSensitiveBytes(statement.claimNameHash.toByteArray()),
                claimValue = ZkSensitiveBytes(statement.claimValue.toByteArray()),
                claimValueLength = statement.claimValueLength,
                credentialBinding = ZkSensitiveBytes(statement.credentialBinding.toByteArray()),
                sessionLinkCommitment = ZkSensitiveBytes(statement.sessionLinkCommitment.toByteArray()),
            ),
    )
}
