// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.zk

import me.really.zk.claimbundle.ZkStatusQualifiedClaimBundlePolicyBinding
import me.really.zk.claimbundle.ZkStatusQualifiedClaimBundleProofShape
import me.really.zk.claimbundle.ZkStatusQualifiedClaimBundleSensitiveClaim
import me.really.zk.claimbundle.ZkStatusQualifiedClaimBundleVerification
import me.really.zk.claimbundle.ZkStatusQualifiedClaimBundleVerifyRequest
import reallyme.zk.v1.Manifest

/**
 * Accepts only the five-proof result case. Every other result, including the
 * four-proof claim-bundle verification, is a malformed provider response.
 */
internal fun requireStatusQualifiedClaimProofBundleVerification(
    response: Manifest.ZkProviderOperationResponse,
): Manifest.ZkStatusQualifiedClaimProofBundleVerification {
    val result = requireResult(response)
    val isStatusQualifiedVerification =
        result.resultCase ==
            Manifest.ZkProviderOperationResult.ResultCase.STATUS_QUALIFIED_CLAIM_PROOF_BUNDLE_VERIFICATION
    if (!isStatusQualifiedVerification) {
        throw ReallyMeZkProviderException(ZkProviderFailureReason.MALFORMED_PROOF)
    }
    return result.statusQualifiedClaimProofBundleVerification
}

/** Projects a Rust-validated report into the SDK claim owner. */
internal fun verifiedStatusQualifiedClaimProofBundle(
    verification: Manifest.ZkStatusQualifiedClaimProofBundleVerification,
    request: ZkStatusQualifiedClaimBundleVerifyRequest,
): ZkStatusQualifiedClaimBundleVerification = statusQualifiedVerificationFromStatement(verification, request)

private fun statusQualifiedVerificationFromStatement(
    verification: Manifest.ZkStatusQualifiedClaimProofBundleVerification,
    request: ZkStatusQualifiedClaimBundleVerifyRequest,
): ZkStatusQualifiedClaimBundleVerification {
    val statement = verification.statement
    return ZkStatusQualifiedClaimBundleVerification(
        proofShape =
            ZkStatusQualifiedClaimBundleProofShape(
                bundleKind = verification.bundleKind,
                verifiedProofCount = verification.verifiedProofCount,
                statusPurpose = verification.statusPurpose,
            ),
        policyBinding =
            ZkStatusQualifiedClaimBundlePolicyBinding(
                sessionBinding = request.expectedSessionBinding,
                issuer = statement.issuer,
                persona = if (statement.hasPersona()) statement.persona else null,
                presentationExpiryUnix = statement.presentationExpiryUnix,
            ),
        sensitiveClaim =
            ZkStatusQualifiedClaimBundleSensitiveClaim(
                claimNameHash = ZkSensitiveBytes(statement.claimNameHash.toByteArray()),
                claimValue = ZkSensitiveBytes(statement.claimValue.toByteArray()),
                claimValueLength = statement.claimValueLength,
                credentialBinding = ZkSensitiveBytes(statement.credentialBinding.toByteArray()),
                sessionLinkCommitment = ZkSensitiveBytes(statement.sessionLinkCommitment.toByteArray()),
            ),
    )
}

internal const val STATUS_QUALIFIED_PROOF_COUNT: Int = 5
