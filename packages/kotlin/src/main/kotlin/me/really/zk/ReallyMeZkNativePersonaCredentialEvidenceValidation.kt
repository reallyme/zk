// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.zk

import reallyme.zk.v1.Manifest

internal fun requirePersonaCredentialEvidenceStageVerification(
    result: Manifest.ZkProviderOperationResult,
): Manifest.ZkPersonaCredentialEvidenceStageVerification {
    val isStageVerification =
        result.resultCase ==
            Manifest.ZkProviderOperationResult.ResultCase.PERSONA_CREDENTIAL_EVIDENCE_STAGE_VERIFICATION
    if (!isStageVerification) {
        throw ReallyMeZkProviderException(ZkProviderFailureReason.MALFORMED_PROOF)
    }
    val verified = result.personaCredentialEvidenceStageVerification
    return verified
}
