// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import ReallyMeZKProtoCodec
import ReallyMeZkProtoGenerated

func verifiedClaimProofBundle(
  from verificationInput: Reallyme_Zk_V1_ZkPresentationBoundClaimBundleVerification,
  request: ReallyMeZKPresentationBoundClaimBundleVerifyRequest
) throws(ReallyMeZKError) -> ReallyMeZKPresentationBoundClaimBundleVerification {
  var verification = verificationInput
  let bundleKind = try flowBundleKind(from: verification.bundleKind)
  let persona = verification.statement.hasPersona ? verification.statement.persona : nil
  let claimNameHash = try ReallyMeZKSensitiveBytes(verification.statement.claimNameHash)
  let claimValue = try ReallyMeZKSensitiveBytes(verification.statement.claimValue)
  let credentialBinding = try ReallyMeZKSensitiveBytes(verification.statement.credentialBinding)
  let sessionLinkCommitment = try ReallyMeZKSensitiveBytes(
    verification.statement.sessionLinkCommitment
  )
  zeroize(&verification.statement.claimNameHash)
  zeroize(&verification.statement.claimValue)
  zeroize(&verification.statement.credentialBinding)
  zeroize(&verification.statement.sessionLinkCommitment)
  return ReallyMeZKPresentationBoundClaimBundleVerification(
    bundleKind: bundleKind,
    verifiedStageCount: Int(verification.verifiedStageCount),
    sessionBinding: request.expectedSessionBinding,
    issuer: verification.statement.issuer,
    persona: persona,
    claimNameHash: claimNameHash,
    claimValue: claimValue,
    claimValueLength: verification.statement.claimValueLength,
    credentialBinding: credentialBinding,
    sessionLinkCommitment: sessionLinkCommitment,
    presentationExpiryUnix: verification.statement.presentationExpiryUnix
  )
}

/// Projects the five-proof result after independent Rust exchange validation.
func verifiedStatusQualifiedClaimProofBundle(
  from verificationInput: Reallyme_Zk_V1_ZkStatusQualifiedClaimProofBundleVerification,
  request: ReallyMeZKStatusQualifiedClaimBundleVerifyRequest
) throws(ReallyMeZKError) -> ReallyMeZKStatusQualifiedClaimBundleVerification {
  var verification = verificationInput
  let bundleKind = try flowBundleKind(from: verification.bundleKind)
  let persona = verification.statement.hasPersona ? verification.statement.persona : nil
  let claimNameHash = try ReallyMeZKSensitiveBytes(verification.statement.claimNameHash)
  let claimValue = try ReallyMeZKSensitiveBytes(verification.statement.claimValue)
  let credentialBinding = try ReallyMeZKSensitiveBytes(verification.statement.credentialBinding)
  let sessionLinkCommitment = try ReallyMeZKSensitiveBytes(
    verification.statement.sessionLinkCommitment
  )
  zeroize(&verification.statement.claimNameHash)
  zeroize(&verification.statement.claimValue)
  zeroize(&verification.statement.credentialBinding)
  zeroize(&verification.statement.sessionLinkCommitment)
  return ReallyMeZKStatusQualifiedClaimBundleVerification(
    bundleKind: bundleKind,
    verifiedProofCount: Int(verification.verifiedProofCount),
    statusPurpose: verification.statusPurpose,
    sessionBinding: request.expectedSessionBinding,
    issuer: verification.statement.issuer,
    persona: persona,
    claimNameHash: claimNameHash,
    claimValue: claimValue,
    claimValueLength: verification.statement.claimValueLength,
    credentialBinding: credentialBinding,
    sessionLinkCommitment: sessionLinkCommitment,
    presentationExpiryUnix: verification.statement.presentationExpiryUnix
  )
}

private func flowBundleKind(
  from bundleKind: Reallyme_Zk_V1_ZkClaimProofBundleKind
) throws(ReallyMeZKError) -> ZKClaimProofBundleKind {
  switch bundleKind {
  case .credentialSubjectClaimV1:
    return .credentialSubjectClaim
  case .privatePersonaClaimV1:
    return .privatePersona
  case .unspecified, .UNRECOGNIZED:
    throw ReallyMeZKError.invalidProviderResponse(.malformedProof)
  }
}

/// The source circuit and response stage must describe the same verified fact.
func personaCredentialEvidenceStage(
  for stage: Reallyme_Zk_V1_ZkCircuitStage
) throws(ReallyMeZKError) -> Reallyme_Zk_V1_ZkPersonaCredentialEvidenceProofSlot {
  switch stage {
  case .evidenceIssuerEnvelope: return .issuerEnvelope
  case .evidenceClaimRoot: return .claimRoot
  case .evidenceSignedValidity: return .signedValidity
  case .evidencePublicClaim, .evidencePrivateClaim: return .selectedClaim
  case .evidenceCurrentState: return .currentState
  default: throw ReallyMeZKError.invalidProviderResponse(.malformedProof)
  }
}

func zeroize(_ data: inout Data) {
  _ = data.withUnsafeMutableBytes { bytes in
    bytes.initializeMemory(as: UInt8.self, repeating: 0)
  }
  data.removeAll(keepingCapacity: false)
}

func bundleProofByteCount(
  _ bundle: Reallyme_Zk_V1_ZkClaimProofBundle
) throws(ReallyMeZKError) -> Int {
  var total = 0
  for stage in bundle.stages {
    let (updated, overflow) = total.addingReportingOverflow(stage.proof.proof.count)
    guard overflow == false else {
      throw ReallyMeZKError.invalidProviderResponse(.arithmeticOverflow)
    }
    total = updated
  }
  return total
}
