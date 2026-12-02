// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import CryptoKit
import Foundation
import ReallyMeZKKit
import ReallyMeZKPlatformNative
import ReallyMeZkProtoGenerated
import Testing

private let fixtureDirectory = ProcessInfo.processInfo.environment[
  "REALLYME_ZK_SDK_COMMON_ROOT_FIXTURE_DIR"]

private enum CommonRootMode: String, CaseIterable {
  case privatePersona = "private"
  case publicPersona = "public"

  var sdkMode: ZKCommonCredentialRootPersonaMode {
    switch self {
    case .privatePersona: .privatePersona
    case .publicPersona: .publicPersona
    }
  }
}

private enum CommonRootHash: String, CaseIterable {
  case sha256
  case poseidon2

  var wireHash: Reallyme_Zk_V1_ZkCredentialHashAlgorithm {
    switch self {
    case .sha256: .sha256
    case .poseidon2: .poseidon2
    }
  }
}

@Suite
struct ReallyMeZKNativeCommonRootVectorTests {
  @Test(arguments: CommonRootHash.allCases, CommonRootMode.allCases)
  fileprivate func verifierAdmitsOnlyTheBoundCommonRootReport(
    lane: CommonRootHash, mode: CommonRootMode
  ) async throws {
    let operation = try readCommonRootCase(lane: lane, mode: mode)
    let request = try ReallyMeZKCommonCredentialRootVerifyRequest(
      mode: mode.sdkMode, presentation: operation.presentation, policy: operation.joinPolicy)
    for outcome in CommonRootResponseCase.allCases {
      let provider = try ReallyMeZKNativeProvider(
        contextHandle: 7,
        transport: CommonRootResponseTransport(operation: operation, outcome: outcome))
      if let expectedError = outcome.expectedError {
        await #expect(throws: expectedError, "Common-root response case \(outcome)") {
          _ = try await provider.verifyCommonCredentialRoot(request: request)
        }
      } else {
        let result = try await provider.verifyCommonCredentialRoot(request: request)
        #expect(result.mode == mode.sdkMode)
        #expect(result.verifiedProofCount == 9)
      }
    }
  }

  @Test(.enabled(if: fixtureDirectory != nil))
  func linkedVerifierPreservesCommonRootResults() async throws {
    let fixtures = URL(fileURLWithPath: try #require(fixtureDirectory), isDirectory: true)
    let context = try ReallyMeZKPlatformContext(
      artifactRoot: fixtures.appendingPathComponent("artifacts").resolvingSymlinksInPath(),
      releaseIndexURL: fixtures.appendingPathComponent("release-index.pb"),
      approvedReleaseIndexSHA256: Data(
        contentsOf: fixtures.appendingPathComponent("index-sha256.bin")),
      crsG1URL: fixtures.appendingPathComponent("bn254_g1.dat"),
      crsG2URL: fixtures.appendingPathComponent("bn254_g2.dat"),
      crsMode: .verifierOnly
    )
    do {
      let provider = try ReallyMeZKNativeProvider(
        contextHandle: context.contextHandle, transport: context.transport)
      for lane in CommonRootHash.allCases {
        for mode in CommonRootMode.allCases {
          let operation = try readCommonRootCase(lane: lane, mode: mode)
          try await checkCommonRootCase(operation, mode: mode.sdkMode, provider: provider)
        }
      }
      try await context.close()
    } catch {
      try? await context.close()
      throw error
    }
  }
}

private enum CommonRootResponseCase: CaseIterable {
  case matching, otherMode, unspecifiedMode, unknownMode, otherSuite, unspecifiedSuite, unknownSuite
  case zeroProofs, incomplete, surplus, emptyResult, otherResult, wrongRequest, failedJoin

  var expectedError: ReallyMeZKError? {
    switch self {
    case .matching: nil
    case .failedJoin: .providerRejected(.proofRejected)
    case .wrongRequest: .invalidProviderResponse(.internalFailure)
    case .otherResult: .invalidProviderResponse(.unsupportedCircuit)
    case .otherSuite, .unspecifiedSuite, .unknownSuite: .invalidProviderResponse(.unsupportedSuite)
    default: .invalidProviderResponse(.internalFailure)
    }
  }
}

private struct CommonRootResponseTransport: ReallyMeZKNativeTransport {
  let operation: Reallyme_Zk_V1_ZkCommonCredentialRootVerifyOperation
  let outcome: CommonRootResponseCase

  func dispatch(contextHandle: UInt64, request: Data) async throws(ReallyMeZKError) -> Data {
    #expect(contextHandle == 7)
    let decoded: Reallyme_Zk_V1_ZkProviderOperationRequest
    do {
      decoded = try Reallyme_Zk_V1_ZkProviderOperationRequest(serializedBytes: request)
    } catch {
      throw ReallyMeZKError.invalidProviderResponse(.malformedProof)
    }
    #expect(decoded.operation == .verifyCommonCredentialRoot(operation))

    var report = Reallyme_Zk_V1_ZkCommonCredentialRootVerification()
    report.personaMode = operation.presentation.personaMode
    report.verifiedProofCount = 9
    report.proofSuite = .barretenbergUltraHonkKeccakZkNoIpa
    var response = Reallyme_Zk_V1_ZkProviderOperationResponse()
    response.requestSha256 = Data(SHA256.hash(data: request))

    // Each shape changes one part of an otherwise admissible response.
    switch outcome {
    case .otherMode:
      report.personaMode =
        report.personaMode == .privatePersonaV1 ? .publicPersonaV1 : .privatePersonaV1
    case .unspecifiedMode: report.personaMode = .unspecified
    case .unknownMode: report.personaMode = .UNRECOGNIZED(127)
    case .otherSuite: report.proofSuite = .barretenbergUltraHonkPoseidon2ZkNoIpa
    case .unspecifiedSuite: report.proofSuite = .unspecified
    case .unknownSuite: report.proofSuite = .UNRECOGNIZED(127)
    case .zeroProofs: report.verifiedProofCount = 0
    case .incomplete: report.verifiedProofCount = 8
    case .surplus: report.verifiedProofCount = 10
    case .emptyResult:
      response.result = Reallyme_Zk_V1_ZkProviderOperationResult()
      return try serializeTestResponse(response)
    case .otherResult:
      response.result.stageVerification = Reallyme_Zk_V1_ZkVerification()
      return try serializeTestResponse(response)
    case .wrongRequest:
      var wrongDigest = response.requestSha256
      wrongDigest[wrongDigest.startIndex] ^= 1
      response.requestSha256 = wrongDigest
    case .failedJoin:
      response.error = try NativeContractFixtures.error(.bindingMismatch)
      return try serializeTestResponse(response)
    case .matching: break
    }
    response.result.commonCredentialRootVerification = report
    return try serializeTestResponse(response)
  }
}

private func readCommonRootCase(
  lane: CommonRootHash, mode: CommonRootMode
) throws -> Reallyme_Zk_V1_ZkCommonCredentialRootVerifyOperation {
  let repositoryRoot = URL(fileURLWithPath: #filePath)
    .deletingLastPathComponent()
    .deletingLastPathComponent()
    .deletingLastPathComponent()
    .deletingLastPathComponent()
    .deletingLastPathComponent()
  let path =
    "vectors/common-credential-root-mobile-fixtures-v1/"
    + "common-credential-root-\(lane.rawValue)-\(mode.rawValue).pb"
  let bytes = try Data(contentsOf: repositoryRoot.appendingPathComponent(path))
  let request = try Reallyme_Zk_V1_ZkProviderOperationRequest(serializedBytes: bytes)
  guard case .verifyCommonCredentialRoot(let operation)? = request.operation else {
    throw ReallyMeZKError.invalidProviderResponse(.malformedProof)
  }
  try #require(operation.presentation.credentialHashAlgorithm == lane.wireHash)
  return operation
}

private func checkCommonRootCase(
  _ operation: Reallyme_Zk_V1_ZkCommonCredentialRootVerifyOperation,
  mode: ZKCommonCredentialRootPersonaMode,
  provider: ReallyMeZKNativeProvider<ReallyMeZKPlatformTransport>
) async throws {
  let request = try ReallyMeZKCommonCredentialRootVerifyRequest(
    mode: mode, presentation: operation.presentation, policy: operation.joinPolicy)
  let result = try await provider.verifyCommonCredentialRoot(request: request)
  #expect(result.mode == mode)
  #expect(result.verifiedProofCount == 9)

  // The selected proof, request binding, and other role stay fixed. Only the
  // verifier's trusted root changes. Scalar one is canonical in both lanes.
  let differentRoot = Data(repeating: 0, count: 31) + Data([1])
  try #require(operation.joinPolicy.issuerStatus.count == 2)
  for role in 0..<2 {
    var mismatchedPolicy = operation.joinPolicy
    try #require(mismatchedPolicy.issuerStatus[role].root != differentRoot)
    mismatchedPolicy.issuerStatus[role].root = differentRoot
    let mismatched = try ReallyMeZKCommonCredentialRootVerifyRequest(
      mode: mode, presentation: operation.presentation, policy: mismatchedPolicy)
    await #expect(throws: ReallyMeZKError.providerRejected(.proofRejected)) {
      _ = try await provider.verifyCommonCredentialRoot(request: mismatched)
    }
  }

  // A failed join must leave the same verifier context usable.
  let retried = try await provider.verifyCommonCredentialRoot(request: request)
  #expect(retried.mode == mode)
  #expect(retried.verifiedProofCount == 9)
}
