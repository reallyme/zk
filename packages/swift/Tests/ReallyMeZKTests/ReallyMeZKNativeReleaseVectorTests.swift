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
  "REALLYME_ZK_SDK_TEST_FIXTURE_DIR"]
private let maximumOperationBytes =
  (256 * 1_024 * 4) + (4 * 1_024 * 1_024 * 4) + (3 * 1_024 * 1_024)

@Suite
struct ReallyMeZKNativeReleaseVectorTests {
  @Test(.enabled(if: fixtureDirectory != nil))
  func nativeVerifierReturnsTheExactReleasedResults() async throws {
    let fixtures = URL(fileURLWithPath: try #require(fixtureDirectory), isDirectory: true)
    let release = fixtures.appendingPathComponent("release").resolvingSymlinksInPath()
    let version = try String(
      contentsOf: fixtures.appendingPathComponent("version"), encoding: .utf8
    )
    .trimmingCharacters(in: .newlines)
    let versionRoot = release.appendingPathComponent("v1").appendingPathComponent(version)
    let indexBytes = try Data(contentsOf: versionRoot.appendingPathComponent("index.pb"))
    let context = try ReallyMeZKPlatformContext(
      artifactRoot: release,
      releaseIndex: indexBytes,
      approvedReleaseIndexSHA256: Data(
        contentsOf: fixtures.appendingPathComponent("index-sha256.bin")),
      crsG1URL: fixtures.appendingPathComponent("bn254_g1.dat"),
      crsG2URL: fixtures.appendingPathComponent("bn254_g2.dat"),
      crsMode: .verifierOnly
    )
    do {
      let index = try Reallyme_Zk_V1_ZkReleaseIndex(serializedBytes: indexBytes)
      var uncheckedPins = Set(index.verificationVectors.map(\.vectorSetSha256.value))
      // One oversized request checks the transport status. Reusing the context
      // for the vectors checks that rejecting it leaves the verifier usable.
      await #expect(throws: ReallyMeZKError.providerRejected(.oversizedBuffer)) {
        try await context.transport.dispatch(
          contextHandle: context.contextHandle, request: Data(count: maximumOperationBytes + 1)
        )
      }
      for lane in ["sha256", "poseidon2"] {
        for bundle in ["credential_subject_claim_v1", "private_persona_claim_v1"] {
          let path = "verification-vectors/\(lane)/\(bundle).pb"
          let bytes = try Data(contentsOf: versionRoot.appendingPathComponent(path))
          try #require(uncheckedPins.remove(Data(SHA256.hash(data: bytes))) != nil)
          try await verifyCases(bytes, with: context)
        }
      }
      #expect(uncheckedPins.isEmpty)
      try await context.close()
    } catch {
      try? await context.close()
      throw error
    }
  }

  private func verifyCases(_ bytes: Data, with context: ReallyMeZKPlatformContext) async throws {
    let vectors = try Reallyme_Zk_V1_ZkVerificationVectorSet(serializedBytes: bytes)
    let valid = try #require(vectors.vectors.first { $0.mutation == .none })
    let wrongNonce = try #require(vectors.vectors.first { $0.mutation == .wrongNonce })
    guard case .result? = valid.expectedResponse.outcome else {
      Issue.record("The released success case has no result")
      return
    }
    try #require(wrongNonce.expectedResponse.error.reason == .bindingMismatch)

    var mismatchedRequest = wrongNonce.baseOperation
    var nonce = mismatchedRequest.verifyClaimProofBundle.expectedBinding.nonceHash
    let first = try #require(nonce.first)
    nonce[nonce.startIndex] = first ^ 1
    mismatchedRequest.verifyClaimProofBundle.expectedBinding.nonceHash = nonce
    try await verify(valid.baseOperation, expected: valid.expectedResponse, with: context)
    try await verify(mismatchedRequest, expected: wrongNonce.expectedResponse, with: context)
  }

  private func verify(
    _ request: Reallyme_Zk_V1_ZkProviderOperationRequest,
    expected: Reallyme_Zk_V1_ZkProviderOperationResponse,
    with context: ReallyMeZKPlatformContext
  ) async throws {
    let responseBytes = try await context.transport.dispatch(
      contextHandle: context.contextHandle, request: request.serializedData()
    )
    let matches = try responseBytes == expected.serializedData()
    #expect(matches)
  }
}
