// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import ReallyMeZKProtoCodec
import ReallyMeZkProtoGenerated
import Testing

@testable import ReallyMeZKKit

@Suite
struct ReallyMeZKStageVerificationReportTests {
  @Test
  func matchingReportVerifiesDiagnosticStage() async throws {
    let verified = try await verifyDiagnosticStage(report: .matching)

    #expect(verified)
  }

  @Test
  func emptyReportIsMalformedProviderResponse() async throws {
    await #expect(throws: ReallyMeZKError.invalidProviderResponse(.unsupportedCircuit)) {
      _ = try await verifyDiagnosticStage(report: .empty)
    }
  }

  @Test
  func substitutedReportFieldsAreMalformedProviderResponse() async throws {
    let reports: [RecordingStageVerificationReport] = [
      .wrongCircuitRef,
      .wrongCircuitID,
      .wrongBundleKind,
      .wrongProofSuite,
      .unspecifiedProofSuite,
    ]

    for report in reports {
      let expected: ZKProviderFailureReason =
        report == .unspecifiedProofSuite ? .unsupportedSuite : .internalFailure
      await #expect(throws: ReallyMeZKError.invalidProviderResponse(expected)) {
        _ = try await verifyDiagnosticStage(report: report)
      }
    }
  }

  @Test
  func typedProofRejectionStillReportsUnverified() async throws {
    let verified = try await verifyDiagnosticStage(report: .proofRejected)

    #expect(verified == false)
  }

  @Test
  func productionTransportRefusalSurfacesTypedError() async throws {
    await #expect(throws: ReallyMeZKError.providerRejected(.unsupportedTransport)) {
      _ = try await verifyDiagnosticStage(report: .unsupportedTransport)
    }
  }

  @Test
  func malformedProofPreservesBooleanRejection() async throws {
    let verified = try await verifyDiagnosticStage(report: .malformedProof)

    #expect(verified == false)
  }

  private func verifyDiagnosticStage(
    report: RecordingStageVerificationReport,
    expectedSessionBinding: Reallyme_Zk_V1_ZkSessionBinding = expectedSessionBinding()
  ) async throws -> Bool {
    let transport = RecordingNativeTransport(stageVerificationReport: report)
    let provider = try ReallyMeZKNativeProvider(contextHandle: 7, transport: transport)
    let input = try NativeContractFixtures.witnessRequest(.session).witnessStage.input
    let coordinate = ReallyMeZKStageCoordinate(
      credentialHashAlgorithm: .sha256,
      family: .credentialSubjectClaimV1,
      stage: .session,
      circuitRevision: 1,
      proofSuite: .barretenbergUltraHonkKeccakZkNoIpa
    )
    let witness = try await provider.generateWitness(
      request: ReallyMeZKWitnessRequest(coordinate: coordinate, input: input)
    )
    let proof = try await provider.prove(
      request: ReallyMeZKStageProveRequest(coordinate: coordinate),
      witness: witness.handle
    )
    return try await provider.verifyDiagnosticStage(
      request: ReallyMeZKStageVerifyRequest(
        coordinate: coordinate,
        expectedSessionBinding: expectedSessionBinding
      ),
      proof: proof.handle
    )
  }
}
