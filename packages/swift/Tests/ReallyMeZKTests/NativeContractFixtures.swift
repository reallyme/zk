// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import ReallyMeZkProtoGenerated
import SwiftProtobuf

@testable import ReallyMeZKKit

/// Rust-generated synthetic records exercise admission and correlation without a prover.
enum NativeContractFixtures {
  private static var root: URL {
    var value = URL(fileURLWithPath: #filePath)
    for _ in 0..<5 { value.deleteLastPathComponent() }
    return value.appendingPathComponent("vectors/sdk-provider-contract-v1")
  }

  private static func load<M: SwiftProtobuf.Message>(_ name: String, as: M.Type)
    throws(ReallyMeZKError) -> M
  {
    do {
      return try M(serializedBytes: Data(contentsOf: root.appendingPathComponent("\(name).pb")))
    } catch { throw ReallyMeZKError.invalidProviderResponse(.internalFailure) }
  }

  static func evidenceProof(
    _ mode: Reallyme_Zk_V1_ZkPersonaCredentialEvidenceMode,
    _ lane: Reallyme_Zk_V1_ZkCredentialHashAlgorithm
  ) throws(ReallyMeZKError) -> Reallyme_Zk_V1_ZkPersonaCredentialEvidenceStageProof {
    let modeName = mode == .publicPersonaV1 ? "public" : "private"
    let laneName = lane == .sha256 ? "sha256" : "poseidon2"
    return try load(
      "evidence-\(laneName)-\(modeName)-proof",
      as: Reallyme_Zk_V1_ZkPersonaCredentialEvidenceStageProof.self)
  }
  static func commonRoot() throws(ReallyMeZKError)
    -> Reallyme_Zk_V1_ZkCommonCredentialRootVerifyOperation
  {
    try load(
      "../common-credential-root-mobile-fixtures-v1/common-credential-root-sha256-private",
      as: Reallyme_Zk_V1_ZkProviderOperationRequest.self
    ).verifyCommonCredentialRoot
  }
  static func request(_ name: String) throws(ReallyMeZKError)
    -> Reallyme_Zk_V1_ZkProviderOperationRequest
  {
    try load("\(name)-request", as: Reallyme_Zk_V1_ZkProviderOperationRequest.self)
  }
  static func response(_ name: String) throws(ReallyMeZKError)
    -> Reallyme_Zk_V1_ZkProviderOperationResponse
  {
    try load("\(name)-response", as: Reallyme_Zk_V1_ZkProviderOperationResponse.self)
  }
  static func error(_ reason: Reallyme_Zk_V1_ZkErrorReason) throws(ReallyMeZKError)
    -> Reallyme_Zk_V1_ZkError
  {
    try load("error-\(reason.rawValue)", as: Reallyme_Zk_V1_ZkError.self)
  }
  static func stageName(_ stage: Reallyme_Zk_V1_ZkCircuitStage) throws(ReallyMeZKError) -> String {
    switch stage {
    case .session: return "session"
    case .credentialEnvelope: return "envelope"
    case .credentialRoot: return "credential-root"
    case .claim: return "claim"
    default: throw ReallyMeZKError.providerRejected(.unsupportedCircuit)
    }
  }
  static func witnessRequest(_ stage: Reallyme_Zk_V1_ZkCircuitStage) throws(ReallyMeZKError)
    -> Reallyme_Zk_V1_ZkProviderOperationRequest
  {
    try request("witness-\(stageName(stage))")
  }
  static func witnessResponse(_ stage: Reallyme_Zk_V1_ZkCircuitStage) throws(ReallyMeZKError)
    -> Reallyme_Zk_V1_ZkProviderOperationResponse
  {
    try response("witness-\(stageName(stage))")
  }
}
