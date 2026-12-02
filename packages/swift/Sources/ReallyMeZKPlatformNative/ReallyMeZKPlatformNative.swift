// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import ReallyMeZKKit
import ReallyMeZKPlatformFFI
import ReallyMeZkProtoGenerated

public enum ReallyMeZKPlatformCRSMode: RawRepresentable, Sendable {
  case verifierOnly
  case fullProver

  public init?(rawValue: UInt32) {
    switch Reallyme_Zk_V1_ZkPlatformCrsMode(rawValue: Int(rawValue)) {
    case .verifierOnly: self = .verifierOnly
    case .fullProver: self = .fullProver
    default: return nil
    }
  }

  public var rawValue: UInt32 { UInt32(protobuf.rawValue) }

  fileprivate var protobuf: Reallyme_Zk_V1_ZkPlatformCrsMode {
    switch self {
    case .verifierOnly: return .verifierOnly
    case .fullProver: return .fullProver
    }
  }
}

public final class ReallyMeZKPlatformContext: Sendable {
  public let contextHandle: UInt64
  public let transport: ReallyMeZKPlatformTransport

  public convenience init(
    artifactRoot: URL,
    releaseIndexURL: URL,
    approvedReleaseIndexSHA256: Data,
    crsG1URL: URL,
    crsG2URL: URL,
    crsMode: ReallyMeZKPlatformCRSMode
  ) throws(ReallyMeZKError) {
    let releaseIndex = try readMappedData(releaseIndexURL)
    try self.init(
      artifactRoot: artifactRoot,
      releaseIndex: releaseIndex,
      approvedReleaseIndexSHA256: approvedReleaseIndexSHA256,
      crsG1URL: crsG1URL,
      crsG2URL: crsG2URL,
      crsMode: crsMode
    )
  }

  public init(
    artifactRoot: URL,
    releaseIndex: Data,
    approvedReleaseIndexSHA256: Data,
    crsG1URL: URL,
    crsG2URL: URL,
    crsMode: ReallyMeZKPlatformCRSMode
  ) throws(ReallyMeZKError) {
    let artifactRootBytes = Data(artifactRoot.path.utf8)
    let crsG1PathBytes = Data(crsG1URL.path.utf8)
    let crsG2PathBytes = Data(crsG2URL.path.utf8)
    guard artifactRootBytes.isEmpty == false,
      releaseIndex.isEmpty == false,
      approvedReleaseIndexSHA256.count == digestSHA256Bytes,
      crsG1PathBytes.isEmpty == false,
      crsG2PathBytes.isEmpty == false
    else {
      throw ReallyMeZKError.providerUnavailable
    }
    let context = try Self.createContextWithCRSFiles(
      artifactRoot: artifactRootBytes,
      releaseIndex: releaseIndex,
      approvedIndexDigest: approvedReleaseIndexSHA256,
      crsG1Path: crsG1PathBytes,
      crsG2Path: crsG2PathBytes,
      crsMode: crsMode
    )
    self.contextHandle = UInt64(UInt(bitPattern: context))
    self.transport = ReallyMeZKPlatformTransport(context: context)
  }

  public init(
    artifactRoot: URL,
    releaseIndex: Data,
    approvedReleaseIndexSHA256: Data,
    crsG1: Data,
    crsG2: Data,
    crsMode: ReallyMeZKPlatformCRSMode
  ) throws(ReallyMeZKError) {
    let artifactRootBytes = Data(artifactRoot.path.utf8)
    guard artifactRootBytes.isEmpty == false,
      releaseIndex.isEmpty == false,
      approvedReleaseIndexSHA256.count == digestSHA256Bytes,
      crsG1.isEmpty == false,
      crsG2.isEmpty == false
    else {
      throw ReallyMeZKError.providerUnavailable
    }
    let context = try Self.createContext(
      artifactRoot: artifactRootBytes,
      releaseIndex: releaseIndex,
      approvedIndexDigest: approvedReleaseIndexSHA256,
      crsG1: crsG1,
      crsG2: crsG2,
      crsMode: crsMode
    )
    self.contextHandle = UInt64(UInt(bitPattern: context))
    self.transport = ReallyMeZKPlatformTransport(context: context)
  }

  public func close() async throws(ReallyMeZKError) {
    try await transport.close()
  }

  private static func createContext(
    artifactRoot: Data, releaseIndex: Data, approvedIndexDigest: Data,
    crsG1: Data, crsG2: Data, crsMode: ReallyMeZKPlatformCRSMode
  ) throws(ReallyMeZKError) -> OpaquePointer {
    var configuration = try configuration(
      artifactRoot: artifactRoot, releaseIndex: releaseIndex,
      approvedIndexDigest: approvedIndexDigest, crsMode: crsMode)
    configuration.buffers = Reallyme_Zk_V1_ZkPlatformCrsBuffers()
    return try create(configuration, crsG1: crsG1, crsG2: crsG2)
  }

  private static func createContextWithCRSFiles(
    artifactRoot: Data, releaseIndex: Data, approvedIndexDigest: Data,
    crsG1Path: Data, crsG2Path: Data, crsMode: ReallyMeZKPlatformCRSMode
  ) throws(ReallyMeZKError) -> OpaquePointer {
    var configuration = try configuration(
      artifactRoot: artifactRoot, releaseIndex: releaseIndex,
      approvedIndexDigest: approvedIndexDigest, crsMode: crsMode)
    guard let g1 = String(data: crsG1Path, encoding: .utf8),
      let g2 = String(data: crsG2Path, encoding: .utf8)
    else {
      throw ReallyMeZKError.providerUnavailable
    }
    var files = Reallyme_Zk_V1_ZkPlatformCrsFiles()
    files.g1Path = g1
    files.g2Path = g2
    configuration.files = files
    return try create(configuration, crsG1: Data(), crsG2: Data())
  }

  private static func configuration(
    artifactRoot: Data, releaseIndex: Data, approvedIndexDigest: Data,
    crsMode: ReallyMeZKPlatformCRSMode
  ) throws(ReallyMeZKError) -> Reallyme_Zk_V1_ZkPlatformContextConfiguration {
    guard let root = String(data: artifactRoot, encoding: .utf8) else {
      throw ReallyMeZKError.providerUnavailable
    }
    var value = Reallyme_Zk_V1_ZkPlatformContextConfiguration()
    value.artifactRoot = root
    value.releaseIndex = releaseIndex
    value.approvedReleaseIndexSha256 = approvedIndexDigest
    value.crsMode = crsMode.protobuf
    return value
  }

  private static func create(
    _ configuration: Reallyme_Zk_V1_ZkPlatformContextConfiguration,
    crsG1: Data, crsG2: Data
  ) throws(ReallyMeZKError) -> OpaquePointer {
    do {
      var encoded = try configuration.serializedData()
      defer { encoded.resetBytes(in: encoded.startIndex..<encoded.endIndex) }
      let result = encoded.withUnsafeBytes { config in
        crsG1.withUnsafeBytes { g1 in
          crsG2.withUnsafeBytes { g2 in
            reallyme_zk_platform_context_create_from_configuration(
              config.bindMemory(to: UInt8.self).baseAddress, config.count,
              g1.bindMemory(to: UInt8.self).baseAddress, g1.count,
              g2.bindMemory(to: UInt8.self).baseAddress, g2.count)
          }
        }
      }
      guard result.status_code == REALLYME_ZK_PLATFORM_STATUS_OK, let context = result.context
      else {
        throw ReallyMeZKError.providerRejected(
          providerReason(status: result.status_code, errorReasonCode: result.error_reason_code))
      }
      return context
    } catch let error as ReallyMeZKError {
      throw error
    } catch {
      throw ReallyMeZKError.invalidProviderResponse(.malformedProof)
    }
  }

}

public actor ReallyMeZKPlatformTransport: ReallyMeZKNativeTransport {
  private let contextAddress: UInt
  private var closed = false

  public init(context: OpaquePointer) {
    self.contextAddress = UInt(bitPattern: context)
  }

  deinit {
    if closed == false, let context = contextPointer() {
      // Explicit close reports typed failures. This finalizer is a last-resort
      // ownership guard so an abandoned consumer context does not leak.
      _ = reallyme_zk_platform_context_destroy(context)
    }
  }

  public func dispatch(
    contextHandle: UInt64,
    request: Data
  ) async throws(ReallyMeZKError) -> Data {
    guard closed == false else {
      throw ReallyMeZKError.providerUnavailable
    }
    guard contextHandle == UInt64(contextAddress),
      request.isEmpty == false,
      let context = contextPointer()
    else {
      throw ReallyMeZKError.providerUnavailable
    }
    do {
      return try request.withUnsafeBytes { requestBytes in
        let result = reallyme_zk_platform_dispatch(
          context,
          requestBytes.bindMemory(to: UInt8.self).baseAddress,
          request.count
        )
        guard result.status_code == REALLYME_ZK_PLATFORM_STATUS_OK else {
          if result.output.ptr != nil {
            _ = reallyme_zk_platform_buffer_destroy(result.output)
          }
          if result.status_code == REALLYME_ZK_PLATFORM_STATUS_DISPATCH_BUSY {
            throw ReallyMeZKError.alreadyRunning
          }
          throw ReallyMeZKError.providerRejected(providerReason(status: result.status_code))
        }
        guard let pointer = result.output.ptr else {
          throw ReallyMeZKError.invalidProviderResponse(.emptyBuffer)
        }
        guard result.output.len > 0 else {
          let destroyStatus = reallyme_zk_platform_buffer_destroy(result.output)
          guard destroyStatus.status_code == REALLYME_ZK_PLATFORM_STATUS_OK else {
            throw ReallyMeZKError.providerRejected(
              providerReason(status: destroyStatus.status_code)
            )
          }
          throw ReallyMeZKError.invalidProviderResponse(.emptyBuffer)
        }
        let response = Data(bytes: pointer, count: result.output.len)
        let destroyStatus = reallyme_zk_platform_buffer_destroy(result.output)
        guard destroyStatus.status_code == REALLYME_ZK_PLATFORM_STATUS_OK else {
          throw ReallyMeZKError.providerRejected(providerReason(status: destroyStatus.status_code))
        }
        return response
      }
    } catch let error as ReallyMeZKError {
      throw error
    } catch {
      throw ReallyMeZKError.invalidProviderResponse(.internalFailure)
    }
  }

  public func close() throws(ReallyMeZKError) {
    if closed {
      return
    }
    guard let context = contextPointer() else {
      throw ReallyMeZKError.providerUnavailable
    }
    let status = reallyme_zk_platform_context_destroy(context)
    guard status.status_code == REALLYME_ZK_PLATFORM_STATUS_OK else {
      throw ReallyMeZKError.providerRejected(providerReason(status: status.status_code))
    }
    closed = true
  }

  private nonisolated func contextPointer() -> OpaquePointer? {
    OpaquePointer(bitPattern: contextAddress)
  }
}

private func readMappedData(_ url: URL) throws(ReallyMeZKError) -> Data {
  do {
    let data = try Data(contentsOf: url, options: [.mappedIfSafe])
    guard data.isEmpty == false else {
      throw ReallyMeZKError.providerUnavailable
    }
    return data
  } catch let error as ReallyMeZKError {
    throw error
  } catch {
    throw ReallyMeZKError.providerUnavailable
  }
}

private let artifactMismatchReasonCode = UInt32(
  Reallyme_Zk_V1_ZkErrorReason.artifactMismatch.rawValue)

private func providerReason(
  status: UInt32,
  errorReasonCode: UInt32 = 0
) -> ZKProviderFailureReason {
  // The context ABI carries a stable ZkErrorReason alongside its coarse status.
  // Preserve an artifact mismatch so a stale binary cannot look like a missing provider.
  if errorReasonCode == artifactMismatchReasonCode {
    return .artifactMismatch
  }
  switch status {
  case REALLYME_ZK_PLATFORM_STATUS_REQUEST_TOO_LARGE:
    return .oversizedBuffer
  case REALLYME_ZK_PLATFORM_STATUS_INVALID_BUFFER:
    return .malformedProof
  case REALLYME_ZK_PLATFORM_STATUS_INVALID_CONTEXT:
    return .crsMissing
  default:
    return .internalFailure
  }
}

private let digestSHA256Bytes = 32
