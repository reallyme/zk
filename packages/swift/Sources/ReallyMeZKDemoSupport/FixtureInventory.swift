// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import ReallyMeZkFixtureProtoGenerated
import SwiftProtobuf

/// A schema-defined failure without fixture names, digests, or request bytes.
public struct ZKFixtureInventoryError: Error, Sendable {
  public let reason: Reallyme_Zk_Fixture_V1_FixtureInventoryErrorReason
}

/// Validates integrity metadata without decoding or retaining witness requests.
public enum ZKFixtureInventoryCodec {
  public static let maximumBytes = 16 * 1_024
  private static let maximumFiles = 64
  private static let maximumFilenameBytes = 128
  private static let digestBytes = 32
  private static let formatVersion: UInt32 = 1
  private static let recursionLimit = 8

  public static func decode(
    _ bytes: Data, expectedFiles: Set<String>
  ) throws(ZKFixtureInventoryError) -> [String: String] {
    guard expectedFiles.isEmpty == false, expectedFiles.count <= maximumFiles,
      expectedFiles.allSatisfy(validFilename)
    else { throw ZKFixtureInventoryError(reason: .invalidSelection) }
    guard bytes.isEmpty == false, bytes.count <= maximumBytes else {
      throw ZKFixtureInventoryError(reason: .malformed)
    }
    let inventory: Reallyme_Zk_Fixture_V1_FixtureInventory
    do {
      var options = BinaryDecodingOptions()
      options.messageDepthLimit = recursionLimit
      inventory = try Reallyme_Zk_Fixture_V1_FixtureInventory(
        serializedBytes: bytes, options: options)
    } catch { throw ZKFixtureInventoryError(reason: .malformed) }
    guard inventory.files.count <= maximumFiles else {
      throw ZKFixtureInventoryError(reason: .malformed)
    }
    var canonical = Reallyme_Zk_Fixture_V1_FixtureInventory()
    canonical.formatVersion = inventory.formatVersion
    for file in inventory.files {
      // Rebuild known fields before semantic checks. Unknown fields and
      // duplicate wire fields must have the same failure in every SDK.
      var entry = Reallyme_Zk_Fixture_V1_FixtureFile()
      entry.filename = file.filename
      entry.sha256 = file.sha256
      canonical.files.append(entry)
    }
    do {
      guard try canonical.serializedData() == bytes else {
        throw ZKFixtureInventoryError(reason: .malformed)
      }
    } catch { throw ZKFixtureInventoryError(reason: .malformed) }
    guard inventory.formatVersion == formatVersion else {
      throw ZKFixtureInventoryError(reason: .unsupportedFormat)
    }
    guard inventory.files.count == expectedFiles.count else {
      throw ZKFixtureInventoryError(reason: .incomplete)
    }
    var remaining = expectedFiles
    var result = [String: String]()
    var previous: String?
    for file in inventory.files {
      guard validFilename(file.filename), file.sha256.count == digestBytes,
        file.sha256.contains(where: { $0 != 0 })
      else { throw ZKFixtureInventoryError(reason: .malformed) }
      guard remaining.remove(file.filename) != nil,
        previous.map({ $0 < file.filename }) ?? true
      else { throw ZKFixtureInventoryError(reason: .incomplete) }
      previous = file.filename
      result[file.filename] = file.sha256.map { String(format: "%02x", $0) }.joined()

    }
    guard remaining.isEmpty else { throw ZKFixtureInventoryError(reason: .incomplete) }
    return result
  }

  private static func validFilename(_ name: String) -> Bool {
    name.isEmpty == false && name.utf8.count <= maximumFilenameBytes && name.hasSuffix(".pb")
      && name.hasPrefix(".") == false && name.contains("..") == false
      && name.utf8.allSatisfy {
        (97...122).contains($0) || (48...57).contains($0) || [45, 46, 95].contains($0)
      }
  }
}
