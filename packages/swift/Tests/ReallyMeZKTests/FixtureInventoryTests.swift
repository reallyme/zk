// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import ReallyMeZKDemoSupport
import ReallyMeZkFixtureProtoGenerated
import Testing

@Suite("Protobuf fixture inventory")
struct FixtureInventoryTests {
  private let expected: Set<String> = ["a.pb", "b.pb"]

  private func inventory() -> Reallyme_Zk_Fixture_V1_FixtureInventory {
    var result = Reallyme_Zk_Fixture_V1_FixtureInventory()
    result.formatVersion = 1
    for (name, byte) in [("a.pb", UInt8(1)), ("b.pb", UInt8(2))] {
      var file = Reallyme_Zk_Fixture_V1_FixtureFile()
      file.filename = name
      file.sha256 = Data(repeating: byte, count: 32)
      result.files.append(file)
    }
    return result
  }
  private func failure(_ bytes: Data, selection: Set<String>? = nil)
    -> Reallyme_Zk_Fixture_V1_FixtureInventoryErrorReason?
  {
    do { _ = try ZKFixtureInventoryCodec.decode(bytes, expectedFiles: selection ?? expected) } catch
    { return error.reason }
    return nil
  }
  @Test func completeCanonicalInventory() throws {
    let bytes = try inventory().serializedData()
    let result = try ZKFixtureInventoryCodec.decode(bytes, expectedFiles: expected)
    #expect(result["a.pb"] == String(repeating: "01", count: 32))
    #expect(result["b.pb"] == String(repeating: "02", count: 32))
  }
  @Test func malformedMissingDuplicateUnsortedAndForeignEntries() throws {
    for variant in 0..<7 {
      var changed = inventory()
      switch variant {
      case 0: changed.formatVersion = 0
      case 1: changed.files.removeLast()
      case 2: changed.files[0].filename = "../a.pb"
      case 3: changed.files[0].sha256 = Data(repeating: 0, count: 32)
      case 4: changed.files[0].sha256 = Data(repeating: 1, count: 31)
      case 5: changed.files.reverse()
      default: changed.files[1].filename = "a.pb"
      }
      #expect(failure(try changed.serializedData()) != nil)
    }
  }
  @Test func noncanonicalUnknownTruncatedOversizedAndNestedInput() throws {
    let bytes = try inventory().serializedData()
    let suffixes: [[UInt8]] = [[0x08, 0x01], [0x98, 0x06, 0x01]]
    for suffix in suffixes {
      #expect(failure(bytes + Data(suffix)) == .malformed)
    }
    #expect(failure(Data(bytes.dropLast())) == .malformed)
    #expect(
      failure(Data(repeating: 0, count: ZKFixtureInventoryCodec.maximumBytes + 1)) == .malformed)
    let nested = Data(
      Array(repeating: [UInt8(0x9b), 0x06], count: 20).flatMap { $0 }
        + Array(repeating: [UInt8(0x9c), 0x06], count: 20).flatMap { $0 })
    #expect(failure(nested) == .malformed)
    #expect(failure(bytes, selection: []) == .invalidSelection)
    #expect(failure(bytes, selection: ["../a.pb"]) == .invalidSelection)
  }
}
