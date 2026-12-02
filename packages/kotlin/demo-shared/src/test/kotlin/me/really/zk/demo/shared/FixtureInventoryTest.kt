// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.zk.demo.shared

import com.google.protobuf.ByteString
import reallyme.zk.fixture.v1.Inventory
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

class FixtureInventoryTest {
    private val expected = setOf("a.pb", "b.pb")

    private fun inventory(): Inventory.FixtureInventory =
        Inventory.FixtureInventory
            .newBuilder()
            .setFormatVersion(1)
            .addFiles(
                Inventory.FixtureFile
                    .newBuilder()
                    .setFilename("a.pb")
                    .setSha256(ByteString.copyFrom(ByteArray(32) { 1 })),
            ).addFiles(
                Inventory.FixtureFile
                    .newBuilder()
                    .setFilename("b.pb")
                    .setSha256(ByteString.copyFrom(ByteArray(32) { 2 })),
            ).build()

    private fun failure(
        bytes: ByteArray,
        files: Set<String> = expected,
    ): Inventory.FixtureInventoryErrorReason =
        assertIs<FixtureInventoryResult.Failure>(FixtureInventoryCodec.decode(bytes, files)).reason

    @Test fun canonicalInventory() {
        val result =
            assertIs<FixtureInventoryResult.Success>(FixtureInventoryCodec.decode(inventory().toByteArray(), expected))
        assertEquals("01".repeat(32), result.files["a.pb"])
        assertEquals("02".repeat(32), result.files["b.pb"])
    }

    @Test fun missingDuplicateUnsortedForeignAndMalformedEntries() {
        val original = inventory()
        for (variant in 0..6) {
            val changed = original.toBuilder()
            when (variant) {
                0 -> {
                    changed.setFormatVersion(0)
                }

                1 -> {
                    changed.removeFiles(1)
                }

                2 -> {
                    changed.setFiles(0, original.getFiles(0).toBuilder().setFilename("../a.pb"))
                }

                3 -> {
                    changed.setFiles(0, original.getFiles(0).toBuilder().setSha256(ByteString.copyFrom(ByteArray(32))))
                }

                4 -> {
                    changed.setFiles(
                        0,
                        original.getFiles(0).toBuilder().setSha256(ByteString.copyFrom(ByteArray(31) { 1 })),
                    )
                }

                5 -> {
                    changed.clearFiles().addFiles(original.getFiles(1)).addFiles(original.getFiles(0))
                }

                else -> {
                    changed.setFiles(1, original.getFiles(1).toBuilder().setFilename("a.pb"))
                }
            }
            assertIs<FixtureInventoryResult.Failure>(
                FixtureInventoryCodec.decode(changed.build().toByteArray(), expected),
            )
        }
    }

    @Test fun unknownDuplicateInterruptedOversizedAndNestedWireData() {
        val bytes = inventory().toByteArray()
        val malformed = Inventory.FixtureInventoryErrorReason.FIXTURE_INVENTORY_ERROR_REASON_MALFORMED
        for (suffix in listOf(byteArrayOf(8, 1), byteArrayOf(0x98.toByte(), 6, 1))) {
            assertEquals(
                malformed,
                failure(
                    bytes + suffix,
                ),
            )
        }
        for (bad in listOf(
            bytes.copyOf(bytes.size - 1),
            ByteArray(FixtureInventoryCodec.MAXIMUM_BYTES + 1),
            ByteArray(0),
        )) {
            assertEquals(malformed, failure(bad))
        }
        val nested =
            (
                List(512) {
                    byteArrayOf(0x9b.toByte(), 6)
                } + List(512) { byteArrayOf(0x9c.toByte(), 6) }
            ).fold(ByteArray(0)) { result, row ->
                result +
                    row
            }
        assertEquals(malformed, failure(nested))
        assertEquals(
            Inventory.FixtureInventoryErrorReason.FIXTURE_INVENTORY_ERROR_REASON_INVALID_SELECTION,
            failure(bytes, emptySet()),
        )
    }
}
