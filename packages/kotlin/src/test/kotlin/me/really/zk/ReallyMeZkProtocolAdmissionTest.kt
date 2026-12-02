// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.zk

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class ReallyMeZkProtocolAdmissionTest {
    @Test
    fun oversizedRequestsKeepTheirReasonAcrossTheNativeCopyLimit() {
        // Exercise both Rust admission and the earlier bounded JNI copy.
        // The public failure remains the same regardless of which rejects it.
        for (mebibytes in listOf(20, 22)) {
            val bytes = ByteArray(mebibytes * 1024 * 1024 + 1)
            try {
                val error =
                    assertFailsWith<ReallyMeZkProviderException> {
                        JniReallyMeZkPlatformNativeBridge.validateRequest(bytes)
                    }
                assertEquals(ZkProviderFailureReason.OVERSIZED_BUFFER, error.reason)
            } finally {
                bytes.fill(0)
            }
        }
    }
}
