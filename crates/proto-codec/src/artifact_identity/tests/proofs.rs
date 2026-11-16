// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::errors::{ZkError, ZkErrorReason};

use super::identity_bytes;

#[kani::proof]
#[kani::unwind(35)]
fn artifact_digest_admission_preserves_every_nonzero_exact_width_digest() {
    const WIDTH: usize = 32;
    let frame: [u8; WIDTH + 1] = kani::any();
    let length = usize::from(kani::any::<u8>());
    kani::assume(length <= frame.len());
    let digest = core::array::from_fn::<_, WIDTH, _>(|index| frame[index]);
    let nonzero = digest.iter().fold(0, |combined, byte| combined | byte) != 0;

    let result = identity_bytes(&frame[..length]);
    assert_eq!(
        result,
        if length == WIDTH && nonzero {
            Ok(digest)
        } else {
            Err(ZkError::new(ZkErrorReason::ArtifactMismatch))
        },
    );
    kani::cover!(length == WIDTH && nonzero && result.is_ok());
    kani::cover!(length == WIDTH && !nonzero && result.is_err());
    kani::cover!(length == WIDTH - 1 && result.is_err());
    kani::cover!(length == WIDTH + 1 && result.is_err());
}
