// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::signing_preimage;

#[kani::proof]
#[kani::unwind(65)]
fn active_root_status_preimage_preserves_the_exact_fixed_width_fields() {
    let root: [u8; 32] = kani::any();
    let issued: u64 = kani::any();
    let expires: u64 = kani::any();
    let sequence: u64 = kani::any();
    let preimage = signing_preimage(root, issued, expires, sequence);

    // Use the protocol offsets, independent of the encoder's offset constants.
    assert_eq!(preimage.len(), 64);
    assert_eq!(&preimage[..8], b"RMRSTAT1");
    assert_eq!(&preimage[8..40], &root);
    assert_eq!(decode_word(&preimage[40..48]), issued);
    assert_eq!(decode_word(&preimage[48..56]), expires);
    assert_eq!(decode_word(&preimage[56..64]), sequence);

    kani::cover!(issued == 1 && expires == 2 && sequence == 1);
    kani::cover!(issued == u64::MAX - 1 && expires == u64::MAX && sequence == u64::MAX);
}

fn decode_word(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .fold(0, |word, byte| (word << 8) | u64::from(*byte))
}
