// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::selected_bit_clear;

#[kani::proof]
fn issuer_status_selects_the_exact_little_endian_bit_in_its_chunk() {
    let chunk: [u8; 32] = kani::any();
    let index: u64 = kani::any();
    let low_byte = index.to_le_bytes()[0];
    let byte = usize::from(low_byte >> 3);
    let offset = low_byte & 7;
    let expected = ((chunk[byte] >> offset) & 1) == 0;
    assert_eq!(selected_bit_clear(&chunk, index), Ok(expected));
    kani::cover!(index == 255 && !expected);
    kani::cover!(index == 256 && expected);
    kani::cover!(index == 999_999 && expected);
}
