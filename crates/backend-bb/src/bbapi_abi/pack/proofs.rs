// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{pack_field_vector, BARRETENBERG_FIELD_BYTES};

#[kani::proof]
#[kani::unwind(6)]
fn raw_field_framing_preserves_every_byte_and_field_order() {
    const WIDTH: usize = BARRETENBERG_FIELD_BYTES;
    const BIN_HEADER: usize = 2;
    // A zero high byte makes any remaining field bytes canonical. The
    // production loop writes one field at a time and never needs earlier bytes.
    let mut raw: [u8; 2 * WIDTH] = kani::any();
    raw[0] = 0;
    raw[WIDTH] = 0;
    let mut encoded = Vec::with_capacity(1 + 2 * (BIN_HEADER + WIDTH));
    assert!(pack_field_vector(&mut encoded, &raw).is_ok());
    assert_eq!(encoded.len(), 1 + 2 * (BIN_HEADER + WIDTH));
    assert_eq!(encoded[0], 0x92);
    for index in 0..2 {
        let start = 1 + index * (BIN_HEADER + WIDTH);
        assert_eq!(encoded[start], 0xc4);
        assert_eq!(usize::from(encoded[start + 1]), WIDTH);
    }
    let byte_index: usize = kani::any();
    kani::assume(byte_index < raw.len());
    let field = byte_index / WIDTH;
    let wire_index = 1 + field * (BIN_HEADER + WIDTH) + BIN_HEADER + byte_index % WIDTH;
    assert_eq!(encoded[wire_index], raw[byte_index]);
}
