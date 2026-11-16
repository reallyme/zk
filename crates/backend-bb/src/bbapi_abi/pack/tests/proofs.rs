// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{field_is_canonical, pack_field_vector, validate_append, BARRETENBERG_FIELD_BYTES};
use reallyme_zk_api::errors::ZkErrorReason;

#[kani::proof]
#[kani::unwind(34)]
fn raw_field_admits_exactly_values_below_the_bn254_scalar_modulus() {
    const MODULUS: (u128, u128) = (
        0x3064_4e72_e131_a029_b850_45b6_8181_585d,
        0x2833_e848_79b9_7091_43e1_f593_f000_0001,
    );
    let field: [u8; BARRETENBERG_FIELD_BYTES] = kani::any();
    let high = u128::from_be_bytes(field[..16].try_into().expect("one limb is 16 bytes"));
    let low = u128::from_be_bytes(field[16..].try_into().expect("one limb is 16 bytes"));
    let actual = field_is_canonical(&field);
    assert_eq!(actual, Ok((high, low) < MODULUS));
    kani::cover!((high, low) == MODULUS && actual == Ok(false));
    kani::cover!((high, low) == (MODULUS.0, MODULUS.1 - 1) && actual == Ok(true));
}

#[kani::proof]
#[kani::unwind(34)]
fn raw_field_rejects_every_incorrect_width_within_the_boundary_fixture() {
    let bytes = [0_u8; BARRETENBERG_FIELD_BYTES + 1];
    let length: usize = kani::any();
    kani::assume(length <= bytes.len() && length != BARRETENBERG_FIELD_BYTES);
    assert_eq!(
        field_is_canonical(&bytes[..length]).map_err(|error| error.reason()),
        Err(ZkErrorReason::InvalidProofEncoding)
    );
}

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

#[kani::proof]
fn command_append_requires_every_byte_to_fit_the_reserved_limit() {
    let (current, additional, limit): (usize, usize, usize) = kani::any();
    let mathematical_end = u128::try_from(current).unwrap() + u128::try_from(additional).unwrap();
    let expected = if mathematical_end <= u128::try_from(limit).unwrap() {
        Ok(())
    } else if usize::try_from(mathematical_end).is_ok() {
        Err(ZkErrorReason::MessageTooLarge)
    } else {
        Err(ZkErrorReason::LengthOverflow)
    };
    let actual = validate_append(current, additional, limit).map_err(|error| error.reason());
    assert_eq!(actual, expected);
    kani::cover!(
        additional > 0 && usize::try_from(mathematical_end) == Ok(limit) && actual.is_ok()
    );
    kani::cover!(actual == Err(ZkErrorReason::MessageTooLarge));
    kani::cover!(actual == Err(ZkErrorReason::LengthOverflow));
}
