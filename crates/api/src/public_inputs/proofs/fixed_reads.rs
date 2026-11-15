// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::errors::ZkErrorReason;

use super::{
    super::{session_binding::read_fixed, HASH_BYTES, U32_BYTES, U64_BYTES, VALUE_BYTES},
    CLAIM_V1_BYTES,
};

#[kani::proof]
#[kani::unwind(16)]
fn fixed_compact_reads_admit_only_the_requested_byte_range_and_width() {
    let width_case: u8 = kani::any();
    kani::assume(width_case < 4);
    match width_case {
        0 => check_fixed_read::<U32_BYTES>(),
        1 => check_fixed_read::<U64_BYTES>(),
        2 => check_fixed_read::<HASH_BYTES>(),
        _ => check_fixed_read::<VALUE_BYTES>(),
    }
}

fn check_fixed_read<const WIDTH: usize>() {
    // The largest baseline compact ABI is 332 bytes. Any shorter layout is
    // obtained by selecting the original input's exact length.
    let wire: [u8; CLAIM_V1_BYTES] = kani::any();
    let length = usize::from(kani::any::<u16>());
    kani::assume(length <= wire.len());
    let (start, end): (usize, usize) = kani::any();
    let actual = read_fixed::<WIDTH>(&wire[..length], start..end);
    let valid = end <= length && start.checked_add(WIDTH) == Some(end);
    if valid {
        assert!(actual.is_ok());
        if let Ok(bytes) = actual {
            let i = usize::from(kani::any::<u8>());
            kani::assume(i < WIDTH);
            assert_eq!(bytes[i], wire[start + i]);
        }
        kani::cover!(actual.is_ok());
    } else {
        assert!(
            matches!(actual, Err(error) if error.reason() == ZkErrorReason::InvalidProofEncoding)
        );
    }
}
