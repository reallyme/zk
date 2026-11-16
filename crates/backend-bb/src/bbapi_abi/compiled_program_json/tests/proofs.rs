// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::io::{self, Read};

use super::{gzip_read_limit, next_decoded_length, read_bounded_chunks, ZkErrorReason as Reason};

#[kani::proof]
fn gzip_read_budget_includes_exactly_one_sentinel_byte() {
    let max_bytes: usize = kani::any();
    let widened = u128::try_from(max_bytes).unwrap() + 1;
    let expected = u64::try_from(widened).map_err(|_| Reason::LengthOverflow);
    let actual = gzip_read_limit(max_bytes).map_err(|error| error.reason());
    assert_eq!(actual, expected);
    kani::cover!(max_bytes == 0 && actual == Ok(1));
    kani::cover!(u64::try_from(max_bytes) == Ok(u64::MAX) && actual.is_err());
}

#[kani::proof]
fn decompression_length_checks_overflow_and_cap_for_any_chunk() {
    let (decoded, count, cap): (usize, usize, usize) = kani::any();
    let widened = u128::try_from(decoded).unwrap() + u128::try_from(count).unwrap();
    let expected = match usize::try_from(widened) {
        Err(_) => Err(Reason::LengthOverflow),
        Ok(total) if total > cap => Err(Reason::WitnessTooLarge),
        Ok(total) => Ok(total),
    };
    let actual = next_decoded_length(decoded, count, cap, Reason::WitnessTooLarge)
        .map_err(|error| error.reason());
    assert_eq!(actual, expected);
    kani::cover!(count > 0 && actual == Ok(cap));
    kani::cover!(actual == Err(Reason::WitnessTooLarge));
    kani::cover!(actual == Err(Reason::LengthOverflow));
}

struct TwoChunkReader {
    chunks: [[u8; 4]; 2],
    sizes: [usize; 2],
    next: usize,
    fail_at_end: bool,
}

impl Read for TwoChunkReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.next == self.chunks.len() {
            return if self.fail_at_end {
                Err(io::ErrorKind::InvalidData.into())
            } else {
                Ok(0)
            };
        }
        let size = self.sizes[self.next];
        out[..size].copy_from_slice(&self.chunks[self.next][..size]);
        self.next += 1;
        Ok(size)
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn decompression_checks_each_chunk_before_copying_and_propagates_read_failure() {
    let chunks: [[u8; 4]; 2] = kani::any();
    let [first, second] = kani::any::<[usize; 2]>();
    kani::assume((1..=4).contains(&first) && (1..=4).contains(&second));
    let cap: usize = kani::any();
    let fail_at_end = kani::any();
    let reader = TwoChunkReader {
        chunks,
        sizes: [first, second],
        next: 0,
        fail_at_end,
    };

    let mut calls = 0;
    let actual = read_bounded_chunks(
        reader,
        &mut [0; 4],
        cap,
        Reason::WitnessTooLarge,
        Reason::InvalidProofEncoding,
        |chunk| {
            let original = &chunks[calls][..[first, second][calls]];
            assert_eq!(chunk, original);
            calls += 1;
        },
    )
    .map_err(|error| error.reason());
    let total = first + second;
    let (expected, accepted_chunks) = if first > cap {
        (Err(Reason::WitnessTooLarge), 0)
    } else if total > cap {
        (Err(Reason::WitnessTooLarge), 1)
    } else if fail_at_end {
        (Err(Reason::InvalidProofEncoding), 2)
    } else {
        (Ok(total), 2)
    };
    assert_eq!(actual, expected);
    assert_eq!(calls, accepted_chunks);
    kani::cover!(calls == 2 && actual == Ok(cap));
    kani::cover!(calls == 2 && actual == Err(Reason::InvalidProofEncoding));
    kani::cover!(calls == 1 && actual == Err(Reason::WitnessTooLarge));
    kani::cover!(calls == 0 && actual == Err(Reason::WitnessTooLarge));
}
