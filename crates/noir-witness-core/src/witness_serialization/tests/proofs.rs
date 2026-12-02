// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::io::{ErrorKind, Write};
use std::mem::ManuallyDrop;
use zeroize::Zeroizing;

use super::{bounded_witness_len, CapacityWriter, CountingWriter, MAX_WITNESS_BYTES};

#[kani::proof]
fn witness_size_requires_the_prover_budget_for_every_append() {
    let (current, additional): (usize, usize) = kani::any();
    let sum = u128::try_from(current).unwrap() + u128::try_from(additional).unwrap();
    let expected = if sum <= u128::try_from(MAX_WITNESS_BYTES).unwrap() {
        Some(usize::try_from(sum).unwrap())
    } else {
        None
    };
    let actual = bounded_witness_len(current, additional);
    assert_eq!(actual, expected);
    kani::cover!(additional > 0 && actual == Some(MAX_WITNESS_BYTES));
    kani::cover!(current == MAX_WITNESS_BYTES && additional == 1 && actual.is_none());
    kani::cover!(current == usize::MAX && additional == 1 && actual.is_none());
}

#[kani::proof]
fn witness_counting_rejection_preserves_the_count_before_allocation() {
    let current: usize = kani::any();
    kani::assume(current <= MAX_WITNESS_BYTES);
    let mut writer = CountingWriter {
        len: current,
        exceeded_limit: false,
    };
    let bytes: [u8; 4] = kani::any();
    let additional = usize::from(kani::any::<u8>());
    kani::assume(additional <= bytes.len());
    let expected_len = current.checked_add(additional).unwrap();
    let result = writer
        .write(&bytes[..additional])
        .map_err(|error| error.kind());
    if expected_len <= MAX_WITNESS_BYTES {
        assert_eq!(result, Ok(additional));
        assert_eq!(writer.len, expected_len);
        assert!(!writer.exceeded_limit);
    } else {
        assert_eq!(result, Err(ErrorKind::FileTooLarge));
        assert_eq!(writer.len, current);
        assert!(writer.exceeded_limit);
    }
    kani::cover!(additional > 0 && result.is_ok() && writer.len == MAX_WITNESS_BYTES);
    kani::cover!(current == MAX_WITNESS_BYTES && writer.exceeded_limit);
}

#[kani::proof]
#[kani::unwind(8)]
fn witness_plaintext_write_preserves_the_allocation_and_rejects_growth() {
    // This harness checks writes while the owner is live. Its destructor's
    // assembly compiler barrier is outside Kani's instruction model and does
    // not participate in the allocation or bounds properties checked here.
    let mut plaintext = ManuallyDrop::new(Zeroizing::new(Vec::with_capacity(4)));
    let initial: u8 = kani::any();
    plaintext.push(initial);
    let allocation = plaintext.as_ptr();
    let capacity = plaintext.capacity();
    let declared_limit: usize = kani::any();
    let incoming: [u8; 4] = kani::any();
    let length = usize::from(kani::any::<u8>());
    kani::assume(length <= incoming.len());
    let supplied = &incoming[..length];

    let result = CapacityWriter {
        bytes: &mut plaintext,
        limit: declared_limit,
    }
    .write(supplied)
    .map_err(|error| error.kind());

    assert_eq!(plaintext.as_ptr(), allocation);
    assert_eq!(plaintext.capacity(), capacity);
    assert_eq!(plaintext[0], initial);
    let expected_len = 1_usize.checked_add(length).unwrap();
    if expected_len <= capacity && expected_len <= declared_limit {
        assert_eq!(result, Ok(length));
        assert_eq!(&plaintext[1..], supplied);
    } else {
        assert_eq!(result, Err(ErrorKind::WriteZero));
        assert_eq!(plaintext.len(), 1);
    }
    kani::cover!(expected_len == capacity && result.is_ok());
    kani::cover!(expected_len > capacity && declared_limit >= expected_len && result.is_err());
    kani::cover!(expected_len <= capacity && expected_len > declared_limit && result.is_err());
}
