// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::{
    ptr::null_mut,
    sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering::Relaxed},
};

use buffa::{
    bytes::Buf, encoding::Tag, DecodeContext, DecodeError, DefaultInstance, EncodeSink, Message,
    SizeCache,
};
use reallyme_zk_api::errors::{ZkError, ZkErrorReason};

use crate::canonical::admit_if;
use crate::operation::MAX_ZK_PROTO_OPERATION_BYTES;

use super::{matches_bounded, WireComparison};

static EXPECTED_PREFIX: AtomicPtr<u8> = AtomicPtr::new(null_mut());
static EXPECTED_OUTPUT: AtomicPtr<u8> = AtomicPtr::new(null_mut());
static EXPECTED_LENGTH: AtomicUsize = AtomicUsize::new(0);
static CHUNK_MATCHES: AtomicBool = AtomicBool::new(false);
static COMPARED: AtomicBool = AtomicBool::new(false);
static WROTE: AtomicBool = AtomicBool::new(false);

#[kani::proof]
#[kani::unwind(3)]
#[kani::stub(crate::canonical::matching::equal_bytes, observe_equality)]
fn full_range_writer_step_compares_only_the_next_original_bytes() {
    let original = bounded_wire();
    let chunk = bounded_wire();
    let consumed = wire_length();
    kani::assume(consumed <= original.len());
    let (live, bytes_match): (bool, bool) = kani::any();
    let bytes_match = bytes_match || chunk.is_empty();
    let rest = &original[consumed..];
    let mut comparison = WireComparison {
        remaining: live.then_some(rest),
    };
    expect_equality(rest, chunk, bytes_match);

    comparison.put_slice(chunk);

    let fits = chunk.len() <= rest.len();
    assert_eq!(COMPARED.load(Relaxed), live && fits);
    if live && fits && bytes_match {
        let next = consumed.checked_add(chunk.len()).expect("within original");
        let suffix = comparison.remaining.expect("the prefix matched");
        assert!(core::ptr::eq(suffix, &original[next..]));
        assert_eq!(comparison.is_exact(), next == original.len());
    } else {
        assert!(comparison.remaining.is_none());
        assert!(!comparison.is_exact());
    }

    kani::cover!(comparison.is_exact() && chunk.len() == MAX_ZK_PROTO_OPERATION_BYTES);
    kani::cover!(live && fits && bytes_match && !comparison.is_exact() && consumed > 0);
    kani::cover!(live && fits && !bytes_match && chunk.len() == MAX_ZK_PROTO_OPERATION_BYTES);
    kani::cover!(live && !fits);
    kani::cover!(!live && fits && bytes_match);
}

#[kani::proof]
#[kani::unwind(3)]
#[kani::stub(crate::canonical::matching::equal_bytes, observe_equality)]
fn full_range_writer_admission_returns_only_the_owner_with_an_exact_stream() {
    let original = bounded_wire();
    let encoded = bounded_wire();
    let split = wire_length();
    kani::assume(split <= encoded.len());
    let (declared, maximum, token): (u32, usize, u64) = kani::any();
    let (parse_failed, first_equal, second_equal): (bool, bool, bool) = kani::any();
    let equal = [
        first_equal || split == 0,
        second_equal || split == encoded.len(),
    ];
    let measured = usize::try_from(declared).expect("a protobuf size fits the target");
    let original_too_large = original.len() > maximum;
    let encoded_too_large = measured > maximum;
    let should_compare = !original_too_large && !parse_failed;
    let should_write = should_compare && !encoded_too_large && measured == original.len();
    let mut parsed = false;
    let mut compared = false;
    WROTE.store(false, Relaxed);

    let result = admit_if(
        original,
        maximum,
        |given| {
            assert!(!parsed);
            parsed = true;
            assert!(core::ptr::eq(given, original));
            if parse_failed {
                return Err(ZkError::new(ZkErrorReason::MalformedProtobuf));
            }
            Ok(TwoChunkWriter {
                token,
                original,
                encoded,
                declared,
                split,
                equal,
            })
        },
        |owner| {
            assert!(!compared);
            compared = true;
            assert_eq!(owner.token, token);
            matches_bounded(owner, original, maximum)
        },
    )
    .map(|owner| {
        assert!(core::ptr::eq(owner.original, original));
        assert!(core::ptr::eq(owner.encoded, encoded));
        assert_eq!(
            (owner.declared, owner.split, owner.equal),
            (declared, split, equal)
        );
        owner.token
    });
    assert_eq!(parsed, !original_too_large);
    assert_eq!(compared, should_compare);
    assert_eq!(WROTE.load(Relaxed), should_write);
    let expected = if original_too_large || (should_compare && encoded_too_large) {
        Err(ZkError::new(ZkErrorReason::MessageTooLarge))
    } else if should_write && encoded.len() == original.len() && equal == [true; 2] {
        Ok(token)
    } else {
        Err(ZkError::new(ZkErrorReason::MalformedProtobuf))
    };
    assert_eq!(result, expected);

    kani::cover!(result == Ok(token) && original.len() == MAX_ZK_PROTO_OPERATION_BYTES);
    kani::cover!(result.is_err() && parsed && parse_failed);
    kani::cover!(result.is_err() && should_compare && encoded_too_large);
    kani::cover!(result.is_err() && should_compare && measured != original.len());
    kani::cover!(result.is_err() && should_write && encoded.len() < original.len());
    kani::cover!(result.is_err() && should_write && encoded.len() > original.len());
    kani::cover!(result.is_err() && should_write && encoded.len() == original.len() && !equal[0]);
    kani::cover!(result.is_err() && should_write && encoded.len() == original.len() && !equal[1]);
}

#[derive(Clone, Default, PartialEq, Eq)]
struct TwoChunkWriter {
    token: u64,
    original: &'static [u8],
    encoded: &'static [u8],
    declared: u32,
    split: usize,
    equal: [bool; 2],
}

impl DefaultInstance for TwoChunkWriter {
    fn default_instance() -> &'static Self {
        &Self {
            token: 0,
            original: &[],
            encoded: &[],
            declared: 0,
            split: 0,
            equal: [true; 2],
        }
    }
}

impl Message for TwoChunkWriter {
    fn compute_size(&self, _: &mut SizeCache) -> u32 {
        self.declared
    }

    fn write_to(&self, _: &mut SizeCache, sink: &mut impl EncodeSink) {
        assert!(!WROTE.swap(true, Relaxed));
        let (first, second) = self.encoded.split_at(self.split);
        expect_equality(self.original, first, self.equal[0]);
        sink.put_slice(first);
        // The next comparison is ineligible after overrun or mismatch.
        let rest = self.original.get(self.split..).unwrap_or_default();
        expect_equality(rest, second, self.equal[1]);
        sink.put_slice(second);
    }

    fn merge_field(
        &mut self,
        _: Tag,
        _: &mut impl Buf,
        _: DecodeContext<'_>,
    ) -> Result<(), DecodeError> {
        panic!("the harness gives admission an already parsed owner");
    }

    fn clear(&mut self) {
        *self = Self::default();
    }
}

fn bounded_wire() -> &'static [u8] {
    let bytes = kani::arbitrary::any_slice_ref_unbounded::<u8>();
    kani::assume(bytes.len() <= MAX_ZK_PROTO_OPERATION_BYTES);
    bytes
}

fn wire_length() -> usize {
    usize::try_from(kani::any::<u32>()).expect("supported pointer size")
}

fn expect_equality(prefix: &[u8], generated: &[u8], equal: bool) {
    EXPECTED_PREFIX.store(prefix.as_ptr().cast_mut(), Relaxed);
    EXPECTED_OUTPUT.store(generated.as_ptr().cast_mut(), Relaxed);
    EXPECTED_LENGTH.store(generated.len(), Relaxed);
    CHUNK_MATCHES.store(equal, Relaxed);
    COMPARED.store(false, Relaxed);
}

// Abstract byte equality while checking which bytes the comparison would
// read. The actual equality primitive has separate executable coverage.
#[allow(
    dead_code,
    reason = "Kani substitutes this function through the stub annotation"
)]
fn observe_equality(prefix: &[u8], generated: &[u8]) -> bool {
    let length = EXPECTED_LENGTH.load(Relaxed);
    assert_eq!(prefix.len(), length);
    assert_eq!(generated.len(), length);
    assert_eq!(prefix.as_ptr().cast_mut(), EXPECTED_PREFIX.load(Relaxed));
    assert_eq!(generated.as_ptr().cast_mut(), EXPECTED_OUTPUT.load(Relaxed));
    assert!(!COMPARED.swap(true, Relaxed));
    CHUNK_MATCHES.load(Relaxed)
}
