// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{
    bytes::Buf, encoding::Tag, DecodeContext, DecodeError, DefaultInstance, EncodeSink, Message,
    SizeCache,
};
use reallyme_zk_api::errors::{ZkError, ZkErrorReason};

use crate::persona_credential_evidence_auth::REQUEST_WIRE_LIMIT;

use super::{matches_bounded, WireComparison};

mod stream;

#[kani::proof]
#[kani::unwind(258)]
fn comparing_a_generated_chunk_preserves_the_original_suffix() {
    let original: [u8; REQUEST_WIRE_LIMIT] = kani::any();
    let length = usize::from(kani::any::<u16>());
    let emitted = usize::from(kani::any::<u16>());
    kani::assume(length <= original.len() && emitted <= original.len());
    let (change, position): (bool, u8) = kani::any();
    let position = usize::from(position);
    let mut output = original;
    if change {
        output[position] ^= 1;
    }
    let input = &original[..length];
    let mut compare = WireComparison {
        remaining: Some(input),
    };
    compare.put_slice(&output[..emitted]);
    let matched = emitted <= length && (!change || position >= emitted);
    if matched {
        let suffix = compare.remaining.expect("the complete chunk matches");
        assert!(core::ptr::eq(suffix, &input[emitted..]));
        assert_eq!(compare.is_exact(), emitted == length);
    } else {
        assert!(compare.remaining.is_none());
        // A later write completing the length cannot erase an earlier
        // mismatch or turn a stream with excess bytes into a match.
        compare.put_slice(input);
        assert!(!compare.is_exact());
    }
    kani::cover!(matched && length == REQUEST_WIRE_LIMIT && emitted == length);
    kani::cover!(matched && emitted < length);
    kani::cover!(change && position == REQUEST_WIRE_LIMIT - 1 && emitted == length);
    kani::cover!(emitted > length);
}

#[kani::proof]
#[kani::unwind(258)]
fn comparing_a_generated_chunk_rejects_any_different_byte() {
    let original: [u8; REQUEST_WIRE_LIMIT] = kani::any();
    let generated: [u8; REQUEST_WIRE_LIMIT] = kani::any();
    let size = usize::from(kani::any::<u16>());
    let position = usize::from(kani::any::<u8>());
    kani::assume(size <= original.len() && position < size);
    kani::assume(original[position] != generated[position]);
    let mut compare = WireComparison {
        remaining: Some(&original[..size]),
    };
    compare.put_slice(&generated[..size]);
    assert!(compare.remaining.is_none());
    kani::cover!(size == 1);
    kani::cover!(size == REQUEST_WIRE_LIMIT && position == size - 1);
}

#[kani::proof]
#[kani::unwind(3)]
fn bounded_generated_comparison_checks_the_measured_size_before_writing() {
    let declared_size: u32 = kani::any();
    let maximum: usize = kani::any();
    let (source, emitted): (u8, u8) = kani::any();
    let present: bool = kani::any();
    let input = [source];
    let original = if present { input.as_slice() } else { &[] };

    let size = usize::try_from(declared_size).expect("a protobuf size fits the target");
    let message = MeasuredMessage {
        declared_size,
        emitted,
        may_write: size <= maximum && size == original.len(),
    };
    let admitted = matches_bounded(&message, original, maximum);
    assert_eq!(
        admitted,
        if size > maximum {
            Err(ZkError::new(ZkErrorReason::MessageTooLarge))
        } else {
            Ok(size == 1 && present && source == emitted)
        }
    );
    kani::cover!(admitted == Ok(true) && size == maximum);
    kani::cover!(
        admitted == Err(ZkError::new(ZkErrorReason::MessageTooLarge)) && size > original.len()
    );
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct MeasuredMessage {
    declared_size: u32,
    emitted: u8,
    may_write: bool,
}

impl DefaultInstance for MeasuredMessage {
    fn default_instance() -> &'static Self {
        &Self {
            declared_size: 0,
            emitted: 0,
            may_write: false,
        }
    }
}

impl Message for MeasuredMessage {
    fn compute_size(&self, _: &mut SizeCache) -> u32 {
        self.declared_size
    }

    fn write_to(&self, _: &mut SizeCache, sink: &mut impl EncodeSink) {
        assert!(self.may_write);
        sink.put_u8(self.emitted);
    }

    fn merge_field(
        &mut self,
        _: Tag,
        _: &mut impl Buf,
        _: DecodeContext<'_>,
    ) -> Result<(), DecodeError> {
        panic!("only the generated writer boundary is modeled")
    }

    fn clear(&mut self) {
        *self = Self::default();
    }
}
