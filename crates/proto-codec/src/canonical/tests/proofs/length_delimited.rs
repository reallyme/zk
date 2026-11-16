// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::cell::Cell;

use buffa::{
    bytes::Buf,
    encoding::{encode_varint, Tag},
    types::merge_bytes,
    DecodeContext, DecodeError, DefaultInstance, EncodeSink, Message, SizeCache,
};

use crate::operation::MAX_ZK_PROTO_OPERATION_BYTES;

const PROTOBUF_SIZE_LIMIT: u64 = 0x7fff_ffff;

#[kani::proof]
#[kani::unwind(13)]
fn nested_length_boundary_must_be_preserved_for_success() {
    let available = available_bytes();
    let (declared, consumed): (u32, u32) = kani::any();
    let declared = usize::try_from(declared).expect("supported pointer size");
    let consumed = usize::try_from(consumed).expect("supported pointer size");
    kani::assume(declared <= available && consumed <= available);
    let parent_depth: u32 = kani::any();
    let child_errors: bool = kani::any();
    kani::assume(parent_depth > 0);
    let unknown = Cell::new(0);
    let budget = Cell::new(MAX_ZK_PROTO_OPERATION_BYTES);
    let context = DecodeContext::new(parent_depth, &unknown).with_element_memory(&budget);
    let mut child = Child {
        available,
        expected_suffix: available - declared,
        depth: parent_depth - 1,
        consumed,
        child_errors,
        visited: false,
    };
    let prefix = length_prefix(u64::try_from(declared).expect("protobuf length"));
    let mut input = LengthInput::new(&prefix, available);

    let result = child.merge_length_delimited(&mut input, context);
    assert!(child.visited);
    assert!(input.prefix.is_empty());
    if child_errors {
        assert!(matches!(result, Err(DecodeError::VarintTooLong)));
        assert_eq!(input.remaining(), available - consumed);
    } else if consumed > declared {
        assert!(matches!(result, Err(DecodeError::UnexpectedEof)));
        assert_eq!(input.remaining(), available - consumed);
    } else {
        assert!(result.is_ok());
        assert_eq!(input.remaining(), available - declared);
    }
    assert_eq!(unknown.get(), 0);
    assert_eq!(budget.get(), MAX_ZK_PROTO_OPERATION_BYTES);
    kani::cover!(result.is_ok() && declared == 0 && available > 0);
    kani::cover!(result.is_ok() && declared == MAX_ZK_PROTO_OPERATION_BYTES);
    kani::cover!(result.is_ok() && consumed < declared && available > declared);
    kani::cover!(result.is_err() && !child_errors && consumed > declared);
    kani::cover!(result.is_err() && child_errors && consumed == declared);
}

#[kani::proof]
#[kani::unwind(13)]
fn invalid_nested_length_or_depth_cannot_reach_the_child_parser() {
    let available = available_bytes();
    let declared: u64 = kani::any();
    let parent_depth: u32 = kani::any();
    kani::assume(parent_depth == 0 || declared > u64::try_from(available).expect("wire limit"));
    let unknown = Cell::new(0);
    let budget = Cell::new(MAX_ZK_PROTO_OPERATION_BYTES);
    let context = DecodeContext::new(parent_depth, &unknown).with_element_memory(&budget);
    let prefix = length_prefix(declared);
    let mut input = LengthInput::new(&prefix, available);
    let mut child = Child::default();

    let result = child.merge_length_delimited(&mut input, context);
    assert!(!child.visited);
    assert_eq!(input.body_remaining, available);
    if parent_depth == 0 {
        assert!(matches!(result, Err(DecodeError::RecursionLimitExceeded)));
        assert!(core::ptr::eq(input.prefix, prefix.as_slice()));
    } else {
        assert!(input.prefix.is_empty());
        if declared > PROTOBUF_SIZE_LIMIT {
            assert!(matches!(result, Err(DecodeError::MessageTooLarge)));
        } else {
            assert!(matches!(result, Err(DecodeError::UnexpectedEof)));
        }
    }
    assert_eq!(unknown.get(), 0);
    assert_eq!(budget.get(), MAX_ZK_PROTO_OPERATION_BYTES);
    kani::cover!(parent_depth == 0 && declared == 0 && available > 0);
    kani::cover!(parent_depth > 0 && declared == u64::MAX);
    kani::cover!(
        parent_depth > 0
            && declared == PROTOBUF_SIZE_LIMIT
            && matches!(result, Err(DecodeError::UnexpectedEof))
    );
    kani::cover!(
        parent_depth > 0
            && available == MAX_ZK_PROTO_OPERATION_BYTES
            && declared == u64::try_from(available).expect("wire limit") + 1
    );
}

#[kani::proof]
#[kani::unwind(13)]
fn truncated_bytes_field_preserves_the_destination_and_never_reads_the_payload() {
    let available = available_bytes();
    let declared: u64 = kani::any();
    kani::assume(declared > u64::try_from(available).expect("wire limit"));
    let retained: [u8; 3] = kani::any();
    let mut value = retained.to_vec();
    let address = value.as_ptr();
    let prefix = length_prefix(declared);
    let mut input = LengthInput::new(&prefix, available);

    let result = merge_bytes(&mut value, &mut input);
    if usize::try_from(declared).is_err() {
        assert!(matches!(result, Err(DecodeError::MessageTooLarge)));
    } else {
        assert!(matches!(result, Err(DecodeError::UnexpectedEof)));
    }
    assert!(input.prefix.is_empty());
    assert_eq!(input.body_remaining, available);
    assert_eq!(value, retained);
    assert_eq!(value.as_ptr(), address);
    kani::cover!(declared == u64::MAX);
    kani::cover!(
        available == MAX_ZK_PROTO_OPERATION_BYTES
            && declared == u64::try_from(available).expect("wire limit") + 1
    );
}

fn available_bytes() -> usize {
    let available = usize::try_from(kani::any::<u32>()).expect("supported pointer size");
    kani::assume(available <= MAX_ZK_PROTO_OPERATION_BYTES);
    available
}

fn length_prefix(length: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    encode_varint(length, &mut bytes);
    bytes
}

// The length is independent of the parent slice's contents. The input
// permits the prefix reads and length advances, and detects any attempt
// to read into the body in these framing and early-rejection proofs.
struct LengthInput<'a> {
    prefix: &'a [u8],
    body_remaining: usize,
}

impl<'a> LengthInput<'a> {
    const fn new(prefix: &'a [u8], body_remaining: usize) -> Self {
        Self {
            prefix,
            body_remaining,
        }
    }
}

impl Buf for LengthInput<'_> {
    fn remaining(&self) -> usize {
        self.prefix
            .len()
            .checked_add(self.body_remaining)
            .expect("bounded input length")
    }

    fn chunk(&self) -> &[u8] {
        assert!(!self.prefix.is_empty() || self.body_remaining == 0);
        self.prefix
    }

    fn advance(&mut self, count: usize) {
        if self.prefix.is_empty() {
            self.body_remaining = self
                .body_remaining
                .checked_sub(count)
                .expect("advance within the enclosing input");
        } else {
            self.prefix = self.prefix.get(count..).expect("advance within the prefix");
        }
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
struct Child {
    available: usize,
    expected_suffix: usize,
    depth: u32,
    consumed: usize,
    child_errors: bool,
    visited: bool,
}

impl DefaultInstance for Child {
    fn default_instance() -> &'static Self {
        &Self {
            available: 0,
            expected_suffix: 0,
            depth: 0,
            consumed: 0,
            child_errors: false,
            visited: false,
        }
    }
}

impl Message for Child {
    fn merge_to_limit(
        &mut self,
        source: &mut impl Buf,
        context: DecodeContext<'_>,
        limit: usize,
    ) -> Result<(), DecodeError> {
        assert!(!self.visited);
        self.visited = true;
        assert_eq!(limit, self.expected_suffix);
        assert_eq!(source.remaining(), self.available);
        assert_eq!(context.depth(), self.depth);
        assert_eq!(context.remaining_unknown_fields(), 0);
        assert_eq!(
            context.remaining_element_memory(),
            Some(MAX_ZK_PROTO_OPERATION_BYTES)
        );
        source.advance(self.consumed);
        if self.child_errors {
            return Err(DecodeError::VarintTooLong);
        }
        Ok(())
    }

    fn compute_size(&self, _: &mut SizeCache) -> u32 {
        panic!("the nested parser model is never encoded");
    }

    fn write_to(&self, _: &mut SizeCache, _: &mut impl EncodeSink) {
        panic!("the nested parser model is never encoded");
    }

    fn merge_field(
        &mut self,
        _: Tag,
        _: &mut impl Buf,
        _: DecodeContext<'_>,
    ) -> Result<(), DecodeError> {
        panic!("the harness models the child loop's actual consumption");
    }

    fn clear(&mut self) {
        *self = Self::default();
    }
}
