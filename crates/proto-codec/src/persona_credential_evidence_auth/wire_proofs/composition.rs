// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::cell::Cell;

use buffa::bytes::Buf;
use buffa::encoding::{Tag, WireType};
use buffa::{DecodeContext, DecodeError, DefaultInstance, EncodeSink, Message, SizeCache};

use crate::operation::MAX_ZK_PROTO_OPERATION_BYTES;

use super::super::{AUTH_WIRE_LIMIT, RECURSION_LIMIT, REQUEST_WIRE_LIMIT};

const REQUEST_FIXED_PREFIX_LENGTH: u8 = 208;

#[kani::proof]
#[kani::unwind(15)]
#[kani::stub(Tag::decode, decode_one_byte_tag)]
fn parser_visits_every_holder_field_and_consumes_the_message() {
    let private: bool = kani::any();
    let mode = if private { 2 } else { 1 };
    let digests: [[u8; 32]; 3] = kani::any();
    let mut bytes = [0_u8; 104];
    bytes[..2].copy_from_slice(&[0x08, mode]);
    write_digest_fields(&mut bytes[2..], [0x12, 0x1a, 0x22], &digests);
    let trace =
        crate::canonical::parse::<FieldVisits<false>>(&bytes, AUTH_WIRE_LIMIT, RECURSION_LIMIT)
            .expect("canonical holder fields are visited");
    assert_eq!(trace.last_field, 4);
    assert_eq!(trace.mode, mode);

    // A cut immediately after any field preserves the dispatch sequence
    // when the same owner and buffer resume in the default merge loop.
    let completed: u8 = kani::any();
    kani::assume((1..=4).contains(&completed));
    let boundary = 2 + usize::from(completed - 1) * 34;
    let mut remaining = bytes.as_slice();
    let unknown = Cell::new(0);
    let budget = Cell::new(AUTH_WIRE_LIMIT);
    let context = DecodeContext::new(RECURSION_LIMIT, &unknown).with_element_memory(&budget);
    let mut resumed = FieldVisits::<false>::default();
    resumed
        .merge_to_limit(&mut remaining, context, bytes.len() - boundary)
        .expect("the prefix ends at a field boundary");
    assert_eq!(resumed.last_field, u32::from(completed));
    assert!(core::ptr::eq(remaining, &bytes[boundary..]));
    resumed
        .merge(&mut remaining, context)
        .expect("the original suffix completes the same message");
    assert!(remaining.is_empty());
    assert!(resumed == trace);
    kani::cover!(private);
    kani::cover!(!private);
    kani::cover!(completed == 2);
}

#[kani::proof]
#[kani::unwind(12)]
#[kani::stub(Tag::decode, decode_one_byte_tag)]
fn canonical_request_prefix_reaches_the_timestamp_boundary() {
    let mode: u8 = kani::any();
    kani::assume((1..=7).contains(&mode));
    let protocol = if mode == 1 { 1 } else { 2 };
    let suffix_length: u8 = kani::any();
    kani::assume((2..=22).contains(&suffix_length));
    let completed: u8 = kani::any();
    kani::assume(completed <= 8);
    let position = match completed {
        0 => 0,
        1 => 2,
        _ => 4 + (completed - 2) * 34,
    };
    let mut source = RequestShape {
        position,
        length: REQUEST_FIXED_PREFIX_LENGTH + suffix_length,
        protocol,
        mode,
        expiry_offset: REQUEST_FIXED_PREFIX_LENGTH,
    };
    let unknown = Cell::new(0);
    let budget = Cell::new(REQUEST_WIRE_LIMIT);
    let context = DecodeContext::new(RECURSION_LIMIT, &unknown).with_element_memory(&budget);
    // Hold the same cursor and owner at the end of the fixed prefix. The
    // timestamp proof starts from this state for every canonical suffix.
    let mut resumed = FieldVisits::<true> {
        last_field: u32::from(completed),
        protocol: if completed >= 1 { protocol } else { 0 },
        mode: if completed >= 2 { mode } else { 0 },
        issued_width: 0,
        expiry_width: 0,
        timestamp_widths: [0, 0],
    };
    resumed
        .merge_to_limit(&mut source, context, usize::from(suffix_length))
        .expect("the fixed prefix ends at the timestamp boundary");
    assert_eq!(source.position, REQUEST_FIXED_PREFIX_LENGTH);
    assert_eq!(source.remaining(), usize::from(suffix_length));
    assert_eq!(resumed.last_field, 8);
    assert_eq!((resumed.protocol, resumed.mode), (protocol, mode));
    assert_eq!((resumed.issued_width, resumed.expiry_width), (0, 0));
    assert_eq!(unknown.get(), 0);
    assert_eq!(budget.get(), REQUEST_WIRE_LIMIT);
    kani::cover!(completed == 0 && suffix_length == 2);
    kani::cover!(completed == 8 && suffix_length == 22);
}

#[kani::proof]
#[kani::unwind(4)]
#[kani::stub(Tag::decode, decode_one_byte_tag)]
fn canonical_request_suffix_completes_from_every_timestamp_boundary() {
    let mode: u8 = kani::any();
    kani::assume((1..=7).contains(&mode));
    let protocol = if mode == 1 { 1 } else { 2 };
    let (issued_width, expiry_width): (u8, u8) = kani::any();
    kani::assume(issued_width <= 10 && (1..=10).contains(&expiry_width));
    let issue_field_bytes = if issued_width == 0 {
        0
    } else {
        1 + issued_width
    };
    let expiry_offset = REQUEST_FIXED_PREFIX_LENGTH + issue_field_bytes;
    let length = expiry_offset + 1 + expiry_width;
    let unknown = Cell::new(0);
    let budget = Cell::new(REQUEST_WIRE_LIMIT);
    let context = DecodeContext::new(RECURSION_LIMIT, &unknown).with_element_memory(&budget);
    let completed: u8 = kani::any();
    kani::assume((8..=10).contains(&completed));
    kani::assume(completed != 9 || issued_width != 0);
    let position = match completed {
        8 => REQUEST_FIXED_PREFIX_LENGTH,
        9 => expiry_offset,
        10 => length,
        _ => unreachable!("completed is a canonical field"),
    };
    let mut source = RequestShape {
        position,
        length,
        protocol,
        mode,
        expiry_offset,
    };
    let mut resumed = FieldVisits::<true, false> {
        last_field: u32::from(completed),
        protocol,
        mode,
        issued_width: if completed >= 9 { issued_width } else { 0 },
        expiry_width: if completed == 10 { expiry_width } else { 0 },
        timestamp_widths: [issued_width, expiry_width],
    };
    resumed
        .merge(&mut source, context)
        .expect("the original suffix completes the same message");
    assert_eq!(source.position, length);
    assert_eq!(resumed.last_field, 10);
    assert_eq!((resumed.protocol, resumed.mode), (protocol, mode));
    assert_eq!(
        (resumed.issued_width, resumed.expiry_width),
        (issued_width, expiry_width)
    );
    assert_eq!(unknown.get(), 0);
    assert_eq!(budget.get(), REQUEST_WIRE_LIMIT);
    kani::cover!(issued_width == 0 && length == 210);
    kani::cover!(issued_width == 10 && expiry_width == 10 && length == 230);
    kani::cover!(completed == 8 && issued_width == 0);
    kani::cover!(completed == 9 && issued_width == 10);
    kani::cover!(completed == 10);
}

#[kani::proof]
#[kani::unwind(5)]
fn nested_request_frame_passes_the_exact_limit_to_the_child_loop() {
    let length: u8 = kani::any();
    kani::assume((210..=230).contains(&length));
    let payload = [0; 230];
    let payload_length = usize::from(length);
    // Every canonical request length is in 210..=230. Its high-bit byte
    // already carries the continuation bit and the next group is one.
    let header = [length, 1];
    let trailing = symbolic_outer_suffix();
    let mut child = LengthCut {
        payload_length,
        trailing,
        visited: false,
    };
    merge_nested(
        &mut NestedInput {
            header: &header,
            payload: &payload[..payload_length],
            trailing,
        },
        trailing,
        &mut child,
    );
    assert!(child.visited);
    kani::cover!(length == 210 && trailing > 0);
    kani::cover!(length == 230 && trailing == MAX_ZK_PROTO_OPERATION_BYTES);
}

#[kani::proof]
#[kani::unwind(13)]
#[kani::stub(Tag::decode, decode_one_byte_tag)]
fn nested_holder_loop_stops_before_the_enclosing_suffix() {
    let private: bool = kani::any();
    let mode = if private { 2 } else { 1 };
    let digests: [[u8; 32]; 3] = kani::any();
    let mut bytes = [0_u8; 104];
    bytes[..2].copy_from_slice(&[0x08, mode]);
    write_digest_fields(&mut bytes[2..], [0x12, 0x1a, 0x22], &digests);
    let trailing = symbolic_outer_suffix();
    let mut output = FieldVisits::<false>::default();
    merge_nested(
        &mut NestedInput {
            header: &[104],
            payload: bytes.as_slice(),
            trailing,
        },
        trailing,
        &mut output,
    );
    assert_eq!(output.last_field, 4);
    assert_eq!(output.mode, mode);
    kani::cover!(private && trailing > 0);
    kani::cover!(!private && trailing == 0);
}

fn symbolic_outer_suffix() -> usize {
    let bytes = usize::try_from(kani::any::<u32>()).expect("supported pointer width");
    kani::assume(bytes <= MAX_ZK_PROTO_OPERATION_BYTES);
    bytes
}

fn merge_nested(input: &mut NestedInput<'_, impl Buf>, trailing: usize, child: &mut impl Message) {
    let unknown = Cell::new(0);
    let budget = Cell::new(MAX_ZK_PROTO_OPERATION_BYTES);
    let context = DecodeContext::new(RECURSION_LIMIT, &unknown).with_element_memory(&budget);
    child
        .merge_length_delimited(input, context)
        .expect("canonical length-delimited transcript");
    assert!(!input.payload.has_remaining());
    assert_eq!(input.remaining(), trailing);
    assert_eq!(unknown.get(), 0);
    assert_eq!(budget.get(), MAX_ZK_PROTO_OPERATION_BYTES);
}

// Compose the real length-delimited entry point with the child loop's
// verified consumption contract. Repeating the request field enumeration
// inside the length-prefix proof would reintroduce the full parser search.
#[derive(Clone, Default, PartialEq, Eq)]
struct LengthCut {
    payload_length: usize,
    trailing: usize,
    visited: bool,
}

impl DefaultInstance for LengthCut {
    fn default_instance() -> &'static Self {
        &Self {
            payload_length: 0,
            trailing: 0,
            visited: false,
        }
    }
}

impl Message for LengthCut {
    fn merge_to_limit(
        &mut self,
        source: &mut impl Buf,
        _context: DecodeContext<'_>,
        limit: usize,
    ) -> Result<(), DecodeError> {
        assert!(!self.visited);
        assert_eq!(limit, self.trailing);
        assert_eq!(source.remaining(), self.payload_length + self.trailing);
        source.advance(self.payload_length);
        self.visited = true;
        Ok(())
    }

    fn compute_size(&self, _cache: &mut SizeCache) -> u32 {
        panic!("a length-delimited consumption model is never encoded")
    }

    fn write_to(&self, _cache: &mut SizeCache, _sink: &mut impl EncodeSink) {
        panic!("a length-delimited consumption model is never encoded")
    }

    fn merge_field(
        &mut self,
        _tag: Tag,
        _source: &mut impl Buf,
        _context: DecodeContext<'_>,
    ) -> Result<(), DecodeError> {
        panic!("the modeled child loop consumes the complete declared payload")
    }

    fn clear(&mut self) {
        *self = Self::default();
    }
}

// The real length-delimited decoder sees a prefix chunk followed by the
// nested message. Its remaining byte count includes the enclosing suffix.
// Access to any suffix byte fails the proof.
struct NestedInput<'a, B> {
    header: &'a [u8],
    payload: B,
    trailing: usize,
}

impl<B: Buf> Buf for NestedInput<'_, B> {
    fn remaining(&self) -> usize {
        self.header.len() + self.payload.remaining() + self.trailing
    }

    fn chunk(&self) -> &[u8] {
        if self.header.is_empty() {
            assert!(self.payload.has_remaining() || self.trailing == 0);
            self.payload.chunk()
        } else {
            self.header
        }
    }

    fn advance(&mut self, bytes: usize) {
        let prefix = bytes.min(self.header.len());
        self.header = &self.header[prefix..];
        let payload = bytes - prefix;
        assert!(payload <= self.payload.remaining());
        self.payload.advance(payload);
    }

    fn get_u8(&mut self) -> u8 {
        if let Some((byte, suffix)) = self.header.split_first() {
            self.header = suffix;
            *byte
        } else {
            assert!(self.payload.has_remaining());
            self.payload.get_u8()
        }
    }
}

fn write_digest_fields<const N: usize>(target: &mut [u8], tags: [u8; N], digests: &[[u8; 32]; N]) {
    assert_eq!(target.len(), N * 34);
    for (index, tag) in tags.into_iter().enumerate() {
        let start = index * 34;
        target[start..start + 2].copy_from_slice(&[tag, 32]);
        target[start + 2..start + 34].copy_from_slice(&digests[index]);
    }
}

// The generated writer proof fixes the 208-byte prefix. This buffer
// represents that prefix and all legal timestamp widths. Digest bodies are
// opaque because the field contract advances over exactly 32 payload bytes.
struct RequestShape {
    // The longest canonical request is 230 bytes.
    position: u8,
    length: u8,
    protocol: u8,
    mode: u8,
    expiry_offset: u8,
}

impl Buf for RequestShape {
    fn remaining(&self) -> usize {
        usize::from(
            self.length
                .checked_sub(self.position)
                .expect("bounded message cursor"),
        )
    }

    fn chunk(&self) -> &[u8] {
        panic!("the byte-consumption model supports get_u8 and advance")
    }

    fn advance(&mut self, bytes: usize) {
        assert!(bytes <= self.remaining());
        let bytes = u8::try_from(bytes).expect("advance fits within a canonical request");
        self.position = self.position.checked_add(bytes).expect("bounded advance");
    }

    fn get_u8(&mut self) -> u8 {
        let position = self.position;
        let byte = match position {
            0 => 0x08,
            1 => self.protocol,
            2 => 0x10,
            3 => self.mode,
            4 => 0x1a,
            38 => 0x22,
            72 => 0x2a,
            106 => 0x32,
            140 => 0x3a,
            174 => 0x42,
            5 | 39 | 73 | 107 | 141 | 175 => 32,
            4..REQUEST_FIXED_PREFIX_LENGTH => {
                panic!("field model reads bytes inside an opaque digest")
            }
            _ if position == self.expiry_offset => 0x50,
            REQUEST_FIXED_PREFIX_LENGTH => 0x48,
            _ if position + 1 == self.expiry_offset || position + 1 == self.length => 1,
            _ => 0x80,
        };
        self.advance(1);
        byte
    }
}

// The generated messages use Buffa's default merge loop. Instantiate that
// same loop with the verified field-consumption contracts and record its
// dispatches without repeatedly allocating owned digest buffers.
#[derive(Clone, Default, PartialEq, Eq)]
struct FieldVisits<const REQUEST: bool, const FIXED_PREFIX: bool = true> {
    last_field: u32,
    protocol: u8,
    mode: u8,
    issued_width: u8,
    expiry_width: u8,
    timestamp_widths: [u8; 2],
}

impl<const REQUEST: bool, const FIXED_PREFIX: bool> DefaultInstance
    for FieldVisits<REQUEST, FIXED_PREFIX>
{
    fn default_instance() -> &'static Self {
        &Self {
            last_field: 0,
            protocol: 0,
            mode: 0,
            issued_width: 0,
            expiry_width: 0,
            timestamp_widths: [0, 0],
        }
    }
}

impl<const REQUEST: bool, const FIXED_PREFIX: bool> Message for FieldVisits<REQUEST, FIXED_PREFIX> {
    fn compute_size(&self, _cache: &mut SizeCache) -> u32 {
        panic!("a decode trace must never be encoded")
    }

    fn write_to(&self, _cache: &mut SizeCache, _sink: &mut impl EncodeSink) {
        panic!("a decode trace must never be encoded")
    }

    fn merge_field(
        &mut self,
        tag: Tag,
        source: &mut impl Buf,
        _context: DecodeContext<'_>,
    ) -> Result<(), DecodeError> {
        let field = tag.field_number();
        assert!(field == self.last_field + 1 || (REQUEST && self.last_field == 8 && field == 10));
        self.last_field = field;
        if REQUEST && FIXED_PREFIX {
            match field {
                1 => {
                    self.protocol = consume_enum(tag, source);
                    assert!((1..=2).contains(&self.protocol));
                }
                2 => {
                    self.mode = consume_enum(tag, source);
                    assert!((1..=7).contains(&self.mode));
                }
                3..=8 => consume_digest(tag, source),
                _ => panic!("unexpected field in the fixed request prefix"),
            }
        } else if REQUEST {
            match field {
                9 => self.issued_width = consume_timestamp(tag, source, self.timestamp_widths[0]),
                10 => self.expiry_width = consume_timestamp(tag, source, self.timestamp_widths[1]),
                _ => panic!("unexpected field in the request timestamp suffix"),
            }
        } else {
            assert!((1..=4).contains(&field));
            if field == 1 {
                self.mode = consume_enum(tag, source);
                assert!((1..=2).contains(&self.mode));
            } else {
                consume_digest(tag, source);
            }
        }
        Ok(())
    }

    fn clear(&mut self) {
        *self = Self::default();
    }
}

fn consume_enum(tag: Tag, source: &mut impl Buf) -> u8 {
    assert_eq!(tag.wire_type(), WireType::Varint);
    assert!(source.has_remaining());
    source.get_u8()
}

fn consume_digest(tag: Tag, source: &mut impl Buf) {
    assert_eq!(tag.wire_type(), WireType::LengthDelimited);
    assert!(source.remaining() >= 33);
    assert_eq!(source.get_u8(), 32);
    source.advance(32);
}

fn consume_timestamp(tag: Tag, source: &mut impl Buf, width: u8) -> u8 {
    assert_eq!(tag.wire_type(), WireType::Varint);
    // The generated timestamp field proofs establish this exact span over
    // every u64. Reuse their consumption contract in the merge-loop model.
    assert!((1..=10).contains(&width));
    assert!(source.remaining() >= usize::from(width));
    source.advance(usize::from(width));
    width
}

// The tag lemma checks the real Tag::decode for these canonical one-byte
// tags. The loop proof retains the byte read and the cursor advance.
#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
pub(super) fn decode_one_byte_tag(source: &mut impl Buf) -> Result<Tag, DecodeError> {
    assert!(source.has_remaining());
    let word = source.get_u8();
    let number = word >> 3;
    assert!((1..=10).contains(&number));
    let wire_type = match word & 7 {
        0 => WireType::Varint,
        2 => WireType::LengthDelimited,
        _ => panic!("unexpected wire type in a canonical tag"),
    };
    Ok(Tag::new(u32::from(number), wire_type))
}
