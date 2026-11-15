// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::cell::Cell;

use buffa::bytes::Buf;
use buffa::encoding::{Tag, WireType};
use buffa::{DecodeContext, DecodeError, DefaultInstance, EncodeSink, Message, SizeCache};

use super::super::{AUTH_WIRE_LIMIT, RECURSION_LIMIT, REQUEST_WIRE_LIMIT};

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
    kani::cover!(private);
    kani::cover!(!private);
}

#[kani::proof]
#[kani::unwind(12)]
#[kani::stub(Tag::decode, decode_one_byte_tag)]
fn canonical_request_loop_consumes_the_full_field_sequence() {
    let mode: u8 = kani::any();
    kani::assume((1..=7).contains(&mode));
    let protocol = if mode == 1 { 1 } else { 2 };
    let (issued_width, expiry_width): (u8, u8) = kani::any();
    kani::assume(issued_width <= 10 && (1..=10).contains(&expiry_width));
    let issue_field_bytes = if issued_width == 0 {
        0
    } else {
        1 + usize::from(issued_width)
    };
    let expiry_offset = 208 + issue_field_bytes;
    let length = expiry_offset + 1 + usize::from(expiry_width);
    let mut source = RequestShape {
        position: 0,
        length,
        protocol,
        mode,
        expiry_offset,
    };
    let unknown = Cell::new(0);
    let budget = Cell::new(REQUEST_WIRE_LIMIT);
    let context = DecodeContext::new(RECURSION_LIMIT, &unknown).with_element_memory(&budget);
    let mut trace = FieldVisits::<true>::default();
    trace
        .merge(&mut source, context)
        .expect("canonical field sequence consumes");

    assert_eq!(source.position, length);
    assert_eq!(trace.last_field, 10);
    assert_eq!((trace.protocol, trace.mode), (protocol, mode));
    assert_eq!(
        (trace.issued_width, trace.expiry_width),
        (issued_width, expiry_width)
    );
    kani::cover!(issued_width == 0 && length == 210);
    kani::cover!(issued_width == 10 && expiry_width == 10 && length == 230);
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
    position: usize,
    length: usize,
    protocol: u8,
    mode: u8,
    expiry_offset: usize,
}

impl Buf for RequestShape {
    fn remaining(&self) -> usize {
        self.length
            .checked_sub(self.position)
            .expect("bounded message cursor")
    }

    fn chunk(&self) -> &[u8] {
        panic!("the byte-consumption model supports get_u8 and advance")
    }

    fn advance(&mut self, bytes: usize) {
        assert!(bytes <= self.remaining());
        self.position = self.position.checked_add(bytes).expect("bounded advance");
    }

    fn get_u8(&mut self) -> u8 {
        let position = self.position;
        let byte = match position {
            0 => 0x08,
            1 => self.protocol,
            2 => 0x10,
            3 => self.mode,
            4..208 => {
                let offset = position - 4;
                match offset % 34 {
                    0 => [0x1a, 0x22, 0x2a, 0x32, 0x3a, 0x42][offset / 34],
                    1 => 32,
                    _ => panic!("field model reads bytes inside an opaque digest"),
                }
            }
            _ if position == self.expiry_offset => 0x50,
            208 => 0x48,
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
struct FieldVisits<const REQUEST: bool> {
    last_field: u32,
    protocol: u8,
    mode: u8,
    issued_width: u8,
    expiry_width: u8,
}

impl<const REQUEST: bool> DefaultInstance for FieldVisits<REQUEST> {
    fn default_instance() -> &'static Self {
        &Self {
            last_field: 0,
            protocol: 0,
            mode: 0,
            issued_width: 0,
            expiry_width: 0,
        }
    }
}

impl<const REQUEST: bool> Message for FieldVisits<REQUEST> {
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
        if REQUEST {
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
                9 => self.issued_width = consume_timestamp(tag, source),
                10 => self.expiry_width = consume_timestamp(tag, source),
                _ => panic!("unexpected field in a canonical request"),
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

fn consume_timestamp(tag: Tag, source: &mut impl Buf) -> u8 {
    assert_eq!(tag.wire_type(), WireType::Varint);
    for width in 1..=10 {
        assert!(source.has_remaining());
        if source.get_u8() < 0x80 {
            return width;
        }
    }
    panic!("canonical timestamp does not terminate within ten bytes");
}

// The tag lemma checks the real Tag::decode for these canonical one-byte
// tags. The loop proof retains the byte read and the cursor advance.
#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
fn decode_one_byte_tag(source: &mut impl Buf) -> Result<Tag, DecodeError> {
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
