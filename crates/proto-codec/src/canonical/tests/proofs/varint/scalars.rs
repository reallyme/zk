// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::{
    ptr::null_mut,
    sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering::Relaxed},
};

use buffa::{
    bytes::Buf,
    encoding::varint_len,
    types::{
        decode_int32, decode_uint32, int32_encoded_len, put_int32_field, put_uint32_field,
        uint32_encoded_len,
    },
    DecodeError, EncodeSink,
};

use super::MAX_VARINT_OCTETS;

static ORIGINAL: AtomicPtr<u8> = AtomicPtr::new(null_mut());
static WIRE_BITS: AtomicU64 = AtomicU64::new(0);
static WIRE_WIDTH: AtomicUsize = AtomicUsize::new(0);
static ENCODER_WRITING: AtomicBool = AtomicBool::new(false);

#[kani::proof]
#[kani::unwind(4)]
#[kani::stub(buffa::encoding::decode_varint, observed_decode)]
#[kani::stub(buffa::encoding::encode_varint, observed_encode)]
fn uint32_projection_passes_only_the_low_word_to_the_canonical_encoder() {
    let wire: u64 = kani::any();
    let word = u32::from_le_bytes(low_word(wire));
    let frame: [u8; MAX_VARINT_OCTETS + 1] = kani::any();
    let (original, suffix) = expected_frame(&frame, wire);
    let mut input = original;
    let actual = decode_uint32(&mut input).expect("modeled varint is complete");
    assert_eq!(actual, word);
    assert!(core::ptr::eq(input, suffix));

    let mut observed = EncoderObservation::default();
    let field = one_byte_field();
    put_uint32_field(field, actual, &mut observed);
    let canonical = u64::from(word);
    assert_field(&observed, field, canonical);
    assert_eq!(uint32_encoded_len(actual), varint_len(canonical));
    kani::cover!(wire == canonical && word == u32::MAX);
    kani::cover!(wire != canonical && word == 1);
}

#[kani::proof]
#[kani::unwind(4)]
#[kani::stub(buffa::encoding::decode_varint, observed_decode)]
#[kani::stub(buffa::encoding::encode_varint, observed_encode)]
fn int32_projection_passes_the_canonical_sign_extension_to_the_encoder() {
    let wire: u64 = kani::any();
    let word = i32::from_le_bytes(low_word(wire));
    let frame: [u8; MAX_VARINT_OCTETS + 1] = kani::any();
    let (original, suffix) = expected_frame(&frame, wire);
    let mut input = original;
    let actual = decode_int32(&mut input).expect("modeled varint is complete");
    assert_eq!(actual, word);
    assert!(core::ptr::eq(input, suffix));

    let mut observed = EncoderObservation::default();
    let field = one_byte_field();
    put_int32_field(field, actual, &mut observed);
    let canonical = u64::from_le_bytes(i64::from(word).to_le_bytes());
    assert_field(&observed, field, canonical);
    assert_eq!(int32_encoded_len(actual), varint_len(canonical));
    kani::cover!(wire == canonical && word == i32::MIN);
    kani::cover!(wire != canonical && word == -1);
    kani::cover!(wire != canonical && word > 0);
}

fn low_word(value: u64) -> [u8; 4] {
    let [a, b, c, d, _, _, _, _] = value.to_le_bytes();
    [a, b, c, d]
}

fn one_byte_field() -> u32 {
    let field = u32::from(kani::any::<u8>());
    kani::assume((1..=15).contains(&field));
    field
}

fn assert_field(observed: &EncoderObservation, field: u32, canonical: u64) {
    let tag = u64::from(field) << 3;
    assert_eq!(varint_len(tag), 1);
    assert_eq!(observed.tag, Some(tag));
    assert_eq!(observed.value, Some(canonical));
    assert!(!observed.unexpected_write);
}

fn expected_frame(frame: &[u8; MAX_VARINT_OCTETS + 1], wire: u64) -> (&[u8], &[u8]) {
    // An overlong varint may decode to the same word at a larger width.
    let width = usize::from(kani::any::<u8>());
    kani::assume((varint_len(wire)..=MAX_VARINT_OCTETS).contains(&width));
    let original = &frame[..=width];
    ORIGINAL.store(original.as_ptr().cast_mut(), Relaxed);
    WIRE_BITS.store(wire, Relaxed);
    WIRE_WIDTH.store(width, Relaxed);
    ENCODER_WRITING.store(false, Relaxed);
    (original, &original[width..])
}

// The varint harnesses prove the byte representation and advance. Model
// those steps here so the scalar projection can range over every wire word.
#[allow(
    dead_code,
    reason = "Kani calls this function through the stub annotation"
)]
fn observed_decode(source: &mut impl Buf) -> Result<u64, DecodeError> {
    let value = WIRE_BITS.load(Relaxed);
    let width = WIRE_WIDTH.load(Relaxed);
    assert_eq!(source.chunk().as_ptr().cast_mut(), ORIGINAL.load(Relaxed));
    let frame_with_suffix = width.checked_add(1).expect("a varint plus suffix fits");
    assert_eq!(source.remaining(), frame_with_suffix);
    source.advance(width);
    Ok(value)
}

#[allow(
    dead_code,
    reason = "Kani calls this function through the stub annotation"
)]
fn observed_encode(value: u64, output: &mut impl EncodeSink) {
    // Capture the exact argument and sink. The actual protobuf encoder's
    // representation is checked separately for all such arguments.
    assert!(!ENCODER_WRITING.swap(true, Relaxed));
    output.put_u64_le(value);
}

#[derive(Default)]
struct EncoderObservation {
    tag: Option<u64>,
    value: Option<u64>,
    unexpected_write: bool,
}

impl EncodeSink for EncoderObservation {
    fn put_u8(&mut self, _: u8) {
        self.unexpected_write = true;
    }

    fn put_slice(&mut self, _: &[u8]) {
        self.unexpected_write = true;
    }

    fn put_u32_le(&mut self, _: u32) {
        self.unexpected_write = true;
    }

    fn put_u64_le(&mut self, value: u64) {
        assert!(ENCODER_WRITING.swap(false, Relaxed));
        assert!(self.value.is_none());
        if self.tag.is_none() {
            self.tag = Some(value);
        } else {
            self.value = Some(value);
        }
    }
}
