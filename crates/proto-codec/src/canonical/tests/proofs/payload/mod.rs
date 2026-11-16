// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{bytes::Buf, encoding::encode_varint, types::merge_bytes};
use reallyme_zk_api::proofs::MAX_PROOF_BYTES;

use crate::operation::MAX_ZK_PROTO_OPERATION_BYTES;

mod generated;

const MAX_PREFIX_BYTES: usize = 10;

#[kani::proof]
#[kani::unwind(13)]
fn contiguous_bytes_copy_preserves_each_original_payload_byte_and_suffix() {
    let (body, length) = arbitrary_payload(MAX_PROOF_BYTES);
    let mut prefix = Vec::with_capacity(MAX_PREFIX_BYTES);
    encode_varint(u64::try_from(length).expect("protobuf length"), &mut prefix);
    let mut input = prefix.as_slice().chain(body);
    let mut owner = Vec::with_capacity(length);
    let original_allocation = owner.as_ptr();

    merge_bytes(&mut owner, &mut input).expect("the entire payload is present");
    assert_eq!(owner.len(), length);
    assert_eq!(owner.as_ptr(), original_allocation);
    assert!(input.first_ref().is_empty());
    assert!(core::ptr::eq(*input.last_ref(), &body[length..]));
    kani::cover!(body.len() == MAX_ZK_PROTO_OPERATION_BYTES && length == MAX_PROOF_BYTES);
    assert_payload(&owner, body, length, MAX_PROOF_BYTES);
}

fn arbitrary_payload(maximum: usize) -> (&'static [u8], usize) {
    // A symbolic allocation gives arbitrary contents without asking the
    // solver to expand a fixed array of the protocol's maximum size.
    let body = kani::arbitrary::any_slice_ref_unbounded::<u8>();
    let length = usize::try_from(kani::any::<u32>()).expect("supported target width");
    kani::assume(body.len() <= MAX_ZK_PROTO_OPERATION_BYTES);
    kani::assume(length <= maximum && length <= body.len());
    (body, length)
}

fn assert_payload(owner: &[u8], body: &[u8], length: usize, maximum: usize) {
    assert_eq!(owner.len(), length);
    kani::cover!(length == 0);

    let offset = usize::try_from(kani::any::<u32>()).expect("supported target width");
    kani::assume(offset < length);
    assert_eq!(owner[offset], body[offset]);
    kani::cover!(length == 1 && offset == 0);
    kani::cover!(length == maximum && offset == length - 1 && length < body.len());
}
