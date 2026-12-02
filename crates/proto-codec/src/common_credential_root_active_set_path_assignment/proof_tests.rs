// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::mem::ManuallyDrop;

use zeroize::Zeroizing;

use super::{
    append_status_sibling, check_declared_path_length, invalid, validate_assignment_shape,
    COMMON_CREDENTIAL_ROOT_V1_STATUS_DEPTH as MAX_DEPTH, HASH_BYTES,
    MAX_ROOT_ACTIVE_SET_PATH_ASSIGNMENT_BYTES,
};

#[kani::proof]
#[kani::unwind(35)]
fn assignment_checks_index_and_required_fields() {
    let feed: [u8; HASH_BYTES] = kani::any();
    let root: [u8; HASH_BYTES] = kani::any();
    let identifier: [u8; HASH_BYTES] = kani::any();
    let sequence: u64 = kani::any();
    let index: u32 = kani::any();
    let depth: usize = kani::any();
    let index_fits = depth <= 20 && u64::from(index) < (1_u64 << depth);
    let required_fields = sequence != 0
        && feed != [0; HASH_BYTES]
        && root != [0; HASH_BYTES]
        && identifier != [0; HASH_BYTES];
    let result = validate_assignment_shape(&feed, &root, sequence, &identifier, index, depth);
    assert_eq!(
        result,
        if required_fields && index_fits {
            Ok(())
        } else {
            Err(invalid())
        }
    );
    kani::cover!(result.is_ok() && depth == 0 && index == 0);
    kani::cover!(result.is_ok() && depth == MAX_DEPTH && index == (1 << 20) - 1);
    kani::cover!(result.is_err() && required_fields && depth == MAX_DEPTH && index == 1 << 20);
    kani::cover!(result.is_err() && required_fields && depth == usize::MAX);
}

#[kani::proof]
fn assignment_checks_declared_path_length() {
    let declared: u32 = kani::any();
    let count: usize = kani::any();
    let expected = count <= 20 && u32::try_from(count).ok() == Some(declared);
    let result = check_declared_path_length(declared, count);
    assert_eq!(result, if expected { Ok(()) } else { Err(invalid()) });
    kani::cover!(result.is_ok() && count == 0);
    kani::cover!(result.is_ok() && count == MAX_DEPTH);
    kani::cover!(result.is_err() && count == MAX_DEPTH + 1 && declared == 21);
    kani::cover!(result.is_err() && count == MAX_DEPTH && declared == u32::MAX);
}

#[kani::proof]
#[kani::unwind(35)]
fn assignment_preserves_original_sibling_order() {
    let original: [[u8; HASH_BYTES]; MAX_DEPTH] = kani::any();
    let count = usize::from(kani::any::<u8>());
    kani::assume(count < MAX_DEPTH);
    let bytes: [u8; MAX_ROOT_ACTIVE_SET_PATH_ASSIGNMENT_BYTES] = kani::any();
    let length = usize::from(kani::any::<u16>());
    kani::assume(length <= bytes.len());

    // Each step starts with the reservation established by the path decoder.
    // Keep this owner alive through the assertions and leave erasure to the
    // zeroizing allocation.
    let mut path = ManuallyDrop::new(Zeroizing::new(Vec::from(original)));
    path.truncate(count);
    let allocation = path.as_ptr();
    let valid = length == HASH_BYTES;
    let result = append_status_sibling(&mut path, &bytes[..length]);
    assert_eq!(result, if valid { Ok(()) } else { Err(invalid()) });
    assert_eq!(path.as_ptr(), allocation);
    if valid {
        assert_eq!(path.len(), count + 1);
        assert_eq!(path[count].as_slice(), &bytes[..HASH_BYTES]);
    } else {
        assert_eq!(path.len(), count);
    }

    kani::cover!(valid && count == MAX_DEPTH - 1);
    kani::cover!(!valid && length == HASH_BYTES - 1 && count == MAX_DEPTH - 1);
    kani::cover!(!valid && length == MAX_ROOT_ACTIVE_SET_PATH_ASSIGNMENT_BYTES);
    let earlier = usize::from(kani::any::<u8>());
    kani::assume(earlier < count);
    assert_eq!(path[earlier], original[earlier]);
}
