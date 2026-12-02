// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    admit_next_identifier, check_packed_identifier_length, error, unpack_identifiers,
    ZkRootActiveSetPublicationReason as Reason, ID_BYTES, MAX_IDS,
};

#[kani::proof]
fn publication_checks_packed_identifier_count() {
    let length: usize = kani::any();
    let count = length / 32;
    let expected = if count * 32 != length {
        Err(error(Reason::InvalidEncoding))
    } else if count > 1 << 20 {
        Err(error(Reason::Capacity))
    } else {
        Ok(())
    };
    assert_eq!(check_packed_identifier_length(length), expected);
    kani::cover!(expected.is_ok() && length == 0);
    kani::cover!(expected.is_ok() && count == MAX_IDS);
    kani::cover!(expected == Err(error(Reason::Capacity)) && count == MAX_IDS + 1);
    kani::cover!(expected == Err(error(Reason::InvalidEncoding)) && count == MAX_IDS);
}

#[kani::proof]
#[kani::unwind(35)]
fn publication_checks_each_identifier_in_order() {
    let has_previous: bool = kani::any();
    let previous: [u8; ID_BYTES] = kani::any();
    let next: [u8; ID_BYTES] = kani::any();
    // Numeric big-endian comparison is independent of the byte-array order
    // used by the admission loop. Transitivity extends the prefix invariant.
    let increasing = !has_previous || limbs(&previous) < limbs(&next);
    let result = admit_next_identifier(has_previous.then_some(&previous), &next);
    let accepted = increasing && limbs(&next) > [0, 0];
    assert_eq!(result.is_ok(), accepted);
    match result {
        Ok(Some(admitted)) => {
            assert!(core::ptr::eq(admitted, &next));
        }
        Ok(None) => unreachable!("a validated identifier is the new accumulator"),
        Err(error) => assert_eq!(error.reason(), Reason::InvalidEncoding),
    }
    kani::cover!(accepted && !has_previous);
    kani::cover!(accepted && has_previous);
    kani::cover!(!accepted && has_previous && previous == next);
    kani::cover!(!accepted && has_previous && limbs(&previous) > limbs(&next));
    kani::cover!(!accepted && !has_previous && next == [0; ID_BYTES]);
}

fn limbs(identifier: &[u8; ID_BYTES]) -> [u128; 2] {
    let ([high, low], []) = identifier.as_chunks::<16>() else {
        unreachable!("a canonical identifier has two full numeric limbs");
    };
    [u128::from_be_bytes(*high), u128::from_be_bytes(*low)]
}

#[kani::proof]
fn publication_unpacks_original_identifiers() {
    let bytes: [u8; 3 * ID_BYTES + 1] = kani::any();
    let length = usize::from(kani::any::<u8>());
    kani::assume(length <= bytes.len());
    let original = &bytes[..length];
    let identifiers = unpack_identifiers(original);
    assert_eq!(identifiers.is_ok(), (length & (ID_BYTES - 1)) == 0);
    if let Ok(ids) = identifiers {
        assert_eq!(ids.len(), length / ID_BYTES);
        assert!(core::ptr::eq(ids.as_flattened(), original));
    }
    kani::cover!(length == 0 && identifiers.is_ok());
    kani::cover!(length == 3 * ID_BYTES && identifiers.is_ok());
    kani::cover!(length == bytes.len() && identifiers.is_err());
}

#[cfg(any(feature = "native", feature = "wasm"))]
#[path = "proofs/authentication_tests.rs"]
mod authentication;
