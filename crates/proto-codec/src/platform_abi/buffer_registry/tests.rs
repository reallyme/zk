// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::ptr;

use reallyme_zk_api::errors::{ZkError, ZkErrorReason};
use zeroize::Zeroizing;

use super::BufferRegistry;

#[test]
fn duplicate_registration_preserves_the_original_allocation() -> Result<(), ZkError> {
    const OWNER_ID: usize = 17;
    let mut registry = BufferRegistry::default();
    let original = Zeroizing::new(b"original".to_vec());
    let pointer = original.as_ptr();
    let issued = registry.register(OWNER_ID, original)?;
    assert!(ptr::eq(issued.ptr.cast_const(), pointer));

    let duplicate = registry.register(OWNER_ID, Zeroizing::new(b"other".to_vec()));
    let failure = ZkError::new(ZkErrorReason::BackendFailure);
    assert_eq!(duplicate.err(), Some(failure));

    let removed = registry.take(issued).ok_or(failure)?;
    assert!(ptr::eq(removed.as_ptr(), pointer));
    assert_eq!(removed.as_slice(), b"original");
    assert!(registry.take(issued).is_none());
    Ok(())
}
