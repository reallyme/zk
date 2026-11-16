// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::cell::Cell;

use reallyme_zk_api::common_root::ZkRootStatusVerificationReason;

use super::super::{
    authenticate_active_ids, error, ZkRootActiveSetPublicationReason as Reason, ID_BYTES,
};

#[kani::proof]
#[kani::unwind(35)]
fn publication_checks_root_after_authentication() {
    let packed: [u8; 2 * ID_BYTES + 1] = kani::any();
    let aligned: bool = kani::any();
    let bytes = if aligned {
        &packed[..2 * ID_BYTES]
    } else {
        packed.as_slice()
    };
    let signature_outcome: u8 = kani::any();
    let rejection = match signature_outcome {
        0 => Some(ZkRootStatusVerificationReason::AuthorityPolicy),
        1 => Some(ZkRootStatusVerificationReason::SignatureInvalid),
        2 => Some(ZkRootStatusVerificationReason::SequenceRollback),
        3 => Some(ZkRootStatusVerificationReason::Stale),
        _ => None,
    };
    let tree_built: bool = kani::any();
    let (signed_root, set_root): ([u8; ID_BYTES], [u8; ID_BYTES]) = kani::any();
    let (snapshot_owner, set_owner): (u64, u64) = kani::any();
    let verified = Cell::new(false);
    let materialized = Cell::new(false);

    let result = authenticate_active_ids(
        bytes,
        || {
            assert!(!verified.replace(true));
            if let Some(reason) = rejection {
                Err(error(Reason::Unauthenticated(reason)))
            } else {
                Ok((snapshot_owner, signed_root))
            }
        },
        |ids| {
            assert!(verified.get());
            assert!(!materialized.replace(true));
            assert!(core::ptr::eq(ids.as_flattened(), bytes));
            if tree_built {
                Ok((set_owner, set_root))
            } else {
                Err(error(Reason::InvalidEncoding))
            }
        },
    );
    let expected = if let Some(reason) = rejection {
        Err(error(Reason::Unauthenticated(reason)))
    } else if !aligned || !tree_built {
        Err(error(Reason::InvalidEncoding))
    } else if signed_root != set_root {
        Err(error(Reason::RootMismatch))
    } else {
        Ok((snapshot_owner, set_owner))
    };
    assert_eq!(result, expected);
    assert!(verified.get());
    assert_eq!(materialized.get(), rejection.is_none() && aligned);

    kani::cover!(aligned && rejection == Some(ZkRootStatusVerificationReason::SequenceRollback));
    kani::cover!(aligned && rejection == Some(ZkRootStatusVerificationReason::SignatureInvalid));
    kani::cover!(aligned && rejection == Some(ZkRootStatusVerificationReason::Stale));
    kani::cover!(aligned && rejection == Some(ZkRootStatusVerificationReason::AuthorityPolicy));
    kani::cover!(materialized.get() && !tree_built);
    kani::cover!(materialized.get() && tree_built && signed_root != set_root);
    kani::cover!(result.is_ok());
}
