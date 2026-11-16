// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{prove_command_capacity, ZkErrorReason as Reason};

#[kani::proof]
fn prove_command_reservation_bounds_every_payload_and_message_limit() {
    let (acir, vk, witness, limit): (usize, usize, usize, usize) = kani::any();
    let [acir_wide, vk_wide, witness_wide] =
        [acir, vk, witness].map(|length| u128::try_from(length).unwrap());
    let payload = usize::try_from(acir_wide + vk_wide + witness_wide);
    let actual = prove_command_capacity(acir, vk, witness, limit).map_err(|error| error.reason());
    let expected = match payload {
        Err(_) => Err(Reason::LengthOverflow),
        Ok(payload) if payload > limit => Err(Reason::MessageTooLarge),
        Ok(payload) => usize::try_from(u128::try_from(payload).unwrap() + 1024)
            .map(|framed| framed.min(limit))
            .map_err(|_| Reason::LengthOverflow),
    };
    assert_eq!(actual, expected);
    if let Ok(capacity) = actual {
        assert!(payload.unwrap() <= capacity && capacity <= limit);
    }
    kani::cover!(actual == Ok(limit) && witness > 0);
    kani::cover!(actual.is_ok_and(|capacity| capacity < limit) && witness > 0);
    kani::cover!(actual == Err(Reason::MessageTooLarge));
    kani::cover!(payload.is_err() && actual == Err(Reason::LengthOverflow));
    kani::cover!(payload.is_ok() && actual == Err(Reason::LengthOverflow));
}
