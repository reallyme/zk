// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    authorization_preimage, ZkPersonaCredentialEvidenceHolderPublicKey,
    ZkPersonaCredentialEvidenceValidityWindow,
};

#[kani::proof]
#[kani::unwind(90)]
fn private_token_authorization_binds_the_exact_scoped_preimage() {
    let key = ZkPersonaCredentialEvidenceHolderPublicKey {
        x: kani::any(),
        y: kani::any(),
    };
    let nonce: [u8; 32] = kani::any();
    let start: u64 = kani::any();
    let end: u64 = kani::any();
    kani::assume(start < end);
    let window = ZkPersonaCredentialEvidenceValidityWindow::try_new(start, end)
        .expect("ordered timestamps define a proof window");
    let transcript = authorization_preimage(&key, &nonce, window);
    assert_eq!(transcript.len(), 88);
    let position: usize = kani::any();
    kani::assume(position < 88);
    let expected = match position {
        0..=6 => b"PKAUTH1"[position],
        7 => {
            if key.y[31] % 2 == 0 {
                2
            } else {
                3
            }
        }
        8..=39 => key.x[position - 8],
        40..=71 => nonce[position - 40],
        72..=79 => start.to_be_bytes()[position - 72],
        _ => end.to_be_bytes()[position - 80],
    };
    assert_eq!(transcript[position], expected);
    kani::cover!(position == 7 && transcript[position] == 3);
    kani::cover!(position == 7 && transcript[position] == 2);
    kani::cover!(position == 87);
}
