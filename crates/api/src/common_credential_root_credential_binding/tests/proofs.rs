// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    credential_binding_preimage, ZkCommonCredentialRootCredentialBindingInputs,
    ZkCommonCredentialRootRequestJoinContext, ZkIssuerPublicKey,
};

#[kani::proof]
#[kani::unwind(240)]
fn credential_binding_has_the_exact_compiled_transcript_layout() {
    let inputs = ZkCommonCredentialRootCredentialBindingInputs {
        issuer_key: ZkIssuerPublicKey {
            x: kani::any(),
            y: kani::any(),
        },
        envelope_hash: kani::any(),
        claims_root: kani::any(),
        request: ZkCommonCredentialRootRequestJoinContext {
            challenge: kani::any(),
            audience_hash: kani::any(),
            transaction_data_hash: kani::any(),
        },
        expiry_unix: kani::any(),
    };
    let position = usize::from(kani::any::<u8>());
    kani::assume(position < 238);

    // Use the circuit transcript offsets independently of the Rust writer.
    let expected = match position {
        0..6 => b"CREDB1"[position],
        6..38 => inputs.issuer_key.x[position - 6],
        38..70 => inputs.issuer_key.y[position - 38],
        70..102 => inputs.envelope_hash[position - 70],
        102..134 => inputs.claims_root[position - 102],
        134..166 => inputs.request.challenge[position - 134],
        166..198 => inputs.request.audience_hash[position - 166],
        198..230 => inputs.request.transaction_data_hash[position - 198],
        _ => inputs.expiry_unix.to_be_bytes()[position - 230],
    };

    let preimage = credential_binding_preimage(&inputs).expect("the fixed fields fit");
    assert_eq!(preimage.len(), 238);
    assert_eq!(preimage[position], expected);
    kani::cover!(position == 0);
    kani::cover!(position == 237 && inputs.expiry_unix == u64::MAX);
}
