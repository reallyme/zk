// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    credential_binding_preimage, ZkIssuerPublicKey, ZkPersonaCredentialEvidenceBindingInputs,
    ZkPersonaCredentialEvidenceHolderPublicKey, ZkPersonaCredentialEvidenceSubjectPublicKey,
    ZkPersonaCredentialEvidenceValidityWindow,
};

#[kani::proof]
#[kani::unwind(312)]
fn prepared_credential_binding_serializes_the_exact_scoped_preimage() {
    let from: u64 = kani::any();
    let until: u64 = kani::any();
    kani::assume(from < until);
    let inputs = ZkPersonaCredentialEvidenceBindingInputs {
        issuer_key: ZkIssuerPublicKey {
            x: kani::any(),
            y: kani::any(),
        },
        envelope_hash: kani::any(),
        claims_root: kani::any(),
        subject_key: ZkPersonaCredentialEvidenceSubjectPublicKey {
            x: kani::any(),
            y: kani::any(),
        },
        holder_key: ZkPersonaCredentialEvidenceHolderPublicKey {
            x: kani::any(),
            y: kani::any(),
        },
        token_nonce: kani::any(),
        proof_window: ZkPersonaCredentialEvidenceValidityWindow::try_new(from, until)
            .expect("ordered timestamps define a proof window"),
    };
    let preimage = credential_binding_preimage(&inputs).expect("fixed-size transcript fits");
    assert_eq!(preimage.len(), 310);

    // Absolute ranges capture the protocol layout independently of the writer's
    // cursor and its field size constants.
    let position: usize = kani::any();
    kani::assume(position < 310);
    let expected = match position {
        0..=5 => b"PRECB2"[position],
        6..=37 => inputs.issuer_key.x[position - 6],
        38..=69 => inputs.issuer_key.y[position - 38],
        70..=101 => inputs.envelope_hash[position - 70],
        102..=133 => inputs.claims_root[position - 102],
        134..=165 => inputs.subject_key.x[position - 134],
        166..=197 => inputs.subject_key.y[position - 166],
        198..=229 => inputs.holder_key.x[position - 198],
        230..=261 => inputs.holder_key.y[position - 230],
        262..=293 => inputs.token_nonce[position - 262],
        294..=301 => from.to_be_bytes()[position - 294],
        _ => until.to_be_bytes()[position - 302],
    };
    assert_eq!(preimage[position], expected);
    kani::cover!(position == 134);
    kani::cover!(position == 262);
    kani::cover!(position == 309);
}
