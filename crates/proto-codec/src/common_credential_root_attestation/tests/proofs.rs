// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::mem::ManuallyDrop;

use buffa::MessageField;
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;

use super::{invalid, AttestationParts, FIELD_BYTES, MAX_ROOT_ASSURANCE_ATTESTATION_BYTES};

const WIRE_CAP: usize = MAX_ROOT_ASSURANCE_ATTESTATION_BYTES;

#[kani::proof]
#[kani::unwind(66)]
fn attestation_wire_projection_preserves_signed_fields() {
    let lengths: [u16; 5] = kani::any();
    let lengths = lengths.map(usize::from);
    kani::assume(lengths.iter().all(|length| *length <= WIRE_CAP));
    let [root_len, policy_len, x_len, y_len, signature_len] = lengths;
    let [root, policy, x, y, signature]: [[u8; WIRE_CAP]; 5] = kani::any();
    let (version, issued, expires, epoch, signer_present): (u32, u64, u64, u32, bool) = kani::any();
    let signer = if signer_present {
        MessageField::some(pb::ZkP256PublicKey {
            x: field_at_length(x, x_len),
            y: field_at_length(y, y_len),
            ..Default::default()
        })
    } else {
        MessageField::none()
    };
    // Erasure is outside this proof's wire-to-fields contract.
    let mut wire = ManuallyDrop::new(pb::ZkRootAssuranceAttestation::default());
    wire.format_version = version;
    wire.root_commitment = field_at_length(root, root_len);
    wire.assurance_policy_id = field_at_length(policy, policy_len);
    wire.issued_unix = issued;
    wire.expires_unix = expires;
    wire.epoch = epoch;
    wire.signer = signer;
    wire.signature = field_at_length(signature, signature_len);
    let exact_widths = lengths == [32, 32, 32, 32, 64];
    let result = AttestationParts::read(&wire);
    assert_eq!(
        result.is_ok(),
        version == 1 && signer_present && exact_widths
    );
    match result {
        Ok(parts) => {
            let parts = ManuallyDrop::new(parts);
            assert_eq!(parts.root_commitment.as_slice(), &root[..FIELD_BYTES]);
            assert_eq!(parts.assurance_policy_id.as_slice(), &policy[..FIELD_BYTES]);
            assert_eq!(parts.issued_unix, issued);
            assert_eq!(parts.expires_unix, expires);
            assert_eq!(parts.epoch, epoch);
            assert_eq!(parts.signer.x.as_slice(), &x[..FIELD_BYTES]);
            assert_eq!(parts.signer.y.as_slice(), &y[..FIELD_BYTES]);
            assert_eq!(parts.signature.as_slice(), &signature[..64]);
        }
        Err(error) => assert_eq!(error, invalid()),
    }
    kani::cover!(version == 1 && signer_present && exact_widths && epoch == 0);
    kani::cover!(version == 1 && signer_present && exact_widths && epoch == u32::MAX);
    kani::cover!(version == 1 && !signer_present && exact_widths);
    kani::cover!(version == 1 && signer_present && policy_len == WIRE_CAP);
    kani::cover!(version != 1 && signer_present && exact_widths);
}

fn field_at_length(storage: [u8; WIRE_CAP], length: usize) -> Vec<u8> {
    let mut field = Vec::from(storage);
    field.truncate(length);
    field
}
