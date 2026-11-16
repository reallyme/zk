// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    ZkRootStatusSnapshot, ZkRootStatusSnapshotReason as Reason, FIELD_BYTES, SIGNATURE_BYTES,
};
use crate::keys::ZkStatusAuthorityPublicKey;

#[kani::proof]
#[kani::unwind(66)]
fn signed_snapshot_constructor_rejects_invalid_fields_and_noncanonical_signatures() {
    let status_root: [u8; FIELD_BYTES] = kani::any();
    let signer = ZkStatusAuthorityPublicKey {
        x: kani::any(),
        y: kani::any(),
    };
    let signature: [u8; SIGNATURE_BYTES] = kani::any();
    let (issued, expires, sequence): (u64, u64, u64) = kani::any();
    let ([r_high, r_low, s_high, s_low], []) = signature.as_chunks::<16>() else {
        unreachable!("the compact signature has four full limbs");
    };
    let r = [u128::from_be_bytes(*r_high), u128::from_be_bytes(*r_low)];
    let s = [u128::from_be_bytes(*s_high), u128::from_be_bytes(*s_low)];
    // Compare unsigned numeric limbs against P-256 order constants,
    // independently of the bytewise validation and normalization code.
    const ORDER: [u128; 2] = [
        0xffff_ffff_0000_0000_ffff_ffff_ffff_ffff,
        0xbce6_faad_a717_9e84_f3b9_cac2_fc63_2551,
    ];
    const HALF_ORDER: [u128; 2] = [
        0x7fff_ffff_8000_0000_7fff_ffff_ffff_ffff,
        0xde73_7d56_d38b_cf42_79dc_e561_7e31_92a8,
    ];
    const MIN: [u128; 2] = [0, 1];
    let valid_scalars = (MIN..ORDER).contains(&r) && (MIN..=HALF_ORDER).contains(&s);
    let required_fields = status_root != [0; FIELD_BYTES]
        && (signer.x != [0; FIELD_BYTES] || signer.y != [0; FIELD_BYTES])
        && sequence != 0;
    let valid_interval = issued != 0 && expires > issued;
    let expected = if !valid_scalars || !required_fields {
        Some(Reason::InvalidField)
    } else if !valid_interval {
        Some(Reason::InvalidInterval)
    } else {
        None
    };

    let result = ZkRootStatusSnapshot::try_from_parts(
        status_root,
        issued,
        expires,
        sequence,
        signer,
        signature,
    );
    assert_eq!(result.as_ref().err().map(|error| error.reason()), expected);
    if let Ok(snapshot) = result {
        assert_eq!(snapshot.status_root(), status_root);
        assert_eq!(snapshot.signer(), signer);
        assert_eq!(snapshot.signature(), &signature);
        assert_eq!(snapshot.issued_unix(), issued);
        assert_eq!(snapshot.expires_unix(), expires);
        assert_eq!(snapshot.sequence(), sequence);
    }
    kani::cover!(expected.is_none() && s == HALF_ORDER);
    kani::cover!(expected.is_none() && expires == u64::MAX && sequence == u64::MAX);
    kani::cover!(required_fields && valid_interval && s > HALF_ORDER && s < ORDER);
    kani::cover!(valid_scalars && required_fields && issued == expires);
}
