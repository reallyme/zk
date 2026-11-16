// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::mem::ManuallyDrop;

use super::{
    require_common_credential_root_p256_signature_low_s, ZkAttestationPublicKey,
    ZkRootAssuranceAttestation, ZkRootAssuranceAttestationReason as Reason, HASH_BYTES,
    SIGNATURE_BYTES,
};
use crate::errors::{ZkError, ZkErrorReason};

// Compare numeric limbs independently of production's bytewise scalar check.
const ORDER: [u128; 2] = [
    0xffff_ffff_0000_0000_ffff_ffff_ffff_ffff,
    0xbce6_faad_a717_9e84_f3b9_cac2_fc63_2551,
];
const HALF_ORDER: [u128; 2] = [
    0x7fff_ffff_8000_0000_7fff_ffff_ffff_ffff,
    0xde73_7d56_d38b_cf42_79dc_e561_7e31_92a8,
];
const MIN: [u128; 2] = [0, 1];

fn scalars(signature: &[u8; SIGNATURE_BYTES]) -> ([u128; 2], [u128; 2]) {
    let ([r_high, r_low, s_high, s_low], []) = signature.as_chunks::<16>() else {
        unreachable!("the compact signature has four full limbs");
    };
    let r = [u128::from_be_bytes(*r_high), u128::from_be_bytes(*r_low)];
    let s = [u128::from_be_bytes(*s_high), u128::from_be_bytes(*s_low)];
    (r, s)
}

fn signature_contract(signature: &[u8; SIGNATURE_BYTES]) -> Result<(), ZkError> {
    let (r, s) = scalars(signature);
    if (MIN..ORDER).contains(&r) && (MIN..=HALF_ORDER).contains(&s) {
        Ok(())
    } else {
        Err(ZkError::new(ZkErrorReason::BindingMismatch))
    }
}

#[kani::proof]
#[kani::unwind(34)]
fn attestation_signature_scalar_domain() {
    let signature: [u8; SIGNATURE_BYTES] = kani::any();
    let result = require_common_credential_root_p256_signature_low_s(&signature);
    let expected = signature_contract(&signature);
    assert_eq!(
        result.as_ref().err().map(|error| error.reason()),
        expected.err().map(|error| error.reason())
    );
    let (r, s) = scalars(&signature);
    kani::cover!(result.is_ok() && r == MIN && s == HALF_ORDER);
    kani::cover!(result.is_err() && r == ORDER && s == MIN);
    kani::cover!(result.is_err() && r == MIN && s > HALF_ORDER && s < ORDER);
    kani::cover!(result.is_err() && r == MIN && s == [0, 0]);
}

#[kani::proof]
#[kani::stub(
    require_common_credential_root_p256_signature_low_s,
    signature_contract
)]
#[kani::unwind(66)]
fn attestation_admission_preserves_exact_parts() {
    let root: [u8; HASH_BYTES] = kani::any();
    let policy: [u8; HASH_BYTES] = kani::any();
    let signer = ZkAttestationPublicKey {
        x: kani::any(),
        y: kani::any(),
    };
    let signature: [u8; SIGNATURE_BYTES] = kani::any();
    let (issued, expires, epoch): (u64, u64, u32) = kani::any();
    let valid_scalars = signature_contract(&signature).is_ok();
    let valid_fields = root != [0; HASH_BYTES]
        && policy != [0; HASH_BYTES]
        && (signer.x != [0; HASH_BYTES] || signer.y != [0; HASH_BYTES]);
    let valid_interval = issued != 0 && issued < expires;
    let accepted = valid_scalars && valid_fields && valid_interval;

    let result = ZkRootAssuranceAttestation::try_from_signed_parts(
        root, policy, issued, expires, epoch, signer, signature,
    );
    assert_eq!(result.is_ok(), accepted);
    match result {
        Ok(record) => {
            // This harness checks admission and the original fields.
            let record = ManuallyDrop::new(record);
            assert_eq!(record.root_commitment(), &root);
            assert_eq!(record.assurance_policy_id(), &policy);
            assert_eq!(record.issued_unix(), issued);
            assert_eq!(record.expires_unix(), expires);
            assert_eq!(record.epoch(), epoch);
            assert_eq!(record.signer(), signer);
            assert_eq!(record.signature(), &signature);
        }
        Err(error) => assert_eq!(error.reason(), Reason::InvalidField),
    }
    kani::cover!(accepted && epoch == 0);
    kani::cover!(accepted && epoch == u32::MAX && expires == u64::MAX);
    kani::cover!(valid_fields && valid_interval && !valid_scalars);
    kani::cover!(valid_fields && valid_scalars && issued == expires);
    kani::cover!(valid_scalars && valid_interval && policy == [0; HASH_BYTES]);
}
