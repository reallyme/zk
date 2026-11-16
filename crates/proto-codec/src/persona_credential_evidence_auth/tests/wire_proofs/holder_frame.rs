// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::super::{error, ZkPersonaCredentialEvidenceAuthError, AUTH_WIRE_LIMIT, DIGEST_BYTES};
use super::{decode_persona_credential_evidence_presentation_auth, Mode, Reason, AUTH_WIRE_BYTES};

#[kani::proof]
#[kani::unwind(5)]
#[kani::stub(super::super::rejected_holder_encoding, model_rejection_diagnostics)]
#[kani::stub(super::super::validate_nonzero, model_nonzero_digest)]
#[kani::stub(<super::Auth as core::ops::Drop>::drop, super::drop_holder_after_observation)]
fn holder_decoder_accepts_exactly_the_canonical_frame_and_preserves_fields() {
    let original: [u8; AUTH_WIRE_BYTES] = kani::any();
    let mode = original[1];
    let framing_matches = original[0] == 0x08
        && matches!(mode, 1 | 2)
        && original[2..4] == [0x12, 32]
        && original[36..38] == [0x1a, 32]
        && original[70..72] == [0x22, 32];
    let all_nonzero = !digest_is_zero(&original[4..36])
        && !digest_is_zero(&original[38..70])
        && !digest_is_zero(&original[72..104]);
    let accepted = framing_matches && all_nonzero;

    let result = decode_persona_credential_evidence_presentation_auth(&original);
    assert_eq!(result.is_ok(), accepted);
    match result {
        Ok(auth) => {
            assert_eq!(
                auth.mode,
                if mode == 1 {
                    Mode::PublicPersonaV1
                } else {
                    Mode::PrivatePersonaOneTimeV1
                }
            );
            let offset = usize::from(kani::any::<u8>());
            kani::assume(offset < DIGEST_BYTES);
            assert_eq!(auth.evidence_proof_set_sha256[offset], original[4 + offset]);
            assert_eq!(auth.current_state_sha256[offset], original[38 + offset]);
            assert_eq!(auth.verifier_request_sha256[offset], original[72 + offset]);
        }
        Err(rejection) if framing_matches => assert_eq!(rejection.reason(), Reason::InvalidField),
        Err(_) => {}
    }
    kani::cover!(accepted && mode == 1);
    kani::cover!(accepted && mode == 2);
    kani::cover!(framing_matches && !all_nonzero);
    kani::cover!(!framing_matches && all_nonzero);
}

#[kani::proof]
#[kani::unwind(34)]
fn holder_nonzero_digest_model_matches_validation_for_every_digest() {
    let digest: [u8; DIGEST_BYTES] = kani::any();
    let actual = super::super::validate_nonzero(&digest)
        .err()
        .map(|err| err.reason());
    let modeled = model_nonzero_digest(&digest).err().map(|err| err.reason());
    assert_eq!(actual, modeled);
    kani::cover!(actual.is_none());
    kani::cover!(actual == Some(Reason::InvalidField));
}

pub(super) fn model_nonzero_digest(
    digest: &[u8; DIGEST_BYTES],
) -> Result<(), ZkPersonaCredentialEvidenceAuthError> {
    if digest_is_zero(digest) {
        return Err(error(Reason::InvalidField));
    }
    Ok(())
}

fn digest_is_zero(digest: &[u8]) -> bool {
    const LIMB_BYTES: usize = core::mem::size_of::<u128>();
    let (high, low) = digest.split_at(LIMB_BYTES);
    let high = u128::from_be_bytes(high.try_into().expect("one digest limb"));
    let low = u128::from_be_bytes(low.try_into().expect("one digest limb"));
    (high | low) == 0
}

#[kani::proof]
#[kani::unwind(3)]
#[kani::stub(super::super::rejected_holder_encoding, model_rejection_diagnostics)]
fn holder_decoder_rejects_every_other_bounded_frame_length() {
    let storage: [u8; AUTH_WIRE_LIMIT + 1] = kani::any();
    let length = usize::from(kani::any::<u8>());
    kani::assume(length <= storage.len() && length != AUTH_WIRE_BYTES);
    assert!(decode_persona_credential_evidence_presentation_auth(&storage[..length]).is_err());
    kani::cover!(length == 0);
    kani::cover!(length == AUTH_WIRE_BYTES - 1);
    kani::cover!(length == AUTH_WIRE_BYTES + 1);
    kani::cover!(length == AUTH_WIRE_LIMIT + 1);
}

// The diagnostic function returns an error value in every case. Vary its
// classification so the acceptance proof makes no assumption about it.
#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
pub(super) fn model_rejection_diagnostics(_: &[u8]) -> ZkPersonaCredentialEvidenceAuthError {
    error(if kani::any() {
        Reason::InvalidEncoding
    } else {
        Reason::InvalidField
    })
}
