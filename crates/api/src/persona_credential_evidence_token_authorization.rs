// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Persona authorization transcript for a private one-time prepared token.

use crypto_sha2_256::digest as sha2_256_digest;
use zeroize::Zeroizing;

use crate::persona_evidence::{
    ZkPersonaCredentialEvidenceHolderPublicKey, ZkPersonaCredentialEvidenceValidityWindow,
};

const DOMAIN: &[u8; 7] = b"PKAUTH1";
const COMPRESSED_KEY_BYTES: usize = 33;
const TOKEN_NONCE_BYTES: usize = 32;
const TIME_BYTES: usize = 8;
const KEY_START: usize = DOMAIN.len();
const NONCE_START: usize = KEY_START + COMPRESSED_KEY_BYTES;
const WINDOW_START: usize = NONCE_START + TOKEN_NONCE_BYTES;
const WINDOW_END: usize = WINDOW_START + TIME_BYTES;
const PREIMAGE_BYTES: usize = WINDOW_END + TIME_BYTES;

/// Digest signed by a hidden persona to authorize exactly one holder key,
/// token nonce, and prepared interval. The private claim circuit checks this
/// same PKAUTH1 transcript before accepting the one-time holder key.
#[must_use]
pub fn persona_credential_evidence_private_token_authorization_digest(
    holder_key: ZkPersonaCredentialEvidenceHolderPublicKey,
    token_nonce: [u8; TOKEN_NONCE_BYTES],
    proof_window: ZkPersonaCredentialEvidenceValidityWindow,
) -> [u8; 32] {
    let nonce = Zeroizing::new(token_nonce);
    let preimage = authorization_preimage(&holder_key, &nonce, proof_window);
    sha2_256_digest(preimage.as_slice()).into_bytes()
}

fn authorization_preimage(
    holder_key: &ZkPersonaCredentialEvidenceHolderPublicKey,
    token_nonce: &[u8; TOKEN_NONCE_BYTES],
    proof_window: ZkPersonaCredentialEvidenceValidityWindow,
) -> Zeroizing<[u8; PREIMAGE_BYTES]> {
    let mut preimage = Zeroizing::new([0_u8; PREIMAGE_BYTES]);
    preimage[..KEY_START].copy_from_slice(DOMAIN);
    preimage[KEY_START] = if holder_key.y[31] & 1 == 1 {
        0x03
    } else {
        0x02
    };
    preimage[KEY_START + 1..NONCE_START].copy_from_slice(&holder_key.x);
    preimage[NONCE_START..WINDOW_START].copy_from_slice(token_nonce);
    preimage[WINDOW_START..WINDOW_END]
        .copy_from_slice(&proof_window.valid_from_unix().to_be_bytes());
    preimage[WINDOW_END..].copy_from_slice(&proof_window.valid_until_unix().to_be_bytes());
    preimage
}

#[cfg(kani)]
#[path = "persona_credential_evidence_token_authorization/tests/proofs.rs"]
mod proofs;

#[cfg(test)]
#[path = "persona_credential_evidence_token_authorization/tests.rs"]
mod tests;
