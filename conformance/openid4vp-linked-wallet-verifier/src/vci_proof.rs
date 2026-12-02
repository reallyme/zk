// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Synthetic issuance proofs encoded by the shared OpenID/OAuth library.

use reallyme_openid_oauth::{jwt::sign_compact_jwt, JwtSigner, OauthError, Reason};
use serde_json::{json, Value};

use crate::error::HarnessError;

pub(crate) enum ProofAlgorithm {
    Es256,
    EdDsa,
}

impl ProofAlgorithm {
    const fn name(&self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::EdDsa => "EdDSA",
        }
    }
}

struct FixtureSigner<F> {
    algorithm: ProofAlgorithm,
    sign: F,
}

impl<F> JwtSigner for FixtureSigner<F>
where
    F: Fn(&[u8]) -> Result<Vec<u8>, HarnessError>,
{
    fn algorithm(&self) -> &str {
        self.algorithm.name()
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, OauthError> {
        (self.sign)(signing_input).map_err(|_| OauthError::new(Reason::SigningFailed))
    }
}

pub(crate) fn signed_vci_proof(
    algorithm: ProofAlgorithm,
    public_jwk: Value,
    claims: Value,
    sign: impl Fn(&[u8]) -> Result<Vec<u8>, HarnessError>,
) -> Result<String, HarnessError> {
    // These are synthetic standard-protocol fixture values, not a ZK DTO.
    // The shared library owns JSON serialization, length limits, private
    // signing-input cleanup, and compact JWT framing for both algorithms.
    let signer = FixtureSigner { algorithm, sign };
    let header = json!({
        "alg": signer.algorithm(),
        "typ": "openid4vci-proof+jwt",
        "jwk": public_jwk,
    });
    let compact =
        sign_compact_jwt(&header, &claims, &signer).map_err(|_| HarnessError::VciProofEncoding)?;
    Ok(compact.as_str().to_owned())
}

#[cfg(test)]
#[path = "vci_proof/tests.rs"]
mod tests;
