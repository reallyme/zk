// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_openid_oauth::{jwt::decode_compact_jwt, CompactJwt};

use super::{signed_vci_proof, ProofAlgorithm};
use crate::error::HarnessError;
use serde_json::{json, Value};

#[test]
fn shared_encoder_preserves_fixture_header_claims_and_signature() -> Result<(), HarnessError> {
    for algorithm in [ProofAlgorithm::Es256, ProofAlgorithm::EdDsa] {
        let name = algorithm.name();
        let jwk = json!({"kty": "fixture-public-key"});
        let claims = json!({"aud": "https://issuer.example", "nonce": "fixture-nonce"});
        let encoded = signed_vci_proof(algorithm, jwk.clone(), claims.clone(), |_| {
            Ok(vec![7_u8; 64])
        })?;
        let compact = CompactJwt::new(encoded).map_err(|_| HarnessError::VciProofEncoding)?;
        let (header, payload, signature): (Value, Value, Vec<u8>) =
            decode_compact_jwt(&compact).map_err(|_| HarnessError::VciProofEncoding)?;
        assert_eq!(header.get("alg"), Some(&json!(name)));
        assert_eq!(header.get("typ"), Some(&json!("openid4vci-proof+jwt")));
        assert_eq!(header.get("jwk"), Some(&jwk));
        assert_eq!(payload, claims);
        assert_eq!(signature, [7_u8; 64]);
    }
    Ok(())
}

#[test]
fn failed_signing_returns_a_fixed_typed_failure() {
    let result = signed_vci_proof(ProofAlgorithm::Es256, json!({}), json!({}), |_| {
        Err(HarnessError::InvalidLength)
    });
    assert!(matches!(result, Err(HarnessError::VciProofEncoding)));
}
