// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::ExtensionSet;
use reallyme_zk_proto::generated::proto::reallyme::zk::v1::{
    ZkPersonaCredentialEvidencePresentationAuthV1 as HolderWire,
    ZkPersonaCredentialEvidenceVerifierRequestV1 as RequestWire,
};

use super::{Auth, Mode, Request, RESPONSE_MODES};

#[kani::proof]
#[kani::unwind(35)]
#[kani::stub(zeroize::optimization_barrier, super::model_zeroize_barrier)]
fn admitted_holder_projection_can_reconstruct_the_complete_wire_owner() {
    let mode_id: i32 = kani::any();
    let bytes: [[u8; 32]; 3] = kani::any();
    let mut wire = HolderWire::default();
    wire.mode_id = mode_id.into();
    wire.evidence_proof_set_sha256 = bytes[0].to_vec();
    wire.current_state_sha256 = bytes[1].to_vec();
    wire.verifier_request_sha256 = bytes[2].to_vec();
    let projected = Auth::from_wire(&wire);
    match mode_id {
        1 | 2 => {
            let projected = projected.expect("known mode and exact digest widths");
            assert_eq!(
                projected.mode,
                if mode_id == 1 {
                    Mode::PublicPersonaV1
                } else {
                    Mode::PrivatePersonaOneTimeV1
                }
            );
            let rebuilt = projected.to_wire();
            assert_eq!(rebuilt.mode_id, wire.mode_id);
            assert!(rebuilt.unknown_fields().is_empty());
            assert_equal_digest_owners(
                [
                    &wire.evidence_proof_set_sha256,
                    &wire.current_state_sha256,
                    &wire.verifier_request_sha256,
                ],
                [
                    &rebuilt.evidence_proof_set_sha256,
                    &rebuilt.current_state_sha256,
                    &rebuilt.verifier_request_sha256,
                ],
            );
        }
        _ => {
            assert!(projected.is_err());
        }
    }
    kani::cover!(mode_id == 1);
    kani::cover!(mode_id == 2);
    kani::cover!(mode_id == i32::MAX);
}

#[kani::proof]
#[kani::unwind(35)]
#[kani::stub(zeroize::optimization_barrier, super::model_zeroize_barrier)]
fn admitted_request_projection_can_reconstruct_the_complete_wire_owner() {
    let (protocol, mode): (i32, i32) = kani::any();
    let bytes: [[u8; 32]; 6] = kani::any();
    let (issued, expires): (u64, u64) = kani::any();
    let mut wire = RequestWire::default();
    wire.protocol = protocol.into();
    wire.response_mode = mode.into();
    wire.nonce = bytes[0].to_vec();
    wire.audience_sha256 = bytes[1].to_vec();
    wire.transaction_data_sha256 = bytes[2].to_vec();
    wire.requested_claims_sha256 = bytes[3].to_vec();
    wire.verifier_policy_sha256 = bytes[4].to_vec();
    wire.transport_context_sha256 = bytes[5].to_vec();
    wire.issued_at_unix = issued;
    wire.expires_at_unix = expires;
    let projected = Request::from_wire(&wire);
    if (1..=2).contains(&protocol) && (1..=7).contains(&mode) {
        let projected = projected.expect("known enums and exact digest widths");
        let mode_index = usize::try_from(mode - 1).expect("known response mode");
        assert_eq!(projected.response_mode, RESPONSE_MODES[mode_index]);
        let rebuilt = projected.to_wire();
        assert_eq!(rebuilt.protocol, wire.protocol);
        assert_eq!(rebuilt.response_mode, wire.response_mode);
        assert_eq!(
            (rebuilt.issued_at_unix, rebuilt.expires_at_unix),
            (issued, expires)
        );
        assert!(rebuilt.unknown_fields().is_empty());
        assert_equal_digest_owners(request_digests(&wire), request_digests(&rebuilt));
    } else {
        assert!(projected.is_err());
    }
    kani::cover!(protocol == 1 && mode == 1 && issued == 0);
    kani::cover!(protocol == 2 && mode == 7 && expires == u64::MAX);
    kani::cover!(protocol == i32::MIN);
}

fn request_digests(wire: &RequestWire) -> [&[u8]; 6] {
    [
        &wire.nonce,
        &wire.audience_sha256,
        &wire.transaction_data_sha256,
        &wire.requested_claims_sha256,
        &wire.verifier_policy_sha256,
        &wire.transport_context_sha256,
    ]
}

fn assert_equal_digest_owners<const N: usize>(original: [&[u8]; N], rebuilt: [&[u8]; N]) {
    let (field, byte): (u8, u8) = kani::any();
    let (field, byte) = (usize::from(field), usize::from(byte));
    kani::assume(field < N && byte < 32);
    assert_eq!(rebuilt[field].len(), original[field].len());
    assert_eq!(rebuilt[field][byte], original[field][byte]);
}
