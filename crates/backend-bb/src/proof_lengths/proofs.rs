// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::common_root::{
    ZkCommonCredentialRootPersonaMode as Mode, ZkCommonCredentialRootProofSlot as Slot,
};

use super::{validate_expected_proof_len, ZkCredentialHashAlgorithm as Lane, ZkErrorReason};

#[kani::proof]
fn pinned_common_root_proof_lengths_apply_to_every_slot_and_lane() {
    let lane = if kani::any() {
        Lane::Sha256
    } else {
        Lane::Poseidon2
    };
    let mode = if kani::any() {
        Mode::PrivatePersona
    } else {
        Mode::PublicPersona
    };
    let index: usize = kani::any();
    kani::assume(index < Slot::ALL.len());
    let slot = Slot::ALL[index];
    let length: usize = kani::any();
    let required = match (slot, lane) {
        (Slot::Session, Lane::Poseidon2) => 8_768,
        (Slot::Session | Slot::RootAttestation, _) => 9_152,
        _ => 9_536,
    };
    let result = validate_expected_proof_len(mode.source_ref(lane, slot), length);
    assert_eq!(
        result.err().map(|error| error.reason()),
        (length != required).then_some(ZkErrorReason::InvalidProofEncoding)
    );
    kani::cover!(length == required && mode == Mode::PublicPersona && lane == Lane::Sha256);
    kani::cover!(length == required && mode == Mode::PrivatePersona && lane == Lane::Poseidon2);
    kani::cover!(required.checked_add(1) == Some(length) && result.is_err());
}
