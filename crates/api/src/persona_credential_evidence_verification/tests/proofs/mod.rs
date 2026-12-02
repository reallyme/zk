// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::sync::atomic::{AtomicBool, Ordering};

use super::{
    verify_current_status, ZkCredentialHashAlgorithm, ZkError, ZkErrorReason, ZkIssuerPublicKey,
    ZkIssuerStatusAuthority, ZkPersonaCredentialEvidenceRawPublicInputs,
    ZkPersonaCredentialEvidenceSourceStage as Stage,
};
use crate::circuits::ZkCircuitRef;
use crate::issuer_status::{ZkIssuerStatusFeed, ZkIssuerStatusListPointer, ZkIssuerStatusPurpose};

mod dispatch;

const ISSUER: ZkIssuerPublicKey = ZkIssuerPublicKey {
    x: [1; 32],
    y: [2; 32],
};

#[kani::proof]
#[kani::unwind(35)]
#[kani::stub(
    crate::persona_credential_evidence_public_inputs::stage_from_ref,
    admitted_stage
)]
#[kani::stub(
    crate::persona_credential_evidence_public_inputs::validate,
    admitted_status_fields
)]
#[kani::stub(
    ZkPersonaCredentialEvidenceRawPublicInputs::status_list_pointer,
    modeled_pointer
)]
#[kani::stub(ZkPersonaCredentialEvidenceRawPublicInputs::status_feed, modeled_feed)]
#[kani::stub(zeroize::optimization_barrier, zeroize_model::optimization_barrier)]
fn prepared_status_requires_the_signed_pointer_and_exact_authenticated_feed() {
    let lane = if kani::any() {
        ZkCredentialHashAlgorithm::Sha256
    } else {
        ZkCredentialHashAlgorithm::Poseidon2
    };
    let position: u8 = kani::any();
    kani::assume(position < 32);
    let pointer_mask: u8 = kani::any();
    kani::assume(pointer_mask < 8);
    let feed_mask: u8 = kani::any();
    kani::assume(feed_mask < 32);
    let now = kani::any();
    let authority = Authority {
        queried: AtomicBool::new(false),
        rejects: kani::any(),
        position: usize::from(position),
        feed_mask,
        now,
    };
    let validity = ZkPersonaCredentialEvidenceRawPublicInputs::try_copy_from_slice(
        Stage::SignedValidity.source_ref(lane),
        &[pointer_mask, position],
    )
    .expect("fixture projects the admitted signed list pointer");
    let state = ZkPersonaCredentialEvidenceRawPublicInputs::try_copy_from_slice(
        Stage::CurrentState.source_ref(lane),
        &[0, position],
    )
    .expect("fixture projects the admitted status proof");
    let result = verify_current_status(&authority, &ISSUER, &validity, &state, now)
        .map_err(|error| error.reason());
    let expected = if pointer_mask != 0 {
        Err(ZkErrorReason::BindingMismatch)
    } else if authority.rejects {
        Err(ZkErrorReason::BackendUnavailable)
    } else if feed_mask != 0 {
        Err(ZkErrorReason::BindingMismatch)
    } else {
        Ok(())
    };
    assert_eq!(result, expected);
    assert_eq!(authority.queried.load(Ordering::Relaxed), pointer_mask == 0);
    kani::cover!(result.is_ok() && lane == ZkCredentialHashAlgorithm::Sha256);
    kani::cover!(result.is_ok() && lane == ZkCredentialHashAlgorithm::Poseidon2);
    kani::cover!(pointer_mask == 7 && !authority.queried.load(Ordering::Relaxed));
    kani::cover!(pointer_mask == 0 && !authority.rejects && feed_mask == 31 && position == 31);
    kani::cover!(result == Err(ZkErrorReason::BackendUnavailable));
}

struct Authority {
    queried: AtomicBool,
    rejects: bool,
    position: usize,
    feed_mask: u8,
    now: u64,
}

impl ZkIssuerStatusAuthority for Authority {
    fn current_feed_for_issuer(
        &self,
        issuer: &ZkIssuerPublicKey,
        pointer: &ZkIssuerStatusListPointer,
        now: u64,
    ) -> Result<ZkIssuerStatusFeed, ZkError> {
        assert!(!self.queried.swap(true, Ordering::Relaxed));
        assert_eq!(issuer, &ISSUER);
        assert_eq!(now, self.now);
        assert!(pointer.list_id == [4; 32] && pointer.url_hash == [5; 32]);
        assert_eq!(pointer.purpose, ZkIssuerStatusPurpose::Revocation);
        if self.rejects {
            return Err(ZkError::new(ZkErrorReason::BackendUnavailable));
        }
        let mut feed = baseline_feed();
        feed.root[self.position] ^= u8::from(self.feed_mask & 1 != 0);
        feed.length += u64::from(self.feed_mask & 2 != 0);
        feed.list_id[self.position] ^= u8::from(self.feed_mask & 4 != 0);
        feed.url_hash[self.position] ^= u8::from(self.feed_mask & 8 != 0);
        if self.feed_mask & 16 != 0 {
            feed.purpose = ZkIssuerStatusPurpose::Suspension;
        }
        Ok(feed)
    }
}

fn baseline_feed() -> ZkIssuerStatusFeed {
    ZkIssuerStatusFeed {
        root: [3; 32],
        length: 100,
        list_id: [4; 32],
        url_hash: [5; 32],
        purpose: ZkIssuerStatusPurpose::Revocation,
    }
}

#[allow(dead_code, reason = "Kani resolves the model from the stub attribute")]
fn admitted_stage(reference: ZkCircuitRef) -> Result<Stage, ZkError> {
    let lane = reference.credential_hash_algorithm;
    [Stage::SignedValidity, Stage::CurrentState]
        .into_iter()
        .find(|stage| stage.source_ref(lane) == reference)
        .ok_or_else(|| ZkError::new(ZkErrorReason::UnsupportedCircuit))
}

#[allow(dead_code, reason = "Kani resolves the model from the stub attribute")]
fn admitted_status_fields(stage: Stage, bytes: &[u8]) -> Result<(), ZkError> {
    assert!(matches!(stage, Stage::SignedValidity | Stage::CurrentState));
    assert_eq!(bytes.len(), 2);
    assert!(bytes[0] < 8 && bytes[1] < 32);
    Ok(())
}

#[allow(dead_code, reason = "Kani resolves the model from the stub attribute")]
fn modeled_pointer(
    inputs: &ZkPersonaCredentialEvidenceRawPublicInputs,
) -> Result<ZkIssuerStatusListPointer, ZkError> {
    assert!(matches!(
        inputs.stage(),
        Stage::SignedValidity | Stage::CurrentState
    ));
    let mask = inputs.as_bytes()[0];
    let position = usize::from(inputs.as_bytes()[1]);
    let mut pointer = ZkIssuerStatusListPointer {
        list_id: [4; 32],
        url_hash: [5; 32],
        purpose: ZkIssuerStatusPurpose::Revocation,
    };
    pointer.list_id[position] ^= u8::from(mask & 1 != 0);
    pointer.url_hash[position] ^= u8::from(mask & 2 != 0);
    if mask & 4 != 0 {
        pointer.purpose = ZkIssuerStatusPurpose::Suspension;
    }
    Ok(pointer)
}

#[allow(dead_code, reason = "Kani resolves the model from the stub attribute")]
fn modeled_feed(
    inputs: &ZkPersonaCredentialEvidenceRawPublicInputs,
) -> Result<ZkIssuerStatusFeed, ZkError> {
    assert_eq!(inputs.stage(), Stage::CurrentState);
    assert_eq!(inputs.as_bytes()[0], 0);
    Ok(baseline_feed())
}

#[path = "../../../tests/zeroize_model.rs"]
mod zeroize_model;
