// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use reallyme_zk_api::artifacts::ZkArtifactSetIdentity;

use super::{
    Digest32, ReleaseCommonCredentialRootArtifactPin, ReleasePersonaCredentialEvidenceArtifactPin,
    ZkCircuitFamily, ZkCircuitRef, ZkError, ZkErrorReason,
};

const SOURCE_LOCK: Digest32 = Digest32::from_bytes([0xa1; 32]);
const SOURCE_CLOSURE: Digest32 = Digest32::from_bytes([0xb2; 32]);
const PROGRAM: Digest32 = Digest32::from_bytes([0xc3; 32]);
const KEY: Digest32 = Digest32::from_bytes([0xd4; 32]);
const MATCHING_IDENTITY: ZkArtifactSetIdentity = ZkArtifactSetIdentity::from_bytes([0xe5; 32]);
const DIFFERENT_IDENTITY: ZkArtifactSetIdentity = ZkArtifactSetIdentity::from_bytes([0xf6; 32]);
static EXPECTED_SOURCE_INDEX: AtomicUsize = AtomicUsize::new(usize::MAX);

#[kani::proof]
#[kani::unwind(36)]
#[kani::stub(super::exact_source_artifact_identity, model_identity)]
fn exact_release_pins_require_the_current_revision_and_matching_identity() {
    let index = usize::from(kani::any::<u8>());
    kani::assume(index < ZkCircuitRef::ALL.len());
    let registered = ZkCircuitRef::ALL[index];
    let common_root = registered.family == ZkCircuitFamily::CommonCredentialRootV1;
    kani::assume(common_root || registered.family == ZkCircuitFamily::PersonaCredentialEvidenceV1);
    EXPECTED_SOURCE_INDEX.store(index, Relaxed);

    let revision: u32 = kani::any();
    let circuit = ZkCircuitRef {
        revision,
        ..registered
    };
    let identity_matches: bool = kani::any();
    let supplied = if identity_matches {
        MATCHING_IDENTITY
    } else {
        DIFFERENT_IDENTITY
    };
    let outcome = if common_root {
        ReleaseCommonCredentialRootArtifactPin::try_new(
            circuit,
            SOURCE_LOCK,
            SOURCE_CLOSURE,
            PROGRAM,
            KEY,
            supplied,
        )
        .map(|pin| {
            (
                pin.circuit_ref(),
                pin.source_lock_sha256(),
                pin.source_closure_sha256(),
                pin.bytecode_sha256(),
                pin.verification_key_sha256(),
                pin.artifact_identity_sha256(),
            )
        })
    } else {
        ReleasePersonaCredentialEvidenceArtifactPin::try_new(
            circuit,
            SOURCE_LOCK,
            SOURCE_CLOSURE,
            PROGRAM,
            KEY,
            supplied,
        )
        .map(|pin| {
            (
                pin.circuit_ref(),
                pin.source_lock_sha256(),
                pin.source_closure_sha256(),
                pin.bytecode_sha256(),
                pin.verification_key_sha256(),
                pin.artifact_identity_sha256(),
            )
        })
    };
    let current = revision == ZkCircuitRef::CURRENT_REVISION;
    assert_eq!(outcome.is_ok(), current && identity_matches);
    match outcome {
        Ok((reference, lock, closure, program, key, identity)) => {
            assert_eq!(reference, circuit);
            assert_eq!(lock, SOURCE_LOCK);
            assert_eq!(closure, SOURCE_CLOSURE);
            assert_eq!(program, PROGRAM);
            assert_eq!(key, KEY);
            assert_eq!(identity, MATCHING_IDENTITY);
        }
        Err(error) => {
            assert_eq!(error.reason(), ZkErrorReason::ArtifactMismatch);
        }
    }
    kani::cover!(common_root && current && identity_matches);
    kani::cover!(!common_root && current && !identity_matches);
    kani::cover!(common_root && revision == 0 && identity_matches);
    kani::cover!(!common_root && revision == u32::MAX && identity_matches);
}

// The artifact crate proves the preimage and separately tests its SHA-256 output.
// Check the release caller's ordering and original digest roles at that boundary.
#[allow(dead_code, reason = "Resolved by the Kani stub attribute")]
fn model_identity(
    circuit: ZkCircuitRef,
    closure: Digest32,
    program: Digest32,
    key: Digest32,
) -> Result<ZkArtifactSetIdentity, ZkError> {
    assert_eq!(
        circuit,
        ZkCircuitRef::ALL[EXPECTED_SOURCE_INDEX.load(Relaxed)]
    );
    assert_eq!(closure, SOURCE_CLOSURE);
    assert_eq!(program, PROGRAM);
    assert_eq!(key, KEY);
    Ok(MATCHING_IDENTITY)
}
