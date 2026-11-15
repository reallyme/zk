// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::sync::atomic::{AtomicUsize, Ordering};

use reallyme_zk_api::{
    common_root::{
        ZkCommonCredentialRootPersonaMode as Mode, ZkCommonCredentialRootProofSlot as Slot,
        ZkCommonCredentialRootVerifier,
    },
    proofs::ZkProofSuite,
};

use super::{
    common_credential_root_artifact_identity, common_credential_root_binding,
    common_credential_root_policy, common_credential_root_raw_public_inputs,
    BarretenbergBundleProvider, StaticArtifactResolver, ZkCommonCredentialRootProof,
    ZkCommonCredentialRootRawPublicInputs, ZkCommonCredentialRootVerifyRequest,
    ZkCredentialHashAlgorithm as Lane, ZkError, ZkErrorReason, ZkProofBytes,
};
use crate::{
    BbCommonCredentialRootRawVerifyRequest, BbStageProveRequest, BbStageProveResponse,
    BbStageVerifyRequest, LinkedBarretenbergBackend,
};

#[test]
fn every_slot_forwards_original_proof_and_inputs_and_requires_success() -> Result<(), ZkError> {
    for &mode in Mode::ALL {
        for &lane in Lane::ALL {
            let proofs = fixture_proofs(mode, lane, None)?;
            let mut policy = common_credential_root_policy();
            policy.persona_mode = mode;
            let request = ZkCommonCredentialRootVerifyRequest::try_new(
                mode,
                lane,
                ZkProofSuite::PRODUCTION,
                common_credential_root_binding(),
                &proofs,
                policy,
            )?;
            for reject in core::iter::once(None).chain(Slot::ALL.iter().copied().map(Some)) {
                let provider = BarretenbergBundleProvider::new(
                    ObservingBackend {
                        proofs: &proofs,
                        reject,
                        calls: AtomicUsize::new(0),
                    },
                    StaticArtifactResolver::matching(),
                );
                let result = provider.verify_common_credential_root_evidence(&request);
                let calls = provider.backend().calls.load(Ordering::Relaxed);
                if let Some(rejected) = reject {
                    assert_eq!(result, Err(ZkError::new(ZkErrorReason::InvalidProof)));
                    assert_eq!(calls, usize::from(rejected.index()) + 1);
                } else {
                    result?;
                    assert_eq!(calls, 9);
                }
            }
        }
    }
    Ok(())
}

#[test]
fn any_wrong_proof_length_rejects_the_bundle_before_resolving_or_verifying() -> Result<(), ZkError>
{
    for &mode in Mode::ALL {
        for &lane in Lane::ALL {
            for &slot in Slot::ALL {
                let proofs = fixture_proofs(mode, lane, Some(slot))?;
                let mut policy = common_credential_root_policy();
                policy.persona_mode = mode;
                let request = ZkCommonCredentialRootVerifyRequest::try_new(
                    mode,
                    lane,
                    ZkProofSuite::PRODUCTION,
                    common_credential_root_binding(),
                    &proofs,
                    policy,
                )?;
                // Reaching the resolver with an earlier slot would instead
                // surface its deliberate incompatible artifact identity.
                let provider = BarretenbergBundleProvider::new(
                    ObservingBackend {
                        proofs: &proofs,
                        reject: None,
                        calls: AtomicUsize::new(0),
                    },
                    StaticArtifactResolver::wrong_common_credential_root_artifact_identity(),
                );
                assert_eq!(
                    provider.verify_common_credential_root_evidence(&request),
                    Err(ZkError::new(ZkErrorReason::InvalidProofEncoding))
                );
                assert_eq!(provider.backend().calls.load(Ordering::Relaxed), 0);
            }
        }
    }
    Ok(())
}

fn fixture_proofs(
    mode: Mode,
    lane: Lane,
    wrong_length_at: Option<Slot>,
) -> Result<Vec<ZkCommonCredentialRootProof>, ZkError> {
    let mut proofs = Vec::with_capacity(Slot::ALL.len());
    for &slot in Slot::ALL {
        let reference = mode.source_ref(lane, slot);
        let mut raw = common_credential_root_raw_public_inputs(slot);
        if mode == Mode::PublicPersona {
            let prefix_fields = match slot {
                Slot::SelectedClaim0 | Slot::SelectedClaim1 | Slot::Session => 64,
                _ => 0,
            };
            let mut expanded = vec![0; prefix_fields * 32];
            expanded.append(&mut raw);
            raw = expanded;
        }
        // Distinct slot markers expose accidental re-use of the input stream
        // for another proof of the same circuit.
        raw[31] = slot.index() + 1;
        let mut proof_len = crate::proof_lengths::expected_production_proof_len(reference)?;
        if wrong_length_at == Some(slot) {
            proof_len = proof_len
                .checked_add(1)
                .ok_or(ZkError::new(ZkErrorReason::LengthOverflow))?;
        }
        proofs.push(ZkCommonCredentialRootProof::try_from_parts(
            mode,
            slot,
            ZkProofSuite::PRODUCTION,
            common_credential_root_artifact_identity(reference),
            ZkProofBytes::try_from_bytes(vec![slot.index() + 1; proof_len])?,
            ZkCommonCredentialRootRawPublicInputs::try_from_bytes(reference, raw)?,
        )?);
    }
    Ok(proofs)
}

struct ObservingBackend<'a> {
    proofs: &'a [ZkCommonCredentialRootProof],
    reject: Option<Slot>,
    calls: AtomicUsize,
}

impl LinkedBarretenbergBackend for ObservingBackend<'_> {
    fn supports_proof_suite(&self, suite: ZkProofSuite) -> bool {
        suite == ZkProofSuite::PRODUCTION
    }

    fn prove_stage(&self, _: BbStageProveRequest<'_>) -> Result<BbStageProveResponse, ZkError> {
        Err(ZkError::new(ZkErrorReason::BackendUnavailable))
    }

    fn verify_stage(&self, _: BbStageVerifyRequest<'_>) -> Result<(), ZkError> {
        Err(ZkError::new(ZkErrorReason::BackendUnavailable))
    }

    fn verify_common_credential_root_raw(
        &self,
        request: BbCommonCredentialRootRawVerifyRequest<'_>,
    ) -> Result<(), ZkError> {
        let call = self.calls.fetch_add(1, Ordering::Relaxed);
        let expected = &self.proofs[call];
        assert_eq!(request.circuit_ref, expected.public_inputs().circuit_ref());
        assert_eq!(request.proof_suite, expected.proof_suite());
        assert_eq!(request.artifact_identity, expected.artifact_identity());
        assert_eq!(
            request.artifacts.verification_key().as_bytes(),
            &[0x80, expected.slot().index()]
        );
        assert!(core::ptr::eq(
            request.public_inputs,
            expected.public_inputs()
        ));
        assert!(core::ptr::eq(
            request.public_inputs.as_bytes(),
            expected.public_inputs().as_bytes()
        ));
        assert!(core::ptr::eq(request.proof_bytes, expected.proof_bytes()));
        if self.reject == Some(expected.slot()) {
            return Err(ZkError::new(ZkErrorReason::InvalidProof));
        }
        Ok(())
    }
}
