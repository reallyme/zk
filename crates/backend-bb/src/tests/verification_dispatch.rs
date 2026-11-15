// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::sync::atomic::{AtomicUsize, Ordering};

use reallyme_zk_api::{claim_bundle::ZkClaimProofBundleStageProof, proofs::ZkProof};

use super::{
    artifact_bytes, binding, bundle_with_hashes, production_manifest, trusted_issuer,
    verify_presentation_bound_claim_bundle_with, ArtifactBytes, ArtifactKind,
    BarretenbergArtifactStore, BarretenbergBundleProvider, BbCommonCredentialRootRawVerifyRequest,
    BbStageProveRequest, BbStageProveResponse, BbStageVerifyRequest, LinkedBarretenbergBackend,
    ManifestBackedArtifactResolver, ProductionArtifactManifest, VerificationOnlyStore,
    ZkClaimProofBundle, ZkClaimProofBundleKind, ZkClaimProofBundleStage, ZkCredentialHashAlgorithm,
    ZkError, ZkErrorReason, ZkPresentationBoundClaimBundleVerifyRequest, ZkProofSuite,
};

#[derive(Clone, Copy)]
enum Rejection {
    Key(ZkClaimProofBundleStage),
    Verification(ZkClaimProofBundleStage),
}

#[test]
fn claim_bundle_rejects_key_substitution_and_failed_verification_at_every_stage(
) -> Result<(), ZkError> {
    for profile in [
        ZkClaimProofBundleKind::CredentialSubjectClaimV1,
        ZkClaimProofBundleKind::PrivatePersonaClaimV1,
    ] {
        for lane in [
            ZkCredentialHashAlgorithm::Sha256,
            ZkCredentialHashAlgorithm::Poseidon2,
        ] {
            let bundle =
                bundle_with_hashes(profile, &[Some(lane); ZkClaimProofBundleStage::ALL.len()])?;
            let manifest = production_manifest(profile, lane)?;
            let issuer = [trusted_issuer()];
            let verify = |rejection, expected_result, expected_calls| -> Result<(), ZkError> {
                let backend = InspectingBackend {
                    bundle: &bundle,
                    rejection,
                    calls: AtomicUsize::new(0),
                };
                let resolver = ManifestBackedArtifactResolver::from_configured_trust_root(
                    manifest.clone(),
                    KeyStore {
                        rejection,
                        ..KeyStore::default()
                    },
                );
                let provider = BarretenbergBundleProvider::new(backend, resolver);
                let result = verify_presentation_bound_claim_bundle_with(
                    &provider,
                    ZkPresentationBoundClaimBundleVerifyRequest::try_new(
                        &bundle,
                        ZkProofSuite::PRODUCTION,
                        binding(7),
                        &issuer,
                        41,
                    )?,
                );
                assert_eq!(
                    result.map(|_| ()).map_err(|error| error.reason()),
                    expected_result
                );
                assert_eq!(
                    provider.backend().calls.load(Ordering::Relaxed),
                    expected_calls
                );
                Ok(())
            };

            verify(None, Ok(()), ZkClaimProofBundleStage::ALL.len())?;
            for (index, &stage) in ZkClaimProofBundleStage::ALL.iter().enumerate() {
                verify(
                    Some(Rejection::Key(stage)),
                    Err(ZkErrorReason::ArtifactMismatch),
                    index,
                )?;
                verify(
                    Some(Rejection::Verification(stage)),
                    Err(ZkErrorReason::InvalidProof),
                    index + 1,
                )?;
            }
        }
    }
    Ok(())
}

#[test]
fn claim_bundle_checks_every_proof_length_before_loading_artifacts() -> Result<(), ZkError> {
    for &profile in ZkClaimProofBundleKind::ALL {
        for &lane in ZkCredentialHashAlgorithm::ALL {
            let manifest = production_manifest(profile, lane)?;
            for &wrong_stage in ZkClaimProofBundleStage::ALL {
                for oversized in [false, true] {
                    let bundle = bundle_with_hashes(
                        profile,
                        &[Some(lane); ZkClaimProofBundleStage::ALL.len()],
                    )?;
                    let mut stages = bundle.into_stage_proofs();
                    let index = usize::from(wrong_stage.index());
                    let proof = stages.remove(index).into_proof();
                    let (id, circuit_ref, suite, artifact, mut bytes, inputs) =
                        proof.into_exact_parts();
                    if oversized {
                        bytes.push(0);
                    } else {
                        bytes.pop().ok_or(ZkError::new(ZkErrorReason::EmptyInput))?;
                    }
                    let proof = ZkProof::try_from_exact_parts(
                        id,
                        circuit_ref,
                        suite,
                        artifact,
                        bytes,
                        inputs,
                    )?;
                    stages.insert(
                        index,
                        ZkClaimProofBundleStageProof::try_from_parts(profile, wrong_stage, proof)?,
                    );
                    let bundle =
                        ZkClaimProofBundle::try_from_stage_proofs(profile, binding(7), stages)?;
                    let provider = BarretenbergBundleProvider::new(
                        InspectingBackend {
                            bundle: &bundle,
                            rejection: None,
                            calls: AtomicUsize::new(0),
                        },
                        ManifestBackedArtifactResolver::from_configured_trust_root(
                            manifest.clone(),
                            KeyStore::default(),
                        ),
                    );
                    let result = verify_presentation_bound_claim_bundle_with(
                        &provider,
                        ZkPresentationBoundClaimBundleVerifyRequest::try_new(
                            &bundle,
                            ZkProofSuite::PRODUCTION,
                            binding(7),
                            &[trusted_issuer()],
                            41,
                        )?,
                    );
                    assert_eq!(
                        result.err().map(|error| error.reason()),
                        Some(ZkErrorReason::InvalidProofEncoding)
                    );
                    assert_eq!(
                        provider
                            .artifact_resolver()
                            .store()
                            .key_reads
                            .load(Ordering::Relaxed),
                        0
                    );
                    assert_eq!(provider.backend().calls.load(Ordering::Relaxed), 0);
                }
            }
        }
    }
    Ok(())
}

#[derive(Default)]
struct KeyStore {
    rejection: Option<Rejection>,
    key_reads: AtomicUsize,
}

impl BarretenbergArtifactStore for KeyStore {
    fn bytecode_bytes(
        &self,
        manifest: &ProductionArtifactManifest,
    ) -> Result<ArtifactBytes, ZkError> {
        VerificationOnlyStore.bytecode_bytes(manifest)
    }

    fn verification_key_bytes(
        &self,
        manifest: &ProductionArtifactManifest,
    ) -> Result<ArtifactBytes, ZkError> {
        self.key_reads.fetch_add(1, Ordering::Relaxed);
        if matches!(self.rejection, Some(Rejection::Key(stage)) if stage == manifest.stage()) {
            // Supply a bounded key from a different stage to exercise the
            // configured pin check before the backend can see this proof.
            let other = if manifest.stage() == ZkClaimProofBundleStage::Session {
                ZkClaimProofBundleStage::Claim
            } else {
                ZkClaimProofBundleStage::Session
            };
            return ArtifactBytes::try_from_bytes(
                ArtifactKind::VerificationKey,
                artifact_bytes(manifest.bundle_kind(), other, 80)?,
            );
        }
        VerificationOnlyStore.verification_key_bytes(manifest)
    }
}

struct InspectingBackend<'a> {
    bundle: &'a ZkClaimProofBundle,
    rejection: Option<Rejection>,
    calls: AtomicUsize,
}

impl LinkedBarretenbergBackend for InspectingBackend<'_> {
    fn supports_proof_suite(&self, suite: ZkProofSuite) -> bool {
        suite == ZkProofSuite::PRODUCTION
    }

    fn prove_stage(&self, _: BbStageProveRequest<'_>) -> Result<BbStageProveResponse, ZkError> {
        Err(ZkError::new(ZkErrorReason::BackendUnavailable))
    }

    fn verify_stage(&self, request: BbStageVerifyRequest<'_>) -> Result<(), ZkError> {
        let index = self.calls.fetch_add(1, Ordering::Relaxed);
        let expected = &self.bundle.stage_proofs()[index];
        assert_eq!(request.stage, expected.stage());
        assert_eq!(request.circuit_ref, expected.proof().circuit_ref());
        assert_eq!(request.proof_suite, expected.proof().proof_suite());
        assert_eq!(request.bundle_kind, self.bundle.bundle_kind());
        assert_eq!(request.expected_binding, self.bundle.session_binding());
        assert!(core::ptr::eq(request.proof, expected.proof()));
        assert!(core::ptr::eq(
            request.proof.public_inputs(),
            expected.proof().public_inputs()
        ));
        assert_eq!(
            request.artifacts.verification_key().as_bytes(),
            artifact_bytes(request.bundle_kind, request.stage, 80)?
        );
        if matches!(self.rejection, Some(Rejection::Verification(stage)) if stage == request.stage)
        {
            return Err(ZkError::new(ZkErrorReason::InvalidProof));
        }
        Ok(())
    }

    fn verify_common_credential_root_raw(
        &self,
        _: BbCommonCredentialRootRawVerifyRequest<'_>,
    ) -> Result<(), ZkError> {
        Err(ZkError::new(ZkErrorReason::BackendUnavailable))
    }
}
