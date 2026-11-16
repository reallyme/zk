// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::sync::atomic::{AtomicBool, Ordering};

use buffa::{EnumValue, MessageField};
use reallyme_zk_api::{
    artifacts::{ZkArtifactIdentity, ZkArtifactManifestDigest, ZkArtifactSetIdentity},
    circuits::{ZkCircuitFamily, ZkCircuitRef},
    common_root::{
        verify_common_credential_root_with, ZkCommonCredentialRootJoinPolicy as Policy,
        ZkCommonCredentialRootProof as Proof, ZkCommonCredentialRootRawPublicInputs,
        ZkCommonCredentialRootVerifier, ZkCommonCredentialRootVerifyRequest,
        COMMON_CREDENTIAL_ROOT_V1_PROOF_COUNT,
    },
    errors::{ZkError, ZkErrorReason},
    issuer_status::ZkIssuerStatusPurpose,
    proofs::{ZkProofBytes, ZkProofSuite, ZkSessionBinding},
};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;
use reallyme_zk_proto_codec::{
    common_credential_root::{
        common_credential_root_presentation_to_proto, ZkCommonCredentialRootPresentation,
        ZkCommonCredentialRootRawProofPackage,
    },
    exchange::validate_operation_exchange,
    operation::{
        decode_operation_request, encode_sensitive_operation_request, ZkProviderOperation,
        ZkSensitiveProviderRequest,
    },
    result::{
        decode_operation_response, encode_common_credential_root_verification_response,
        encode_operation_failure_response, ZkCommonCredentialRootVerificationReport,
        ZkProviderOperationOutcome, ZkProviderOperationResult,
    },
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{
    algorithm, remove_commitment, ClaimAcirError, DigestBytes, HashLane, Mode, Presentation,
    PublicWitness, Reason, Slot, BASE_EXPIRY, DIGEST_BYTES,
};

#[path = "verification_exchange/active_set_snapshots.rs"]
mod active_set_snapshots;
#[path = "verification_exchange/expiry_substitutions.rs"]
pub(super) mod expiry_substitutions;

type Streams<'a> = [&'a PublicWitness; COMMON_CREDENTIAL_ROOT_V1_PROOF_COUNT];
const EXPECTED_PROOF_COUNT: u8 = 9;

pub(super) fn check(
    lane: HashLane,
    original: &Presentation,
    salt_only: &Presentation,
    fresh: &Presentation,
    policy: Policy<'_>,
    fresh_policy: Policy<'_>,
) -> Result<(), ClaimAcirError> {
    let original_streams = original.slots();
    let fresh = fresh.slots();
    let run = |streams, policy| exchange(lane, streams, policy).map_err(reference_error);
    let baseline = run(original_streams, policy)?;
    let expected = ZkCommonCredentialRootVerificationReport {
        persona_mode: policy.persona_mode,
        verified_proof_count: EXPECTED_PROOF_COUNT,
        proof_suite: ZkProofSuite::PRODUCTION,
    };
    assert_eq!(baseline.outcome, Ok(expected));
    for alternate in [run(salt_only.slots(), policy)?, run(fresh, fresh_policy)?] {
        assert_eq!(alternate.outcome, Ok(expected));
        assert_eq!(alternate.diagnostics, baseline.diagnostics);
        assert_eq!(
            validate_operation_exchange(&alternate.request, &baseline.response)
                .err()
                .map(|error| error.reason()),
            Some(ZkErrorReason::BackendFailure)
        );
    }

    // Keep each imported witness and its modeled proof together. The backend
    // admits that pair under its own source circuit so the join has to reject.
    for &slot in Slot::ALL {
        let mut mixed = original_streams;
        let index = usize::from(slot.index());
        mixed[index] = fresh[index];
        let rejected = run(mixed, policy)?;
        assert_eq!(
            rejected.outcome,
            Err(ZkErrorReason::BindingMismatch),
            "{slot:?}"
        );
        assert_eq!(rejected.diagnostics, baseline.diagnostics);
    }
    for (first, second) in [
        (Slot::Lineage0, Slot::Lineage1),
        (Slot::SelectedClaim0, Slot::SelectedClaim1),
        (Slot::IssuerCredentialStatus0, Slot::IssuerCredentialStatus1),
    ] {
        for (destination, source) in [(first, second), (second, first)] {
            let mut mixed = original_streams;
            mixed[usize::from(destination.index())] = original_streams[usize::from(source.index())];
            let rejected = run(mixed, policy)?;
            assert_eq!(
                rejected.outcome,
                Err(ZkErrorReason::UntrustedIssuer),
                "{destination:?}"
            );
            assert_eq!(rejected.diagnostics, baseline.diagnostics);
        }
    }

    check_status_snapshots(lane, original, policy, &baseline, expected)?;
    let expired = run(
        original_streams,
        Policy {
            status_validation_time_unix: BASE_EXPIRY,
            ..policy
        },
    )?;
    assert_eq!(expired.outcome, Err(ZkErrorReason::PresentationExpired));
    assert_eq!(expired.diagnostics, baseline.diagnostics);
    Ok(())
}

fn check_status_snapshots(
    lane: HashLane,
    original: &Presentation,
    policy: Policy<'_>,
    baseline: &Exchange,
    expected: ZkCommonCredentialRootVerificationReport,
) -> Result<(), ClaimAcirError> {
    const STATUS_SLOTS: [Slot; 3] = [
        Slot::RootStatus,
        Slot::IssuerCredentialStatus0,
        Slot::IssuerCredentialStatus1,
    ];
    const SNAPSHOT_SELECTIONS: [[bool; 3]; 8] = [
        [false, false, false],
        [false, false, true],
        [false, true, false],
        [false, true, true],
        [true, false, false],
        [true, false, true],
        [true, true, false],
        [true, true, true],
    ];

    let mismatch = ClaimAcirError(Reason::CommonRootReferenceMismatch);
    let alternate_set = original.alternate_status.as_ref().ok_or(mismatch)?;
    let active_sets = active_set_snapshots::admit(
        &original.status,
        alternate_set,
        policy.status_validation_time_unix,
    )?;
    assert!(active_sets[0].root() == policy.status_root);
    let [first, second] = original.status_comparisons()?;
    let witnesses = [
        &alternate_set.witness,
        &first.alternate_snapshot,
        &second.alternate_snapshot,
    ];
    let original = original.slots();
    let root_fields: [&[&str]; 3] = [
        &["active_status_root"],
        &["slot", "status_root"],
        &["slot", "status_root"],
    ];
    for ((slot, witness), root_field) in STATUS_SLOTS.into_iter().zip(witnesses).zip(root_fields) {
        let mut inputs = original[usize::from(slot.index())].inputs.clone();
        let mut updated = witness.inputs.clone();
        let source_root = remove_commitment(&mut inputs, root_field).ok_or(mismatch)?;
        let alternate_root = remove_commitment(&mut updated, root_field).ok_or(mismatch)?;
        assert!(source_root != alternate_root);
        assert!(
            inputs == updated,
            "status root is the only public change in {slot:?}"
        );
    }

    // Each of the three snapshots can change independently. Even with the
    // other joins fixed, all three proofs must match the trusted selection.
    for proofs in SNAPSHOT_SELECTIONS {
        let mut streams = original;
        for ((slot, witness), updated) in STATUS_SLOTS.into_iter().zip(witnesses).zip(proofs) {
            if updated {
                streams[usize::from(slot.index())] = witness;
            }
        }
        for trusted in SNAPSHOT_SELECTIONS {
            let mut selected = policy;
            let [active_set, first_issuer, second_issuer] = trusted;
            selected.status_root = active_sets[usize::from(active_set)].root();
            for ((issuer, updated), root) in selected
                .issuer_status
                .iter_mut()
                .zip([first_issuer, second_issuer])
                .zip([first.alternate_root, second.alternate_root])
            {
                if updated {
                    issuer.root = root;
                }
            }
            let exchange = exchange(lane, streams, selected).map_err(reference_error)?;
            let outcome = if proofs == trusted {
                Ok(expected)
            } else {
                Err(ZkErrorReason::BindingMismatch)
            };
            assert_eq!(
                exchange.outcome, outcome,
                "proofs {proofs:?}, trusted {trusted:?}"
            );
            assert_eq!(exchange.diagnostics, baseline.diagnostics);
        }
    }
    Ok(())
}

struct Exchange {
    request: Zeroizing<Vec<u8>>,
    response: Zeroizing<Vec<u8>>,
    outcome: Result<ZkCommonCredentialRootVerificationReport, ZkErrorReason>,
    diagnostics: String,
}

fn exchange(lane: HashLane, streams: Streams<'_>, policy: Policy<'_>) -> Result<Exchange, ZkError> {
    let mode = policy.persona_mode;
    let lane = algorithm(lane);
    let expected = Slot::ALL
        .iter()
        .zip(streams)
        .map(|(&slot, witness)| SolvedStage::try_new(slot, mode.source_ref(lane, slot), witness))
        .collect::<Result<Vec<_>, _>>()?;
    let packages = expected
        .iter()
        .map(|stage| stage.package(mode))
        .collect::<Result<Vec<_>, _>>()?;
    let binding = ZkSessionBinding {
        nonce_hash: policy.challenge,
        audience_hash: policy.audience_hash,
        transaction_data_hash: Some(policy.transaction_data_hash),
    };
    let presentation = ZkCommonCredentialRootPresentation::try_from_raw_packages(
        mode,
        lane,
        ZkProofSuite::PRODUCTION,
        binding,
        packages,
    )?;
    let request = encode_request(&presentation, policy)?;
    let ZkProviderOperation::VerifyCommonCredentialRoot {
        presentation,
        join_policy,
        expected_proof_suite,
    } = decode_operation_request(&request)?
    else {
        return Err(ZkError::new(ZkErrorReason::MissingOperation));
    };
    let (decoded_mode, decoded_lane, suite, decoded_binding, packages) = presentation.into_parts();
    assert_eq!(
        (decoded_mode, decoded_lane, suite),
        (mode, lane, ZkProofSuite::PRODUCTION)
    );
    assert_eq!(expected_proof_suite, suite);
    assert!(decoded_binding == binding);
    let decoded_policy = join_policy.as_borrowed(decoded_mode);
    check_policy(decoded_policy, policy);
    let proofs = packages
        .into_iter()
        .map(|package| {
            let (mode, slot, suite, artifact) = (
                package.persona_mode(),
                package.slot(),
                package.proof_suite(),
                package.artifact_identity(),
            );
            let (proof, raw) = package.into_parts();
            Proof::try_from_parts(mode, slot, suite, artifact, proof, raw)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let typed_request = ZkCommonCredentialRootVerifyRequest::try_new(
        decoded_mode,
        decoded_lane,
        expected_proof_suite,
        decoded_binding,
        &proofs,
        decoded_policy,
    )?;
    let diagnostics = format!("{typed_request:?} {:?}", typed_request.proofs());
    assert!(diagnostics.contains(r#"join_policy: "<redacted>""#));
    assert_eq!(
        diagnostics.matches(r#"bytes: "<redacted>""#).count(),
        Slot::ALL.len()
    );

    let backend = SolvedStages {
        mode,
        stages: &expected,
        admitted: AtomicBool::new(false),
    };
    let result = verify_common_credential_root_with(&backend, typed_request);
    assert!(backend.admitted.load(Ordering::Relaxed));
    let (expected, response) = match result {
        Ok(verified) => (
            Ok(ZkCommonCredentialRootVerificationReport {
                persona_mode: verified.persona_mode(),
                verified_proof_count: verified.verified_proof_count(),
                proof_suite: verified.proof_suite(),
            }),
            encode_common_credential_root_verification_response(
                &request,
                verified.persona_mode(),
                verified.proof_suite(),
            )?,
        ),
        Err(error) => (
            Err(error.reason()),
            encode_operation_failure_response(&request, error)?,
        ),
    };
    validate_operation_exchange(&request, &response)?;
    let decoded = decode_operation_response(&response)?;
    let expected_digest: DigestBytes = Sha256::digest(request.as_slice()).into();
    assert_eq!(decoded.request_sha256().as_bytes(), &expected_digest);
    let outcome = match decoded.into_outcome() {
        ZkProviderOperationOutcome::Success(result) => {
            let ZkProviderOperationResult::CommonCredentialRootVerification(report) = *result
            else {
                return Err(ZkError::new(ZkErrorReason::MissingOperation));
            };
            Ok(report)
        }
        ZkProviderOperationOutcome::Failure(error) => Err(error.reason()),
    };
    assert_eq!(outcome, expected);
    Ok(Exchange {
        request,
        response,
        outcome,
        diagnostics,
    })
}

struct SolvedStage<'a> {
    slot: Slot,
    circuit: ZkCircuitRef,
    artifact: ZkArtifactIdentity,
    proof: DigestBytes,
    raw: &'a [u8],
}

impl<'a> SolvedStage<'a> {
    fn try_new(
        slot: Slot,
        circuit: ZkCircuitRef,
        witness: &'a PublicWitness,
    ) -> Result<Self, ZkError> {
        let index = ZkCircuitRef::ALL
            .iter()
            .position(|registered| *registered == circuit)
            .ok_or(ZkError::new(ZkErrorReason::UnsupportedCircuit))?;
        let marker = u8::try_from(index)
            .ok()
            .and_then(|index| index.checked_add(1))
            .ok_or(ZkError::new(ZkErrorReason::LengthOverflow))?;
        let identity = [marker; DIGEST_BYTES];
        let artifact = if circuit.family == ZkCircuitFamily::PrivatePersonaClaimV1 {
            // This shared session selects a production manifest. The other
            // common-root circuits select exact source artifact sets.
            ZkArtifactManifestDigest::from_bytes(identity).into()
        } else {
            ZkArtifactSetIdentity::from_bytes(identity).into()
        };
        Ok(Self {
            slot,
            circuit,
            // Repeated roles share the same source artifact. Each proof
            // marker depends on its original solved public-input stream.
            artifact,
            proof: Sha256::digest(witness.raw.as_slice()).into(),
            raw: &witness.raw,
        })
    }

    fn package(&self, mode: Mode) -> Result<ZkCommonCredentialRootRawProofPackage, ZkError> {
        ZkCommonCredentialRootRawProofPackage::try_from_parts(
            mode,
            self.slot,
            ZkProofSuite::PRODUCTION,
            self.artifact,
            ZkProofBytes::try_copy_from_slice(&self.proof)?,
            ZkCommonCredentialRootRawPublicInputs::try_copy_from_slice(self.circuit, self.raw)?,
        )
    }
}

// This verdict models linked verification for the exact solved inputs. The
// staged linked tests exercise the cryptographic proof and key separately.
struct SolvedStages<'a> {
    mode: Mode,
    stages: &'a [SolvedStage<'a>],
    admitted: AtomicBool,
}

impl ZkCommonCredentialRootVerifier for SolvedStages<'_> {
    fn verify_common_credential_root_evidence(
        &self,
        request: &ZkCommonCredentialRootVerifyRequest<'_>,
    ) -> Result<(), ZkError> {
        if self.stages.len() != request.proofs().len()
            || request
                .proofs()
                .iter()
                .zip(self.stages)
                .any(|(proof, stage)| {
                    proof.persona_mode() != self.mode
                        || proof.slot() != stage.slot
                        || proof.proof_suite() != ZkProofSuite::PRODUCTION
                        || proof.artifact_identity() != stage.artifact
                        || proof.proof_bytes().as_bytes() != stage.proof
                        || proof.public_inputs().circuit_ref() != stage.circuit
                        || proof.public_inputs().as_bytes() != stage.raw
                })
            || self.admitted.swap(true, Ordering::Relaxed)
        {
            return Err(ZkError::new(ZkErrorReason::InvalidProof));
        }
        Ok(())
    }
}

fn encode_request(
    presentation: &ZkCommonCredentialRootPresentation,
    policy: Policy<'_>,
) -> Result<Zeroizing<Vec<u8>>, ZkError> {
    use pb::zk_provider_operation_request::Operation;

    let presentation = common_credential_root_presentation_to_proto(presentation)?;
    let operation = pb::ZkCommonCredentialRootVerifyOperation {
        expected_proof_suite: presentation.proof_suite,
        presentation: MessageField::some(presentation),
        join_policy: MessageField::some(policy_to_proto(policy)?),
        __buffa_unknown_fields: Default::default(),
    };
    encode_sensitive_operation_request(ZkSensitiveProviderRequest::new(
        pb::ZkProviderOperationRequest {
            operation: Some(Operation::VerifyCommonCredentialRoot(Box::new(operation))),
            __buffa_unknown_fields: Default::default(),
        },
    ))
}

fn policy_to_proto(policy: Policy<'_>) -> Result<pb::ZkCommonCredentialRootJoinPolicy, ZkError> {
    let public_key = |x: DigestBytes, y: DigestBytes| {
        MessageField::some(pb::ZkP256PublicKey {
            x: x.to_vec(),
            y: y.to_vec(),
            __buffa_unknown_fields: Default::default(),
        })
    };
    let claims = policy
        .claims
        .iter()
        .map(|claim| {
            let length = u32::try_from(claim.value.len())
                .map_err(|_| ZkError::new(ZkErrorReason::LengthOverflow))?;
            Ok(pb::ZkCommonCredentialRootClaimExpectation {
                issuer: public_key(claim.issuer.x, claim.issuer.y),
                claim_name_hash: claim.claim_name_hash.to_vec(),
                claim_value: claim.value.to_vec(),
                claim_value_length: length,
                __buffa_unknown_fields: Default::default(),
            })
        })
        .collect::<Result<Vec<_>, ZkError>>()?;
    let issuer_status = policy
        .issuer_status
        .iter()
        .map(|status| pb::ZkCommonCredentialRootIssuerStatusExpectation {
            root: status.root.to_vec(),
            length: status.length,
            list_id: status.list_id.to_vec(),
            url_hash: status.url_hash.to_vec(),
            purpose: EnumValue::from(match status.purpose {
                ZkIssuerStatusPurpose::Revocation => pb::ZkIssuerStatusPurpose::Revocation,
                ZkIssuerStatusPurpose::Suspension => pb::ZkIssuerStatusPurpose::Suspension,
            }),
            __buffa_unknown_fields: Default::default(),
        })
        .collect();
    Ok(pb::ZkCommonCredentialRootJoinPolicy {
        challenge: policy.challenge.to_vec(),
        audience_hash: policy.audience_hash.to_vec(),
        transaction_data_hash: policy.transaction_data_hash.to_vec(),
        request_time_unix: policy.request_time_unix,
        status_validation_time_unix: policy.status_validation_time_unix,
        status_validation_max_age_seconds: policy.status_validation_max_age_seconds,
        attestation_signer: public_key(policy.attestation_signer.x, policy.attestation_signer.y),
        assurance_policy_id: policy.assurance_policy_id.to_vec(),
        status_root: policy.status_root.to_vec(),
        claims,
        issuer_status,
        __buffa_unknown_fields: Default::default(),
    })
}

fn check_policy(decoded: Policy<'_>, expected: Policy<'_>) {
    assert!(decoded.challenge == expected.challenge);
    assert!(decoded.audience_hash == expected.audience_hash);
    assert!(decoded.transaction_data_hash == expected.transaction_data_hash);
    assert_eq!(decoded.request_time_unix, expected.request_time_unix);
    assert_eq!(
        decoded.status_validation_time_unix,
        expected.status_validation_time_unix
    );
    assert_eq!(
        decoded.status_validation_max_age_seconds,
        expected.status_validation_max_age_seconds
    );
    assert!(decoded.attestation_signer == expected.attestation_signer);
    assert!(decoded.assurance_policy_id == expected.assurance_policy_id);
    assert!(decoded.status_root == expected.status_root);
    assert!(decoded.issuer_status == expected.issuer_status);
    assert_eq!(decoded.persona_mode, expected.persona_mode);
    for (actual, expected) in decoded.claims.iter().zip(expected.claims) {
        assert!(actual.issuer == expected.issuer);
        assert!(actual.claim_name_hash == expected.claim_name_hash);
        assert!(actual.value == expected.value);
    }
}

fn reference_error(error: ZkError) -> ClaimAcirError {
    ClaimAcirError(Reason::CommonRootReferenceRejected(error.reason()))
}
