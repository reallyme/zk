// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{env, fs, path::Path};

use buffa::{EnumValue, Message, MessageField};
use reallyme_zk_api::{
    circuits::{ZkCircuitFamily, ZkCircuitRef, ZkCircuitStage, ZkCredentialHashAlgorithm},
    claim_bundle::{
        ZkClaimProofBundleKind, ZkClaimProofBundleProveRequest, ZkClaimProofBundleProver,
        ZkClaimProofBundleStage, ZkClaimProofBundleWitness, ZkStatusQualifiedClaimProofBundle,
        MAX_TRUSTED_ISSUERS,
    },
    common_root::{ZkCommonCredentialRootPersonaMode, ZkCommonCredentialRootProofSlot},
    errors::{ZkError, ZkErrorReason},
    keys::ZkIssuerPublicKey,
    proofs::{ZkProofSuite, ZkSessionBinding, ZkWitness},
};
use reallyme_zk_artifacts::Digest32;
use reallyme_zk_backend_bb::{
    BarretenbergArtifactResolver, BarretenbergBundleProvider,
    BarretenbergCommonCredentialRootArtifactResolver, NativeBarretenbergBackend,
};
use reallyme_zk_noir_witness_core::{
    generate_witness_from_artifact_json_and_toml, CompiledProgramArtifactJson,
};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;
use reallyme_zk_proto_codec::{
    exchange::validate_operation_exchange,
    result::{
        decode_operation_response, ZkProviderOperationOutcome, ZkProviderOperationResult,
        ZkStatusQualifiedClaimProofBundleVerificationReport,
    },
    status_qualified::encode_status_qualified_claim_proof_bundle,
};
use zeroize::Zeroizing;

use super::{demo_asset_root, dispatch_operation, fixture_bytes, fixture_u64, read};
use crate::{
    context::{PlatformContext, PlatformCrsMode},
    dispatch::backend_adapter::BorrowedPlatformBackend,
};

const FIXTURE_ROOT_ENV: &str = "REALLYME_ZK_STATUS_QUALIFIED_FIXTURE_ROOT";
const STATUS_QUALIFIED_PROOF_COUNT: u8 = 5;
const CLAIM_VALUE_BYTES: usize = 64;

enum NativeTestError {
    Setup(ZkError),
    ProofGeneration(ZkError),
    Envelope(ZkError),
    Dispatch(ZkError),
    Verification(ZkError),
}

impl core::fmt::Debug for NativeTestError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (stage, error) = match self {
            Self::Setup(error) => ("Setup", error),
            Self::ProofGeneration(error) => ("ProofGeneration", error),
            Self::Envelope(error) => ("Envelope", error),
            Self::Dispatch(error) => ("Dispatch", error),
            Self::Verification(error) => ("Verification", error),
        };
        formatter.debug_tuple(stage).field(error).finish()
    }
}

impl From<ZkError> for NativeTestError {
    fn from(error: ZkError) -> Self {
        Self::Setup(error)
    }
}

/// Direct and private credentials use different trusted issuers. The report
/// must preserve the public statement from the exact witnesses, and the
/// feed's issuer and purpose must survive the protobuf boundary.
#[test]
#[ignore = "requires synthetic direct/private fixtures, pinned mobile artifacts and full prover CRS"]
fn five_real_proofs_cross_status_qualified_dispatch_with_issuer_isolation(
) -> Result<(), NativeTestError> {
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let fixture_root = env::var_os(FIXTURE_ROOT_ENV)
        .map(std::path::PathBuf::from)
        .ok_or(ZkError::new(ZkErrorReason::BackendUnavailable))?;
    let assets = demo_asset_root(&repository);
    let artifact_root = assets.join("artifacts");
    let index = read(&assets.join("release-index.pb"))?;
    let context = PlatformContext::try_new_from_crs_files(
        artifact_root.to_string_lossy().as_bytes(),
        &index,
        Digest32::sha256(&index).as_bytes(),
        assets
            .join("crs/bn254_g1.prover")
            .to_string_lossy()
            .as_bytes(),
        assets.join("crs/bn254_g2").to_string_lossy().as_bytes(),
        PlatformCrsMode::FullProver,
    )?;
    for &lane in ZkCredentialHashAlgorithm::ALL {
        verify_lane(&context, &fixture_root.join(lane.source_dir()), lane)?;
    }
    Ok(())
}

fn verify_lane(
    context: &PlatformContext,
    fixture_root: &Path,
    lane: ZkCredentialHashAlgorithm,
) -> Result<(), NativeTestError> {
    let first = read_values(&fixture_root.join("direct/credential-a/claim/Prover.toml"))?;
    let second = read_values(&fixture_root.join("credential-b/claim/Prover.toml"))?;
    let issuers = [issuer(&first)?, issuer(&second)?];
    assert_ne!(issuers[0], issuers[1]);

    for (kind, credential, session, expected_issuer, other_issuer) in [
        (
            ZkClaimProofBundleKind::CredentialSubjectClaimV1,
            "direct/credential-a",
            "direct/session",
            issuers[0],
            issuers[1],
        ),
        (
            ZkClaimProofBundleKind::PrivatePersonaClaimV1,
            "credential-b",
            "session",
            issuers[1],
            issuers[0],
        ),
    ] {
        let credential_root = fixture_root.join(credential);
        let claim = read_values(&credential_root.join("claim/Prover.toml"))?;
        let status_values =
            read_values(&credential_root.join("issuer_credential_status/Prover.toml"))?;
        let status = status_values
            .get("slot")
            .and_then(toml::Value::as_table)
            .ok_or(ZkError::new(ZkErrorReason::InvalidProofEncoding))?;
        let binding = ZkSessionBinding {
            nonce_hash: fixture_bytes(&claim, "challenge")?,
            audience_hash: fixture_bytes(&claim, "audience_hash")?,
            transaction_data_hash: Some(fixture_bytes(&claim, "transaction_data_hash")?),
        };
        let bundle = prove_bundle(
            context,
            kind,
            lane,
            &credential_root,
            &fixture_root.join(session),
            binding,
        )
        .map_err(NativeTestError::ProofGeneration)?;
        let encoded = encode_status_qualified_claim_proof_bundle(&bundle)
            .map_err(NativeTestError::Envelope)?;
        let operation = pb::ZkStatusQualifiedClaimProofBundleVerifyOperation {
            status_qualified_claim_proof_bundle: MessageField::some(
                pb::ZkStatusQualifiedClaimProofBundle::decode(&mut encoded.as_slice())
                    .map_err(|_| ZkError::new(ZkErrorReason::MalformedProtobuf))?,
            ),
            expected_binding: MessageField::some(super::session_binding(
                binding.nonce_hash,
                binding.audience_hash,
                binding.transaction_data_public_input(),
            )),
            expected_issuer: MessageField::some(key(expected_issuer)),
            trusted_issuers: issuers.iter().copied().map(key).collect(),
            verification_time_unix: fixture_u64(status, "verifier_now")?,
            expected_proof_suite: EnumValue::from(
                pb::ZkProofSuite::ZK_PROOF_SUITE_BARRETENBERG_ULTRA_HONK_KECCAK_ZK_NO_IPA,
            ),
            current_issuer_status: MessageField::some(
                pb::ZkCommonCredentialRootIssuerStatusExpectation {
                    root: fixture_bytes::<32>(status, "status_root")?.to_vec(),
                    length: fixture_u64(status, "status_length")?,
                    list_id: fixture_bytes::<32>(status, "status_list_id")?.to_vec(),
                    url_hash: fixture_bytes::<32>(status, "status_url_hash")?.to_vec(),
                    purpose: EnumValue::from(
                        pb::ZkIssuerStatusPurpose::ZK_ISSUER_STATUS_PURPOSE_REVOCATION,
                    ),
                    __buffa_unknown_fields: Default::default(),
                },
            ),
            __buffa_unknown_fields: Default::default(),
        };
        let response = dispatch(context, operation.clone()).map_err(NativeTestError::Dispatch)?;
        match response {
            ZkProviderOperationOutcome::Success(result) => match *result {
                ZkProviderOperationResult::StatusQualifiedClaimProofBundleVerification(report) => {
                    check_status_qualified_report(&report, kind, expected_issuer, &claim, status)?;
                }
                _ => {
                    return Err(NativeTestError::Verification(ZkError::new(
                        ZkErrorReason::BackendFailure,
                    )))
                }
            },
            ZkProviderOperationOutcome::Failure(error) => {
                return Err(NativeTestError::Verification(error))
            }
        }
        let mut wrong_issuer = operation.clone();
        wrong_issuer.expected_issuer = MessageField::some(key(other_issuer));
        require_failure(context, wrong_issuer, ZkErrorReason::BindingMismatch)?;

        let mut wrong_purpose = operation.clone();
        wrong_purpose
            .current_issuer_status
            .get_or_insert_default()
            .purpose =
            EnumValue::from(pb::ZkIssuerStatusPurpose::ZK_ISSUER_STATUS_PURPOSE_SUSPENSION);
        require_failure(context, wrong_purpose, ZkErrorReason::BindingMismatch)?;

        let mut expired = operation.clone();
        expired.verification_time_unix = fixture_u64(&claim, "expiry_unix")?;
        require_failure(context, expired, ZkErrorReason::PresentationExpired)?;

        assert!(matches!(
            dispatch_baseline(context, operation.clone())?,
            ZkProviderOperationOutcome::Success(result)
                if matches!(*result, ZkProviderOperationResult::ClaimProofBundleVerification(_))
        ));
        check_exact_proof_lengths_before_verification(context, &operation)?;
        for stage in ZkClaimProofBundleStage::ALL {
            let mut tampered = operation.clone();
            tamper_middle_scalar(compact_proof_mut(&mut tampered, *stage)?)?;
            if *stage == ZkClaimProofBundleStage::Session {
                check_operation_policy_before_proof_verification(context, &tampered)?;
            }
            require_failure(context, tampered, ZkErrorReason::InvalidProof)?;
        }

        let mut tampered = operation.clone();
        let proof = &mut tampered
            .status_qualified_claim_proof_bundle
            .get_or_insert_default()
            .issuer_credential_status
            .get_or_insert_default()
            .proof;
        tamper_middle_scalar(proof)?;
        require_failure(context, tampered, ZkErrorReason::InvalidProof)?;

        let mut wrong_root = operation;
        let root = &mut wrong_root
            .current_issuer_status
            .get_or_insert_default()
            .root;
        let first = root
            .first_mut()
            .ok_or(ZkError::new(ZkErrorReason::EmptyInput))?;
        *first ^= 1;
        require_failure(context, wrong_root, ZkErrorReason::BindingMismatch)?;
    }
    Ok(())
}

fn check_status_qualified_report(
    report: &ZkStatusQualifiedClaimProofBundleVerificationReport,
    kind: ZkClaimProofBundleKind,
    issuer: ZkIssuerPublicKey,
    claim: &toml::Table,
    status: &toml::Table,
) -> Result<(), ZkError> {
    let expiry = fixture_u64(claim, "expiry_unix")?;
    let credential_binding = fixture_bytes(claim, "credential_binding")?;
    let value = Zeroizing::new(fixture_bytes::<CLAIM_VALUE_BYTES>(claim, "val_pub")?);
    let length = usize::try_from(fixture_u64(claim, "val_len")?)
        .map_err(|_| ZkError::new(ZkErrorReason::InvalidProofEncoding))?;
    let prefix = value
        .get(..length)
        .ok_or(ZkError::new(ZkErrorReason::InvalidProofEncoding))?;

    assert_eq!(report.bundle_kind, kind);
    assert_eq!(report.verified_proof_count, STATUS_QUALIFIED_PROOF_COUNT);
    assert_eq!(report.proof_suite, ZkProofSuite::PRODUCTION);
    assert_eq!(
        u64::from(report.status_purpose.wire_value()),
        fixture_u64(status, "status_purpose")?
    );
    // These expectations come from the inputs solved by Noir. The report
    // cannot act as the oracle for the fields shared by the two proofs.
    assert_eq!(report.statement.issuer(), issuer);
    assert_eq!(
        report.statement.issuer().x,
        fixture_bytes(status, "issuer_x")?
    );
    assert_eq!(
        report.statement.issuer().y,
        fixture_bytes(status, "issuer_y")?
    );
    assert!(report.statement.persona().is_none());
    assert_eq!(report.statement.presentation_expiry_unix(), expiry);
    assert_eq!(expiry, fixture_u64(status, "presentation_expiry")?);
    assert_eq!(report.statement.credential_binding(), credential_binding);
    assert_eq!(
        credential_binding,
        fixture_bytes(status, "credential_binding")?
    );
    assert_eq!(
        report.statement.claim_name_hash(),
        fixture_bytes(claim, "name_hash")?
    );
    assert!(report.statement.claim_value() == prefix);
    assert_eq!(
        report.session_link_commitment,
        fixture_bytes(claim, "session_binding")?
    );
    Ok(())
}

fn compact_proof_mut(
    operation: &mut pb::ZkStatusQualifiedClaimProofBundleVerifyOperation,
    stage: ZkClaimProofBundleStage,
) -> Result<&mut Vec<u8>, ZkError> {
    let package = operation
        .status_qualified_claim_proof_bundle
        .get_or_insert_default()
        .claim_proof_bundle
        .get_or_insert_default()
        .stages
        .get_mut(usize::from(stage.index()))
        .ok_or(ZkError::new(ZkErrorReason::MissingStage))?;
    Ok(&mut package.proof.get_or_insert_default().proof)
}

fn check_exact_proof_lengths_before_verification(
    context: &PlatformContext,
    valid: &pb::ZkStatusQualifiedClaimProofBundleVerifyOperation,
) -> Result<(), ZkError> {
    for stage in ZkClaimProofBundleStage::ALL
        .iter()
        .copied()
        .map(Some)
        .chain([None])
    {
        for oversized in [false, true] {
            let mut operation = valid.clone();
            if stage != Some(ZkClaimProofBundleStage::Session) {
                // This earlier proof reaches linked verification and returns
                // InvalidProof when every proof has the correct length.
                tamper_middle_scalar(compact_proof_mut(
                    &mut operation,
                    ZkClaimProofBundleStage::Session,
                )?)?;
            }
            let proof = match stage {
                Some(stage) => compact_proof_mut(&mut operation, stage)?,
                None => {
                    &mut operation
                        .status_qualified_claim_proof_bundle
                        .get_or_insert_default()
                        .issuer_credential_status
                        .get_or_insert_default()
                        .proof
                }
            };
            if oversized {
                proof.push(0);
            } else {
                proof.pop().ok_or(ZkError::new(ZkErrorReason::EmptyInput))?;
            }
            if stage.is_some() {
                assert!(matches!(
                    dispatch_baseline(context, operation.clone())?,
                    ZkProviderOperationOutcome::Failure(error)
                        if error.reason() == ZkErrorReason::InvalidProofEncoding
                ));
            }
            require_failure(context, operation, ZkErrorReason::InvalidProofEncoding)?;
        }
    }
    Ok(())
}

fn check_operation_policy_before_proof_verification(
    context: &PlatformContext,
    invalid_proof: &pb::ZkStatusQualifiedClaimProofBundleVerifyOperation,
) -> Result<(), ZkError> {
    // The caller checks that the same proof reaches the backend and fails
    // verification when the operation policy is admissible.
    let mut too_many_issuers = invalid_proof.clone();
    let oversized_count = MAX_TRUSTED_ISSUERS
        .checked_add(1)
        .ok_or(ZkError::new(ZkErrorReason::LengthOverflow))?;
    too_many_issuers
        .trusted_issuers
        .resize_with(oversized_count, pb::ZkP256PublicKey::default);
    require_failure(context, too_many_issuers, ZkErrorReason::PublicKeyTooLarge)?;

    let mut invalid_feed = invalid_proof.clone();
    invalid_feed
        .current_issuer_status
        .get_or_insert_default()
        .length = u64::MAX;
    require_failure(context, invalid_feed, ZkErrorReason::InvalidProofEncoding)
}

fn tamper_middle_scalar(proof: &mut [u8]) -> Result<(), ZkError> {
    // The pinned UltraHonk format places sumcheck scalars in the middle and
    // curve commitments at the tail. Keep scalar encoding canonical: changing
    // a curve coordinate would test decoder exceptions instead of proof rejection.
    const FIELD_BYTES: usize = 32;
    let start = proof
        .len()
        .checked_div(FIELD_BYTES)
        .and_then(|fields| fields.checked_div(2))
        .and_then(|middle| middle.checked_mul(FIELD_BYTES))
        .ok_or(ZkError::new(ZkErrorReason::LengthOverflow))?;
    let end = start
        .checked_add(FIELD_BYTES)
        .ok_or(ZkError::new(ZkErrorReason::LengthOverflow))?;
    let field = proof
        .get_mut(start..end)
        .ok_or(ZkError::new(ZkErrorReason::InvalidProofEncoding))?;
    let was_zero = field.iter().all(|byte| *byte == 0);
    field.fill(0);
    if was_zero {
        *field
            .last_mut()
            .ok_or(ZkError::new(ZkErrorReason::InvalidProofEncoding))? = 1;
    }
    Ok(())
}

fn prove_bundle(
    context: &PlatformContext,
    kind: ZkClaimProofBundleKind,
    lane: ZkCredentialHashAlgorithm,
    credential: &Path,
    session: &Path,
    binding: ZkSessionBinding,
) -> Result<ZkStatusQualifiedClaimProofBundle, ZkError> {
    let resolver = context.resolver(kind, lane, ZkProofSuite::PRODUCTION)?;
    let mut witnesses = Vec::new();
    for stage in ZkClaimProofBundleStage::ALL {
        let circuit = kind.source_ref(lane, *stage);
        let artifacts =
            resolver.resolve_stage_artifacts(kind, *stage, circuit, ZkProofSuite::PRODUCTION)?;
        let directory = if *stage == ZkClaimProofBundleStage::Session {
            session.to_path_buf()
        } else {
            credential.join(circuit.stage.source_dir())
        };
        witnesses.push(witness(
            circuit,
            artifacts.bytecode().as_bytes(),
            &directory.join("Prover.toml"),
        )?);
    }
    let witnesses = ZkClaimProofBundleWitness::try_from_stage_witnesses(kind, lane, witnesses)?;
    let provider =
        BarretenbergBundleProvider::new(BorrowedPlatformBackend::new(context.backend()), resolver);
    let request = ZkClaimProofBundleProveRequest::try_new(
        kind,
        lane,
        ZkProofSuite::PRODUCTION,
        &witnesses,
        binding,
    )?;
    let bundle = provider.prove_claim_proof_bundle(request)?;

    let circuit = ZkCircuitRef::new(
        lane,
        ZkCircuitFamily::CommonCredentialRootV1,
        ZkCircuitStage::IssuerCredentialStatus,
    );
    let artifacts = context.resolve_common_credential_root_artifacts(
        ZkCommonCredentialRootPersonaMode::PrivatePersona,
        ZkCommonCredentialRootProofSlot::IssuerCredentialStatus0,
        circuit,
        ZkProofSuite::PRODUCTION,
    )?;
    let witness = witness(
        circuit,
        artifacts.bytecode().as_bytes(),
        &credential.join("issuer_credential_status/Prover.toml"),
    )?;
    let provider = BarretenbergBundleProvider::new(NativeBarretenbergBackend::try_new()?, context);
    let status = provider.prove_issuer_credential_status(lane, &witness, binding)?;
    ZkStatusQualifiedClaimProofBundle::try_from_parts(bundle, status)
}

fn witness(circuit: ZkCircuitRef, bytecode: &[u8], path: &Path) -> Result<ZkWitness, ZkError> {
    let source = Zeroizing::new(
        fs::read_to_string(path).map_err(|_| ZkError::new(ZkErrorReason::BackendUnavailable))?,
    );
    let artifact = CompiledProgramArtifactJson::try_from_bytes(bytecode)
        .map_err(|_| ZkError::new(ZkErrorReason::InvalidProofEncoding))?;
    let witness = generate_witness_from_artifact_json_and_toml(artifact, source.as_str())
        .map_err(|_| ZkError::new(ZkErrorReason::BackendFailure))?;
    ZkWitness::try_from_noir_witness_stack_v1_zeroizing(circuit, witness.into_zeroizing_bytes())
}

fn read_values(path: &Path) -> Result<toml::Table, ZkError> {
    let source = Zeroizing::new(
        fs::read_to_string(path).map_err(|_| ZkError::new(ZkErrorReason::BackendUnavailable))?,
    );
    toml::from_str(source.as_str()).map_err(|_| ZkError::new(ZkErrorReason::InvalidProofEncoding))
}

fn issuer(values: &toml::Table) -> Result<ZkIssuerPublicKey, ZkError> {
    Ok(ZkIssuerPublicKey {
        x: fixture_bytes(values, "pk_issuer_x")?,
        y: fixture_bytes(values, "pk_issuer_y")?,
    })
}

fn key(issuer: ZkIssuerPublicKey) -> pb::ZkP256PublicKey {
    pb::ZkP256PublicKey {
        x: issuer.x.to_vec(),
        y: issuer.y.to_vec(),
        __buffa_unknown_fields: Default::default(),
    }
}

fn dispatch(
    context: &PlatformContext,
    operation: pb::ZkStatusQualifiedClaimProofBundleVerifyOperation,
) -> Result<ZkProviderOperationOutcome, ZkError> {
    dispatch_wire(
        context,
        pb::zk_provider_operation_request::Operation::VerifyStatusQualifiedClaimProofBundle(
            Box::new(operation),
        ),
    )
}

fn dispatch_baseline(
    context: &PlatformContext,
    operation: pb::ZkStatusQualifiedClaimProofBundleVerifyOperation,
) -> Result<ZkProviderOperationOutcome, ZkError> {
    let bundle = operation
        .status_qualified_claim_proof_bundle
        .into_option()
        .ok_or(ZkError::new(ZkErrorReason::InvalidClaimProofBundle))?;
    let request = pb::ZkClaimProofBundleVerifyOperation {
        claim_proof_bundle: bundle.claim_proof_bundle,
        expected_binding: operation.expected_binding,
        trusted_issuers: operation.trusted_issuers,
        verification_time_unix: operation.verification_time_unix,
        expected_proof_suite: operation.expected_proof_suite,
        ..Default::default()
    };
    dispatch_wire(
        context,
        pb::zk_provider_operation_request::Operation::VerifyClaimProofBundle(Box::new(request)),
    )
}

fn dispatch_wire(
    context: &PlatformContext,
    operation: pb::zk_provider_operation_request::Operation,
) -> Result<ZkProviderOperationOutcome, ZkError> {
    let request = pb::ZkProviderOperationRequest {
        operation: Some(operation),
        __buffa_unknown_fields: Default::default(),
    }
    .encode_to_vec();
    let response = dispatch_operation(context, &request)?;
    let decoded = decode_operation_response(&response)?;
    if decoded.request_sha256() != Digest32::sha256(&request) {
        return Err(ZkError::new(ZkErrorReason::BackendFailure));
    }
    let outcome = decoded.into_outcome();
    // An intentionally invalid negative request cannot pass request admission.
    // Successful replies still require the complete request/result join check.
    if matches!(outcome, ZkProviderOperationOutcome::Success(_)) {
        validate_operation_exchange(&request, &response)?;
    }
    Ok(outcome)
}

fn require_failure(
    context: &PlatformContext,
    operation: pb::ZkStatusQualifiedClaimProofBundleVerifyOperation,
    expected: ZkErrorReason,
) -> Result<(), ZkError> {
    match dispatch(context, operation)? {
        ZkProviderOperationOutcome::Failure(error) => {
            assert_eq!(error.reason(), expected);
            Ok(())
        }
        ZkProviderOperationOutcome::Success(_) => Err(ZkError::new(ZkErrorReason::BackendFailure)),
    }
}
