// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{fs::File, io::Read, path::Path};

use buffa::{EnumValue, Message, MessageField};
use reallyme_zk_api::{
    artifacts::{ZkArtifactIdentity, ZkArtifactManifestDigest, ZkArtifactSetIdentity},
    circuits::{ZkCircuitRef, ZkCircuitStage, ZkCredentialHashAlgorithm as Lane},
    claim_bundle::ZkClaimProofBundleKind as Profile,
    errors::{ZkError, ZkErrorReason},
    proofs::{ZkProof, ZkProofSuite, ZkPublicInputDescriptor, ZkPublicInputName, ZkPublicInputs},
};
use reallyme_zk_artifacts::Digest32;
use reallyme_zk_proto_codec::{
    proof::encode_exact_proof,
    result::{decode_operation_response, ZkProviderOperationOutcome},
};

use super::{
    demo_asset_root, dispatch_operation, pb, read, session_binding, PlatformContext,
    PlatformCrsMode,
};

#[test]
#[ignore = "requires the pinned mobile release index and verifier CRS"]
fn diagnostic_stage_verification_rejects_wrong_lengths_before_artifact_lookup(
) -> Result<(), ZkError> {
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let root = demo_asset_root(&repository);
    let index_path = root.join("release-index.pb");
    let index = read(&index_path)?;
    let mut g1_prefix = [0_u8; 64];
    File::open(root.join("crs/bn254_g1.prover"))
        .and_then(|mut file| file.read_exact(&mut g1_prefix))
        .map_err(|_| ZkError::new(ZkErrorReason::BackendUnavailable))?;
    // Use an existing regular file as the artifact root. Any attempt to
    // resolve artifacts must fail, independently of the proof content.
    let context = PlatformContext::try_new(
        index_path.to_string_lossy().as_bytes(),
        &index,
        Digest32::sha256(&index).as_bytes(),
        &g1_prefix,
        &read(&root.join("crs/bn254_g2"))?,
        PlatformCrsMode::VerifierOnly,
    )?;
    for &profile in Profile::ALL {
        for &lane in Lane::ALL {
            let session_len = if lane == Lane::Sha256 { 9_152 } else { 8_768 };
            check_stage(
                &context,
                ZkCircuitRef::new(lane, profile.family(), ZkCircuitStage::Session),
                session_len,
            )?;
            if cfg!(feature = "diagnostic-exact-source") {
                let bundle_len =
                    if lane == Lane::Sha256 && profile == Profile::PrivatePersonaClaimV1 {
                        10_304
                    } else {
                        9_920
                    };
                check_stage(
                    &context,
                    ZkCircuitRef::new(lane, profile.family(), ZkCircuitStage::ClaimBundle4),
                    bundle_len,
                )?;
            }
        }
    }
    Ok(())
}

fn check_stage(
    context: &PlatformContext,
    reference: ZkCircuitRef,
    expected_len: usize,
) -> Result<(), ZkError> {
    let short = expected_len
        .checked_sub(1)
        .ok_or(ZkError::new(ZkErrorReason::LengthOverflow))?;
    let long = expected_len
        .checked_add(1)
        .ok_or(ZkError::new(ZkErrorReason::LengthOverflow))?;
    for (length, reason) in [
        (short, ZkErrorReason::InvalidProofEncoding),
        (long, ZkErrorReason::InvalidProofEncoding),
        (expected_len, ZkErrorReason::ArtifactMismatch),
    ] {
        let descriptor = ZkPublicInputDescriptor::for_circuit(reference)?;
        let mut public_inputs = vec![1_u8; descriptor.encoded_len()?];
        let identity: ZkArtifactIdentity = if reference.stage == ZkCircuitStage::ClaimBundle4 {
            public_inputs[descriptor.field_range(ZkPublicInputName::BundleCount)?]
                .copy_from_slice(&1_u32.to_be_bytes());
            ZkArtifactSetIdentity::from_bytes([1; 32]).into()
        } else {
            ZkArtifactManifestDigest::from_bytes([1; 32]).into()
        };
        let proof = ZkProof::try_from_exact_parts(
            reference.circuit_id(),
            reference,
            ZkProofSuite::PRODUCTION,
            identity,
            vec![0_u8; length],
            ZkPublicInputs::try_from_bytes(public_inputs)?,
        )?;
        let package = encode_exact_proof(&proof)?;
        let wire = pb::ZkProofPackage::decode(&mut package.as_slice())
            .map_err(|_| ZkError::new(ZkErrorReason::MalformedProtobuf))?;
        let request = pb::ZkProviderOperationRequest {
            operation: Some(pb::zk_provider_operation_request::Operation::VerifyStage(
                Box::new(pb::ZkStageVerifyOperation {
                    proof: MessageField::some(wire),
                    expected_proof_suite: EnumValue::from(
                        pb::ZkProofSuite::ZK_PROOF_SUITE_BARRETENBERG_ULTRA_HONK_KECCAK_ZK_NO_IPA,
                    ),
                    expected_binding: MessageField::some(session_binding(
                        [1; 32], [1; 32], [1; 32],
                    )),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        };
        let response = dispatch_operation(context, &request.encode_to_vec())?;
        assert!(
            matches!(decode_operation_response(&response)?.into_outcome(),
            ZkProviderOperationOutcome::Failure(error) if error.reason() == reason)
        );
    }
    Ok(())
}
