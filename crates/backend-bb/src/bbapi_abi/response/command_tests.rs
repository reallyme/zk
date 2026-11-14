// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_zk_api::{
    artifacts::ZkArtifactManifestDigest,
    circuits::ZkCredentialHashAlgorithm,
    claim_bundle::{ZkClaimProofBundleKind, ZkClaimProofBundleStage},
    errors::{ZkError, ZkErrorReason},
    proofs::{ZkProof, ZkProofSuite, ZkPublicInputDescriptor, ZkPublicInputType, ZkPublicInputs},
};
use reallyme_zk_artifacts::{ArtifactKind, Digest32, VerifiedArtifactBytes};

use crate::bbapi_abi::BbapiCircuitVerifyCommand;

use super::ExactResponseDecoder;

/// Reviewed proof lengths by hash lane and required stage. Distinct public
/// input bytes expose any reordering or substitution in the wire command.
const SHA256_PROOF_BYTES: [usize; 4] = [9_152, 8_768, 9_152, 9_536];
const POSEIDON2_SUBJECT_PROOF_BYTES: [usize; 4] = [8_768, 8_768, 8_768, 9_152];
const POSEIDON2_PERSONA_PROOF_BYTES: [usize; 4] = [8_768, 8_768, 8_768, 9_536];
const WIRE_FIELD_BYTES: usize = 32;

#[test]
fn verify_commands_send_exact_key_proof_and_public_inputs_for_every_stage() -> Result<(), ZkError> {
    for (profile, lane, lengths) in [
        (
            ZkClaimProofBundleKind::CredentialSubjectClaimV1,
            ZkCredentialHashAlgorithm::Sha256,
            SHA256_PROOF_BYTES,
        ),
        (
            ZkClaimProofBundleKind::PrivatePersonaClaimV1,
            ZkCredentialHashAlgorithm::Sha256,
            SHA256_PROOF_BYTES,
        ),
        (
            ZkClaimProofBundleKind::CredentialSubjectClaimV1,
            ZkCredentialHashAlgorithm::Poseidon2,
            POSEIDON2_SUBJECT_PROOF_BYTES,
        ),
        (
            ZkClaimProofBundleKind::PrivatePersonaClaimV1,
            ZkCredentialHashAlgorithm::Poseidon2,
            POSEIDON2_PERSONA_PROOF_BYTES,
        ),
    ] {
        for (&stage, proof_len) in ZkClaimProofBundleStage::ALL.iter().zip(lengths) {
            let reference = profile.source_ref(lane, stage);
            let descriptor = ZkPublicInputDescriptor::for_circuit(reference)?;
            let nonce = stage.index();
            let public_inputs = (0..=u8::MAX)
                .cycle()
                .skip(usize::from(nonce))
                .take(descriptor.encoded_len()?)
                .collect::<Vec<_>>();
            let key = [0x72, nonce];
            let verification_key = VerifiedArtifactBytes::try_copy_from_slice(
                ArtifactKind::VerificationKey,
                &key,
                Digest32::sha256(&key),
            )?;
            let proof = ZkProof::try_from_exact_parts(
                profile.circuit_id(),
                reference,
                ZkProofSuite::PRODUCTION,
                ZkArtifactManifestDigest::from_bytes([8; 32]),
                vec![nonce; proof_len],
                ZkPublicInputs::try_copy_from_slice(&public_inputs)?,
            )?;
            let command = BbapiCircuitVerifyCommand::try_new(&verification_key, &proof)?;
            let mut decoder = ExactResponseDecoder::new(command.as_bytes());
            decoder.expect_array_len(1)?;
            decoder.expect_array_len(2)?;
            decoder.expect_str(b"CircuitVerify")?;
            decoder.expect_map_len(4)?;
            decoder.expect_str(b"verification_key")?;
            assert_eq!(decoder.read_bin()?, &key);
            decoder.expect_str(b"public_inputs")?;
            assert_eq!(
                decoder.read_field_vector()?.as_slice(),
                expected_fields(descriptor, &public_inputs)?
            );
            decoder.expect_str(b"proof")?;
            assert_eq!(decoder.read_field_vector()?.as_slice(), proof.proof_bytes());
            decoder.expect_str(b"settings")?;
            decoder.expect_map_len(4)?;
            decoder.expect_str(b"ipa_accumulation")?;
            assert!(!decoder.read_bool()?);
            decoder.expect_str(b"oracle_hash_type")?;
            decoder.expect_str(b"keccak")?;
            decoder.expect_str(b"disable_zk")?;
            assert!(!decoder.read_bool()?);
            decoder.expect_str(b"optimized_solidity_verifier")?;
            assert!(!decoder.read_bool()?);
            decoder.expect_end()?;
        }
    }
    Ok(())
}

fn expected_fields(
    descriptor: ZkPublicInputDescriptor,
    compact: &[u8],
) -> Result<Vec<u8>, ZkError> {
    let mut expected = Vec::new();
    for field in descriptor.fields() {
        let bytes = compact
            .get(descriptor.field_range(field.name)?)
            .ok_or(ZkError::new(ZkErrorReason::InvalidProofEncoding))?;
        let width = match field.input_type {
            ZkPublicInputType::Bytes32 | ZkPublicInputType::Bytes64 => 1,
            ZkPublicInputType::U32 => size_of::<u32>(),
            ZkPublicInputType::U64 => size_of::<u64>(),
            _ => return Err(ZkError::new(ZkErrorReason::UnsupportedCircuit)),
        };
        for element in bytes.chunks_exact(width) {
            let padding = WIRE_FIELD_BYTES
                .checked_sub(width)
                .ok_or(ZkError::new(ZkErrorReason::LengthOverflow))?;
            expected.extend(core::iter::repeat_n(0, padding));
            expected.extend_from_slice(element);
        }
    }
    Ok(expected)
}
