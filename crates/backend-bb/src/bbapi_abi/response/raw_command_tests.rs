// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "native")]

use reallyme_zk_api::{
    circuits::{ZkCircuitStage, ZkCredentialHashAlgorithm},
    common_root::{
        ZkCommonCredentialRootPersonaMode as Mode, ZkCommonCredentialRootProofSlot as Slot,
        ZkCommonCredentialRootRawPublicInputs,
    },
    errors::{ZkError, ZkErrorReason},
    proofs::{ZkProofBytes, ZkProofSuite},
};
use reallyme_zk_artifacts::{ArtifactKind, Digest32, VerifiedArtifactBytes};

use super::ExactResponseDecoder;
use crate::bbapi_abi::BbapiCircuitVerifyCommand;

const FIELD_BYTES: usize = 32;

#[test]
fn raw_verify_commands_preserve_the_key_proof_and_every_public_field() -> Result<(), ZkError> {
    for &mode in Mode::ALL {
        for &lane in ZkCredentialHashAlgorithm::ALL {
            for &slot in Slot::ALL {
                let circuit_ref = mode.source_ref(lane, slot);
                let (fields, proof_len) = wire_shape(circuit_ref.stage, lane)?;
                let mut public = vec![0; fields * FIELD_BYTES];
                for (field, marker) in public
                    .as_chunks_mut::<FIELD_BYTES>()
                    .0
                    .iter_mut()
                    .zip((1..=u8::MAX).cycle().skip(usize::from(slot.index())))
                {
                    // All public byte fields are canonical. Selected claim
                    // length fields also require a nonzero value at most 64.
                    field[FIELD_BYTES - 1] = marker % 64 + 1;
                }
                let public =
                    ZkCommonCredentialRootRawPublicInputs::try_from_bytes(circuit_ref, public)?;
                let proof = ZkProofBytes::try_from_bytes(vec![slot.index() + 1; proof_len])?;
                let key = [0x63, slot.index()];
                let vk = VerifiedArtifactBytes::try_copy_from_slice(
                    ArtifactKind::VerificationKey,
                    &key,
                    Digest32::sha256(&key),
                )?;
                let command = BbapiCircuitVerifyCommand::try_new_raw_common_credential_root(
                    &vk,
                    circuit_ref,
                    ZkProofSuite::PRODUCTION,
                    &proof,
                    &public,
                )?;
                let mut decoder = ExactResponseDecoder::new(command.as_bytes());
                decoder.expect_array_len(1)?;
                decoder.expect_array_len(2)?;
                decoder.expect_str(b"CircuitVerify")?;
                decoder.expect_map_len(4)?;
                decoder.expect_str(b"verification_key")?;
                assert_eq!(decoder.read_bin()?, &key);
                decoder.expect_str(b"public_inputs")?;
                assert_eq!(decoder.read_field_vector()?.as_slice(), public.as_bytes());
                decoder.expect_str(b"proof")?;
                assert_eq!(decoder.read_field_vector()?.as_slice(), proof.as_bytes());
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
    }
    Ok(())
}

fn wire_shape(
    stage: ZkCircuitStage,
    lane: ZkCredentialHashAlgorithm,
) -> Result<(usize, usize), ZkError> {
    let session_proof_bytes = if lane == ZkCredentialHashAlgorithm::Sha256 {
        9_152
    } else {
        8_768
    };
    Ok(match stage {
        ZkCircuitStage::RootAttestation => (258, 9_152),
        ZkCircuitStage::RootStatus => (192, 9_536),
        ZkCircuitStage::Lineage => (257, 9_536),
        ZkCircuitStage::IssuerCredentialStatus => (292, 9_536),
        ZkCircuitStage::PrivatePersonaClaim => (354, 9_536),
        ZkCircuitStage::PublicPersonaClaim => (418, 9_536),
        ZkCircuitStage::Session => (129, session_proof_bytes),
        ZkCircuitStage::PublicSession => (193, session_proof_bytes),
        _ => return Err(ZkError::new(ZkErrorReason::UnsupportedCircuit)),
    })
}
