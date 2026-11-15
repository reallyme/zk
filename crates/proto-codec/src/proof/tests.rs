// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{encoding::encode_varint, EnumValue, Message, MessageField};
use reallyme_zk_api::{
    artifacts::{ZkArtifactIdentity, ZkArtifactManifestDigest, ZkArtifactSetIdentity},
    circuits::{ZkCircuitFamily, ZkCircuitRef, ZkCircuitStage, ZkCredentialHashAlgorithm},
    errors::{ZkError, ZkErrorReason},
    proofs::{ZkProofSuite, ZkPublicInputDescriptor, MAX_PROOF_BYTES, MAX_PUBLIC_INPUT_BYTES},
};
use reallyme_zk_proto::generated::proto::reallyme::zk::v1 as pb;
use zeroize::Zeroizing;

use super::{
    decode_exact_proof, encode_exact_proof, exact_proof_from_proto, MAX_ZK_PROOF_PACKAGE_BYTES,
};
use crate::artifact::{circuit_id_to_proto, circuit_ref_to_proto, proof_suite_to_proto};
use crate::artifact_identity::proof_identity_to_proto;

fn exact_package(
    circuit: ZkCircuitRef,
    suite: ZkProofSuite,
    identity: ZkArtifactIdentity,
    proof_len: usize,
) -> Result<pb::ZkProofPackage, ZkError> {
    let length = ZkPublicInputDescriptor::for_circuit(circuit)?.encoded_len()?;
    Ok(pb::ZkProofPackage {
        circuit_id: EnumValue::from(circuit_id_to_proto(circuit.circuit_id())),
        circuit_id_string: circuit.circuit_id().as_str().to_owned(),
        circuit_ref: MessageField::some(circuit_ref_to_proto(circuit)),
        proof_suite: EnumValue::from(proof_suite_to_proto(suite)),
        proof: (0_u8..=250).cycle().take(proof_len).collect(),
        public_inputs: MessageField::some(pb::ZkPublicInputs {
            encoded: (0_u8..=250).rev().cycle().take(length).collect(),
            __buffa_unknown_fields: Default::default(),
        }),
        named_public_inputs: Vec::new(),
        artifact_identity: Some(proof_identity_to_proto(identity)),
        __buffa_unknown_fields: Default::default(),
    })
}

const SESSION: ZkCircuitRef = ZkCircuitRef::new(
    ZkCredentialHashAlgorithm::Sha256,
    ZkCircuitFamily::CredentialSubjectClaimV1,
    ZkCircuitStage::Session,
);
const MANIFEST: ZkArtifactIdentity =
    ZkArtifactIdentity::Manifest(ZkArtifactManifestDigest::from_bytes([19; 32]));
const ARTIFACT_SET: ZkArtifactIdentity =
    ZkArtifactIdentity::ArtifactSet(ZkArtifactSetIdentity::from_bytes([19; 32]));

#[test]
fn exact_codec_preserves_both_payloads_and_metadata_for_every_compact_abi() -> Result<(), ZkError> {
    let mut count = 0;
    for circuit in ZkCircuitRef::ALL.iter().copied().filter(|circuit| {
        matches!(
            circuit.family,
            ZkCircuitFamily::CredentialSubjectClaimV1 | ZkCircuitFamily::PrivatePersonaClaimV1
        )
    }) {
        for suite in ZkProofSuite::ALL.iter().copied() {
            for identity in [MANIFEST, ARTIFACT_SET] {
                let wire = exact_package(circuit, suite, identity, MAX_PROOF_BYTES)?;
                let original_inputs = wire
                    .public_inputs
                    .as_option()
                    .ok_or(ZkError::new(ZkErrorReason::EmptyInput))?;
                let bytes = Zeroizing::new(wire.encode_to_vec());
                let decoded = decode_exact_proof(&bytes)?;
                assert_eq!(decoded.circuit_id(), circuit.circuit_id());
                assert_eq!(decoded.circuit_ref(), circuit);
                assert_eq!(decoded.proof_suite(), suite);
                assert_eq!(decoded.artifact_identity(), identity);
                assert_eq!(decoded.proof_bytes(), wire.proof);
                assert_eq!(decoded.public_inputs().as_bytes(), original_inputs.encoded);
                assert_eq!(encode_exact_proof(&decoded)?.as_slice(), bytes.as_slice());
            }
        }
        count += 1;
    }
    assert_eq!(count, 20);
    Ok(())
}

#[test]
fn exact_conversion_transfers_both_existing_allocations() -> Result<(), ZkError> {
    let wire = exact_package(SESSION, ZkProofSuite::PRODUCTION, MANIFEST, 8)?;
    let proof_address = wire.proof.as_ptr();
    let inputs_address = wire
        .public_inputs
        .as_option()
        .ok_or(ZkError::new(ZkErrorReason::EmptyInput))?
        .encoded
        .as_ptr();
    let admitted = exact_proof_from_proto(wire)?;
    assert_eq!(admitted.proof_bytes().as_ptr(), proof_address);
    assert_eq!(admitted.public_inputs().as_bytes().as_ptr(), inputs_address);
    Ok(())
}

#[test]
fn exact_codec_rejects_merge_aliases_before_typed_conversion() -> Result<(), ZkError> {
    let wire = exact_package(SESSION, ZkProofSuite::PRODUCTION, MANIFEST, 1)?;
    let canonical = Zeroizing::new(wire.encode_to_vec());
    let mut extra = pb::ZkProofPackage::default();
    extra.proof = wire.proof.clone();
    let appended_proof = Zeroizing::new(extra.encode_to_vec());

    extra = pb::ZkProofPackage::default();
    extra.public_inputs = wire.public_inputs.clone();
    let appended_inputs = Zeroizing::new(extra.encode_to_vec());

    extra = pb::ZkProofPackage::default();
    extra.artifact_identity = Some(proof_identity_to_proto(ARTIFACT_SET));
    let alternate_identity = Zeroizing::new(extra.encode_to_vec());

    for alias in [&appended_proof, &appended_inputs, &alternate_identity] {
        let mut candidate = Zeroizing::new(canonical.to_vec());
        candidate.extend_from_slice(alias.as_slice());
        assert_eq!(
            reason(decode_exact_proof(&candidate)),
            Some(ZkErrorReason::MalformedProtobuf)
        );
    }
    Ok(())
}

#[test]
fn exact_codec_preserves_domain_validation_at_wire_and_payload_limits() -> Result<(), ZkError> {
    let fixture = || exact_package(SESSION, ZkProofSuite::PRODUCTION, MANIFEST, 1);
    let mut named = fixture()?;
    named.named_public_inputs.push(pb::NamedPublicInput {
        name: "challenge".to_owned(),
        value: vec![1; 32],
        __buffa_unknown_fields: Default::default(),
    });

    let mut no_inputs = fixture()?;
    no_inputs.public_inputs = MessageField::default();

    let mut wrong_length = fixture()?;
    wrong_length
        .public_inputs
        .get_or_insert_default()
        .encoded
        .pop();
    let input_length = MAX_PUBLIC_INPUT_BYTES
        .checked_add(1)
        .ok_or(ZkError::new(ZkErrorReason::LengthOverflow))?;
    let mut oversized_inputs = fixture()?;
    oversized_inputs
        .public_inputs
        .get_or_insert_default()
        .encoded = vec![9; input_length];

    let proof_length = MAX_PROOF_BYTES
        .checked_add(1)
        .ok_or(ZkError::new(ZkErrorReason::LengthOverflow))?;
    let oversized_proof = exact_package(SESSION, ZkProofSuite::PRODUCTION, MANIFEST, proof_length)?;

    for (wire, expected) in [
        (named, ZkErrorReason::InvalidProofEncoding),
        (no_inputs, ZkErrorReason::EmptyInput),
        (wrong_length, ZkErrorReason::InvalidProofEncoding),
        (oversized_inputs, ZkErrorReason::PublicInputsTooLarge),
        (oversized_proof, ZkErrorReason::ProofTooLarge),
    ] {
        let original = Zeroizing::new(wire.encode_to_vec());
        assert_eq!(reason(decode_exact_proof(&original)), Some(expected));
    }

    let oversized_wire_length = MAX_ZK_PROOF_PACKAGE_BYTES
        .checked_add(1)
        .ok_or(ZkError::new(ZkErrorReason::LengthOverflow))?;
    let oversized_wire = vec![0_u8; oversized_wire_length];
    assert_eq!(
        reason(decode_exact_proof(&oversized_wire)),
        Some(ZkErrorReason::MessageTooLarge)
    );
    Ok(())
}

#[test]
fn exact_codec_rejects_an_oversized_canonical_form_at_the_wire_limit() -> Result<(), ZkError> {
    // Protobuf normalizes the short five-byte encoding of the unknown circuit
    // enum value -1 into a ten-byte int32 varint. The proof field pads the
    // incoming wire to its inclusive maximum to exercise encoded-size order.
    const PREFIX: &[u8] = &[0x08, 0xff, 0xff, 0xff, 0xff, 0x0f, 0x2a];
    const PROOF_LENGTH_VARINT_BYTES: usize = 3;
    let proof_len = MAX_ZK_PROOF_PACKAGE_BYTES
        .checked_sub(PREFIX.len())
        .and_then(|remaining| remaining.checked_sub(PROOF_LENGTH_VARINT_BYTES))
        .ok_or(ZkError::new(ZkErrorReason::LengthOverflow))?;
    let length =
        u64::try_from(proof_len).map_err(|_| ZkError::new(ZkErrorReason::LengthOverflow))?;
    let mut wire = Zeroizing::new(PREFIX.to_vec());
    encode_varint(length, &mut *wire);
    let full_length = wire
        .len()
        .checked_add(proof_len)
        .ok_or(ZkError::new(ZkErrorReason::LengthOverflow))?;
    assert_eq!(full_length, MAX_ZK_PROOF_PACKAGE_BYTES);
    wire.resize(full_length, 1);

    assert_eq!(
        reason(decode_exact_proof(&wire)),
        Some(ZkErrorReason::MessageTooLarge)
    );
    Ok(())
}

fn reason<T>(result: Result<T, ZkError>) -> Option<ZkErrorReason> {
    result.err().map(|error| error.reason())
}
